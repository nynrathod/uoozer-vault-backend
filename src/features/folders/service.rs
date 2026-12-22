//! Folder tree operations.

use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::sealed as zk;
use crate::features::audit;
use crate::features::files::service::deletion::hard_delete_files;
use crate::features::sync::SyncEvent;

use super::dto::{CreateFolderRequest, FlatTreeNode, FolderResponse, UpdateFolderRequest};

/// Ensures `folder_id` exists, is untrashed and belongs to `user_id`.
/// Shared by the folders, files and shares features — the single ownership
/// gate for every "attach something to a folder" path.
pub async fn ensure_folder_owned(
    db: &PgPool,
    folder_id: Uuid,
    user_id: Uuid,
) -> Result<(), AppError> {
    let exists: Option<(Uuid,)> = sqlx::query_as(
        "SELECT folder_id FROM folders WHERE folder_id = $1 AND user_id = $2 AND deleted_at IS NULL",
    )
    .bind(folder_id)
    .bind(user_id)
    .fetch_optional(db)
    .await?;

    if exists.is_none() {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Column set shared by every folder query. `total_size` is appended per
/// query: computed for listings, an explicit `0::bigint` elsewhere, so the
/// row mapping stays strict (no hidden defaults).
const FOLDER_COLUMNS: &str = "folder_id, parent_folder_id, encrypted_metadata, metadata_nonce, deleted_at, created_at, updated_at";

/// One node of a flat folder/file tree query.
#[derive(sqlx::FromRow)]
struct TreeRow {
    id: Uuid,
    parent_id: Option<Uuid>,
    node_type: String,
    encrypted_metadata: Vec<u8>,
    metadata_nonce: Vec<u8>,
    wrapped_file_key: Option<Vec<u8>>,
    wrapped_file_key_nonce: Option<Vec<u8>>,
    total_size: Option<i64>,
}

/// Recursive subtree expansion: the folder itself plus every descendant.
const SUBTREE_CTE: &str = r#"
    WITH RECURSIVE tree AS (
        SELECT folder_id FROM folders WHERE folder_id = ANY($1) AND user_id = $2
        UNION
        SELECT f.folder_id FROM folders f
        JOIN tree t ON f.parent_folder_id = t.folder_id
        WHERE f.user_id = $2
    )
"#;

pub struct FolderService {
    db: PgPool,
}

impl FolderService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    /// True when `candidate` is `folder_id` itself or one of its
    /// descendants — i.e. moving `folder_id` under `candidate` would form
    /// a cycle.
    async fn is_descendant_or_self(
        &self,
        folder_id: Uuid,
        candidate: Uuid,
    ) -> Result<bool, AppError> {
        let is_cycle: bool = sqlx::query_scalar(
            r#"
            WITH RECURSIVE descendants AS (
                SELECT folder_id FROM folders WHERE folder_id = $1 AND deleted_at IS NULL
                UNION ALL
                SELECT f.folder_id FROM folders f
                INNER JOIN descendants d ON f.parent_folder_id = d.folder_id
                WHERE f.deleted_at IS NULL
            )
            SELECT EXISTS(SELECT 1 FROM descendants WHERE folder_id = $2)
            "#,
        )
        .bind(folder_id)
        .bind(candidate)
        .fetch_one(&self.db)
        .await?;

        Ok(is_cycle)
    }

    /// Rejects a new parent that would create a cycle, then enforces
    /// ownership of it.
    async fn ensure_valid_parent(
        &self,
        folder_id: Uuid,
        new_parent: Uuid,
        user_id: Uuid,
    ) -> Result<(), AppError> {
        if new_parent == folder_id {
            return Err(AppError::BadRequest(
                "cannot move folder into itself".to_string(),
            ));
        }
        if self.is_descendant_or_self(folder_id, new_parent).await? {
            return Err(AppError::BadRequest(
                "cannot move folder into itself or its own descendant".to_string(),
            ));
        }
        ensure_folder_owned(&self.db, new_parent, user_id).await
    }

    // ── CRUD ─────────────────────────────────────────────────

    pub async fn create_folder(
        &self,
        user_id: Uuid,
        req: CreateFolderRequest,
        state: &AppState,
    ) -> Result<FolderResponse, AppError> {
        let encrypted_metadata = zk::blob(&req.encrypted_metadata, "encrypted metadata")?;
        let metadata_nonce = zk::nonce_24(&req.metadata_nonce)?;

        if let Some(parent_id) = req.parent_folder_id {
            ensure_folder_owned(&self.db, parent_id, user_id).await?;
        }

        let folder = self
            .insert_folder(
                user_id,
                None,
                req.parent_folder_id,
                &encrypted_metadata,
                &metadata_nonce,
            )
            .await?;

        publish_folder_event(state, user_id, "created", folder.folder_id, &folder);
        Ok(folder)
    }

    /// Single insertion path for create and bulk create.
    async fn insert_folder(
        &self,
        user_id: Uuid,
        folder_id: Option<Uuid>,
        parent_folder_id: Option<Uuid>,
        encrypted_metadata: &[u8],
        metadata_nonce: &[u8],
    ) -> Result<FolderResponse, AppError> {
        let folder = sqlx::query_as::<_, FolderResponse>(AssertSqlSafe(format!(
            "INSERT INTO folders (folder_id, user_id, parent_folder_id, encrypted_metadata, metadata_nonce)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING {FOLDER_COLUMNS}, 0::bigint AS total_size"
        )))
        .bind(folder_id.unwrap_or_else(Uuid::new_v4))
        .bind(user_id)
        .bind(parent_folder_id)
        .bind(encrypted_metadata)
        .bind(metadata_nonce)
        .fetch_one(&self.db)
        .await?;
        Ok(folder)
    }

    pub async fn get_folder(
        &self,
        user_id: Uuid,
        folder_id: Uuid,
    ) -> Result<FolderResponse, AppError> {
        ensure_folder_owned(&self.db, folder_id, user_id).await?;

        let folder = sqlx::query_as::<_, FolderResponse>(AssertSqlSafe(format!(
            "SELECT {FOLDER_COLUMNS}, 0::bigint AS total_size
             FROM folders WHERE folder_id = $1 AND deleted_at IS NULL"
        )))
        .bind(folder_id)
        .fetch_one(&self.db)
        .await?;
        Ok(folder)
    }

    /// Lists a folder's direct children. `trashed` selects trashed
    /// subtrees; sizes roll up every file inside each child subtree.
    pub async fn list_folders(
        &self,
        user_id: Uuid,
        parent_folder_id: Option<Uuid>,
        trashed: bool,
    ) -> Result<Vec<FolderResponse>, AppError> {
        let folders = sqlx::query_as::<_, FolderResponse>(
            r#"
            WITH RECURSIVE tree AS (
                SELECT folder_id AS root_id, folder_id AS node_id
                FROM folders
                WHERE user_id = $1 AND parent_folder_id IS NOT DISTINCT FROM $2 AND (deleted_at IS NOT NULL) = $3
                UNION
                SELECT t.root_id, f.folder_id
                FROM folders f
                JOIN tree t ON f.parent_folder_id = t.node_id
                WHERE f.user_id = $1
            ),
            sizes AS (
                SELECT t.root_id AS folder_id,
                       COALESCE(SUM(fi.total_size), 0)::BIGINT AS total_size
                FROM tree t
                LEFT JOIN files fi ON fi.folder_id = t.node_id AND (fi.deleted_at IS NULL OR $3)
                GROUP BY t.root_id
            )
            SELECT f.folder_id, f.parent_folder_id, f.encrypted_metadata, f.metadata_nonce,
                   f.deleted_at, f.created_at, f.updated_at,
                   COALESCE(s.total_size, 0)::BIGINT AS total_size
            FROM folders f
            LEFT JOIN sizes s ON s.folder_id = f.folder_id
            WHERE f.user_id = $1 AND f.parent_folder_id IS NOT DISTINCT FROM $2
              AND (f.deleted_at IS NOT NULL) = $3
            "#,
        )
        .bind(user_id)
        .bind(parent_folder_id)
        .bind(trashed)
        .fetch_all(&self.db)
        .await?;
        Ok(folders)
    }

    pub async fn update_folder(
        &self,
        user_id: Uuid,
        folder_id: Uuid,
        req: UpdateFolderRequest,
        state: &AppState,
    ) -> Result<FolderResponse, AppError> {
        ensure_folder_owned(&self.db, folder_id, user_id).await?;

        let encrypted_metadata = zk::blob(&req.encrypted_metadata, "encrypted metadata")?;
        let metadata_nonce = zk::nonce_24(&req.metadata_nonce)?;

        if let Some(new_parent) = req.parent_folder_id {
            self.ensure_valid_parent(folder_id, new_parent, user_id)
                .await?;
        }

        let folder = sqlx::query_as::<_, FolderResponse>(AssertSqlSafe(format!(
            "UPDATE folders SET encrypted_metadata = $1, metadata_nonce = $2, parent_folder_id = $3, updated_at = now()
             WHERE folder_id = $4 AND user_id = $5 AND deleted_at IS NULL
             RETURNING {FOLDER_COLUMNS}, 0::bigint AS total_size"
        )))
        .bind(&encrypted_metadata)
        .bind(&metadata_nonce)
        .bind(req.parent_folder_id)
        .bind(folder_id)
        .bind(user_id)
        .fetch_one(&self.db)
        .await?;

        publish_folder_event(state, user_id, "updated", folder.folder_id, &folder);
        Ok(folder)
    }

    // ── Trash ────────────────────────────────────────────────

    /// Soft-deletes the folder subtree (folders and the files inside them).
    pub async fn delete_folder(
        &self,
        user_id: Uuid,
        folder_id: Uuid,
        state: &AppState,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT folder_id FROM folders
             WHERE folder_id = $1 AND user_id = $2 AND deleted_at IS NULL
             FOR UPDATE",
        )
        .bind(folder_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            return Err(AppError::NotFound);
        }

        let subtree: Vec<Uuid> = sqlx::query_scalar(AssertSqlSafe(format!(
            "{SUBTREE_CTE} SELECT folder_id FROM tree"
        )))
        .bind([folder_id])
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE folders SET deleted_at = now(), updated_at = now()
             WHERE folder_id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&subtree)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE files SET deleted_at = now(), updated_at = now()
             WHERE folder_id = ANY($1) AND deleted_at IS NULL",
        )
        .bind(&subtree)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        state.sync.publish(
            user_id,
            SyncEvent::new("deleted", "folder", folder_id, serde_json::json!({})),
        );
        Ok(())
    }

    /// Restores a trashed folder subtree, plus any ancestor folders that
    /// were trashed alongside it.
    pub async fn restore_folder(
        &self,
        user_id: Uuid,
        folder_id: Uuid,
        state: &AppState,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let trash_time: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
            "SELECT deleted_at FROM folders
             WHERE folder_id = $1 AND user_id = $2 AND deleted_at IS NOT NULL
             FOR UPDATE",
        )
        .bind(folder_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let trash_time = trash_time.ok_or(AppError::NotFound)?;

        // Restore the subtree trashed at the same instant (the exact set
        // delete_folder marked), then un-trash ancestors so the path back
        // to the root is walkable again.
        sqlx::query(
            r#"
            WITH RECURSIVE tree AS (
                SELECT folder_id FROM folders WHERE folder_id = $1 AND user_id = $2
                UNION
                SELECT f.folder_id FROM folders f
                JOIN tree t ON f.parent_folder_id = t.folder_id
                WHERE f.user_id = $2
            )
            UPDATE folders SET deleted_at = NULL, updated_at = now()
            WHERE folder_id IN (SELECT folder_id FROM tree) AND deleted_at = $3
            "#,
        )
        .bind(folder_id)
        .bind(user_id)
        .bind(trash_time)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            WITH RECURSIVE tree AS (
                SELECT folder_id FROM folders WHERE folder_id = $1 AND user_id = $2
                UNION
                SELECT f.folder_id FROM folders f
                JOIN tree t ON f.parent_folder_id = t.folder_id
                WHERE f.user_id = $2
            )
            UPDATE files SET deleted_at = NULL, updated_at = now()
            WHERE folder_id IN (SELECT folder_id FROM tree) AND deleted_at = $3
            "#,
        )
        .bind(folder_id)
        .bind(user_id)
        .bind(trash_time)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            WITH RECURSIVE chain AS (
                SELECT parent_folder_id AS folder_id FROM folders
                WHERE folder_id = $1 AND parent_folder_id IS NOT NULL
                UNION
                SELECT f.parent_folder_id FROM folders f
                JOIN chain c ON f.folder_id = c.folder_id AND f.parent_folder_id IS NOT NULL
            )
            UPDATE folders SET deleted_at = NULL, updated_at = now()
            WHERE folder_id IN (SELECT folder_id FROM chain) AND deleted_at IS NOT NULL
            "#,
        )
        .bind(folder_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        state.sync.publish(
            user_id,
            SyncEvent::new("restored", "folder", folder_id, serde_json::json!({})),
        );
        Ok(())
    }

    /// Hard-deletes a folder, its subtree and every file inside it, revokes
    /// its shares, and queues the R2 objects for deletion.
    pub async fn permanent_delete_folder(
        &self,
        user_id: Uuid,
        folder_id: Uuid,
        state: &AppState,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let row: Option<Option<chrono::DateTime<chrono::Utc>>> = sqlx::query_scalar(
            "SELECT deleted_at FROM folders
             WHERE folder_id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(folder_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(deleted_at) = row else {
            return Err(AppError::NotFound);
        };
        let was_trashed = deleted_at.is_some();

        let subtree: Vec<Uuid> = sqlx::query_scalar(AssertSqlSafe(format!(
            "{SUBTREE_CTE} SELECT folder_id FROM tree"
        )))
        .bind([folder_id])
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        let file_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT file_id FROM files WHERE folder_id = ANY($1) AND user_id = $2",
        )
        .bind(&subtree)
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        let (_, keys) = hard_delete_files(&mut tx, &file_ids, Some(user_id)).await?;

        sqlx::query(
            "UPDATE item_shares SET revoked_at = now()
             WHERE item_type = 'folder' AND item_id = ANY($1) AND revoked_at IS NULL",
        )
        .bind(&subtree)
        .execute(&mut *tx)
        .await?;

        let folders_deleted =
            sqlx::query("DELETE FROM folders WHERE folder_id = ANY($1) AND user_id = $2")
                .bind(&subtree)
                .bind(user_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();

        audit::log(
            &mut *tx,
            Some(user_id),
            None,
            "folder_purged",
            &serde_json::json!({
                "folder_id": folder_id,
                "folders": folders_deleted,
                "files": file_ids.len(),
                "objects": keys.len(),
                "was_trashed": was_trashed,
            }),
        )
        .await?;

        tx.commit().await?;

        let key_count = keys.len();
        let storage = state.storage.clone();
        tokio::spawn(async move {
            storage.delete_objects_best_effort(&keys).await;
        });

        state.sync.publish(
            user_id,
            SyncEvent::new(
                "purged",
                "folder",
                folder_id,
                serde_json::json!({
                    "folders": folders_deleted,
                    "files": file_ids.len(),
                    "objects": key_count,
                }),
            ),
        );
        Ok(())
    }

    // ── Bulk / tree / move / path ─────────────────────────────

    pub async fn create_folders_bulk(
        &self,
        user_id: Uuid,
        reqs: Vec<CreateFolderRequest>,
        state: &AppState,
    ) -> Result<Vec<FolderResponse>, AppError> {
        // Validate every request up front so a bad one fails the whole batch
        // before any row is written.
        let mut decoded = Vec::with_capacity(reqs.len());
        for req in &reqs {
            let encrypted_metadata = zk::blob(&req.encrypted_metadata, "encrypted metadata")?;
            let metadata_nonce = zk::nonce_24(&req.metadata_nonce)?;
            if let Some(parent_id) = req.parent_folder_id {
                ensure_folder_owned(&self.db, parent_id, user_id).await?;
            }
            decoded.push((
                req.folder_id,
                req.parent_folder_id,
                encrypted_metadata,
                metadata_nonce,
            ));
        }

        let mut tx = self.db.begin().await?;
        let mut results = Vec::with_capacity(reqs.len());

        for (folder_id, parent_folder_id, encrypted_metadata, metadata_nonce) in decoded {
            let folder = sqlx::query_as::<_, FolderResponse>(AssertSqlSafe(format!(
                "INSERT INTO folders (folder_id, user_id, parent_folder_id, encrypted_metadata, metadata_nonce)
                 VALUES ($1, $2, $3, $4, $5)
                 RETURNING {FOLDER_COLUMNS}, 0::bigint AS total_size"
            )))
            .bind(folder_id.unwrap_or_else(Uuid::new_v4))
            .bind(user_id)
            .bind(parent_folder_id)
            .bind(&encrypted_metadata)
            .bind(&metadata_nonce)
            .fetch_one(&mut *tx)
            .await?;

            results.push(folder);
        }

        tx.commit().await?;

        for folder in &results {
            publish_folder_event(state, user_id, "created", folder.folder_id, folder);
        }
        Ok(results)
    }

    /// Flat tree of folders and files. The nil UUID addresses the user's
    /// whole vault; otherwise the subtree rooted at `folder_id`.
    pub async fn get_folder_file_tree(
        &self,
        user_id: Uuid,
        folder_id: Uuid,
    ) -> Result<Vec<FlatTreeNode>, AppError> {
        let to_node = |row: TreeRow| FlatTreeNode {
            id: row.id,
            parent_id: row.parent_id,
            node_type: row.node_type,
            encrypted_metadata: zk::encode_base64(&row.encrypted_metadata),
            metadata_nonce: zk::encode_base64(&row.metadata_nonce),
            wrapped_file_key: row.wrapped_file_key.map(|k| zk::encode_base64(&k)),
            wrapped_file_key_nonce: row.wrapped_file_key_nonce.map(|k| zk::encode_base64(&k)),
            total_size: row.total_size,
        };

        if folder_id.is_nil() {
            let rows: Vec<TreeRow> = sqlx::query_as(
                r#"
                SELECT f.folder_id as id, f.parent_folder_id as parent_id,
                       'folder' as node_type,
                       f.encrypted_metadata, f.metadata_nonce,
                       NULL::bytea as wrapped_file_key,
                       NULL::bytea as wrapped_file_key_nonce,
                       NULL::bigint as total_size
                FROM folders f
                WHERE f.user_id = $1 AND f.deleted_at IS NULL
                UNION ALL
                SELECT fi.file_id as id, fi.folder_id as parent_id,
                       'file' as node_type,
                       fi.encrypted_metadata, fi.metadata_nonce,
                       v.wrapped_file_key, v.wrapped_file_key_nonce,
                       fi.total_size
                FROM files fi
                JOIN file_versions v ON fi.current_version_id = v.version_id
                WHERE fi.user_id = $1 AND fi.deleted_at IS NULL
                "#,
            )
            .bind(user_id)
            .fetch_all(&self.db)
            .await?;
            return Ok(rows.into_iter().map(to_node).collect());
        }

        ensure_folder_owned(&self.db, folder_id, user_id).await?;
        let rows: Vec<TreeRow> = sqlx::query_as(
            r#"
            WITH RECURSIVE folder_tree AS (
                SELECT folder_id, parent_folder_id, encrypted_metadata, metadata_nonce
                FROM folders
                WHERE folder_id = $1 AND user_id = $2 AND deleted_at IS NULL
                UNION ALL
                SELECT f.folder_id, f.parent_folder_id, f.encrypted_metadata, f.metadata_nonce
                FROM folders f
                JOIN folder_tree ft ON f.parent_folder_id = ft.folder_id
                WHERE f.deleted_at IS NULL
            )
            SELECT folder_id as id,
                   CASE WHEN folder_id = $1 THEN NULL ELSE parent_folder_id END as parent_id,
                   'folder' as node_type,
                   encrypted_metadata,
                   metadata_nonce,
                   NULL::bytea as wrapped_file_key,
                   NULL::bytea as wrapped_file_key_nonce,
                   NULL::bigint as total_size
            FROM folder_tree
            UNION ALL
            SELECT f.file_id as id,
                   f.folder_id as parent_id,
                   'file' as node_type,
                   f.encrypted_metadata,
                   f.metadata_nonce,
                   v.wrapped_file_key,
                   v.wrapped_file_key_nonce,
                   f.total_size
            FROM files f
            JOIN file_versions v ON f.current_version_id = v.version_id
            WHERE f.folder_id IN (SELECT folder_id FROM folder_tree) AND f.deleted_at IS NULL
            "#,
        )
        .bind(folder_id)
        .bind(user_id)
        .fetch_all(&self.db)
        .await?;
        Ok(rows.into_iter().map(to_node).collect())
    }

    /// Moves a folder to a different parent. Cycle-safe; metadata is not
    /// re-encrypted.
    pub async fn move_folder(
        &self,
        user_id: Uuid,
        folder_id: Uuid,
        target_parent_folder_id: Option<Uuid>,
        state: &AppState,
    ) -> Result<FolderResponse, AppError> {
        ensure_folder_owned(&self.db, folder_id, user_id).await?;

        if let Some(target) = target_parent_folder_id {
            self.ensure_valid_parent(folder_id, target, user_id).await?;
        }

        let folder = sqlx::query_as::<_, FolderResponse>(AssertSqlSafe(format!(
            "UPDATE folders SET parent_folder_id = $1, updated_at = now()
             WHERE folder_id = $2 AND user_id = $3 AND deleted_at IS NULL
             RETURNING {FOLDER_COLUMNS}, 0::bigint AS total_size"
        )))
        .bind(target_parent_folder_id)
        .bind(folder_id)
        .bind(user_id)
        .fetch_one(&self.db)
        .await?;

        state.sync.publish(
            user_id,
            SyncEvent::new(
                "moved",
                "folder",
                folder_id,
                serde_json::json!({ "parent_folder_id": target_parent_folder_id }),
            ),
        );

        Ok(folder)
    }

    /// Ancestor chain from the folder to the root, root first.
    pub async fn get_folder_path(
        &self,
        user_id: Uuid,
        folder_id: Uuid,
    ) -> Result<Vec<FolderResponse>, AppError> {
        ensure_folder_owned(&self.db, folder_id, user_id).await?;
        let folders = sqlx::query_as::<_, FolderResponse>(
            r#"
            WITH RECURSIVE ancestors AS (
                SELECT folder_id, parent_folder_id, encrypted_metadata, metadata_nonce,
                       deleted_at, created_at, updated_at, 0 AS depth
                FROM folders
                WHERE folder_id = $1 AND user_id = $2 AND deleted_at IS NULL
                UNION
                SELECT f.folder_id, f.parent_folder_id, f.encrypted_metadata, f.metadata_nonce,
                       f.deleted_at, f.created_at, f.updated_at, a.depth + 1
                FROM folders f
                JOIN ancestors a ON f.folder_id = a.parent_folder_id
                WHERE f.user_id = $2
            )
            SELECT folder_id, parent_folder_id, encrypted_metadata, metadata_nonce,
                   deleted_at, created_at, updated_at, 0::bigint AS total_size
            FROM ancestors
            ORDER BY depth DESC
            "#,
        )
        .bind(folder_id)
        .bind(user_id)
        .fetch_all(&self.db)
        .await?;
        Ok(folders)
    }
}

/// Publishes a folder event with the folder snapshot as its payload
/// (mirrors the historical wire behavior of the SSE stream).
fn publish_folder_event(
    state: &AppState,
    user_id: Uuid,
    event_type: &str,
    folder_id: Uuid,
    folder: &FolderResponse,
) {
    state.sync.publish(
        user_id,
        SyncEvent::new(
            event_type,
            "folder",
            folder_id,
            serde_json::to_value(folder).unwrap_or_default(),
        ),
    );
}
