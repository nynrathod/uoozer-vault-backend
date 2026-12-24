//! Deletion: trash, restore, permanent delete, bulk delete and the
//! hard-delete primitive shared by files and folders.

use sqlx::types::Uuid;
use tracing::info;

use crate::core::error::AppError;
use crate::features::audit;
use crate::features::sync::SyncEvent;

use super::FileService;
use crate::features::files::dto::{BulkDeleteRequest, FileResponse};

/// Queues R2 keys for reliable deletion: the pending-deletions worker
/// retries (with HEAD confirmation) until every object is gone. Inserting
/// into the queue in the caller's transaction is the durability guarantee.
pub(crate) async fn queue_storage_deletions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    keys: &[String],
    user_id: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    if keys.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        INSERT INTO pending_storage_deletions (r2_key, user_id)
        SELECT k, $2 FROM unnest($1::text[]) AS k
        ON CONFLICT (r2_key) DO NOTHING
        "#,
    )
    .bind(keys)
    .bind(user_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Hard-deletes file rows and every version/chunk beneath them, revokes
/// their shares, and returns the R2 keys that are no longer referenced by
/// any row (the caller queues them for deletion).
///
/// Must run inside the caller's transaction so a folder purge and its file
/// purge commit or roll back together.
pub(crate) async fn hard_delete_files(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    file_ids: &[Uuid],
    user_id: Option<Uuid>,
) -> Result<(u64, Vec<String>), sqlx::Error> {
    if file_ids.is_empty() {
        return Ok((0, Vec::new()));
    }

    let touched_keys: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT c.r2_key FROM file_chunks c
        JOIN file_versions v ON v.version_id = c.version_id
        WHERE v.file_id = ANY($1)
        "#,
    )
    .bind(file_ids)
    .fetch_all(&mut **tx)
    .await?;

    sqlx::query(
        "DELETE FROM file_chunks WHERE version_id IN
         (SELECT version_id FROM file_versions WHERE file_id = ANY($1))",
    )
    .bind(file_ids)
    .execute(&mut **tx)
    .await?;

    sqlx::query("DELETE FROM file_versions WHERE file_id = ANY($1)")
        .bind(file_ids)
        .execute(&mut **tx)
        .await?;

    let deleted = sqlx::query("DELETE FROM files WHERE file_id = ANY($1)")
        .bind(file_ids)
        .execute(&mut **tx)
        .await?
        .rows_affected();

    sqlx::query(
        "UPDATE item_shares SET revoked_at = now()
         WHERE item_type = 'file' AND item_id = ANY($1) AND revoked_at IS NULL",
    )
    .bind(file_ids)
    .execute(&mut **tx)
    .await?;

    // A key is deletable only when no surviving version still references it
    // (same-user dedup can map two rows onto one object).
    let keys: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT k FROM unnest($1::text[]) AS k
        WHERE NOT EXISTS (SELECT 1 FROM file_chunks c WHERE c.r2_key = k)
        "#,
    )
    .bind(&touched_keys)
    .fetch_all(&mut **tx)
    .await?;

    queue_storage_deletions(tx, &keys, user_id).await?;

    Ok((deleted, keys))
}

impl FileService {
    /// Moves a file to trash (soft delete). Idempotent: trashing an
    /// already-trashed file succeeds silently.
    pub async fn delete_file(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        file_id: Uuid,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let affected = sqlx::query(
            "UPDATE files SET deleted_at = now(), updated_at = now() WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NULL",
        )
        .bind(file_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if affected == 0 {
            let already_deleted: Option<(Uuid,)> = sqlx::query_as(
                "SELECT file_id FROM files WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NOT NULL",
            )
            .bind(file_id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;

            if already_deleted.is_some() {
                return Ok(());
            }
            return Err(AppError::NotFound);
        }

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "file_deleted_to_trash",
            &serde_json::json!({ "file_id": file_id }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Restores a trashed file, un-trashing any ancestor folders needed to
    /// make its path reachable again.
    pub async fn restore_file(&self, user_id: Uuid, file_id: Uuid) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let affected = sqlx::query(
            "UPDATE files SET deleted_at = NULL, updated_at = now()
             WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NOT NULL",
        )
        .bind(file_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if affected == 0 {
            return Err(AppError::NotFound);
        }

        sqlx::query(
            r#"
            WITH RECURSIVE chain AS (
                SELECT folder_id FROM folders
                WHERE folder_id = (SELECT folder_id FROM files WHERE file_id = $1)
                UNION
                SELECT f.parent_folder_id FROM folders f
                JOIN chain c ON f.folder_id = c.folder_id AND f.parent_folder_id IS NOT NULL
            )
            UPDATE folders SET deleted_at = NULL, updated_at = now()
            WHERE folder_id IN (SELECT folder_id FROM chain) AND deleted_at IS NOT NULL
            "#,
        )
        .bind(file_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.sync.publish(
            user_id,
            SyncEvent::new("restored", "file", file_id, serde_json::json!({})),
        );
        Ok(())
    }

    /// Permanently deletes one file whether or not it is trashed.
    pub async fn permanently_delete_file(
        &self,
        user_id: Uuid,
        file_id: Uuid,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let state: Option<Option<chrono::DateTime<chrono::Utc>>> = sqlx::query_scalar(
            "SELECT deleted_at FROM files
             WHERE file_id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let deleted_at = state.ok_or(AppError::NotFound)?;
        let was_trashed = deleted_at.is_some();

        let (_, keys) = hard_delete_files(&mut tx, &[file_id], Some(user_id)).await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            None,
            "file_purged",
            &serde_json::json!({
                "file_id": file_id,
                "objects": keys.len(),
                "was_trashed": was_trashed,
            }),
        )
        .await?;

        tx.commit().await?;

        let key_count = keys.len();
        let storage = self.storage.clone();
        tokio::spawn(async move {
            storage.delete_objects_best_effort(&keys).await;
        });

        self.sync.publish(
            user_id,
            SyncEvent::new(
                "purged",
                "file",
                file_id,
                serde_json::json!({ "objects": key_count }),
            ),
        );
        Ok(())
    }

    /// Bulk delete: soft-delete to trash, or hard-delete when `permanent`.
    /// Folder subtrees are expanded recursively; shares on purged folders
    /// are revoked.
    pub async fn bulk_delete(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        req: BulkDeleteRequest,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;
        let mut all_keys: Vec<String> = Vec::new();

        let mut subtree: Vec<Uuid> = Vec::new();
        if !req.folder_ids.is_empty() {
            let owned: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM folders WHERE folder_id = ANY($1) AND user_id = $2",
            )
            .bind(&req.folder_ids)
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
            if owned != req.folder_ids.len() as i64 {
                return Err(AppError::NotFound);
            }

            subtree = sqlx::query_scalar(
                r#"
                WITH RECURSIVE tree AS (
                    SELECT folder_id FROM folders WHERE folder_id = ANY($1) AND user_id = $2
                    UNION
                    SELECT f.folder_id FROM folders f
                    JOIN tree t ON f.parent_folder_id = t.folder_id
                    WHERE f.user_id = $2
                )
                SELECT folder_id FROM tree
                "#,
            )
            .bind(&req.folder_ids)
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
        }

        if req.permanent {
            if !req.file_ids.is_empty() {
                let owned: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM files WHERE file_id = ANY($1) AND user_id = $2",
                )
                .bind(&req.file_ids)
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await?;
                if owned != req.file_ids.len() as i64 {
                    return Err(AppError::NotFound);
                }
            }

            let mut file_ids: Vec<Uuid> = Vec::new();
            if !subtree.is_empty() {
                file_ids = sqlx::query_scalar(
                    "SELECT file_id FROM files WHERE folder_id = ANY($1) AND user_id = $2",
                )
                .bind(&subtree)
                .bind(user_id)
                .fetch_all(&mut *tx)
                .await?;
            }
            file_ids.extend(req.file_ids.iter().copied());
            file_ids.sort();
            file_ids.dedup();

            let (_, keys) = hard_delete_files(&mut tx, &file_ids, Some(user_id)).await?;
            all_keys.extend(keys);

            if !subtree.is_empty() {
                sqlx::query(
                    "UPDATE item_shares SET revoked_at = now()
                     WHERE item_type = 'folder' AND item_id = ANY($1) AND revoked_at IS NULL",
                )
                .bind(&subtree)
                .execute(&mut *tx)
                .await?;

                sqlx::query("DELETE FROM folders WHERE folder_id = ANY($1) AND user_id = $2")
                    .bind(&subtree)
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await?;
            }
        } else {
            if !subtree.is_empty() {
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
            }
            if !req.file_ids.is_empty() {
                sqlx::query(
                    "UPDATE files SET deleted_at = now(), updated_at = now()
                     WHERE file_id = ANY($1) AND user_id = $2 AND deleted_at IS NULL",
                )
                .bind(&req.file_ids)
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
            }
        }

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            if req.permanent {
                "bulk_permanent_delete"
            } else {
                "bulk_delete"
            },
            &serde_json::json!({ "file_ids": req.file_ids, "folder_ids": req.folder_ids }),
        )
        .await?;

        tx.commit().await?;

        if !all_keys.is_empty() {
            let storage = self.storage.clone();
            tokio::spawn(async move {
                storage.delete_objects_best_effort(&all_keys).await;
            });
        }
        Ok(())
    }

    /// Deletes a non-active version (with its chunks and objects).
    pub async fn delete_version(
        &self,
        user_id: Uuid,
        file_id: Uuid,
        version_id: Uuid,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let version: Option<(bool,)> = sqlx::query_as(
            "SELECT v.is_active FROM file_versions v
             JOIN files f ON v.file_id = f.file_id
             WHERE v.version_id = $1 AND f.file_id = $2 AND f.user_id = $3 AND f.deleted_at IS NULL FOR UPDATE",
        )
        .bind(version_id)
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (is_active,) = version.ok_or(AppError::NotFound)?;
        if is_active {
            return Err(AppError::BadRequest(
                "Cannot delete the active version. Restore another version first.".into(),
            ));
        }

        let r2_keys: Vec<String> =
            sqlx::query_scalar("SELECT r2_key FROM file_chunks WHERE version_id = $1")
                .bind(version_id)
                .fetch_all(&mut *tx)
                .await?;

        sqlx::query("DELETE FROM file_chunks WHERE version_id = $1")
            .bind(version_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM file_versions WHERE version_id = $1")
            .bind(version_id)
            .execute(&mut *tx)
            .await?;

        queue_storage_deletions(&mut tx, &r2_keys, Some(user_id)).await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            None,
            "file_version_deleted",
            &serde_json::json!({ "file_id": file_id, "version_id": version_id }),
        )
        .await?;

        tx.commit().await?;

        self.storage.delete_objects_best_effort(&r2_keys).await;

        Ok(())
    }

    /// Empties the user's trash: hard-deletes every trashed file and the
    /// folders that contained them.
    pub async fn empty_trash(&self, user_id: Uuid) -> Result<u64, AppError> {
        let mut tx = self.db.begin().await?;

        let file_ids: Vec<Uuid> = sqlx::query_scalar(
            r#"
            WITH RECURSIVE trashed_tree AS (
                SELECT folder_id FROM folders WHERE user_id = $1 AND deleted_at IS NOT NULL
                UNION
                SELECT f.folder_id FROM folders f
                JOIN trashed_tree t ON f.parent_folder_id = t.folder_id
                WHERE f.user_id = $1
            )
            SELECT fi.file_id FROM files fi
            WHERE fi.user_id = $1
              AND (fi.deleted_at IS NOT NULL OR fi.folder_id IN (SELECT folder_id FROM trashed_tree))
            "#,
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        let (count, keys) = hard_delete_files(&mut tx, &file_ids, Some(user_id)).await?;

        sqlx::query("DELETE FROM folders WHERE user_id = $1 AND deleted_at IS NOT NULL")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;

        let storage = self.storage.clone();
        tokio::spawn(async move {
            storage.delete_objects_best_effort(&keys).await;
        });

        Ok(count)
    }

    /// User-scoped maintenance endpoint: purges the user's trash and
    /// orphaned upload invariants older than `older_than_hours`.
    pub async fn cleanup_orphaned_versions(
        &self,
        user_id: Uuid,
        older_than_hours: i64,
    ) -> Result<usize, AppError> {
        let cutoff = chrono::Utc::now() - chrono::Duration::hours(older_than_hours);
        let mut tx = self.db.begin().await?;

        let trashed_roots: Vec<Uuid> = sqlx::query_scalar(
            "SELECT folder_id FROM folders
             WHERE user_id = $1 AND deleted_at IS NOT NULL AND deleted_at < $2",
        )
        .bind(user_id)
        .bind(cutoff)
        .fetch_all(&mut *tx)
        .await?;

        let mut file_ids: Vec<Uuid> = Vec::new();
        let mut subtree: Vec<Uuid> = Vec::new();
        if !trashed_roots.is_empty() {
            subtree = sqlx::query_scalar(
                r#"
                WITH RECURSIVE tree AS (
                    SELECT folder_id FROM folders WHERE folder_id = ANY($1) AND user_id = $2
                    UNION
                    SELECT f.folder_id FROM folders f
                    JOIN tree t ON f.parent_folder_id = t.folder_id
                    WHERE f.user_id = $2
                )
                SELECT folder_id FROM tree
                "#,
            )
            .bind(&trashed_roots)
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;

            file_ids = sqlx::query_scalar(
                "SELECT file_id FROM files WHERE folder_id = ANY($1) AND user_id = $2",
            )
            .bind(&subtree)
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
        }

        let trashed_files: Vec<Uuid> = sqlx::query_scalar(
            "SELECT file_id FROM files
             WHERE user_id = $1 AND deleted_at IS NOT NULL AND deleted_at < $2",
        )
        .bind(user_id)
        .bind(cutoff)
        .fetch_all(&mut *tx)
        .await?;
        file_ids.extend(trashed_files);
        file_ids.sort();
        file_ids.dedup();

        let (purged_files, keys) = hard_delete_files(&mut tx, &file_ids, Some(user_id)).await?;

        if !subtree.is_empty() {
            sqlx::query("DELETE FROM folders WHERE folder_id = ANY($1) AND user_id = $2")
                .bind(&subtree)
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }

        // Orphaned versions: inactive, old, and no longer pointed at by
        // their file (aborted re-uploads). Scoped to the caller's files: the
        // endpoint is per-user maintenance and must not touch other users'
        // upload invariants.
        let orphan_keys: Vec<String> = sqlx::query_scalar(
            r#"
            WITH doomed AS (
                DELETE FROM file_versions v
                WHERE v.is_active = false
                  AND v.created_at < $1
                  AND v.file_id IN (SELECT file_id FROM files WHERE user_id = $2)
                  AND NOT EXISTS (SELECT 1 FROM files f WHERE f.current_version_id = v.version_id)
                RETURNING v.version_id
            ),
            doomed_chunks AS (
                DELETE FROM file_chunks c
                WHERE c.version_id IN (SELECT version_id FROM doomed)
                RETURNING c.r2_key
            )
            SELECT r2_key FROM doomed_chunks
            "#,
        )
        .bind(cutoff)
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?;

        let orphan_count = orphan_keys.len();
        let mut all_keys = keys;
        all_keys.extend(orphan_keys);
        if !all_keys.is_empty() {
            queue_storage_deletions(&mut tx, &all_keys, Some(user_id)).await?;
        }

        let count = (purged_files + orphan_count as u64) as usize;
        tx.commit().await?;

        let storage = self.storage.clone();
        tokio::spawn(async move {
            storage.delete_objects_best_effort(&all_keys).await;
        });

        info!(user_id = %user_id, purged = count, "cleanup completed");
        Ok(count)
    }

    /// Moves a file to another folder (or to root when `target_folder_id`
    /// is None). Ownership of the target is enforced.
    pub async fn move_file(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        file_id: Uuid,
        target_folder_id: Option<Uuid>,
    ) -> Result<FileResponse, AppError> {
        let exists: Option<(Uuid,)> = sqlx::query_as(
            "SELECT file_id FROM files WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NULL",
        )
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;
        if exists.is_none() {
            return Err(AppError::NotFound);
        }

        if let Some(folder_id) = target_folder_id {
            crate::features::folders::service::ensure_folder_owned(&self.db, folder_id, user_id)
                .await?;
        }

        sqlx::query(
            "UPDATE files SET folder_id = $1, updated_at = now()
             WHERE file_id = $2 AND user_id = $3 AND deleted_at IS NULL",
        )
        .bind(target_folder_id)
        .bind(file_id)
        .bind(user_id)
        .execute(&self.db)
        .await?;

        audit::log(
            &self.db,
            Some(user_id),
            Some(device_id),
            "file_moved",
            &serde_json::json!({ "file_id": file_id, "target_folder_id": target_folder_id }),
        )
        .await
        .ok();

        self.sync.publish(
            user_id,
            SyncEvent::new(
                "moved",
                "file",
                file_id,
                serde_json::json!({ "folder_id": target_folder_id }),
            ),
        );

        // Re-read so the response carries the full column set (wrapped key
        // material included), exactly like GET.
        self.get_file(user_id, file_id).await
    }
}
