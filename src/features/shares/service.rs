//! Share business logic.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::sealed as zk;
use crate::features::audit;
use crate::features::files::service::FileService;
use crate::features::folders;

use super::dto::{CreateShareRequest, GetShareResponse, ShareItemType, ShareListItem};

#[derive(sqlx::FromRow)]
struct ShareListRow {
    share_id: Uuid,
    item_id: Uuid,
    item_type: String,
    created_at: chrono::DateTime<chrono::Utc>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    access_type: String,
}

pub struct ShareService {
    db: PgPool,
    files: FileService,
}

impl ShareService {
    pub fn new(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            files: FileService::new(state),
        }
    }

    // ── Creation ──────────────────────────────────────────────

    pub async fn create_share(
        &self,
        user_id: Uuid,
        item_id: Uuid,
        item_type: ShareItemType,
        req: CreateShareRequest,
    ) -> Result<Uuid, AppError> {
        // The shared item must exist and belong to the caller.
        match item_type {
            ShareItemType::File => {
                let exists: Option<(Uuid,)> = sqlx::query_as(
                    "SELECT file_id FROM files WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NULL",
                )
                .bind(item_id)
                .bind(user_id)
                .fetch_optional(&self.db)
                .await?;
                if exists.is_none() {
                    return Err(AppError::NotFound);
                }
            }
            ShareItemType::Folder => {
                folders::service::ensure_folder_owned(&self.db, item_id, user_id).await?;
            }
        }

        // Structural zero-knowledge validation.
        let encrypted_payload = zk::blob(&req.encrypted_payload, "encrypted payload")?;
        let encrypted_nonce = zk::nonce_24(&req.encrypted_nonce)?;
        let encryption_header = match req.encryption_header {
            Some(h) => Some(zk::fixed_length(&h, 24, "encryption header")?),
            None => None,
        };

        let access_type = match req.access_type.as_deref() {
            None => "public",
            Some("public") => "public",
            Some("restricted") => "restricted",
            Some(other) => {
                return Err(AppError::BadRequest(format!(
                    "invalid access_type: {other} (expected public or restricted)"
                )));
            }
        };

        let share_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO item_shares (share_id, owner_user_id, item_id, item_type, encrypted_payload, encrypted_nonce, encryption_header, expires_at, access_type)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(share_id)
        .bind(user_id)
        .bind(item_id)
        .bind(item_type.as_str())
        .bind(&encrypted_payload)
        .bind(&encrypted_nonce)
        .bind(&encryption_header)
        .bind(req.expires_at)
        .bind(access_type)
        .execute(&self.db)
        .await?;

        audit::log(
            &self.db,
            Some(user_id),
            None,
            "share_created",
            &serde_json::json!({
                "share_id": share_id,
                "item_id": item_id,
                "item_type": item_type.as_str()
            }),
        )
        .await
        .ok();

        Ok(share_id)
    }

    // ── Resolution ────────────────────────────────────────────

    /// Loads a live (unrevoked, unexpired) share or maps it to the right
    /// client error. Restricted shares require an authenticated caller.
    async fn resolve_share(
        &self,
        share_id: Uuid,
        is_authenticated: bool,
    ) -> Result<(Uuid, ShareItemType, String, Vec<u8>, Vec<u8>), AppError> {
        let row = sqlx::query(
            "SELECT share_id, item_id, item_type, encrypted_payload, encrypted_nonce, access_type
             FROM item_shares
             WHERE share_id = $1
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now())",
        )
        .bind(share_id)
        .fetch_optional(&self.db)
        .await?;

        let row = row.ok_or(AppError::NotFound)?;

        let access_type: String = row.try_get("access_type")?;
        if access_type == "restricted" && !is_authenticated {
            return Err(AppError::Unauthorized);
        }

        let item_type: String = row.try_get("item_type")?;
        let item_type = match item_type.as_str() {
            "file" => ShareItemType::File,
            "folder" => ShareItemType::Folder,
            other => {
                // Rows are written only through create_share; anything else
                // is data corruption.
                return Err(AppError::Internal(anyhow::anyhow!(
                    "unknown item_type in item_shares: {other}"
                )));
            }
        };

        let share_id: Uuid = row.try_get("share_id")?;
        let item_id: Uuid = row.try_get("item_id")?;
        let encrypted_payload: Vec<u8> = row.try_get("encrypted_payload")?;
        let encrypted_nonce: Vec<u8> = row.try_get("encrypted_nonce")?;
        let _ = share_id;

        Ok((
            item_id,
            item_type,
            access_type,
            encrypted_payload,
            encrypted_nonce,
        ))
    }

    // ── Public read ───────────────────────────────────────────

    pub async fn get_share(
        &self,
        share_id: Uuid,
        is_authenticated: bool,
    ) -> Result<GetShareResponse, AppError> {
        let (item_id, item_type, access_type, encrypted_payload, encrypted_nonce) =
            self.resolve_share(share_id, is_authenticated).await?;

        // Gate on the shared item still being alive: purged -> 404, trashed
        // -> 410 (recoverable by restoring from trash).
        let mut file_version_id: Option<Uuid> = None;
        match item_type {
            ShareItemType::File => {
                let file_row: Option<(Uuid, Option<chrono::DateTime<chrono::Utc>>)> =
                    sqlx::query_as(
                        "SELECT current_version_id, deleted_at FROM files WHERE file_id = $1",
                    )
                    .bind(item_id)
                    .fetch_optional(&self.db)
                    .await?;
                match file_row {
                    None => return Err(AppError::NotFound),
                    Some((_, Some(_))) => return Err(AppError::SharedItemDeleted),
                    Some((version_id, None)) => file_version_id = Some(version_id),
                }
            }
            ShareItemType::Folder => {
                let alive: Option<Uuid> = sqlx::query_scalar(
                    "SELECT folder_id FROM folders WHERE folder_id = $1 AND deleted_at IS NULL",
                )
                .bind(item_id)
                .fetch_optional(&self.db)
                .await?;
                if alive.is_none() {
                    return Err(AppError::SharedItemDeleted);
                }
            }
        }

        audit::log(
            &self.db,
            None,
            None,
            "share_accessed",
            &serde_json::json!({
                "share_id": share_id.to_string(),
                "authenticated": is_authenticated,
                "item_type": item_type.as_str(),
            }),
        )
        .await
        .ok();

        // File shares carry the chunk manifest of the current version.
        let (chunks, total_size, encryption_header) = if let Some(version_id) = file_version_id {
            let version_info: (Vec<u8>, i64) = sqlx::query_as(
                "SELECT encryption_header, total_size FROM file_versions WHERE version_id = $1",
            )
            .bind(version_id)
            .fetch_one(&self.db)
            .await?;

            let chunk_data: Vec<(i32, i32, i64, String)> = sqlx::query_as(
                "SELECT chunk_index, segment_index, chunk_size, r2_key FROM file_chunks WHERE version_id = $1 ORDER BY chunk_index",
            )
            .bind(version_id)
            .fetch_all(&self.db)
            .await?;

            (
                Some(self.files.presign_chunk_downloads(&chunk_data).await?),
                Some(version_info.1),
                Some(version_info.0),
            )
        } else {
            (None, None, None)
        };

        Ok(GetShareResponse {
            share_id,
            item_id,
            item_type: item_type.as_str().to_string(),
            encrypted_payload: zk::encode_base64(&encrypted_payload),
            encrypted_nonce: zk::encode_base64(&encrypted_nonce),
            encryption_header: encryption_header.map(|h| zk::encode_base64(&h)),
            chunks,
            total_size,
            access_type,
        })
    }

    // ── Shared-file manifest ──────────────────────────────────

    /// Verifies `file_id` is reachable through `share_id` (the file itself,
    /// or any descendant of a shared folder) and returns its download
    /// manifest. The wrapped file key is intentionally empty: link recipients
    /// use the share payload's key, never the owner's.
    pub async fn get_shared_file_manifest(
        &self,
        share_id: Uuid,
        file_id: Uuid,
        is_authenticated: bool,
    ) -> Result<crate::features::files::dto::DownloadManifestResponse, AppError> {
        self.verify_file_in_share(share_id, file_id, is_authenticated)
            .await?;

        // A file whose upload never completed has no active version to
        // serve; report it as an incomplete upload instead of erroring.
        let version_id: Option<Uuid> =
            sqlx::query_scalar("SELECT current_version_id FROM files WHERE file_id = $1")
                .bind(file_id)
                .fetch_optional(&self.db)
                .await?
                .flatten();
        let version_id = version_id.ok_or(AppError::BadRequest(
            "file upload is not complete — no active version".into(),
        ))?;

        let version: (Vec<u8>, i64, i32) = sqlx::query_as(
            "SELECT encryption_header, total_size, total_chunks FROM file_versions WHERE version_id = $1",
        )
        .bind(version_id)
        .fetch_one(&self.db)
        .await?;

        let chunks: Vec<(i32, i32, i64, String)> = sqlx::query_as(
            "SELECT chunk_index, segment_index, chunk_size, r2_key FROM file_chunks WHERE version_id = $1 ORDER BY chunk_index",
        )
        .bind(version_id)
        .fetch_all(&self.db)
        .await?;

        let chunk_infos = self.files.presign_chunk_downloads(&chunks).await?;

        Ok(crate::features::files::dto::DownloadManifestResponse {
            file_id,
            version_id,
            encryption_header: zk::encode_base64(&version.0),
            total_size: version.1,
            total_chunks: version.2,
            wrapped_file_key: String::new(),
            wrapped_file_key_nonce: String::new(),
            chunks: chunk_infos,
        })
    }

    /// The file must be the shared file itself, or live inside (a
    /// descendant of) the shared folder.
    async fn verify_file_in_share(
        &self,
        share_id: Uuid,
        file_id: Uuid,
        is_authenticated: bool,
    ) -> Result<(), AppError> {
        let (item_id, item_type, _access, _payload, _nonce) =
            self.resolve_share(share_id, is_authenticated).await?;

        match item_type {
            ShareItemType::File => {
                if item_id != file_id {
                    return Err(AppError::NotFound);
                }

                let not_trashed: Option<bool> =
                    sqlx::query_scalar("SELECT (deleted_at IS NULL) FROM files WHERE file_id = $1")
                        .bind(file_id)
                        .fetch_optional(&self.db)
                        .await?;
                if not_trashed != Some(true) {
                    return Err(AppError::NotFound);
                }
                Ok(())
            }
            ShareItemType::Folder => {
                let folder_alive: Option<bool> = sqlx::query_scalar(
                    "SELECT (deleted_at IS NULL) FROM folders WHERE folder_id = $1",
                )
                .bind(item_id)
                .fetch_optional(&self.db)
                .await?;
                if folder_alive != Some(true) {
                    return Err(AppError::NotFound);
                }

                let file_folder_id: Option<Uuid> = sqlx::query_scalar(
                    "SELECT folder_id FROM files WHERE file_id = $1 AND deleted_at IS NULL",
                )
                .bind(file_id)
                .fetch_optional(&self.db)
                .await?;
                let file_folder_id = file_folder_id.ok_or(AppError::NotFound)?;

                if file_folder_id == item_id {
                    return Ok(());
                }

                let is_descendant: bool = sqlx::query_scalar(
                    r#"
                    WITH RECURSIVE folder_chain AS (
                        SELECT folder_id, parent_folder_id FROM folders WHERE folder_id = $1 AND deleted_at IS NULL
                        UNION ALL
                        SELECT f.folder_id, f.parent_folder_id FROM folders f
                        INNER JOIN folder_chain fc ON f.folder_id = fc.parent_folder_id
                        WHERE f.deleted_at IS NULL
                    )
                    SELECT EXISTS(SELECT 1 FROM folder_chain WHERE folder_id = $2)
                    "#,
                )
                .bind(file_folder_id)
                .bind(item_id)
                .fetch_one(&self.db)
                .await?;

                if !is_descendant {
                    return Err(AppError::NotFound);
                }
                Ok(())
            }
        }
    }

    // ── Management ────────────────────────────────────────────

    pub async fn revoke_share(&self, user_id: Uuid, share_id: Uuid) -> Result<(), AppError> {
        let result = sqlx::query(
            "UPDATE item_shares SET revoked_at = now()
             WHERE share_id = $1 AND owner_user_id = $2 AND revoked_at IS NULL",
        )
        .bind(share_id)
        .bind(user_id)
        .execute(&self.db)
        .await?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }

        audit::log(
            &self.db,
            Some(user_id),
            None,
            "share_revoked",
            &serde_json::json!({ "share_id": share_id }),
        )
        .await
        .ok();

        Ok(())
    }

    pub async fn list_shares(&self, user_id: Uuid) -> Result<Vec<ShareListItem>, AppError> {
        let rows: Vec<ShareListRow> = sqlx::query_as(
            "SELECT share_id, item_id, item_type, created_at, expires_at, revoked_at, access_type
             FROM item_shares
             WHERE owner_user_id = $1
             ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| ShareListItem {
                share_id: row.share_id,
                item_id: row.item_id,
                item_type: row.item_type,
                created_at: row.created_at,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                access_type: row.access_type,
            })
            .collect())
    }
}
