//! FileService: file queries and mutations. The `impl` blocks are split by
//! concern across `upload.rs`, `download.rs` and `deletion.rs`.

pub(crate) mod deletion;
mod download;
mod upload;

use sqlx::{AssertSqlSafe, PgPool};

use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::storage::Storage;
use crate::features::sync::SyncHub;

use super::dto::FileResponse;

/// Maximum chunks per file — prevents abuse via oversized chunk plans.
pub(crate) const MAX_CHUNKS_PER_FILE: i32 = 50_000;

/// Every file query selects this column set so `FileResponse` mapping is
/// uniform. Requires the `file_versions v` LEFT JOIN and the `f` alias.
pub(crate) const FILE_COLUMNS: &str = "f.file_id, f.folder_id, f.encrypted_metadata, \
     f.metadata_nonce, f.total_size, f.current_version_id, f.deleted_at, \
     (f.current_version_id IS NOT NULL AND NOT COALESCE( \
         (SELECT v.is_active FROM file_versions v WHERE v.version_id = f.current_version_id), \
         false \
     )) AS is_uploading, \
     f.created_at, f.updated_at, \
     v.wrapped_file_key, v.wrapped_file_key_nonce, v.encryption_header";

pub struct FileService {
    pub(crate) db: PgPool,
    pub(crate) storage: Storage,
    pub(crate) sync: SyncHub,
    pub(crate) max_file_size: i64,
    pub(crate) user_quota_bytes: i64,
}

impl FileService {
    pub fn new(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            storage: state.storage.clone(),
            sync: state.sync.clone(),
            max_file_size: state.config.storage.max_file_size_bytes,
            user_quota_bytes: state.config.storage.user_quota_bytes,
        }
    }

    pub async fn get_file(
        &self,
        user_id: sqlx::types::Uuid,
        file_id: sqlx::types::Uuid,
    ) -> Result<FileResponse, AppError> {
        let file = sqlx::query_as::<_, FileResponse>(AssertSqlSafe(format!(
            "SELECT {FILE_COLUMNS}
             FROM files f
             LEFT JOIN file_versions v ON f.current_version_id = v.version_id
             WHERE f.file_id = $1 AND f.user_id = $2 AND f.deleted_at IS NULL"
        )))
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;

        file.ok_or(AppError::NotFound)
    }

    pub async fn list_files(
        &self,
        user_id: sqlx::types::Uuid,
        folder_id: Option<sqlx::types::Uuid>,
        limit: i64,
        offset: i64,
        trashed: bool,
    ) -> Result<super::dto::ListFilesResponse, AppError> {
        let limit = limit.clamp(1, 1000);
        let offset = offset.max(0);

        // `(deleted_at IS NOT NULL) = $3` folds the trashed/active branches
        // into one query.
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM files f
             WHERE f.user_id = $1 AND f.folder_id IS NOT DISTINCT FROM $2
               AND (f.deleted_at IS NOT NULL) = $3",
        )
        .bind(user_id)
        .bind(folder_id)
        .bind(trashed)
        .fetch_one(&self.db)
        .await?;

        let files = sqlx::query_as::<_, FileResponse>(AssertSqlSafe(format!(
            "SELECT {FILE_COLUMNS}
             FROM files f
             LEFT JOIN file_versions v ON f.current_version_id = v.version_id
             WHERE f.user_id = $1 AND f.folder_id IS NOT DISTINCT FROM $2
               AND (f.deleted_at IS NOT NULL) = $3
             ORDER BY f.updated_at DESC LIMIT $4 OFFSET $5"
        )))
        .bind(user_id)
        .bind(folder_id)
        .bind(trashed)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        Ok(super::dto::ListFilesResponse { files, total })
    }

    pub async fn list_versions(
        &self,
        user_id: sqlx::types::Uuid,
        file_id: sqlx::types::Uuid,
    ) -> Result<Vec<super::dto::FileVersionResponse>, AppError> {
        use AppError;

        let exists: Option<(sqlx::types::Uuid,)> = sqlx::query_as(
            "SELECT file_id FROM files WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NULL",
        )
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;

        if exists.is_none() {
            return Err(AppError::NotFound);
        }

        // A version is "uploading" while any of its chunks has not been
        // confirmed uploaded (chunk rows exist from initiation, so counting
        // rows would always report complete).
        let versions = sqlx::query_as::<_, super::dto::FileVersionResponse>(
            r#"
            SELECT version_id, version_number, total_size, total_chunks, is_active,
                   EXISTS (
                       SELECT 1 FROM file_chunks c
                       WHERE c.version_id = file_versions.version_id AND c.uploaded_at IS NULL
                   ) AS is_uploading,
                   created_at, created_by_device_id
            FROM file_versions WHERE file_id = $1 ORDER BY version_number DESC
            "#,
        )
        .bind(file_id)
        .fetch_all(&self.db)
        .await?;

        Ok(versions)
    }

    /// Makes a historical version the active one (pointer swap, instant).
    pub async fn restore_version(
        &self,
        user_id: sqlx::types::Uuid,
        device_id: sqlx::types::Uuid,
        file_id: sqlx::types::Uuid,
        version_id: sqlx::types::Uuid,
    ) -> Result<(), AppError> {
        use crate::features::audit;
        use AppError;

        let mut tx = self.db.begin().await?;

        let version: Option<(sqlx::types::Uuid, bool)> = sqlx::query_as(
            "SELECT v.version_id, v.is_active FROM file_versions v JOIN files f ON f.file_id = v.file_id
             WHERE v.version_id = $1 AND f.file_id = $2 AND f.user_id = $3 AND f.deleted_at IS NULL FOR UPDATE",
        )
        .bind(version_id)
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (_, is_already_active) = version.ok_or(AppError::NotFound)?;
        if is_already_active {
            return Ok(());
        }

        sqlx::query("UPDATE file_versions SET is_active = false WHERE file_id = $1")
            .bind(file_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query("UPDATE file_versions SET is_active = true WHERE version_id = $1")
            .bind(version_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "UPDATE files SET current_version_id = $1, updated_at = now() WHERE file_id = $2",
        )
        .bind(version_id)
        .bind(file_id)
        .execute(&mut *tx)
        .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "file_version_restored",
            &serde_json::json!({ "file_id": file_id, "version_id": version_id }),
        )
        .await?;

        tx.commit().await?;

        self.sync.publish(
            user_id,
            crate::features::sync::SyncEvent::new(
                "version_restored",
                "file",
                file_id,
                serde_json::json!({ "version_id": version_id }),
            ),
        );

        Ok(())
    }

    /// Renames and/or moves a file. Metadata must arrive as a
    /// (ciphertext, nonce) pair; `folder_id` uses the double-Option encoding
    /// None = leave, Some(None) = move to root, Some(Some(id)) = move.
    pub async fn update_file(
        &self,
        user_id: sqlx::types::Uuid,
        file_id: sqlx::types::Uuid,
        req: super::dto::UpdateFileRequest,
    ) -> Result<FileResponse, AppError> {
        use crate::core::sealed as zk;
        use crate::features::folders;
        use AppError;

        let exists: Option<(sqlx::types::Uuid,)> = sqlx::query_as(
            "SELECT file_id FROM files WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NULL",
        )
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;

        if exists.is_none() {
            return Err(AppError::NotFound);
        }

        let encrypted_metadata = match &req.encrypted_metadata {
            Some(m) => Some(zk::blob(m, "encrypted metadata")?),
            None => None,
        };
        let metadata_nonce = match &req.metadata_nonce {
            Some(n) => Some(
                zk::nonce_24(n)
                    .map_err(|_| AppError::BadRequest("metadata nonce must be 24 bytes".into()))?,
            ),
            None => None,
        };

        if encrypted_metadata.is_some() != metadata_nonce.is_some() {
            return Err(AppError::BadRequest(
                "encrypted_metadata and metadata_nonce must both be provided together".into(),
            ));
        }

        if let Some(Some(new_folder_id)) = req.folder_id {
            folders::service::ensure_folder_owned(&self.db, new_folder_id, user_id).await?;
        }

        sqlx::query(
            "UPDATE files SET
                encrypted_metadata = COALESCE($1, encrypted_metadata),
                metadata_nonce = COALESCE($2, metadata_nonce),
                folder_id = CASE WHEN $3::boolean THEN $4 ELSE folder_id END,
                updated_at = now()
             WHERE file_id = $5 AND user_id = $6 AND deleted_at IS NULL",
        )
        .bind(encrypted_metadata.as_ref())
        .bind(metadata_nonce.as_ref())
        .bind(req.folder_id.is_some())
        .bind(req.folder_id.and_then(|f| f))
        .bind(file_id)
        .bind(user_id)
        .execute(&self.db)
        .await?;

        self.sync.publish(
            user_id,
            crate::features::sync::SyncEvent::new(
                "updated",
                "file",
                file_id,
                serde_json::json!({}),
            ),
        );

        // Re-read so the response carries the full column set, exactly
        // like GET.
        self.get_file(user_id, file_id).await
    }
}
