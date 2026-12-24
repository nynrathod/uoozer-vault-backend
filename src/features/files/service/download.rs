//! Download manifests.

use sqlx::types::Uuid;

use crate::core::error::AppError;
use crate::core::sealed as zk;

use super::FileService;
use crate::features::files::dto::DownloadManifestResponse;

#[derive(sqlx::FromRow)]
struct VersionRow {
    encryption_header: Vec<u8>,
    total_size: i64,
    total_chunks: i32,
    wrapped_file_key: Option<Vec<u8>>,
    wrapped_file_key_nonce: Option<Vec<u8>>,
}

impl FileService {
    /// Builds the chunk manifest for the owner's download. Trashed files
    /// remain downloadable so users can preview/restore from trash.
    pub async fn get_download_manifest(
        &self,
        user_id: Uuid,
        file_id: Uuid,
        version_id: Option<Uuid>,
    ) -> Result<DownloadManifestResponse, AppError> {
        let file: Option<(Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT file_id, current_version_id FROM files
             WHERE file_id = $1 AND user_id = $2",
        )
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;
        let (_, current_version_id) = file.ok_or(AppError::NotFound)?;

        let target_version_id = match version_id {
            Some(vid) => {
                // The requested version must belong to the requested file:
                // otherwise a version id from one of the caller's other
                // files would be served under this file's manifest.
                let exists: Option<(Uuid,)> = sqlx::query_as(
                    "SELECT v.version_id FROM file_versions v JOIN files f ON f.file_id = v.file_id
                     WHERE v.version_id = $1 AND v.file_id = $3 AND f.user_id = $2",
                )
                .bind(vid)
                .bind(user_id)
                .bind(file_id)
                .fetch_optional(&self.db)
                .await?;
                if exists.is_none() {
                    return Err(AppError::NotFound);
                }
                vid
            }
            None => current_version_id.ok_or(AppError::BadRequest(
                "file upload is not complete — no active version".into(),
            ))?,
        };

        // Storage must be configured for the manifest's presigned URLs;
        // checked before key-material validation so dev mode reports the
        // environmental problem (503) rather than a misleading 400.
        self.storage.require_configured()?;

        let version: VersionRow = sqlx::query_as(
            "SELECT encryption_header, total_size, total_chunks, wrapped_file_key, wrapped_file_key_nonce FROM file_versions WHERE version_id = $1",
        )
        .bind(target_version_id)
        .fetch_one(&self.db)
        .await?;

        let VersionRow {
            encryption_header,
            total_size,
            total_chunks,
            wrapped_file_key,
            wrapped_file_key_nonce,
        } = version;

        let (Some(wfk), Some(wfkn)) = (wrapped_file_key, wrapped_file_key_nonce) else {
            return Err(AppError::BadRequest(
                "file upload is not complete — missing file key".into(),
            ));
        };

        let chunks: Vec<(i32, i32, i64, String)> = sqlx::query_as(
            "SELECT chunk_index, segment_index, chunk_size, r2_key FROM file_chunks WHERE version_id = $1 ORDER BY chunk_index",
        )
        .bind(target_version_id)
        .fetch_all(&self.db)
        .await?;

        let chunk_infos = self.presign_chunk_downloads(&chunks).await?;

        Ok(DownloadManifestResponse {
            file_id,
            version_id: target_version_id,
            encryption_header: zk::encode_base64(&encryption_header),
            total_size,
            total_chunks,
            wrapped_file_key: zk::encode_base64(&wfk),
            wrapped_file_key_nonce: zk::encode_base64(&wfkn),
            chunks: chunk_infos,
        })
    }
}
