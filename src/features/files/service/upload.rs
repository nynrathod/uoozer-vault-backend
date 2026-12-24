//! Upload flows: initiation (single and bulk), chunk verification, resume,
//! completion and cancellation.

use sqlx::types::Uuid;
use tracing::info;

use crate::core::error::AppError;
use crate::core::sealed as zk;
use crate::core::storage::chunk_key;
use crate::features::audit;
use crate::features::folders;

use super::{FileService, MAX_CHUNKS_PER_FILE};
use crate::features::files::dto::{
    BulkCompleteUploadItem, BulkCompleteUploadResponse, CancelTarget, ChunkPlan,
    ChunkStatusResponse, ChunkUploadUrl, CompleteUploadRequest, CreateFileRequest,
    CreateFileResponse, DownloadChunkInfo, ResumeInfoResponse,
};

/// Upper bound for a stored or reported R2 ETag. Real ETags are MD5/SHA hex
/// with optional quotes (32–72 characters); anything longer is garbage a
/// client is trying to stash in the database.
const MAX_ETAG_LEN: usize = 128;

/// Hash and key material a bulk-init upload defers to bulk-complete.
struct DeferredUploadMaterial {
    plaintext_blake3: Vec<u8>,
    encryption_header: Vec<u8>,
    wrapped_file_key: Vec<u8>,
    wrapped_file_key_nonce: Vec<u8>,
    chunk_hashes: std::collections::BTreeMap<i32, Vec<u8>>,
}

#[derive(sqlx::FromRow)]
struct ChunkRow {
    chunk_id: Uuid,
    segment_index: i32,
    r2_key: String,
    #[sqlx(rename = "r2_etag")]
    existing_etag: Option<String>,
}

#[derive(sqlx::FromRow)]
struct VersionStateRow {
    file_id: Uuid,
    is_active: bool,
}

/// A validated version plus its chunk plan, ready to be inserted.
///
/// `bulk_init` uploads defer hash/key material to `bulk_complete`; they use
/// placeholder digests, hence the `Option` fields.
struct VersionDraft<'a> {
    file_id: Uuid,
    version_id: Uuid,
    version_number: i32,
    total_size: i64,
    total_chunks: i32,
    plaintext_blake3: Vec<u8>,
    encryption_header: Vec<u8>,
    wrapped_file_key: Option<Vec<u8>>,
    wrapped_file_key_nonce: Option<Vec<u8>>,
    created_by_device_id: Uuid,
    chunks: &'a [ChunkPlan],
}

impl FileService {
    // ── Validation ────────────────────────────────────────────

    /// Shared structural validation for create/version requests. Chunk-plan
    /// rules (sequential indices, positive sizes, size arithmetic) live here
    /// once; `require_hashes` distinguishes full requests from bulk-init
    /// requests whose hashes arrive later at bulk-complete.
    fn validate_upload_request(
        &self,
        req: &CreateFileRequest,
        require_hashes: bool,
    ) -> Result<(), AppError> {
        zk::blob(&req.encrypted_metadata, "encrypted metadata")?;

        zk::nonce_24(&req.metadata_nonce).map_err(|_| {
            AppError::BadRequest("metadata nonce must be 24 bytes (XChaCha20-Poly1305)".into())
        })?;

        if require_hashes {
            zk::blake3_digest(&req.plaintext_blake3, "plaintext_blake3")?;
            zk::fixed_length(
                &req.encryption_header,
                24,
                "encryption header (secretstream)",
            )?;
        }

        if req.total_chunks <= 0 || req.total_chunks > MAX_CHUNKS_PER_FILE {
            return Err(AppError::BadRequest("invalid total_chunks".into()));
        }
        if req.chunks.len() as i32 != req.total_chunks {
            return Err(AppError::BadRequest(
                "chunks array length does not match total_chunks".into(),
            ));
        }
        if req.total_size < 0 || req.total_size > self.max_file_size {
            return Err(AppError::BadRequest("invalid total_size".into()));
        }

        let mut total_ciphertext_size: i64 = 0;
        for (i, chunk) in req.chunks.iter().enumerate() {
            if chunk.chunk_index != i as i32 {
                return Err(AppError::BadRequest(
                    "chunk indices must be sequential starting from 0".into(),
                ));
            }
            if chunk.chunk_size <= 0 {
                return Err(AppError::BadRequest(format!(
                    "chunk {} size must be positive",
                    i
                )));
            }
            total_ciphertext_size += chunk.chunk_size;

            if require_hashes {
                zk::blake3_digest(&chunk.chunk_blake3, &format!("chunk {i} blake3"))?;
            }
        }

        // Every chunk carries a 16-byte Poly1305 tag plus a 1-byte
        // secretstream flag, hence total_size + 17 bytes per chunk.
        let expected_ciphertext_size = req.total_size + (req.total_chunks as i64 * 17);
        if total_ciphertext_size != expected_ciphertext_size {
            return Err(AppError::BadRequest(format!(
                "chunk sizes do not match total file size. expected {}, got {}",
                expected_ciphertext_size, total_ciphertext_size
            )));
        }

        Ok(())
    }

    /// Current non-trash storage usage for a user.
    async fn storage_usage(&self, user_id: Uuid) -> Result<i64, AppError> {
        let usage: i64 = sqlx::query_scalar(
            "SELECT CAST(COALESCE(SUM(total_size), 0) AS BIGINT) FROM files WHERE user_id = $1 AND deleted_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&self.db)
        .await?;
        Ok(usage)
    }

    fn quota_error(&self, current_usage: i64) -> AppError {
        AppError::BadRequest(format!(
            "storage quota exceeded. limit: {} bytes, used: {} bytes",
            self.user_quota_bytes, current_usage
        ))
    }

    // ── Insertion ────────────────────────────────────────────

    /// Inserts the version row and every chunk row with its computed R2 key.
    async fn insert_version_with_chunks(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user_id: Uuid,
        draft: &VersionDraft<'_>,
        chunk_hashes: &[Vec<u8>],
    ) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO file_versions (version_id, file_id, version_number, encryption_header, total_size, total_chunks, plaintext_blake3, created_by_device_id, is_active, wrapped_file_key, wrapped_file_key_nonce)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, false, $9, $10)",
        )
        .bind(draft.version_id)
        .bind(draft.file_id)
        .bind(draft.version_number)
        .bind(&draft.encryption_header)
        .bind(draft.total_size)
        .bind(draft.total_chunks)
        .bind(&draft.plaintext_blake3)
        .bind(draft.created_by_device_id)
        .bind(&draft.wrapped_file_key)
        .bind(&draft.wrapped_file_key_nonce)
        .execute(&mut **tx)
        .await?;

        for (i, chunk) in draft.chunks.iter().enumerate() {
            let r2_key = chunk_key(
                user_id,
                draft.file_id,
                draft.version_id,
                chunk.segment_index,
                chunk.chunk_index,
            );
            sqlx::query(
                "INSERT INTO file_chunks (version_id, chunk_index, segment_index, chunk_size, chunk_blake3, r2_key)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(draft.version_id)
            .bind(chunk.chunk_index)
            .bind(chunk.segment_index)
            .bind(chunk.chunk_size)
            .bind(&chunk_hashes[i])
            .bind(&r2_key)
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }

    /// Presigns PUT URLs for the given chunks of a version.
    async fn presign_chunk_uploads(
        &self,
        user_id: Uuid,
        file_id: Uuid,
        version_id: Uuid,
        chunks: &[ChunkPlan],
    ) -> Result<Vec<ChunkUploadUrl>, AppError> {
        let mut urls = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            let r2_key = chunk_key(
                user_id,
                file_id,
                version_id,
                chunk.segment_index,
                chunk.chunk_index,
            );
            let presigned_url = self.storage.presign_put(&r2_key).await?;
            urls.push(ChunkUploadUrl {
                chunk_index: chunk.chunk_index,
                segment_index: chunk.segment_index,
                presigned_url,
                r2_key,
                already_uploaded: false,
            });
        }
        Ok(urls)
    }

    // ── Single create ─────────────────────────────────────────

    pub async fn create_file(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        req: CreateFileRequest,
    ) -> Result<CreateFileResponse, AppError> {
        self.validate_upload_request(&req, true)?;

        // Dedup shortcut: same user, same folder, same active plaintext hash.
        if let Some(response) = self
            .try_dedup(user_id, &req.plaintext_blake3, req.folder_id)
            .await?
        {
            return Ok(response);
        }

        let current_usage = self.storage_usage(user_id).await?;
        if current_usage + req.total_size > self.user_quota_bytes {
            return Err(self.quota_error(current_usage));
        }

        if let Some(folder_id) = req.folder_id {
            folders::service::ensure_folder_owned(&self.db, folder_id, user_id).await?;
        }

        self.storage.require_configured()?;

        let encrypted_metadata = zk::blob(&req.encrypted_metadata, "encrypted metadata")?;
        let metadata_nonce = zk::nonce_24(&req.metadata_nonce)?;
        let plaintext_blake3 = zk::blake3_digest(&req.plaintext_blake3, "plaintext_blake3")?;
        let encryption_header = zk::fixed_length(
            &req.encryption_header,
            24,
            "encryption header (secretstream)",
        )?;
        let wrapped_file_key = zk::blob(&req.wrapped_file_key, "wrapped file key")?;
        let wrapped_file_key_nonce = zk::nonce_24(&req.wrapped_file_key_nonce)?;

        let file_id = Uuid::new_v4();
        let version_id = Uuid::new_v4();

        let mut tx = self.db.begin().await?;

        sqlx::query(
            "INSERT INTO files (file_id, user_id, folder_id, encrypted_metadata, metadata_nonce, plaintext_blake3, total_size, current_version_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)",
        )
        .bind(file_id)
        .bind(user_id)
        .bind(req.folder_id)
        .bind(&encrypted_metadata)
        .bind(&metadata_nonce)
        .bind(&plaintext_blake3)
        .bind(req.total_size)
        .execute(&mut *tx)
        .await?;

        let chunk_hashes = req
            .chunks
            .iter()
            .map(|c| zk::blake3_digest(&c.chunk_blake3, "chunk blake3"))
            .collect::<Result<Vec<_>, _>>()?;

        self.insert_version_with_chunks(
            &mut tx,
            user_id,
            &VersionDraft {
                file_id,
                version_id,
                version_number: 1,
                total_size: req.total_size,
                total_chunks: req.total_chunks,
                plaintext_blake3: plaintext_blake3.clone(),
                encryption_header,
                wrapped_file_key: Some(wrapped_file_key),
                wrapped_file_key_nonce: Some(wrapped_file_key_nonce),
                created_by_device_id: device_id,
                chunks: &req.chunks,
            },
            &chunk_hashes,
        )
        .await?;

        sqlx::query("UPDATE files SET current_version_id = $1 WHERE file_id = $2")
            .bind(version_id)
            .bind(file_id)
            .execute(&mut *tx)
            .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "file_upload_initiated",
            &serde_json::json!({
                "file_id": file_id,
                "version_id": version_id,
                "total_size": req.total_size,
                "total_chunks": req.total_chunks
            }),
        )
        .await?;

        tx.commit().await?;

        let upload_urls = self
            .presign_chunk_uploads(user_id, file_id, version_id, &req.chunks)
            .await?;

        Ok(CreateFileResponse {
            file_id,
            version_id,
            deduplicated: false,
            upload_urls,
        })
    }

    /// Returns a dedup response when an active version with the same
    /// plaintext hash already exists for this user. A record whose objects
    /// have vanished ("ghost") is hard-deleted so the client can re-upload.
    async fn try_dedup(
        &self,
        user_id: Uuid,
        plaintext_blake3_b64: &str,
        folder_id: Option<Uuid>,
    ) -> Result<Option<CreateFileResponse>, AppError> {
        let hash = zk::blake3_digest(plaintext_blake3_b64, "plaintext_blake3")?;

        let existing: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT f.file_id, f.current_version_id
             FROM files f
             JOIN file_versions v ON f.current_version_id = v.version_id
             WHERE f.user_id = $1
               AND f.folder_id IS NOT DISTINCT FROM $3
               AND f.plaintext_blake3 = $2
               AND f.deleted_at IS NULL
               AND v.is_active = true",
        )
        .bind(user_id)
        .bind(&hash)
        .bind(folder_id)
        .fetch_optional(&self.db)
        .await?;

        let Some((existing_file_id, existing_version_id)) = existing else {
            return Ok(None);
        };

        if !self.storage.is_configured() {
            return Ok(Some(CreateFileResponse {
                file_id: existing_file_id,
                version_id: existing_version_id,
                deduplicated: true,
                upload_urls: vec![],
            }));
        }

        let first_chunk_key: Option<String> =
            sqlx::query_scalar("SELECT r2_key FROM file_chunks WHERE version_id = $1 LIMIT 1")
                .bind(existing_version_id)
                .fetch_optional(&self.db)
                .await?;

        let Some(key) = first_chunk_key else {
            return Ok(Some(CreateFileResponse {
                file_id: existing_file_id,
                version_id: existing_version_id,
                deduplicated: true,
                upload_urls: vec![],
            }));
        };

        let head = self.storage.head_object(&key).await?;
        if head.is_some() {
            info!(user_id = %user_id, file_id = %existing_file_id, "dedup hit — skipping upload");
            return Ok(Some(CreateFileResponse {
                file_id: existing_file_id,
                version_id: existing_version_id,
                deduplicated: true,
                upload_urls: vec![],
            }));
        }

        // Ghost dedup: the DB points at objects that no longer exist.
        // Hard-delete the whole record (versions, chunks, queued objects)
        // and let the caller proceed with a fresh upload.
        tracing::warn!(file_id = %existing_file_id, "ghost dedup detected — hard-deleting orphaned file record");
        let mut tx = self.db.begin().await?;
        let (_, keys) =
            super::deletion::hard_delete_files(&mut tx, &[existing_file_id], Some(user_id)).await?;
        tx.commit().await?;

        let storage = self.storage.clone();
        tokio::spawn(async move {
            storage.delete_objects_best_effort(&keys).await;
        });

        Ok(None)
    }

    // ── New version of an existing file ───────────────────────

    pub async fn create_version(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        file_id: Uuid,
        req: CreateFileRequest,
    ) -> Result<CreateFileResponse, AppError> {
        self.validate_upload_request(&req, true)?;

        // A new version replaces the current one's bytes, so the quota is
        // charged on the delta (new size minus the size already counted for
        // this file), not on the full new size.
        let current_file_size: i64 = sqlx::query_scalar(
            "SELECT total_size FROM files WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NULL",
        )
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?
        .ok_or(AppError::NotFound)?;

        let current_usage = self.storage_usage(user_id).await?;
        if current_usage - current_file_size + req.total_size > self.user_quota_bytes {
            return Err(self.quota_error(current_usage));
        }

        let file_owner: Option<(Uuid,)> = sqlx::query_as(
            "SELECT file_id FROM files WHERE file_id = $1 AND user_id = $2 AND deleted_at IS NULL",
        )
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;

        if file_owner.is_none() {
            return Err(AppError::NotFound);
        }

        let plaintext_blake3 = zk::blake3_digest(&req.plaintext_blake3, "plaintext_blake3")?;

        let current_version: Option<Uuid> = sqlx::query_scalar(
            "SELECT v.version_id FROM file_versions v WHERE v.file_id = $1 AND v.is_active = true AND v.plaintext_blake3 = $2",
        )
        .bind(file_id)
        .bind(&plaintext_blake3)
        .fetch_optional(&self.db)
        .await?;

        if let Some(existing_version_id) = current_version {
            return Ok(CreateFileResponse {
                file_id,
                version_id: existing_version_id,
                deduplicated: true,
                upload_urls: vec![],
            });
        }

        self.storage.require_configured()?;

        let encryption_header = zk::fixed_length(
            &req.encryption_header,
            24,
            "encryption header (secretstream)",
        )?;
        let wrapped_file_key = zk::blob(&req.wrapped_file_key, "wrapped file key")?;
        let wrapped_file_key_nonce = zk::nonce_24(&req.wrapped_file_key_nonce)?;
        let version_id = Uuid::new_v4();

        let mut tx = self.db.begin().await?;

        let next_version_number: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version_number), 0) + 1 FROM file_versions WHERE file_id = $1",
        )
        .bind(file_id)
        .fetch_one(&mut *tx)
        .await?;

        let chunk_hashes = req
            .chunks
            .iter()
            .map(|c| zk::blake3_digest(&c.chunk_blake3, "chunk blake3"))
            .collect::<Result<Vec<_>, _>>()?;

        self.insert_version_with_chunks(
            &mut tx,
            user_id,
            &VersionDraft {
                file_id,
                version_id,
                version_number: next_version_number,
                total_size: req.total_size,
                total_chunks: req.total_chunks,
                plaintext_blake3,
                encryption_header,
                wrapped_file_key: Some(wrapped_file_key),
                wrapped_file_key_nonce: Some(wrapped_file_key_nonce),
                created_by_device_id: device_id,
                chunks: &req.chunks,
            },
            &chunk_hashes,
        )
        .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "file_version_upload_initiated",
            &serde_json::json!({
                "file_id": file_id,
                "version_id": version_id,
                "version_number": next_version_number
            }),
        )
        .await?;

        tx.commit().await?;

        let upload_urls = self
            .presign_chunk_uploads(user_id, file_id, version_id, &req.chunks)
            .await?;

        Ok(CreateFileResponse {
            file_id,
            version_id,
            deduplicated: false,
            upload_urls,
        })
    }

    // ── Precheck (quota + dedup before encrypting) ────────────

    pub async fn precheck_upload(
        &self,
        user_id: Uuid,
        plaintext_blake3: String,
        total_size: i64,
    ) -> Result<serde_json::Value, AppError> {
        if total_size < 0 {
            return Err(AppError::BadRequest(
                "total_size must not be negative".into(),
            ));
        }
        let current_usage = self.storage_usage(user_id).await?;
        if current_usage + total_size > self.user_quota_bytes {
            return Err(AppError::BadRequest("storage quota exceeded".into()));
        }

        let hash_bytes = zk::blake3_digest(&plaintext_blake3, "plaintext_blake3")?;
        let existing: Option<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT f.file_id, f.current_version_id FROM files f
             JOIN file_versions v ON f.current_version_id = v.version_id
             WHERE f.user_id = $1 AND v.plaintext_blake3 = $2 AND f.deleted_at IS NULL AND v.is_active = true",
        )
        .bind(user_id)
        .bind(&hash_bytes)
        .fetch_optional(&self.db)
        .await?;

        Ok(serde_json::json!({
            "allowed": true,
            "deduplicated": existing.is_some(),
            "existing_file_id": existing.map(|(f, _)| f),
            "existing_version_id": existing.map(|(_, v)| v),
        }))
    }

    // ── Bulk flows ────────────────────────────────────────────

    /// Bulk init defers hashes and keys to [`bulk_complete_uploads`];
    /// everything else is validated and inserted up front.
    pub async fn bulk_init_uploads(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        reqs: Vec<CreateFileRequest>,
    ) -> Result<Vec<CreateFileResponse>, AppError> {
        let mut total_bulk_size: i64 = 0;
        for req in &reqs {
            self.validate_upload_request(req, false)?;
            total_bulk_size += req.total_size;

            // Same authorization as the single-file path.
            if let Some(folder_id) = req.folder_id {
                folders::service::ensure_folder_owned(&self.db, folder_id, user_id).await?;
            }
        }

        let current_usage = self.storage_usage(user_id).await?;
        if current_usage + total_bulk_size > self.user_quota_bytes {
            return Err(self.quota_error(current_usage));
        }

        self.storage.require_configured()?;

        let mut results = Vec::with_capacity(reqs.len());
        let mut tx = self.db.begin().await?;

        for req in reqs {
            let metadata_nonce = zk::nonce_24(&req.metadata_nonce)?;
            let encrypted_metadata = zk::blob(&req.encrypted_metadata, "encrypted metadata")?;

            let placeholder_hash = vec![0u8; 32];
            let placeholder_header = vec![0u8; 24];

            let file_id = Uuid::new_v4();
            let version_id = Uuid::new_v4();

            sqlx::query(
                "INSERT INTO files (file_id, user_id, folder_id, encrypted_metadata, metadata_nonce, plaintext_blake3, total_size, current_version_id) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)",
            )
            .bind(file_id)
            .bind(user_id)
            .bind(req.folder_id)
            .bind(&encrypted_metadata)
            .bind(&metadata_nonce)
            .bind(&placeholder_hash)
            .bind(req.total_size)
            .execute(&mut *tx)
            .await?;

            self.insert_version_with_chunks(
                &mut tx,
                user_id,
                &VersionDraft {
                    file_id,
                    version_id,
                    version_number: 1,
                    total_size: req.total_size,
                    total_chunks: req.total_chunks,
                    plaintext_blake3: placeholder_hash.clone(),
                    encryption_header: placeholder_header,
                    wrapped_file_key: None,
                    wrapped_file_key_nonce: None,
                    created_by_device_id: device_id,
                    chunks: &req.chunks,
                },
                &vec![placeholder_hash; req.chunks.len()],
            )
            .await?;

            sqlx::query("UPDATE files SET current_version_id = $1 WHERE file_id = $2")
                .bind(version_id)
                .bind(file_id)
                .execute(&mut *tx)
                .await?;

            let upload_urls = self
                .presign_chunk_uploads(user_id, file_id, version_id, &req.chunks)
                .await?;
            results.push(CreateFileResponse {
                file_id,
                version_id,
                deduplicated: false,
                upload_urls,
            });
        }

        tx.commit().await?;
        Ok(results)
    }

    pub async fn bulk_complete_uploads(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        uploads: Vec<BulkCompleteUploadItem>,
    ) -> Result<BulkCompleteUploadResponse, AppError> {
        let mut completed = Vec::new();
        let mut failed = Vec::new();

        for item in uploads {
            let plaintext_blake3 = zk::blake3_digest(&item.plaintext_blake3, "plaintext_blake3")?;
            let encryption_header = zk::fixed_length(
                &item.encryption_header,
                24,
                "encryption header (secretstream)",
            )?;
            let wrapped_file_key = zk::blob(&item.wrapped_file_key, "wrapped file key")?;
            let wrapped_file_key_nonce = zk::nonce_24(&item.wrapped_file_key_nonce)?;

            let mut chunk_hashes = std::collections::BTreeMap::new();
            for (chunk_index, chunk_hash_b64) in &item.chunk_hashes {
                let hash =
                    zk::blake3_digest(chunk_hash_b64, &format!("chunk {chunk_index} blake3"))?;
                chunk_hashes.insert(*chunk_index, hash);
            }

            let result = self
                .complete_upload_inner(
                    user_id,
                    device_id,
                    CompleteUploadRequest {
                        version_id: item.version_id,
                        r2_etags: item.r2_etags,
                    },
                    Some(DeferredUploadMaterial {
                        plaintext_blake3,
                        encryption_header,
                        wrapped_file_key,
                        wrapped_file_key_nonce,
                        chunk_hashes,
                    }),
                )
                .await;

            match result {
                Ok(()) => completed.push(item.version_id),
                Err(e) => {
                    tracing::warn!(error = ?e, "failed to complete upload in bulk");
                    failed.push(item.version_id);
                }
            }
        }

        Ok(BulkCompleteUploadResponse { completed, failed })
    }

    // ── Completion ────────────────────────────────────────────

    /// Finalizes an upload: records client-supplied ETags, requires every
    /// chunk confirmed, then swaps the active version pointer.
    ///
    /// Trust model: ETags come from R2's responses to the client's own PUTs
    /// (the presigned URLs are user-scoped); per-chunk server-side
    /// verification happens on the `/chunks/verify` endpoint. `deferred`
    /// carries the hash/key material a bulk-init deferred until now.
    async fn complete_upload_inner(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        req: CompleteUploadRequest,
        deferred: Option<DeferredUploadMaterial>,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let version: Option<VersionStateRow> = sqlx::query_as(
            "SELECT v.version_id, v.is_active, f.file_id FROM file_versions v
             JOIN files f ON f.file_id = v.file_id
             WHERE v.version_id = $1 AND f.user_id = $2 AND f.deleted_at IS NULL FOR UPDATE",
        )
        .bind(req.version_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;

        let VersionStateRow {
            file_id, is_active, ..
        } = version.ok_or(AppError::NotFound)?;
        if is_active {
            return Ok(());
        }

        // Fill in the material a bulk-init deferred.
        if let Some(DeferredUploadMaterial {
            plaintext_blake3: hash,
            encryption_header: header,
            wrapped_file_key: key,
            wrapped_file_key_nonce: key_nonce,
            chunk_hashes,
        }) = deferred
        {
            sqlx::query(
                "UPDATE file_versions SET encryption_header = $1, plaintext_blake3 = $2, wrapped_file_key = $3, wrapped_file_key_nonce = $4 WHERE version_id = $5",
            )
            .bind(&header)
            .bind(&hash)
            .bind(&key)
            .bind(&key_nonce)
            .bind(req.version_id)
            .execute(&mut *tx)
            .await?;

            sqlx::query("UPDATE files SET plaintext_blake3 = $1 WHERE current_version_id = $2")
                .bind(&hash)
                .bind(req.version_id)
                .execute(&mut *tx)
                .await?;

            for (chunk_index, hash) in chunk_hashes {
                sqlx::query(
                    "UPDATE file_chunks SET chunk_blake3 = $1 WHERE version_id = $2 AND chunk_index = $3",
                )
                .bind(&hash)
                .bind(req.version_id)
                .bind(chunk_index)
                .execute(&mut *tx)
                .await?;
            }
        }

        let chunks: Vec<(i32, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
            "SELECT chunk_index, uploaded_at FROM file_chunks WHERE version_id = $1 ORDER BY chunk_index",
        )
        .bind(req.version_id)
        .fetch_all(&mut *tx)
        .await?;

        if chunks.is_empty() {
            return Err(AppError::BadRequest("no chunks found for version".into()));
        }

        for (chunk_index, uploaded_at) in &chunks {
            if let Some(etag) = req.r2_etags.get(chunk_index)
                && uploaded_at.is_none()
            {
                if etag.len() > MAX_ETAG_LEN {
                    return Err(AppError::BadRequest(format!(
                        "r2_etag for chunk {chunk_index} is not a plausible etag"
                    )));
                }
                sqlx::query(
                    "UPDATE file_chunks SET uploaded_at = now(), r2_etag = $1 WHERE version_id = $2 AND chunk_index = $3",
                )
                .bind(etag)
                .bind(req.version_id)
                .bind(chunk_index)
                .execute(&mut *tx)
                .await?;
            }
        }

        let missing: Vec<i32> = sqlx::query_scalar(
            "SELECT chunk_index FROM file_chunks WHERE version_id = $1 AND uploaded_at IS NULL ORDER BY chunk_index",
        )
        .bind(req.version_id)
        .fetch_all(&mut *tx)
        .await?;

        if !missing.is_empty() {
            audit::log(
                &mut *tx,
                Some(user_id),
                Some(device_id),
                "file_upload_partial",
                &serde_json::json!({ "version_id": req.version_id, "missing_chunks": missing }),
            )
            .await?;

            tx.commit().await?;

            return Err(AppError::BadRequest(format!(
                "missing chunks: {:?}",
                missing
            )));
        }

        sqlx::query(
            "UPDATE file_versions SET is_active = false
             WHERE file_id = $1 AND is_active = true AND version_id != $2",
        )
        .bind(file_id)
        .bind(req.version_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE file_versions SET is_active = true WHERE version_id = $1")
            .bind(req.version_id)
            .execute(&mut *tx)
            .await?;

        // The file's size follows its active version: quota accounting and
        // listings read `files.total_size`, which would otherwise stay at the
        // first version's size forever.
        sqlx::query(
            "UPDATE files f
             SET current_version_id = $1, total_size = v.total_size, updated_at = now()
             FROM file_versions v
             WHERE v.version_id = $1 AND f.file_id = $2",
        )
        .bind(req.version_id)
        .bind(file_id)
        .execute(&mut *tx)
        .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "file_upload_completed",
            &serde_json::json!({ "version_id": req.version_id }),
        )
        .await?;

        tx.commit().await?;

        self.sync.publish(
            user_id,
            crate::features::sync::SyncEvent::new(
                "uploaded",
                "file",
                file_id,
                serde_json::json!({ "version_id": req.version_id }),
            ),
        );

        Ok(())
    }

    /// Public entry: complete an upload whose material was submitted at init.
    pub async fn complete_upload(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        req: CompleteUploadRequest,
    ) -> Result<(), AppError> {
        self.complete_upload_inner(user_id, device_id, req, None)
            .await
    }

    // ── Cancel ────────────────────────────────────────────────

    /// Drops an in-flight upload: chunk rows, version row and, when the
    /// version was the file's only one, the file row. R2 objects are queued
    /// for deletion via the pending-deletions worker.
    pub async fn cancel_upload(
        &self,
        user_id: Uuid,
        file_id: Uuid,
        version_id: Uuid,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let owned: Option<bool> = sqlx::query_scalar(
            "SELECT v.is_active FROM file_versions v
             JOIN files f ON f.file_id = v.file_id
             WHERE v.version_id = $1 AND f.file_id = $2 AND f.user_id = $3",
        )
        .bind(version_id)
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        match owned {
            None => return Err(AppError::NotFound),
            Some(true) => {
                return Err(AppError::BadRequest(
                    "cannot cancel a completed upload — move the file to trash instead".into(),
                ));
            }
            Some(false) => {}
        }

        let r2_keys: Vec<String> =
            sqlx::query_scalar("SELECT c.r2_key FROM file_chunks c WHERE c.version_id = $1")
                .bind(version_id)
                .fetch_all(&mut *tx)
                .await?;

        sqlx::query("DELETE FROM file_chunks WHERE version_id = $1")
            .bind(version_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM file_versions WHERE version_id = $1 AND is_active = false")
            .bind(version_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM files WHERE file_id = $1 AND user_id = $2 AND current_version_id = $3",
        )
        .bind(file_id)
        .bind(user_id)
        .bind(version_id)
        .execute(&mut *tx)
        .await?;

        super::deletion::queue_storage_deletions(&mut tx, &r2_keys, Some(user_id)).await?;

        tx.commit().await?;

        let storage = self.storage.clone();
        tokio::spawn(async move {
            storage.delete_objects_best_effort(&r2_keys).await;
        });
        Ok(())
    }

    pub async fn bulk_cancel_uploads(
        &self,
        user_id: Uuid,
        uploads: Vec<CancelTarget>,
    ) -> Result<usize, AppError> {
        let mut cancelled = 0usize;
        for target in uploads {
            match self
                .cancel_upload(user_id, target.file_id, target.version_id)
                .await
            {
                Ok(()) => cancelled += 1,
                Err(e) => tracing::warn!(error = ?e, "failed to cancel individual upload"),
            }
        }
        Ok(cancelled)
    }

    // ── Chunk resume / verify ─────────────────────────────────

    /// Resume info for a partially uploaded version, with fresh presigned
    /// PUT URLs for the missing chunks.
    pub async fn resume_upload(
        &self,
        user_id: Uuid,
        version_id: Uuid,
    ) -> Result<ResumeInfoResponse, AppError> {
        let version: Option<(i32,)> = sqlx::query_as(
            "SELECT v.total_chunks FROM file_versions v JOIN files f ON f.file_id = v.file_id
             WHERE v.version_id = $1 AND f.user_id = $2 AND f.deleted_at IS NULL",
        )
        .bind(version_id)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;

        let total_chunks = version.ok_or(AppError::NotFound)?.0;

        let chunks: Vec<(i32, bool)> = sqlx::query_as(
            "SELECT chunk_index, (uploaded_at IS NOT NULL) AS uploaded FROM file_chunks WHERE version_id = $1 ORDER BY chunk_index",
        )
        .bind(version_id)
        .fetch_all(&self.db)
        .await?;

        let uploaded_chunks: Vec<i32> = chunks
            .iter()
            .filter(|(_, up)| *up)
            .map(|(i, _)| *i)
            .collect();
        let missing_chunks: Vec<i32> = chunks
            .iter()
            .filter(|(_, up)| !*up)
            .map(|(i, _)| *i)
            .collect();

        let upload_urls = if self.storage.is_configured() {
            let mut urls = Vec::new();
            for &chunk_idx in &missing_chunks {
                let chunk: Option<(i32, String)> = sqlx::query_as(
                    "SELECT segment_index, r2_key FROM file_chunks WHERE version_id = $1 AND chunk_index = $2",
                )
                .bind(version_id)
                .bind(chunk_idx)
                .fetch_optional(&self.db)
                .await?;

                if let Some((segment_index, r2_key)) = chunk {
                    let presigned_url = self.storage.presign_put(&r2_key).await?;
                    urls.push(ChunkUploadUrl {
                        chunk_index: chunk_idx,
                        segment_index,
                        presigned_url,
                        r2_key,
                        already_uploaded: false,
                    });
                }
            }
            Some(urls)
        } else {
            None
        };

        Ok(ResumeInfoResponse {
            version_id,
            total_chunks,
            uploaded_chunks,
            missing_chunks,
            upload_urls,
        })
    }

    /// Verifies a chunk after upload: the client's ETag must match the
    /// object actually in storage. Mismatched or missing objects are
    /// rejected so a corrupted chunk can never be marked complete.
    pub async fn verify_chunk(
        &self,
        user_id: Uuid,
        req: crate::features::files::dto::VerifyChunkRequest,
    ) -> Result<ChunkStatusResponse, AppError> {
        if req.r2_etag.len() > MAX_ETAG_LEN {
            return Err(AppError::BadRequest(
                "r2_etag is not a plausible etag".into(),
            ));
        }

        let chunk: Option<ChunkRow> = sqlx::query_as(
            "SELECT c.chunk_id, c.segment_index, c.r2_key, c.r2_etag
             FROM file_chunks c JOIN file_versions v ON v.version_id = c.version_id JOIN files f ON f.file_id = v.file_id
             WHERE c.version_id = $1 AND c.chunk_index = $2 AND f.user_id = $3 AND f.deleted_at IS NULL",
        )
        .bind(req.version_id)
        .bind(req.chunk_index)
        .bind(user_id)
        .fetch_optional(&self.db)
        .await?;

        let ChunkRow {
            chunk_id,
            segment_index,
            r2_key,
            existing_etag,
        } = chunk.ok_or(AppError::NotFound)?;

        if let Some(existing) = &existing_etag
            && existing == &req.r2_etag
        {
            return Ok(ChunkStatusResponse {
                chunk_id,
                version_id: req.version_id,
                chunk_index: req.chunk_index,
                segment_index,
                uploaded: true,
                r2_etag: Some(req.r2_etag),
            });
        }

        if self.storage.is_configured() {
            let head_etag = self.storage.head_object(&r2_key).await?;
            match head_etag {
                Some(etag) => {
                    let normalized_head = etag.trim_matches('"');
                    let normalized_client = req.r2_etag.trim_matches('"');
                    if normalized_head != normalized_client {
                        tracing::warn!(
                            chunk_index = req.chunk_index,
                            "etag mismatch during chunk verification"
                        );
                        return Err(AppError::BadRequest(
                            "chunk verification failed — the uploaded object does not match the reported etag".into(),
                        ));
                    }
                }
                None => {
                    return Err(AppError::BadRequest(
                        "chunk not found in storage — upload may have failed".into(),
                    ));
                }
            }
        }
        // Without storage configured (dev/test) there is no object to
        // verify against, so the client's word is accepted.

        sqlx::query("UPDATE file_chunks SET uploaded_at = now(), r2_etag = $1 WHERE chunk_id = $2")
            .bind(&req.r2_etag)
            .bind(chunk_id)
            .execute(&self.db)
            .await?;

        Ok(ChunkStatusResponse {
            chunk_id,
            version_id: req.version_id,
            chunk_index: req.chunk_index,
            segment_index,
            uploaded: true,
            r2_etag: Some(req.r2_etag),
        })
    }

    // ── Download helpers shared with shares ────────────────────

    /// Presigned GET URLs for a set of chunk rows.
    pub(crate) async fn presign_chunk_downloads(
        &self,
        chunks: &[(i32, i32, i64, String)],
    ) -> Result<Vec<DownloadChunkInfo>, AppError> {
        let mut result = Vec::with_capacity(chunks.len());

        for (chunk_index, segment_index, chunk_size, r2_key) in chunks {
            let presigned_url = self.storage.presign_get(r2_key).await?;
            result.push(DownloadChunkInfo {
                chunk_index: *chunk_index,
                segment_index: *segment_index,
                chunk_size: *chunk_size,
                presigned_url,
            });
        }

        Ok(result)
    }
}
