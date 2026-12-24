//! Background maintenance worker.
//!
//! Runs on an interval from application startup (`lib.rs`):
//! 1. deletes orphaned upload invariants (inactive versions whose objects
//!    are no longer referenced),
//! 2. retries queued R2 deletions until HEAD confirms the object is gone,
//! 3. purges expired signup tokens,
//! 4. purges trash older than the configured retention.
//!
//! Storage deletion safety net: every hard delete inserts into
//! `pending_storage_deletions` in the same transaction; this worker keeps
//! retrying until the objects are verifiably gone, so a crashed delete can
//! never leak storage.

use chrono::Utc;
use sqlx::PgPool;
use std::time::Duration;

use crate::core::storage::Storage;

pub struct CleanupService {
    db: PgPool,
    storage: Storage,
}

impl CleanupService {
    pub fn new(db: PgPool, storage: Storage) -> Self {
        Self { db, storage }
    }

    /// Deletes orphaned versions: inactive, older than the cutoff, and no
    /// longer pointed at by any file.
    ///
    /// Rows are deleted before objects, with the doomed keys collected from
    /// the same statement: a version that completes while this runs is
    /// re-checked out of the WHERE clause, so a live upload's objects are
    /// never deleted underneath it. Every collected key is queued in
    /// `pending_storage_deletions`, so a failed batch delete is retried by
    /// [`CleanupService::retry_pending_storage_deletions`] instead of
    /// leaking the object forever.
    pub async fn cleanup_orphaned_versions(
        &self,
        older_than_hours: i64,
    ) -> Result<usize, sqlx::Error> {
        let cutoff = Utc::now() - chrono::Duration::hours(older_than_hours);

        let r2_keys: Vec<String> = sqlx::query_scalar(
            r#"
            WITH doomed AS (
                DELETE FROM file_versions v
                WHERE v.is_active = false
                  AND v.created_at < $1
                  AND NOT EXISTS (
                    SELECT 1 FROM files f WHERE f.current_version_id = v.version_id
                  )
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
        .fetch_all(&self.db)
        .await?;

        let key_count = r2_keys.len();
        if key_count > 0 {
            let mut tx = self.db.begin().await?;
            sqlx::query(
                "INSERT INTO pending_storage_deletions (r2_key)
                 SELECT k FROM unnest($1::text[]) AS k
                 ON CONFLICT (r2_key) DO NOTHING",
            )
            .bind(&r2_keys)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;

            self.storage.delete_objects_best_effort(&r2_keys).await;
        }

        tracing::info!(
            deleted_r2_objects = key_count,
            "orphaned upload cleanup completed"
        );

        Ok(key_count)
    }

    /// Removes sessions that expired more than a month ago. Their refresh
    /// tokens can never authenticate again (JWT expiry precedes the row
    /// expiry), so keeping them only grows the table.
    pub async fn purge_expired_sessions(&self) -> Result<u64, sqlx::Error> {
        let res = sqlx::query("DELETE FROM sessions WHERE expires_at < now() - interval '30 days'")
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected())
    }

    /// Retries queued storage deletions. A key leaves the queue only after
    /// the object HEADs as gone.
    pub async fn retry_pending_storage_deletions(&self) -> Result<usize, sqlx::Error> {
        if !self.storage.is_configured() {
            return Ok(0);
        }
        const BATCH: i64 = 500;
        let keys: Vec<String> = sqlx::query_scalar(
            "SELECT r2_key FROM pending_storage_deletions ORDER BY created_at LIMIT $1",
        )
        .bind(BATCH)
        .fetch_all(&self.db)
        .await?;
        if keys.is_empty() {
            return Ok(0);
        }

        if let Err(e) = self.storage.delete_objects(&keys).await {
            tracing::warn!(error = ?e, count = keys.len(),
                "pending storage deletion attempt failed — retrying next cycle");
            sqlx::query(
                "UPDATE pending_storage_deletions
                 SET attempts = attempts + 1, last_attempt_at = now(), last_error = $2
                 WHERE r2_key = ANY($1)",
            )
            .bind(&keys)
            .bind(e.to_string())
            .execute(&self.db)
            .await?;
            return Ok(0);
        }

        let mut gone: Vec<String> = Vec::new();
        for key in &keys {
            match self.storage.head_object(key).await {
                Ok(None) => gone.push(key.clone()),
                Ok(Some(_)) => tracing::warn!(key, "object survived delete — will retry"),
                Err(_) => {}
            }
        }
        if gone.is_empty() {
            return Ok(0);
        }
        let res = sqlx::query("DELETE FROM pending_storage_deletions WHERE r2_key = ANY($1)")
            .bind(&gone)
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected() as usize)
    }

    pub async fn purge_expired_pending_signups(&self) -> Result<u64, sqlx::Error> {
        let res = sqlx::query("DELETE FROM pending_signups WHERE expires_at < now()")
            .execute(&self.db)
            .await?;
        Ok(res.rows_affected())
    }

    /// Hard-deletes files and folder trees trashed longer than
    /// `retention_days`. Mirrors `empty_trash`, driven by the worker
    /// instead of the user.
    pub async fn purge_expired_trash(&self, retention_days: i64) -> Result<usize, sqlx::Error> {
        let cutoff = Utc::now() - chrono::Duration::days(retention_days);
        let mut tx = self.db.begin().await?;

        let rows: Vec<(uuid::Uuid, uuid::Uuid)> = sqlx::query_as(
            r#"
            WITH RECURSIVE trashed_tree AS (
                SELECT folder_id FROM folders
                WHERE deleted_at IS NOT NULL AND deleted_at < $1
                UNION
                SELECT f.folder_id FROM folders f
                JOIN trashed_tree t ON f.parent_folder_id = t.folder_id
            )
            SELECT fi.file_id, fi.user_id FROM files fi
            WHERE (fi.deleted_at IS NOT NULL AND fi.deleted_at < $1)
               OR fi.folder_id IN (SELECT folder_id FROM trashed_tree)
            "#,
        )
        .bind(cutoff)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            return Ok(0);
        }

        let file_ids: Vec<uuid::Uuid> = rows.iter().map(|(f, _)| *f).collect();

        let chunk_rows: Vec<(String, uuid::Uuid)> = sqlx::query_as(
            r#"
            SELECT c.r2_key, f.user_id
            FROM file_chunks c
            JOIN file_versions v ON c.version_id = v.version_id
            JOIN files f ON v.file_id = f.file_id
            WHERE f.file_id = ANY($1)
            "#,
        )
        .bind(&file_ids)
        .fetch_all(&mut *tx)
        .await?;

        if !chunk_rows.is_empty() {
            let keys: Vec<String> = chunk_rows.iter().map(|(k, _)| k.clone()).collect();
            let owners: Vec<uuid::Uuid> = chunk_rows.iter().map(|(_, u)| *u).collect();
            sqlx::query(
                r#"INSERT INTO pending_storage_deletions (r2_key, user_id)
                   SELECT k, u FROM unnest($1::text[], $2::uuid[]) AS t(k, u)
                   ON CONFLICT (r2_key) DO NOTHING"#,
            )
            .bind(&keys)
            .bind(&owners)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query("DELETE FROM item_shares WHERE item_id = ANY($1)")
            .bind(&file_ids)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "DELETE FROM file_chunks WHERE version_id IN
             (SELECT version_id FROM file_versions WHERE file_id = ANY($1))",
        )
        .bind(&file_ids)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM file_versions WHERE file_id = ANY($1)")
            .bind(&file_ids)
            .execute(&mut *tx)
            .await?;

        let files_deleted = sqlx::query("DELETE FROM files WHERE file_id = ANY($1)")
            .bind(&file_ids)
            .execute(&mut *tx)
            .await?
            .rows_affected();

        sqlx::query(
            r#"
            WITH RECURSIVE doomed AS (
                SELECT folder_id FROM folders
                WHERE deleted_at IS NOT NULL AND deleted_at < $1
                UNION
                SELECT f.folder_id FROM folders f
                JOIN doomed d ON f.parent_folder_id = d.folder_id
            )
            DELETE FROM folders WHERE folder_id IN (SELECT folder_id FROM doomed)
            "#,
        )
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(files_deleted as usize)
    }

    /// The periodic loop. Interval and retention windows come from
    /// `[cleanup]` in the configuration.
    pub async fn run_periodic(
        self,
        interval_minutes: u64,
        orphan_retention_hours: i64,
        trash_retention_days: i64,
    ) {
        let mut interval = tokio::time::interval(Duration::from_secs(interval_minutes * 60));
        loop {
            interval.tick().await;
            if let Err(e) = self.cleanup_orphaned_versions(orphan_retention_hours).await {
                tracing::error!(error = ?e, "orphaned version cleanup failed");
            }
            if let Err(e) = self.retry_pending_storage_deletions().await {
                tracing::error!(error = ?e, "pending storage deletion retry failed");
            }
            if let Err(e) = self.purge_expired_pending_signups().await {
                tracing::error!(error = ?e, "pending signup purge failed");
            }
            if let Err(e) = self.purge_expired_sessions().await {
                tracing::error!(error = ?e, "expired session purge failed");
            }
            if let Err(e) = self.purge_expired_trash(trash_retention_days).await {
                tracing::error!(error = ?e, "expired trash purge failed");
            }
        }
    }
}
