//! Notes storage service.
//!
//! Zero-knowledge by construction: every write path stores only the sealed
//! blob and layout flags, every read path filters strictly by `user_id`, and
//! optimistic concurrency is enforced through the client-visible `revision`.

use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, PgPool};
use std::collections::HashSet;
use uuid::Uuid;

use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::sealed::SealedBlob;
use crate::features::audit;
use crate::features::sync::{SyncEvent, SyncHub};

use super::dto::{
    MAX_NOTES_PER_USER, NoteBatch, NoteBatchResponse, NoteEnvelope, NotesListResponse,
};

/// A stored note row mapped back onto the wire envelope.
#[derive(sqlx::FromRow)]
struct NoteRow {
    note_id: Uuid,
    folder_id: Option<Uuid>,
    parent_note_id: Option<Uuid>,
    sealed_version: i16,
    sealed_algorithm: String,
    ciphertext: String,
    nonce: String,
    sort_order: f64,
    starred: bool,
    pinned: bool,
    trashed: bool,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<NoteRow> for NoteEnvelope {
    fn from(row: NoteRow) -> Self {
        Self {
            id: row.note_id,
            sealed: SealedBlob {
                version: row.sealed_version as u8,
                algorithm: row.sealed_algorithm,
                ciphertext: row.ciphertext,
                nonce: row.nonce,
            },
            folder_id: row.folder_id,
            parent_note_id: row.parent_note_id,
            order: row.sort_order,
            starred: row.starred,
            pinned: row.pinned,
            trashed: row.trashed,
            created_at: row.created_at,
            updated_at: row.updated_at,
            revision: row.revision,
        }
    }
}

const NOTE_COLUMNS: &str = "note_id, folder_id, parent_note_id, sealed_version, sealed_algorithm, ciphertext, nonce, sort_order, starred, pinned, trashed, revision, created_at, updated_at";

pub struct NoteService {
    db: PgPool,
    sync: SyncHub,
    max_note_storage_bytes: i64,
}

impl NoteService {
    pub fn new(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            sync: state.sync.clone(),
            max_note_storage_bytes: state.config.storage.note_storage_bytes,
        }
    }

    fn broadcast(&self, user_id: Uuid, event_type: &str, resource_id: Uuid) {
        self.sync.publish(
            user_id,
            SyncEvent::new(
                event_type,
                "note",
                resource_id,
                serde_json::json!({ "eventType": event_type }),
            ),
        );
    }

    /// Lists a user's notes. `since` restricts the result to envelopes
    /// updated after the cursor for cheap delta syncs. Note: when `since` is
    /// set, trashed notes ride along even without `include_trashed` — delta
    /// consumers need trashed transitions to mirror the server state.
    pub async fn list_notes(
        &self,
        user_id: Uuid,
        since: Option<DateTime<Utc>>,
        include_trashed: bool,
        limit: i64,
        offset: i64,
    ) -> Result<NotesListResponse, AppError> {
        let limit = limit.clamp(1, 1000);
        let offset = offset.max(0);

        let rows: Vec<NoteRow> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {NOTE_COLUMNS}
             FROM notes
             WHERE user_id = $1
               AND ($2::timestamptz IS NULL OR updated_at > $2)
               AND ($3::boolean OR trashed = false OR $2::timestamptz IS NOT NULL)
             ORDER BY sort_order ASC, updated_at DESC
             LIMIT $4 OFFSET $5"
        )))
        .bind(user_id)
        .bind(since)
        .bind(include_trashed)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.db)
        .await?;

        Ok(NotesListResponse {
            notes: rows.into_iter().map(Into::into).collect(),
            server_time: Utc::now(),
        })
    }

    pub async fn get_note(&self, user_id: Uuid, note_id: Uuid) -> Result<NoteEnvelope, AppError> {
        let row: NoteRow = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT {NOTE_COLUMNS}
             FROM notes WHERE user_id = $1 AND note_id = $2"
        )))
        .bind(user_id)
        .bind(note_id)
        .fetch_optional(&self.db)
        .await?
        .ok_or(AppError::NotFound)?;
        Ok(row.into())
    }

    /// Applies a batch atomically: upserts every changed envelope, deletes
    /// every removed id, then verifies parent links against the resulting
    /// state. Any revision conflict rolls the whole batch back and surfaces
    /// 409 so the client reloads the authoritative list.
    pub async fn apply_batch(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        batch: NoteBatch,
    ) -> Result<NoteBatchResponse, AppError> {
        for envelope in &batch.changed {
            envelope.validate()?;
        }

        let removed: HashSet<Uuid> = batch.removed.iter().copied().collect();

        let mut tx = self.db.begin().await?;

        // Current server revisions for the ids in flight.
        let ids: Vec<Uuid> = batch.changed.iter().map(|note| note.id).collect();
        let current: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT note_id, revision FROM notes WHERE user_id = $1 AND note_id = ANY($2)",
        )
        .bind(user_id)
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let current_revisions: std::collections::HashMap<Uuid, i64> = current.into_iter().collect();

        // Folder links must point at folders the same user owns.
        let folder_ids: Vec<Uuid> = batch
            .changed
            .iter()
            .filter_map(|note| note.folder_id)
            .collect();
        if !folder_ids.is_empty() {
            let owned: Vec<Uuid> = sqlx::query_scalar(
                "SELECT folder_id FROM folders
                 WHERE user_id = $1 AND folder_id = ANY($2) AND deleted_at IS NULL",
            )
            .bind(user_id)
            .bind(&folder_ids)
            .fetch_all(&mut *tx)
            .await?;
            let owned_ids: HashSet<Uuid> = owned.into_iter().collect();
            if folder_ids.iter().any(|id| !owned_ids.contains(id)) {
                return Err(AppError::BadRequest(
                    "note references a folder that does not exist".into(),
                ));
            }
        }

        // Quota counts only notes that do not exist yet; re-saving existing
        // notes must never push an account over the limit. The same applies
        // to the sealed-storage budget: only new notes add bytes, replaced
        // notes overwrite bytes of the same order of magnitude.
        let (existing_count, existing_bytes): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(ciphertext) + LENGTH(nonce)), 0)
             FROM notes WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
        let new_notes = batch
            .changed
            .iter()
            .filter(|note| !current_revisions.contains_key(&note.id) && !removed.contains(&note.id))
            .collect::<Vec<_>>();
        let new_count = new_notes.len() as i64;
        if existing_count + new_count > MAX_NOTES_PER_USER {
            return Err(AppError::BadRequest(format!(
                "note limit reached: at most {} notes per account",
                MAX_NOTES_PER_USER
            )));
        }
        let new_bytes: i64 = new_notes
            .iter()
            .map(|note| (note.sealed.ciphertext.len() + note.sealed.nonce.len()) as i64)
            .sum();
        if existing_bytes + new_bytes > self.max_note_storage_bytes {
            return Err(AppError::BadRequest(
                "note storage limit reached for this account".into(),
            ));
        }

        for note in &batch.changed {
            match current_revisions.get(&note.id) {
                None => {
                    sqlx::query(
                        "INSERT INTO notes
                            (note_id, user_id, folder_id, parent_note_id, sealed_version,
                             sealed_algorithm, ciphertext, nonce, sort_order, starred, pinned,
                             trashed, trashed_at, revision, created_at, updated_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
                    )
                    .bind(note.id)
                    .bind(user_id)
                    .bind(note.folder_id)
                    .bind(note.parent_note_id)
                    .bind(note.sealed.version as i16)
                    .bind(&note.sealed.algorithm)
                    .bind(&note.sealed.ciphertext)
                    .bind(&note.sealed.nonce)
                    .bind(note.order)
                    .bind(note.starred)
                    .bind(note.pinned)
                    .bind(note.trashed)
                    .bind(if note.trashed { Some(Utc::now()) } else { None })
                    .bind(note.revision)
                    .bind(note.created_at)
                    .bind(note.updated_at)
                    .execute(&mut *tx)
                    .await?;
                }
                Some(&server_revision) => {
                    if note.revision <= server_revision {
                        return Err(AppError::Conflict(format!(
                            "note {} was modified on another device (server revision {}, client revision {})",
                            note.id, server_revision, note.revision
                        )));
                    }
                    let updated = sqlx::query(
                        "UPDATE notes SET
                            folder_id = $3, parent_note_id = $4, sealed_version = $5,
                            sealed_algorithm = $6, ciphertext = $7, nonce = $8,
                            sort_order = $9, starred = $10, pinned = $11, trashed = $12,
                            trashed_at = CASE WHEN $12 THEN COALESCE(trashed_at, now()) ELSE NULL END,
                            revision = $13, updated_at = $14
                         WHERE user_id = $1 AND note_id = $2 AND revision < $13",
                    )
                    .bind(user_id)
                    .bind(note.id)
                    .bind(note.folder_id)
                    .bind(note.parent_note_id)
                    .bind(note.sealed.version as i16)
                    .bind(&note.sealed.algorithm)
                    .bind(&note.sealed.ciphertext)
                    .bind(&note.sealed.nonce)
                    .bind(note.order)
                    .bind(note.starred)
                    .bind(note.pinned)
                    .bind(note.trashed)
                    .bind(note.revision)
                    .bind(note.updated_at)
                    .execute(&mut *tx)
                    .await?;
                    if updated.rows_affected() == 0 {
                        return Err(AppError::Conflict(format!(
                            "note {} was modified on another device (server revision {}, client revision {})",
                            note.id, server_revision, note.revision
                        )));
                    }
                }
            }
        }

        for note_id in &removed {
            sqlx::query("DELETE FROM notes WHERE user_id = $1 AND note_id = $2")
                .bind(user_id)
                .bind(note_id)
                .execute(&mut *tx)
                .await?;
        }

        // Deleting a parent detaches its children, mirroring the ON DELETE
        // SET NULL behaviour the single-delete endpoint uses.
        if !removed.is_empty() {
            sqlx::query("UPDATE notes SET parent_note_id = NULL WHERE user_id = $1 AND parent_note_id = ANY($2)")
                .bind(user_id)
                .bind(&batch.removed)
                .execute(&mut *tx)
                .await?;
        }

        // Parent integrity for the links asserted by THIS batch: every
        // upserted parent reference must resolve to a surviving note owned
        // by the same user.
        let orphans: Option<Uuid> = sqlx::query_scalar(
            "SELECT n.note_id FROM notes n
             WHERE n.user_id = $1
               AND n.note_id = ANY($2)
               AND n.parent_note_id IS NOT NULL
               AND NOT EXISTS (
                   SELECT 1 FROM notes p
                   WHERE p.user_id = $1 AND p.note_id = n.parent_note_id
               )
             LIMIT 1",
        )
        .bind(user_id)
        .bind(&ids)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(orphan) = orphans {
            return Err(AppError::BadRequest(format!(
                "note {} references a parent note that does not exist",
                orphan
            )));
        }

        // Parent chains must stay acyclic: walk each changed note's
        // ancestry (all hops fetched in one query) and reject cycles and
        // chains deeper than 256.
        let parent_links: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
            r#"
            WITH RECURSIVE ancestors AS (
                SELECT parent_note_id AS id FROM notes
                WHERE user_id = $1 AND note_id = ANY($2) AND parent_note_id IS NOT NULL
                UNION
                SELECT n.parent_note_id FROM notes n
                JOIN ancestors a ON n.note_id = a.id AND n.parent_note_id IS NOT NULL
                WHERE n.user_id = $1
            )
            SELECT note_id, parent_note_id FROM notes
            WHERE user_id = $1
              AND (note_id = ANY($2) OR note_id IN (SELECT id FROM ancestors))
            "#,
        )
        .bind(user_id)
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let parent_of: std::collections::HashMap<Uuid, Uuid> = parent_links
            .into_iter()
            .filter_map(|(id, parent)| parent.map(|p| (id, p)))
            .collect();

        for note in batch.changed.iter().filter(|n| n.parent_note_id.is_some()) {
            let mut seen: HashSet<Uuid> = HashSet::from([note.id]);
            let mut cursor = note.parent_note_id;
            let mut depth = 0usize;
            while let Some(current) = cursor {
                if !seen.insert(current) {
                    return Err(AppError::BadRequest(format!(
                        "note {} would create a parent cycle",
                        note.id
                    )));
                }
                depth += 1;
                if depth > 256 {
                    return Err(AppError::BadRequest("note parent chain is too deep".into()));
                }
                cursor = parent_of.get(&current).copied();
            }
        }

        let accepted = batch.changed.len();
        let removed_count = removed.len();

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "notes_batch_applied",
            &serde_json::json!({ "changed": accepted, "removed": removed_count }),
        )
        .await?;

        tx.commit().await?;

        for note in &batch.changed {
            self.broadcast(user_id, "note.updated", note.id);
        }
        for note_id in &removed {
            self.broadcast(user_id, "note.deleted", *note_id);
        }

        Ok(NoteBatchResponse {
            accepted,
            removed: removed_count,
            server_time: Utc::now(),
        })
    }

    /// Hard-deletes a single note; children of the note are detached.
    pub async fn delete_note(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        note_id: Uuid,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let result = sqlx::query("DELETE FROM notes WHERE user_id = $1 AND note_id = $2")
            .bind(user_id)
            .bind(note_id)
            .execute(&mut *tx)
            .await?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound);
        }

        sqlx::query(
            "UPDATE notes SET parent_note_id = NULL WHERE user_id = $1 AND parent_note_id = $2",
        )
        .bind(user_id)
        .bind(note_id)
        .execute(&mut *tx)
        .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "note_deleted",
            &serde_json::json!({ "note_id": note_id }),
        )
        .await?;

        tx.commit().await?;

        self.broadcast(user_id, "note.deleted", note_id);
        Ok(())
    }

    /// Number of stored notes for a user (quota checks and tests).
    pub async fn count_notes(&self, user_id: Uuid) -> Result<i64, AppError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notes WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&self.db)
            .await?;
        Ok(count)
    }
}
