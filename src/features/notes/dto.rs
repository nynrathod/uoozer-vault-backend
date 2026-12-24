//! Notes wire format and validation.
//!
//! A note on the wire is an *envelope*: client-encrypted content plus the
//! small set of non-sensitive flags the server needs to list, order and
//! trash notes without ever seeing their contents.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

use crate::core::error::AppError;
use crate::core::sealed::{SealedBlob, validate_sealed_blob};

/// Hard cap on notes delivered or accepted in one batch.
pub const MAX_NOTES_PER_BATCH: usize = 500;

/// Per-user note count ceiling (protects the database from runaway clients).
pub const MAX_NOTES_PER_USER: i64 = 100_000;

/// Per-user ceiling on sealed note storage (ciphertext + nonce bytes) in the
/// database. Without it, a scripted client could park 100k × 2 MiB blobs —
/// several hundred gigabytes — in the shared database while the byte-based
/// file quota never applies to notes.
pub const MAX_USER_NOTE_STORAGE_BYTES: i64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteEnvelope {
    pub id: Uuid,
    pub sealed: SealedBlob,
    pub folder_id: Option<Uuid>,
    pub parent_note_id: Option<Uuid>,
    pub order: f64,
    pub starred: bool,
    pub pinned: bool,
    pub trashed: bool,
    #[serde(with = "rfc3339")]
    pub created_at: DateTime<Utc>,
    #[serde(with = "rfc3339")]
    pub updated_at: DateTime<Utc>,
    pub revision: i64,
}

impl NoteEnvelope {
    /// Full structural validation. Runs before anything touches the
    /// database so malformed or hostile envelopes are rejected cheaply.
    pub fn validate(&self) -> Result<(), AppError> {
        validate_sealed_blob(&self.sealed)?;

        if self.parent_note_id == Some(self.id) {
            return Err(AppError::BadRequest(
                "a note cannot be its own parent".into(),
            ));
        }
        if !self.order.is_finite() {
            return Err(AppError::BadRequest(
                "note order must be a finite number".into(),
            ));
        }
        if self.revision < 1 {
            return Err(AppError::BadRequest(
                "note revision must be at least 1".into(),
            ));
        }
        if self.updated_at < self.created_at {
            return Err(AppError::BadRequest(
                "note updatedAt cannot predate createdAt".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteBatch {
    pub changed: Vec<NoteEnvelope>,
    pub removed: Vec<Uuid>,
}

impl Validate for NoteBatch {
    fn validate(&self) -> Result<(), validator::ValidationErrors> {
        if self.changed.len() > MAX_NOTES_PER_BATCH {
            return Err(field_error(
                "changed",
                &format!("a batch may carry at most {} notes", MAX_NOTES_PER_BATCH),
            ));
        }
        if self.removed.len() > MAX_NOTES_PER_BATCH {
            return Err(field_error(
                "removed",
                &format!("a batch may remove at most {} notes", MAX_NOTES_PER_BATCH),
            ));
        }
        let seen: std::collections::HashSet<Uuid> = self.changed.iter().map(|n| n.id).collect();
        if seen.len() != self.changed.len() {
            return Err(field_error("changed", "duplicate note ids in one batch"));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotesListResponse {
    pub notes: Vec<NoteEnvelope>,
    pub server_time: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteBatchResponse {
    pub accepted: usize,
    pub removed: usize,
    pub server_time: DateTime<Utc>,
}

/// Serde helper: RFC 3339 strings on the wire, `DateTime<Utc>` in code.
mod rfc3339 {
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&value.to_rfc3339())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
        let raw = String::deserialize(d)?;
        DateTime::parse_from_rfc3339(&raw)
            .map(|t| t.with_timezone(&Utc))
            .map_err(serde::de::Error::custom)
    }
}

fn field_error(field: &str, message: &str) -> validator::ValidationErrors {
    let mut error = validator::ValidationError::new("batch");
    error.message = Some(std::borrow::Cow::from(message.to_string()));
    let mut errors = validator::ValidationErrors::new();
    errors.0.insert(
        std::borrow::Cow::from(field.to_string()),
        validator::ValidationErrorsKind::Field(vec![error]),
    );
    errors
}
