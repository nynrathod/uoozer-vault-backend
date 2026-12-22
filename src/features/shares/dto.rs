//! Shares wire format.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::features::files::dto::DownloadChunkInfo;

/// The kind of item a share points at. Derived from the creating route
/// (`/files/{id}/shares` or `/folders/{id}/shares`), never trusted from the
/// request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareItemType {
    File,
    Folder,
}

impl ShareItemType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Folder => "folder",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateShareRequest {
    pub encrypted_payload: String,
    pub encrypted_nonce: String,
    pub encryption_header: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    /// "public" (default) or "restricted" — restricted shares require a
    /// valid account token.
    pub access_type: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreateShareResponse {
    pub share_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct GetShareResponse {
    pub share_id: Uuid,
    pub item_id: Uuid,
    pub item_type: String,
    pub encrypted_payload: String,
    pub encrypted_nonce: String,
    pub encryption_header: Option<String>,
    pub chunks: Option<Vec<DownloadChunkInfo>>,
    pub total_size: Option<i64>,
    pub access_type: String,
}

#[derive(Debug, Serialize)]
pub struct ShareListItem {
    pub share_id: Uuid,
    pub item_id: Uuid,
    pub item_type: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub access_type: String,
}

#[derive(Debug, Serialize)]
pub struct ListSharesResponse {
    pub shares: Vec<ShareListItem>,
}
