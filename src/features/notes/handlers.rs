use axum::{
    Json,
    extract::{Path, Query, State},
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use http::StatusCode;
use serde::Deserialize;
use uuid::Uuid;
use validator::Validate;

use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::middleware::AuthenticatedUser;

use super::dto::NoteBatch;
use super::service::NoteService;

/// Batch payloads carry sealed content and can be a few megabytes; the
/// router-level guard caps abuse while leaving generous headroom.
pub const NOTE_BODY_LIMIT_BYTES: usize = 20 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub struct ListNotesQuery {
    /// Delta-sync cursor: only notes updated after this instant.
    pub since: Option<DateTime<Utc>>,
    /// Include trashed notes in the listing.
    #[serde(default)]
    pub include_trashed: bool,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

fn default_limit() -> i64 {
    500
}

pub async fn list_notes(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Query(q): Query<ListNotesQuery>,
) -> Result<impl IntoResponse, AppError> {
    let svc = NoteService::new(&state);
    let resp = svc
        .list_notes(user.user_id, q.since, q.include_trashed, q.limit, q.offset)
        .await?;
    Ok(Json(resp))
}

pub async fn get_note(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(note_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = NoteService::new(&state);
    let note = svc.get_note(user.user_id, note_id).await?;
    Ok(Json(note))
}

pub async fn apply_note_batch(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<NoteBatch>,
) -> Result<impl IntoResponse, AppError> {
    req.validate()?;
    let svc = NoteService::new(&state);
    let resp = svc.apply_batch(user.user_id, user.device_id, req).await?;
    Ok((StatusCode::OK, Json(resp)))
}

pub async fn delete_note(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(note_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = NoteService::new(&state);
    svc.delete_note(user.user_id, user.device_id, note_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
