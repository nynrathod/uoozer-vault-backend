use axum::{
    Json,
    extract::{Path, Query, State},
    response::IntoResponse,
};
use http::StatusCode;
use serde::Deserialize;
use uuid::Uuid;
use validator::Validate;

use super::dto::*;
use super::service::FileService;
use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::http::AuthenticatedUser;

#[derive(Deserialize)]
pub struct ListFilesQuery {
    pub folder_id: Option<Uuid>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
    pub trashed: Option<bool>,
}

#[derive(Deserialize)]
pub struct PrecheckQuery {
    pub plaintext_blake3: String,
    pub total_size: i64,
}

#[derive(Deserialize)]
pub struct DownloadQuery {
    pub version_id: Option<Uuid>,
}

fn default_limit() -> i64 {
    100
}

// ── File CRUD ─────────────────────────────────────────────────

pub async fn create_file(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<CreateFileRequest>,
) -> Result<impl IntoResponse, AppError> {
    req.validate()?;
    let svc = FileService::new(&state);
    let resp = svc.create_file(user.user_id, user.device_id, req).await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

pub async fn create_version(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
    Json(req): Json<CreateFileRequest>,
) -> Result<impl IntoResponse, AppError> {
    req.validate()?;
    let svc = FileService::new(&state);
    let resp = svc
        .create_version(user.user_id, user.device_id, file_id, req)
        .await?;
    Ok((StatusCode::CREATED, Json(resp)))
}

pub async fn get_file(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let file = svc.get_file(user.user_id, file_id).await?;
    Ok(Json(file))
}

pub async fn list_files(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Query(q): Query<ListFilesQuery>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let files = svc
        .list_files(
            user.user_id,
            q.folder_id,
            q.limit,
            q.offset,
            q.trashed.unwrap_or(false),
        )
        .await?;
    Ok(Json(files))
}

pub async fn update_file(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
    Json(req): Json<UpdateFileRequest>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let file = svc.update_file(user.user_id, file_id, req).await?;
    Ok(Json(file))
}

pub async fn move_file(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
    Json(req): Json<MoveFileRequest>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let file = svc
        .move_file(user.user_id, user.device_id, file_id, req.folder_id)
        .await?;
    Ok(Json(file))
}

// ── Versions ───────────────────────────────────────────────────

pub async fn list_versions(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let versions = svc.list_versions(user.user_id, file_id).await?;
    Ok(Json(versions))
}

pub async fn restore_version(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path((file_id, version_id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    svc.restore_version(user.user_id, user.device_id, file_id, version_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_version(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path((file_id, version_id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    svc.delete_version(user.user_id, file_id, version_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Upload lifecycle ─────────────────────────────────────────

/// Pre-checks dedup and quota before the client wastes time encrypting.
pub async fn precheck_upload(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Query(q): Query<PrecheckQuery>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let resp = svc
        .precheck_upload(user.user_id, q.plaintext_blake3, q.total_size)
        .await?;
    Ok(Json(resp))
}

pub async fn bulk_init_uploads(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<BulkCreateFilesRequest>,
) -> Result<impl IntoResponse, AppError> {
    req.validate()?;
    let svc = FileService::new(&state);
    let results = svc
        .bulk_init_uploads(user.user_id, user.device_id, req.files)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(BulkCreateFilesResponse { results }),
    ))
}

pub async fn bulk_complete_uploads(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<BulkCompleteUploadRequest>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let resp = svc
        .bulk_complete_uploads(user.user_id, user.device_id, req.uploads)
        .await?;
    Ok(Json(resp))
}

pub async fn complete_upload(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(_file_id): Path<Uuid>,
    Json(req): Json<CompleteUploadRequest>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    svc.complete_upload(user.user_id, user.device_id, req)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Cleans up orphaned chunks and DB records after cancelled uploads.
pub async fn cancel_upload(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path((file_id, version_id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    svc.cancel_upload(user.user_id, file_id, version_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn bulk_cancel_uploads(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<BulkCancelRequest>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let cancelled = svc.bulk_cancel_uploads(user.user_id, req.uploads).await?;
    Ok(Json(serde_json::json!({ "cancelled": cancelled })))
}

pub async fn cleanup_orphaned_uploads(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let deleted = svc.cleanup_orphaned_versions(user.user_id, 24).await?;
    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

// ── Chunks (resume / verify) ──────────────────────────────────

pub async fn get_resume_info(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(version_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let info = svc.resume_upload(user.user_id, version_id).await?;
    Ok(Json(info))
}

pub async fn verify_chunk(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<VerifyChunkRequest>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let resp = svc.verify_chunk(user.user_id, req).await?;
    Ok(Json(resp))
}

// ── Downloads ─────────────────────────────────────────────────

pub async fn get_download_manifest(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
    Query(q): Query<DownloadQuery>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let manifest = svc
        .get_download_manifest(user.user_id, file_id, q.version_id)
        .await?;
    Ok(Json(manifest))
}

// ── Trash ──────────────────────────────────────────────────────

pub async fn delete_file(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    svc.delete_file(user.user_id, user.device_id, file_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn restore_file(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    svc.restore_file(user.user_id, file_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn permanent_delete_file(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    svc.permanently_delete_file(user.user_id, file_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn bulk_delete(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<BulkDeleteRequest>,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    svc.bulk_delete(user.user_id, user.device_id, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn empty_trash(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let svc = FileService::new(&state);
    let count = svc.empty_trash(user.user_id).await?;
    Ok(Json(serde_json::json!({ "deleted": count })))
}
