use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::IntoResponse,
};
use http::StatusCode;
use uuid::Uuid;

use super::dto::{CreateShareRequest, CreateShareResponse, ListSharesResponse, ShareItemType};
use super::service::ShareService;
use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::http::{AuthenticatedUser, optional_authenticated_user};

/// `POST /files/{file_id}/shares` — item type comes from the route.
pub async fn create_file_share(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(file_id): Path<Uuid>,
    Json(req): Json<CreateShareRequest>,
) -> Result<impl IntoResponse, AppError> {
    create_share(state, user, file_id, ShareItemType::File, req).await
}

/// `POST /folders/{folder_id}/shares` — item type comes from the route.
pub async fn create_folder_share(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(folder_id): Path<Uuid>,
    Json(req): Json<CreateShareRequest>,
) -> Result<impl IntoResponse, AppError> {
    create_share(state, user, folder_id, ShareItemType::Folder, req).await
}

async fn create_share(
    state: AppState,
    user: AuthenticatedUser,
    item_id: Uuid,
    item_type: ShareItemType,
    req: CreateShareRequest,
) -> Result<(StatusCode, Json<CreateShareResponse>), AppError> {
    let svc = ShareService::new(&state);
    let share_id = svc
        .create_share(user.user_id, item_id, item_type, req)
        .await?;
    Ok((StatusCode::CREATED, Json(CreateShareResponse { share_id })))
}

/// `GET /shares/{share_id}` (public). Anonymous for public shares; a
/// restricted share requires a token whose device and session are still
/// active — the same bar as every authenticated route.
pub async fn get_share(
    State(state): State<AppState>,
    Path(share_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let user = optional_authenticated_user(&state, &headers).await;

    let svc = ShareService::new(&state);
    let share = svc.get_share(share_id, user.is_some()).await?;
    Ok(Json(share))
}

/// `GET /shares/{share_id}/files/{file_id}` (public).
pub async fn get_shared_file_manifest(
    State(state): State<AppState>,
    Path((share_id, file_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let user = optional_authenticated_user(&state, &headers).await;

    let svc = ShareService::new(&state);
    let manifest = svc
        .get_shared_file_manifest(share_id, file_id, user.is_some())
        .await?;
    Ok(Json(manifest))
}

pub async fn revoke_share(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(share_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = ShareService::new(&state);
    svc.revoke_share(user.user_id, share_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_shares(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let svc = ShareService::new(&state);
    let shares = svc.list_shares(user.user_id).await?;
    Ok(Json(ListSharesResponse { shares }))
}
