use axum::{
    Json,
    extract::{Path, State},
    response::IntoResponse,
};
use http::StatusCode;
use uuid::Uuid;
use validator::Validate;

use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::http::AuthenticatedUser;
use crate::features::devices::dto::UpdateDeviceNameRequest;
use crate::features::devices::service::DeviceService;

pub async fn list_devices(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let svc = DeviceService::new(state.db.clone());
    let devices = svc.list_devices(user.user_id, user.device_id).await?;
    Ok(Json(devices))
}

pub async fn list_sessions(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let svc = DeviceService::new(state.db.clone());
    let sessions = svc.list_sessions(user.user_id, user.session_id).await?;
    Ok(Json(sessions))
}

pub async fn revoke_device(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(device_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let svc = DeviceService::new(state.db.clone());
    svc.revoke_device(user.user_id, device_id, user.device_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn update_device_name(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(device_id): Path<Uuid>,
    Json(req): Json<UpdateDeviceNameRequest>,
) -> Result<impl IntoResponse, AppError> {
    req.validate()?;
    let svc = DeviceService::new(state.db.clone());
    svc.update_device_name(user.user_id, device_id, &req.device_name)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
