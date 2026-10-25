use axum::Json;
use axum::body::to_bytes;
use axum::extract::{Multipart, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use validator::Validate;

use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::extractors::{extract_client_ip, extract_user_agent};
use crate::core::middleware::AuthenticatedUser;
use crate::features::auth::dto::KeyBundleResponse;

use super::dto::{
    LoginRequest, LogoutRequest, PasswordChangeRequest, PreloginRequest, RefreshRequest,
    SignupCompleteRequest, SignupInitRequest,
};
use super::service::AuthService;

pub async fn prelogin(
    State(state): State<AppState>,
    Json(req): Json<PreloginRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    req.validate()?;
    let svc = AuthService::new(&state);
    let resp = svc.prelogin(&req.email).await?;
    Ok((StatusCode::OK, Json(serde_json::to_value(resp).unwrap())))
}

pub async fn signup_init(
    State(state): State<AppState>,
    Json(req): Json<SignupInitRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    req.validate()?;
    let svc = AuthService::new(&state);
    let resp = svc.signup_init(&req.email).await?;
    Ok((StatusCode::OK, Json(serde_json::to_value(resp).unwrap())))
}

pub async fn signup_complete(
    State(state): State<AppState>,
    Json(req): Json<SignupCompleteRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let svc = AuthService::new(&state);
    let resp = svc.signup_complete(req).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(resp).unwrap()),
    ))
}

pub async fn login(
    State(state): State<AppState>,
    raw_req: axum::extract::Request,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let ip = extract_client_ip(&raw_req);
    let ua = extract_user_agent(&raw_req);

    let bytes = to_bytes(raw_req.into_body(), 1024 * 1024)
        .await
        .map_err(|_| AppError::BadRequest("failed to read body".to_string()))?;
    let req: LoginRequest = serde_json::from_slice(&bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid JSON: {}", e)))?;

    let svc = AuthService::new(&state);
    let resp = svc.login(req, ip, ua).await?;
    Ok((StatusCode::OK, Json(serde_json::to_value(resp).unwrap())))
}

pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let svc = AuthService::new(&state);
    let resp = svc.refresh(&req.refresh_token).await?;
    Ok((StatusCode::OK, Json(serde_json::to_value(resp).unwrap())))
}

pub async fn logout(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<LogoutRequest>,
) -> Result<StatusCode, AppError> {
    let svc = AuthService::new(&state);
    svc.logout(
        user.user_id,
        user.session_id,
        user.device_id,
        req.revoke_device.unwrap_or(false),
        req.refresh_token,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn change_password(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<PasswordChangeRequest>,
) -> Result<StatusCode, AppError> {
    req.validate()?;
    let svc = AuthService::new(&state);
    svc.change_password(user.user_id, user.device_id, user.session_id, req)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_keys(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<Json<KeyBundleResponse>, AppError> {
    let svc = AuthService::new(&state);
    let keys = svc.get_keys(user.user_id).await?;
    Ok(Json(keys))
}

pub async fn update_profile(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<super::dto::UpdateProfileRequest>,
) -> Result<impl IntoResponse, AppError> {
    let svc = AuthService::new(&state);
    svc.update_profile(user.user_id, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_me(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let svc = AuthService::new(&state);
    let mut profile = svc.get_user_profile(user.user_id).await?;

    // Avatar is stored as an R2 key ("avatars/{uuid}") — mint a fresh
    // presigned URL on every read so it never expires while in use.
    if let Some(key) = profile.avatar_url.clone() {
        if !key.starts_with("http") && state.storage.is_configured() {
            profile.avatar_url = Some(state.storage.presign_get(&key).await?);
        }
    }

    Ok(Json(profile))
}

pub async fn upload_avatar(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    mut multipart: Multipart,
) -> Result<Json<serde_json::Value>, AppError> {
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("multipart error: {e}")))?
    {
        if field.name() != Some("file") {
            continue;
        }

        let content_type = field.content_type().unwrap_or("").to_string();
        if !["image/png", "image/jpeg", "image/webp", "image/gif"].contains(&content_type.as_str())
        {
            return Err(AppError::Validation(
                "avatar must be a PNG/JPEG/WebP/GIF".into(),
            ));
        }

        let data = field
            .bytes()
            .await
            .map_err(|e| AppError::BadRequest(format!("read failed: {e}")))?;

        if data.len() > 2 * 1024 * 1024 {
            return Err(AppError::Validation("avatar must be under 2 MB".into()));
        }

        if let Some(r2) = &state.r2 {
            let key = format!("avatars/{}", user.user_id);

            r2.upload_object(&key, data.to_vec()).await?;
            let svc = AuthService::new(&state);
            svc.update_avatar_url(user.user_id, key.clone()).await?;

            let url = r2.presign_get(&key).await?;
            return Ok(Json(serde_json::json!({ "avatar_url": url })));
        } else {
            return Err(AppError::ServiceUnavailable(
                "Storage not configured".into(),
            ));
        }
    }
    Err(AppError::BadRequest("no 'file' field uploaded".into()))
}

pub async fn delete_avatar(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<impl IntoResponse, AppError> {
    let svc = AuthService::new(&state);

    if let Some(r2) = &state.r2 {
        svc.delete_avatar(user.user_id, r2).await?;
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::ServiceUnavailable(
            "Storage not configured".into(),
        ))
    }
}
