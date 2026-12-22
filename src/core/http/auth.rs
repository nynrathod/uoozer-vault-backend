//! Bearer-token authentication.

use axum::{
    extract::{FromRequestParts, Request, State},
    http::header::{AUTHORIZATION, HeaderMap},
    http::request::Parts,
    middleware::Next,
    response::Response,
};

use crate::app_state::AppState;
use crate::core::error::AppError;

/// Identity attached to a request after `require_auth` succeeds.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedUser {
    pub user_id: uuid::Uuid,
    pub device_id: uuid::Uuid,
    pub session_id: uuid::Uuid,
}

/// Extracts the bearer token from an Authorization header, if present.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

/// Verifies the access token AND that the device and session are still
/// active. This is the one place that decides whether a token is honored;
/// every code path that accepts optional authentication must go through it
/// so a revoked device or session is never treated as authenticated.
async fn resolve_user(state: &AppState, headers: &HeaderMap) -> Option<AuthenticatedUser> {
    let token = bearer_token(headers)?;
    let claims = state.jwt_keys.verify_access_token(token).ok()?;

    // A single join answers both "device alive?" and "user disabled?".
    let is_active: Option<bool> = sqlx::query_scalar(
        "SELECT (d.revoked_at IS NULL AND u.disabled_at IS NULL)
         FROM devices d
         JOIN users u ON d.user_id = u.user_id
         WHERE d.device_id = $1 AND d.user_id = $2",
    )
    .bind(claims.did)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if is_active != Some(true) {
        return None;
    }

    let session_active: Option<bool> = sqlx::query_scalar(
        "SELECT (revoked_at IS NULL) FROM sessions WHERE session_id = $1 AND user_id = $2",
    )
    .bind(claims.sid)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    if session_active != Some(true) {
        return None;
    }

    Some(AuthenticatedUser {
        user_id: claims.sub,
        device_id: claims.did,
        session_id: claims.sid,
    })
}

/// Middleware for protected routes: reject anything without a live token.
pub async fn require_auth(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let user = resolve_user(&state, req.headers())
        .await
        .ok_or(AppError::Unauthorized)?;

    // Rate limit per user ID instead of IP to prevent NAT collisions.
    state.api_rate_limiter.check(&user.user_id.to_string())?;

    req.extensions_mut().insert(user);
    Ok(next.run(req).await)
}

/// Optional variant for public endpoints that behave differently for
/// authenticated callers (e.g. restricted shares). Invalid, expired or
/// revoked tokens degrade to "anonymous", never to an error.
pub async fn optional_authenticated_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Option<AuthenticatedUser> {
    resolve_user(state, headers).await
}

/// Axum extractor: pulls the [`AuthenticatedUser`] inserted by
/// `require_auth` out of the request extensions.
impl<S> FromRequestParts<S> for AuthenticatedUser
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<AuthenticatedUser>()
            .copied()
            .ok_or(AppError::Unauthorized)
    }
}
