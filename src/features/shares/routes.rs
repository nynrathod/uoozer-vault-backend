use axum::{
    Router,
    routing::{get, post},
};

use super::handlers;
use crate::app_state::AppState;

/// Unauthenticated share access. Restricted shares still require a valid
/// bearer token, verified per request in the handlers.
pub fn public_router() -> Router<AppState> {
    Router::new()
        .route("/shares/{share_id}", get(handlers::get_share))
        .route(
            "/shares/{share_id}/files/{file_id}",
            get(handlers::get_shared_file_manifest),
        )
}

pub fn protected_router() -> Router<AppState> {
    Router::new()
        .route("/files/{file_id}/shares", post(handlers::create_file_share))
        .route(
            "/folders/{folder_id}/shares",
            post(handlers::create_folder_share),
        )
        .route("/shares", get(handlers::list_shares))
        .route(
            "/shares/{share_id}",
            axum::routing::delete(handlers::revoke_share),
        )
}
