use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{get, post},
};

use super::handlers;
use crate::app_state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/notes", get(handlers::list_notes))
        .route(
            "/notes/batch",
            post(handlers::apply_note_batch).layer(DefaultBodyLimit::max(
                super::handlers::NOTE_BODY_LIMIT_BYTES,
            )),
        )
        .route(
            "/notes/{note_id}",
            get(handlers::get_note).delete(handlers::delete_note),
        )
}
