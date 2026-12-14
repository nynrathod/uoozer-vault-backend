pub mod app_state;
pub mod config;
pub mod core;
pub mod features;

// Compatibility re-export: the storage engine moved from the crate root to
// core/ (`src/core/storage`), but the file-storage integration tests in
// `tests/` (and any external code) keep importing the stable public path
// `uoozer_vault_backend::storage::…`. Both paths resolve to the same module.
// The `crate::` prefix is required: bare `core::storage` clashes with Rust's
// built-in `core` crate.
pub use crate::core::storage;

use std::net::SocketAddr;

use app_state::AppState;
use axum::Router;
use tower_http::{
    catch_panic::CatchPanicLayer, compression::CompressionLayer,
    sensitive_headers::SetSensitiveHeadersLayer,
};

pub async fn run(state: AppState, addr: SocketAddr) -> anyhow::Result<()> {
    let cleanup_db = state.db.clone();
    let cleanup_storage = state.storage.clone();
    tokio::spawn(async move {
        let service =
            crate::features::files::cleanup::CleanupService::new(cleanup_db, cleanup_storage);
        service.run_periodic_cleanup(60, 24).await;
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

pub fn build_router(state: AppState) -> Router {
    let cors = state.config.cors.as_cors_layer();

    // Health endpoint is not rate-limited.
    let health_routes = Router::new().route("/health", axum::routing::get(health_check));

    let public_routes = Router::new()
        .nest(
            "/api/v1",
            features::auth::routes::public_router().merge(features::files::routes::public_router()),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            core::middleware::rate_limit_auth,
        ));

    let protected_routes = Router::new()
        .nest(
            "/api/v1",
            features::auth::routes::protected_router()
                .merge(features::devices::routes::router())
                .merge(features::folders::routes::router())
                .merge(features::files::routes::router())
                .merge(features::notes::routes::router())
                .merge(features::chunks::routes::router())
                .merge(features::sync::routes::router()),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            core::middleware::require_auth,
        ));

    Router::new()
        .merge(health_routes)
        .merge(public_routes)
        .merge(protected_routes)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            core::middleware::add_security_headers,
        ))
        .layer(SetSensitiveHeadersLayer::new([
            http::header::AUTHORIZATION,
            http::header::COOKIE,
        ]))
        .layer(CompressionLayer::new())
        .layer(axum::middleware::from_fn(core::middleware::api_logger))
        .layer(CatchPanicLayer::custom(core::error::handle_panic))
        .layer(cors)
        .with_state(state)
}

async fn health_check() -> &'static str {
    "OK"
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
