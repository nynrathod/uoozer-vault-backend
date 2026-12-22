//! Uoozer Vault backend: a zero-knowledge file and note vault.
//!
//! The server stores only client-encrypted blobs plus the non-sensitive
//! metadata needed to broker them (hashes for dedup, nonces for reuse
//! prevention, layout flags for listing). No plaintext, no keys.

pub mod app_state;
pub mod config;
pub mod core;
pub mod features;

use std::net::SocketAddr;

use app_state::AppState;
use axum::Router;
use tower_http::{
    catch_panic::CatchPanicLayer, compression::CompressionLayer,
    sensitive_headers::SetSensitiveHeadersLayer,
};

pub async fn run(state: AppState, addr: SocketAddr) -> anyhow::Result<()> {
    // Background maintenance: orphaned uploads, queued object deletions,
    // expired signups and expired trash. One worker, config-driven cadence.
    let cleanup_state = state.clone();
    let cleanup = state.config.cleanup;
    tokio::spawn(async move {
        let service = features::files::cleanup::CleanupService::new(
            cleanup_state.db.clone(),
            cleanup_state.storage.clone(),
        );
        service
            .run_periodic(
                cleanup.interval_minutes,
                cleanup.orphan_retention_hours,
                cleanup.trash_retention_days,
            )
            .await;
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
            features::auth::routes::public_router()
                .merge(features::shares::routes::public_router()),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            core::http::rate_limit_auth,
        ));

    let protected_routes = Router::new()
        .nest(
            "/api/v1",
            features::auth::routes::protected_router()
                .merge(features::devices::routes::router())
                .merge(features::folders::routes::router())
                .merge(features::files::routes::router())
                .merge(features::shares::routes::protected_router())
                .merge(features::notes::routes::router())
                .merge(features::sync::routes::router()),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            core::http::require_auth,
        ));

    Router::new()
        .merge(health_routes)
        .merge(public_routes)
        .merge(protected_routes)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            core::http::add_security_headers,
        ))
        .layer(SetSensitiveHeadersLayer::new([
            http::header::AUTHORIZATION,
            http::header::COOKIE,
        ]))
        .layer(CompressionLayer::new())
        .layer(axum::middleware::from_fn(core::http::api_logger))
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
