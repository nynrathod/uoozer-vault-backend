//! Security headers applied to every response.

use axum::{
    extract::{Request, State},
    http::header,
    middleware::Next,
    response::Response,
};

use crate::app_state::AppState;

/// Adds the Content-Security-Policy and the standard hardening headers.
pub async fn add_security_headers(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let is_dev = state.config.environment.is_development();

    let mut response = next.run(req).await;

    // Presigned R2 URLs are the only approved cross-origin fetch targets.
    // Dev additionally reaches local MinIO (http://localhost:9000) and the
    // Vite HMR websocket (ws://localhost:8080) — never ship dev to prod.
    let connect_src = if is_dev {
        "connect-src 'self' https://*.r2.cloudflarestorage.com http://localhost:9000 ws://localhost:8080"
    } else {
        "connect-src 'self' https://*.r2.cloudflarestorage.com"
    };

    let csp = format!(
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
         style-src 'self' 'unsafe-inline'; \
         img-src 'self' data: blob:; \
         font-src 'self' data:; \
         {connect_src}; \
         media-src 'self' blob:; \
         worker-src 'self' blob:; \
         frame-src 'self' blob:; \
         object-src 'self' blob:; \
         base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    );

    let headers = response.headers_mut();
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        header::HeaderValue::from_str(&csp).expect("valid CSP header value"),
    );
    headers.insert(
        header::HeaderName::from_static("strict-transport-security"),
        header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        header::HeaderName::from_static("cache-control"),
        header::HeaderValue::from_static("no-store"),
    );
    response
}
