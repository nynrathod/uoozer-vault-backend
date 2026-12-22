//! Request logging for the `uoozer::http` target.

use std::time::Instant;

use axum::{extract::Request, middleware::Next, response::Response};

use crate::core::http::request::extract_client_ip;

pub async fn api_logger(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let ip = extract_client_ip(&req)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let start = Instant::now();

    let response = next.run(req).await;

    tracing::info!(
        target: "uoozer::http",
        status = response.status().as_u16(),
        method = %method,
        path = %path,
        ip = %ip,
        latency_ms = start.elapsed().as_secs_f64() * 1000.0,
        "request completed"
    );

    response
}
