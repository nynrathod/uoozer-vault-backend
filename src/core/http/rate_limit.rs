//! Keyed rate limiters built on `governor`.

use std::net::IpAddr;
use std::sync::Arc;

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use governor::{Quota, RateLimiter, clock::DefaultClock, state::keyed::DefaultKeyedStateStore};

use crate::app_state::AppState;
use crate::core::error::AppError;
use crate::core::http::request::extract_client_ip;

/// Per-IP limiter for unauthenticated auth endpoints.
pub struct IpRateLimiter {
    inner: Arc<RateLimiter<IpAddr, DefaultKeyedStateStore<IpAddr>, DefaultClock>>,
}

impl IpRateLimiter {
    pub fn new(per_minute: u32) -> Self {
        let quota = Quota::per_minute(std::num::NonZeroU32::new(per_minute).unwrap());
        Self {
            inner: Arc::new(RateLimiter::keyed(quota)),
        }
    }

    pub fn check(&self, ip: IpAddr) -> Result<(), AppError> {
        self.inner.check_key(&ip).map_err(|_| AppError::RateLimited)
    }
}

/// Per-user limiter for authenticated API traffic.
pub struct UserRateLimiter {
    inner: Arc<RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>>,
}

impl UserRateLimiter {
    pub fn new(per_minute: u32) -> Self {
        let quota = Quota::per_minute(std::num::NonZeroU32::new(per_minute).unwrap());
        Self {
            inner: Arc::new(RateLimiter::keyed(quota)),
        }
    }

    pub fn check(&self, user_id: &str) -> Result<(), AppError> {
        self.inner
            .check_key(&user_id.to_string())
            .map_err(|_| AppError::RateLimited)
    }
}

/// Middleware for public auth routes: limits by client IP.
pub async fn rate_limit_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let ip = extract_client_ip(&req)
        .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
    state.auth_rate_limiter.check(ip)?;
    Ok(next.run(req).await)
}
