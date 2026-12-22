//! HTTP-layer tests: auth middleware, rate limiting, error envelope format.
#[path = "../common/mod.rs"]
mod common;

mod error_format;
mod middleware_auth;
mod middleware_rate_limit;
