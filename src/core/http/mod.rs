//! HTTP plumbing shared by every feature: auth middleware, security headers,
//! rate limiting and request logging.

pub mod auth;
pub mod headers;
pub mod logging;
pub mod rate_limit;
pub mod request;

pub use auth::{AuthenticatedUser, optional_authenticated_user, require_auth};
pub use headers::add_security_headers;
pub use logging::api_logger;
pub use rate_limit::{IpRateLimiter, UserRateLimiter, rate_limit_auth};
pub use request::{extract_client_ip, extract_user_agent};
