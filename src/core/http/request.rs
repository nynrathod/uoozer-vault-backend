//! Client-attribute extraction from request headers.
//!
//! Trust model: `x-forwarded-for` and `x-appengine-user-ip` are honored
//! because the service only ever runs behind Cloud Run / GFE, which sets
//! them. The first (leftmost) XFF entry is the client as observed by the
//! edge; entries after it may include our own proxies.

use axum::extract::Request;

pub fn extract_client_ip(req: &Request) -> Option<std::net::IpAddr> {
    req.headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.trim().parse().ok())
        .or_else(|| {
            req.headers()
                .get("x-appengine-user-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse().ok())
        })
}

pub fn extract_user_agent(req: &Request) -> Option<String> {
    req.headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}
