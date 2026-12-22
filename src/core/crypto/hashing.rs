//! Digest helpers for token storage and constant-time comparison.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// SHA-256 of a raw refresh token. Only the digest is persisted; a database
/// leak never exposes usable tokens.
pub fn hash_refresh_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time equality for secret strings (refresh-token digests).
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    bool::from(ConstantTimeEq::ct_eq(a.as_bytes(), b.as_bytes()))
}
