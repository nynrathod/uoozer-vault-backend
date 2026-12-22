//! Auth-key (bcrypt) hashing and prelogin salt handling.
//!
//! The Argon2id KDF itself runs **client-side**; the server only stores the
//! per-user parameters and the bcrypt hash of the derived Auth Key.

use blake3::Hasher;
use rand::Rng;

use crate::config::Argon2Config;
use crate::core::error::AppError;

/// A bcrypt hash of a well-known input, used to equalize timing when a login
/// targets an email that does not exist (anti-enumeration).
pub const DUMMY_BCRYPT_HASH: &str = "$2b$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

/// 16-byte random salt for new signups.
pub fn generate_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    salt
}

/// Deterministic fake salt for unknown emails. Returns the same salt for the
/// same email so prelogin cannot be used to enumerate registered accounts.
/// Peppered with a server-only secret; the fake output is indistinguishable
/// from a real salt (16 bytes).
pub fn deterministic_fake_salt(email: &str, pepper: &[u8]) -> [u8; 16] {
    let mut hasher = Hasher::new();
    hasher.update(pepper);
    hasher.update(email.to_lowercase().as_bytes());
    let hash = hasher.finalize();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&hash.as_bytes()[..16]);
    salt
}

/// Serializes the server-enforced Argon2id parameters for the client.
pub fn argon2_params_json(cfg: &Argon2Config) -> serde_json::Value {
    serde_json::json!({
        "m_cost": cfg.m_cost,
        "t_cost": cfg.t_cost,
        "p_cost": cfg.p_cost,
        "output_len": cfg.output_len,
        "algorithm": "argon2id"
    })
}

pub fn hash_auth_key(auth_key_b64: &str, cost: u32) -> Result<String, AppError> {
    bcrypt::hash(auth_key_b64, cost).map_err(|e| {
        tracing::error!(error = ?e, "bcrypt hashing failed");
        AppError::Internal(anyhow::anyhow!("key hashing failed"))
    })
}

pub fn verify_auth_key(auth_key_b64: &str, hash: &str) -> bool {
    bcrypt::verify(auth_key_b64, hash).unwrap_or(false)
}
