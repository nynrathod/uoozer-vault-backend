//! Auth-key (bcrypt) hashing and prelogin salt handling.
//!
//! The Argon2id KDF itself runs **client-side**; the server only stores the
//! per-user parameters and the bcrypt hash of the derived Auth Key.

use std::sync::OnceLock;

use blake3::Hasher;
use dashmap::DashMap;
use rand::Rng;

use crate::config::Argon2Config;
use crate::core::error::AppError;

/// Input hashed into the dummy verifier used for anti-enumeration timing.
const DUMMY_BCRYPT_INPUT: &[u8] = b"uoozer-dummy-auth-key";

/// A bcrypt hash of a well-known input at cost 12, used to equalize timing
/// when a login targets an email that does not exist (anti-enumeration). Serves
/// as the fallback for [`timing_equalization_hash`] when hashing fails.
pub const DUMMY_BCRYPT_HASH: &str = "$2b$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

/// A bcrypt verifier at the given cost for login attempts against unknown
/// emails. Verifying against a hash whose cost matches the configured one
/// keeps the timing profile of the real path; a fixed cost-12 hash would run
/// measurably different work whenever the configured cost differs.
/// Hashes are cached per cost since the cost is process-wide constant.
pub fn timing_equalization_hash(cost: u32) -> String {
    static CACHE: OnceLock<DashMap<u32, String>> = OnceLock::new();
    let cache = CACHE.get_or_init(DashMap::new);

    if let Some(existing) = cache.get(&cost) {
        return existing.clone();
    }

    match bcrypt::hash(DUMMY_BCRYPT_INPUT, cost) {
        Ok(hash) => {
            cache.insert(cost, hash.clone());
            hash
        }
        Err(_) => DUMMY_BCRYPT_HASH.to_string(),
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    /// A cost-4 hash is verifiable and distinct from a cost-5 hash: the
    /// equalization hash is generated at the requested cost, not reused
    /// across costs.
    #[test]
    fn timing_equalization_hash_follows_the_requested_cost() {
        let low = timing_equalization_hash(4);
        let low_again = timing_equalization_hash(4);
        let higher = timing_equalization_hash(5);

        assert!(
            low.starts_with("$2b$04$"),
            "cost 4 must embed the cost: {low}"
        );
        assert!(
            higher.starts_with("$2b$05$"),
            "cost 5 must embed the cost: {higher}"
        );
        assert_eq!(
            low, low_again,
            "the per-cost hash must be cached and stable"
        );
    }

    /// The dummy hash must reject every presented key — an accepting dummy
    /// would authenticate unknown emails.
    #[test]
    fn timing_equalization_hash_never_verifies_a_key() {
        let dummy = timing_equalization_hash(4);
        assert!(!verify_auth_key("anything", &dummy));
        assert!(!verify_auth_key(DUMMY_BCRYPT_HASH, &dummy));
    }

    #[test]
    fn deterministic_fake_salt_is_stable_and_16_bytes() {
        let a = deterministic_fake_salt("user@example.com", b"pepper");
        let b = deterministic_fake_salt("user@example.com", b"pepper");
        let c = deterministic_fake_salt("other@example.com", b"pepper");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 16);
    }
}
