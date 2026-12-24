//! Server-side cryptographic operations, split by concern:
//!
//! * [`jwt`] — Ed25519 (EdDSA) token signing and verification.
//! * [`passwords`] — bcrypt auth-key hashing, salts and Argon2 parameter
//!   publication (the KDF itself runs client-side; the server only publishes
//!   the parameters it expects).
//! * [`hashing`] — SHA-256 refresh-token digests and constant-time compares.

pub mod hashing;
pub mod jwt;
pub mod passwords;

pub use hashing::{constant_time_eq, hash_refresh_token};
pub use jwt::{AccessTokenClaims, JwtKeyPair, RefreshTokenClaims};
pub use passwords::{
    DUMMY_BCRYPT_HASH, argon2_params_json, deterministic_fake_salt, generate_salt, hash_auth_key,
    timing_equalization_hash, verify_auth_key,
};
