//! Zero-knowledge sealed-blob primitives — the single source of truth for
//! every wire format the server accepts on behalf of client-encrypted data.
//!
//! The server never holds a key and never learns what is inside a ciphertext.
//! Its job is strictly structural: reject malformed blobs cheaply before
//! they reach the database. Two wire shapes exist and both are defined here:
//!
//! * [`SealedBlob`] — a self-describing envelope (`version`, `algorithm`,
//!   `ciphertext`, `nonce`) used by notes.
//! * base64 `ciphertext`/`nonce` pairs used by file/folder metadata, shares
//!   and the wrapped-key fields of auth. They are validated through the
//!   [`blob`] and [`nonce_24`] helpers instead of an envelope type because
//!   their wire shape is fixed by the existing API contract.
//!
//! Security invariants enforced here (never weaken):
//! * XChaCha20-Poly1305 nonces are exactly 24 bytes.
//! * Ciphertext is always non-empty and at least as long as a Poly1305 tag.
//! * Digests are exactly 32 bytes (BLAKE3); Ed25519 public keys exactly 32.

use base64::{Engine, engine::general_purpose::STANDARD as B64};

use crate::core::error::AppError;

/// Wire format of a sealed payload produced by the frontend crypto engine.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SealedBlob {
    pub version: u8,
    pub algorithm: String,
    pub ciphertext: String,
    pub nonce: String,
}

/// XChaCha20-Poly1305 nonce length in bytes (192-bit).
pub const SEALED_NONCE_LEN: usize = 24;

/// Minimum ciphertext length: a Poly1305 authentication tag with an empty
/// plaintext body.
pub const SEALED_MIN_CIPHERTEXT_LEN: usize = 16;

/// Upper bound for a single sealed blob's base64 ciphertext (≈ 2 MiB raw).
pub const SEALED_MAX_CIPHERTEXT_B64_LEN: usize = 2_800_000;

/// The only seal algorithm the current engine emits.
pub const SEALED_ALGORITHM_XCHACHA20_POLY1305: &str = "xchacha20-poly1305";

/// BLAKE3 digest length in bytes.
pub const BLAKE3_LEN: usize = 32;

/// Ed25519 public key length in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Decodes standard base64, mapping failures to a client-safe 400.
pub fn decode_base64(s: &str) -> Result<Vec<u8>, AppError> {
    B64.decode(s)
        .map_err(|_| AppError::BadRequest("invalid base64 encoding".to_string()))
}

/// Encodes bytes as standard base64.
pub fn encode_base64(data: &[u8]) -> String {
    B64.encode(data)
}

/// Decodes a base64 blob whose only constraint is "valid base64, non-empty"
/// (used for ciphertext bodies whose length the server cannot predict).
pub fn blob(s: &str, what: &str) -> Result<Vec<u8>, AppError> {
    let bytes = decode_base64(s)?;
    if bytes.is_empty() {
        return Err(AppError::BadRequest(format!("{what} must not be empty")));
    }
    Ok(bytes)
}

/// Decodes a fixed-length base64 value, e.g. a 24-byte XChaCha20-Poly1305
/// nonce or secretstream header.
pub fn fixed_length(s: &str, len: usize, what: &str) -> Result<Vec<u8>, AppError> {
    let bytes = decode_base64(s)?;
    if bytes.len() != len {
        return Err(AppError::BadRequest(format!("{what} must be {len} bytes",)));
    }
    Ok(bytes)
}

/// Decodes a 24-byte XChaCha20-Poly1305 nonce.
pub fn nonce_24(s: &str) -> Result<Vec<u8>, AppError> {
    fixed_length(s, SEALED_NONCE_LEN, "nonce")
}

/// Decodes a 32-byte BLAKE3 digest.
pub fn blake3_digest(s: &str, what: &str) -> Result<Vec<u8>, AppError> {
    fixed_length(s, BLAKE3_LEN, what)
}

/// Decodes a 32-byte Ed25519 public key.
pub fn ed25519_public_key(s: &str, what: &str) -> Result<Vec<u8>, AppError> {
    fixed_length(s, ED25519_PUBLIC_KEY_LEN, what)
}

/// Expected length of every auth key the server is asked to bcrypt: the
/// 32-byte HKDF output produced by the client, base64-encoded. Enforcing the
/// exact length matters because bcrypt silently truncates its input at 72
/// bytes; without this check two different keys sharing a prefix would verify
/// identically.
pub const AUTH_KEY_LEN: usize = 32;

/// Decodes a base64 auth key and requires exactly 32 bytes.
pub fn auth_key(s: &str, what: &str) -> Result<Vec<u8>, AppError> {
    let bytes = decode_base64(s)?;
    if bytes.len() != AUTH_KEY_LEN {
        return Err(AppError::BadRequest(format!(
            "{what} must be {AUTH_KEY_LEN} bytes"
        )));
    }
    Ok(bytes)
}

/// Validates the structural integrity of a sealed blob.
///
/// Checks: known version, supported algorithm tag, base64-decodable
/// ciphertext and nonce, exact nonce length, and ciphertext within the
/// tag-minimum and configured maximum. Returns the decoded nonce so callers
/// that persist it (nonce-reuse prevention) do not decode twice.
pub fn validate_sealed_blob(sealed: &SealedBlob) -> Result<Vec<u8>, AppError> {
    if sealed.version != 1 {
        return Err(AppError::BadRequest(format!(
            "unsupported seal version: {}",
            sealed.version
        )));
    }
    if sealed.algorithm != SEALED_ALGORITHM_XCHACHA20_POLY1305 {
        return Err(AppError::BadRequest(format!(
            "unsupported seal algorithm: {}",
            sealed.algorithm
        )));
    }
    if sealed.ciphertext.len() > SEALED_MAX_CIPHERTEXT_B64_LEN {
        return Err(AppError::BadRequest("sealed payload too large".into()));
    }

    let nonce = B64
        .decode(&sealed.nonce)
        .map_err(|_| AppError::BadRequest("invalid base64 nonce".into()))?;
    if nonce.len() != SEALED_NONCE_LEN {
        return Err(AppError::BadRequest(format!(
            "nonce must be {} bytes (XChaCha20-Poly1305)",
            SEALED_NONCE_LEN
        )));
    }

    let ciphertext = B64
        .decode(&sealed.ciphertext)
        .map_err(|_| AppError::BadRequest("invalid base64 ciphertext".into()))?;
    if ciphertext.len() < SEALED_MIN_CIPHERTEXT_LEN {
        return Err(AppError::BadRequest(
            "ciphertext shorter than an authentication tag".into(),
        ));
    }

    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(version: u8, algorithm: &str, ciphertext: &str, nonce: &str) -> SealedBlob {
        SealedBlob {
            version,
            algorithm: algorithm.to_string(),
            ciphertext: ciphertext.to_string(),
            nonce: nonce.to_string(),
        }
    }

    fn valid_blob() -> SealedBlob {
        let ciphertext = B64.encode(vec![7u8; 32]);
        let nonce = B64.encode(vec![1u8; SEALED_NONCE_LEN]);
        envelope(1, SEALED_ALGORITHM_XCHACHA20_POLY1305, &ciphertext, &nonce)
    }

    #[test]
    fn accepts_well_formed_blob_and_returns_nonce() {
        let sealed = valid_blob();
        let nonce = validate_sealed_blob(&sealed).expect("valid blob");
        assert_eq!(nonce.len(), SEALED_NONCE_LEN);
    }

    #[test]
    fn rejects_unknown_version() {
        let mut sealed = valid_blob();
        sealed.version = 2;
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_zero_version() {
        let mut sealed = valid_blob();
        sealed.version = 0;
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_unsupported_algorithm() {
        let sealed = envelope(
            1,
            "aes-256-gcm",
            &B64.encode(vec![7u8; 32]),
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_algorithm_case_variants() {
        let sealed = envelope(
            1,
            "XChaCha20-Poly1305",
            &B64.encode(vec![7u8; 32]),
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_non_base64_nonce() {
        let sealed = envelope(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            &B64.encode(vec![7u8; 32]),
            "!!not-base64!!",
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_non_base64_ciphertext() {
        let sealed = envelope(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            "!!!!",
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_short_nonce() {
        let sealed = envelope(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            &B64.encode(vec![7u8; 32]),
            &B64.encode(vec![1u8; 23]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_long_nonce() {
        let sealed = envelope(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            &B64.encode(vec![7u8; 32]),
            &B64.encode(vec![1u8; 25]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_ciphertext_shorter_than_tag() {
        let sealed = envelope(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            &B64.encode(vec![7u8; 15]),
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_empty_ciphertext() {
        let sealed = envelope(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            "",
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_oversized_ciphertext() {
        let sealed = envelope(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            &B64.encode(vec![7u8; SEALED_MAX_CIPHERTEXT_B64_LEN]),
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn serde_round_trips_camel_case_fields() {
        let sealed = valid_blob();
        let json = serde_json::to_string(&sealed).unwrap();
        assert!(json.contains("\"version\":1"));
        let back: SealedBlob = serde_json::from_str(&json).unwrap();
        assert_eq!(back, sealed);
    }

    #[test]
    fn helpers_reject_wrong_lengths() {
        assert!(nonce_24(&B64.encode([0u8; 23])).is_err());
        assert!(nonce_24(&B64.encode([0u8; 24])).is_ok());
        assert!(blake3_digest(&B64.encode([0u8; 31]), "digest").is_err());
        assert!(ed25519_public_key(&B64.encode([0u8; 32]), "key").is_ok());
        assert!(blob("", "payload").is_err());
        assert!(blob("!!!", "payload").is_err());
    }

    #[test]
    fn auth_key_requires_exactly_32_bytes() {
        assert!(auth_key(&B64.encode([7u8; 32]), "auth key").is_ok());
        assert!(auth_key(&B64.encode([7u8; 31]), "auth key").is_err());
        assert!(auth_key(&B64.encode([7u8; 33]), "auth key").is_err());
        assert!(auth_key("", "auth key").is_err());
        assert!(auth_key("not-base64", "auth key").is_err());
    }
}
