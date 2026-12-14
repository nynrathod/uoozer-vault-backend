//! Shared validation for zero-knowledge sealed blobs.
//!
//! Every feature that persists client-encrypted data (notes today, chat or
//! other workspaces later) receives blobs in this exact wire shape. The
//! checks below are purely structural — the server never holds a key and
//! never learns what is inside the ciphertext.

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
        return Err(AppError::BadRequest("ciphertext shorter than an authentication tag".into()));
    }

    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(version: u8, algorithm: &str, ciphertext: &str, nonce: &str) -> SealedBlob {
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
        blob(1, SEALED_ALGORITHM_XCHACHA20_POLY1305, &ciphertext, &nonce)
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
        let sealed = blob(1, "aes-256-gcm", &B64.encode(vec![7u8; 32]), &B64.encode(vec![1u8; 24]));
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_algorithm_case_variants() {
        let sealed = blob(
            1,
            "XChaCha20-Poly1305",
            &B64.encode(vec![7u8; 32]),
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_non_base64_nonce() {
        let sealed = blob(1, SEALED_ALGORITHM_XCHACHA20_POLY1305, &B64.encode(vec![7u8; 32]), "!!not-base64!!");
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_non_base64_ciphertext() {
        let sealed = blob(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            "!!!!",
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_short_nonce() {
        let sealed = blob(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            &B64.encode(vec![7u8; 32]),
            &B64.encode(vec![1u8; 23]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_long_nonce() {
        let sealed = blob(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            &B64.encode(vec![7u8; 32]),
            &B64.encode(vec![1u8; 25]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_ciphertext_shorter_than_tag() {
        let sealed = blob(
            1,
            SEALED_ALGORITHM_XCHACHA20_POLY1305,
            &B64.encode(vec![7u8; 15]),
            &B64.encode(vec![1u8; 24]),
        );
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_empty_ciphertext() {
        let sealed = blob(1, SEALED_ALGORITHM_XCHACHA20_POLY1305, "", &B64.encode(vec![1u8; 24]));
        assert!(validate_sealed_blob(&sealed).is_err());
    }

    #[test]
    fn rejects_oversized_ciphertext() {
        let sealed = blob(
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
}
