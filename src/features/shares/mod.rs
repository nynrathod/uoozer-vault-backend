//! Shares: public links to encrypted files and folders.
//!
//! A share wraps an encrypted payload the owner re-wraps for link recipients
//! (`encrypted_payload` + `encrypted_nonce`); the server only brokers the
//! ciphertext and presigned chunk URLs. Restricted shares additionally
//! require a (still-valid) account token.

pub mod dto;
pub mod handlers;
pub mod routes;
pub mod service;
