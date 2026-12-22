//! JWT signing and verification (Ed25519 / EdDSA).

use base64::Engine;
use ed25519_dalek::{SigningKey, VerifyingKey};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use uuid::Uuid;

use crate::core::error::AppError;

/// Access-token claims. `typ` is checked on verification so a refresh token
/// can never be replayed as an access token and vice versa.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct AccessTokenClaims {
    pub sub: Uuid,
    pub sid: Uuid,
    pub did: Uuid,
    pub exp: usize,
    pub iat: usize,
    pub iss: String,
    pub typ: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct RefreshTokenClaims {
    pub sub: Uuid,
    pub sid: Uuid,
    pub did: Uuid,
    pub jti: Uuid,
    pub exp: usize,
    pub iat: usize,
    pub iss: String,
    pub typ: String,
}

/// A signing/verifying key pair. The expected `iss` claim is captured at
/// construction so verification always enforces the configured issuer.
pub struct JwtKeyPair {
    encoding: EncodingKey,
    decoding: DecodingKey,
    issuer: String,
}

impl JwtKeyPair {
    pub fn from_pem(pem: &str, issuer: &str) -> Result<Self, AppError> {
        // Parse with ed25519-dalek, then hand the DER form to jsonwebtoken's
        // rust_crypto backend.
        let signing_key = SigningKey::from_pkcs8_pem(pem).map_err(|e| {
            AppError::Internal(anyhow::anyhow!(
                "failed to parse Ed25519 private key: {}",
                e
            ))
        })?;

        let der = signing_key.to_pkcs8_der().map_err(|e| {
            AppError::Internal(anyhow::anyhow!(
                "failed to encode Ed25519 key to DER: {}",
                e
            ))
        })?;
        let encoding = EncodingKey::from_ed_der(der.as_bytes());

        let verifying_key: VerifyingKey = signing_key.verifying_key();
        // URL-safe, unpadded base64 — jsonwebtoken's expected Ed25519 form.
        let pub_key_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verifying_key.to_bytes());
        let decoding = DecodingKey::from_ed_components(&pub_key_b64).map_err(|e| {
            AppError::Internal(anyhow::anyhow!("failed to parse Ed25519 public key: {}", e))
        })?;

        Ok(Self {
            encoding,
            decoding,
            issuer: issuer.to_string(),
        })
    }

    /// Generates an ephemeral development key pair. Never use in production.
    pub fn generate_dev_keypair(issuer: &str) -> Self {
        let mut csprng = rand::rng();
        let signing_key = SigningKey::generate(&mut csprng);

        let pem = signing_key
            .to_pkcs8_pem(pkcs8::LineEnding::LF)
            .expect("failed to encode Ed25519 key to PEM");

        Self::from_pem(pem.as_str(), issuer).expect("dev keypair must parse")
    }

    /// The PEM of a freshly generated development key, for callers that
    /// persist it to disk so restarts do not log everyone out.
    pub fn generate_dev_pem() -> String {
        let mut csprng = rand::rng();
        SigningKey::generate(&mut csprng)
            .to_pkcs8_pem(pkcs8::LineEnding::LF)
            .expect("failed to encode Ed25519 key to PEM")
            .to_string()
    }

    pub fn sign_access_token(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        device_id: Uuid,
        access_ttl_seconds: u64,
    ) -> Result<String, AppError> {
        let now = chrono::Utc::now().timestamp() as usize;
        let claims = AccessTokenClaims {
            sub: user_id,
            sid: session_id,
            did: device_id,
            iat: now,
            exp: now + access_ttl_seconds as usize,
            iss: self.issuer.clone(),
            typ: "access".to_string(),
        };

        encode(&Header::new(Algorithm::EdDSA), &claims, &self.encoding).map_err(|e| {
            tracing::error!(error = ?e, "failed to sign access token");
            AppError::Internal(anyhow::anyhow!("token signing failed"))
        })
    }

    pub fn sign_refresh_token(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        device_id: Uuid,
        jti: Uuid,
        refresh_ttl_seconds: u64,
    ) -> Result<String, AppError> {
        let now = chrono::Utc::now().timestamp() as usize;
        let claims = RefreshTokenClaims {
            sub: user_id,
            sid: session_id,
            did: device_id,
            jti,
            iat: now,
            exp: now + refresh_ttl_seconds as usize,
            iss: self.issuer.clone(),
            typ: "refresh".to_string(),
        };

        encode(&Header::new(Algorithm::EdDSA), &claims, &self.encoding).map_err(|e| {
            tracing::error!(error = ?e, "failed to sign refresh token");
            AppError::Internal(anyhow::anyhow!("token signing failed"))
        })
    }

    pub fn verify_access_token(&self, token: &str) -> Result<AccessTokenClaims, AppError> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.leeway = 5;

        let token_data =
            decode::<AccessTokenClaims>(token, &self.decoding, &validation).map_err(|e| match e
                .kind()
            {
                jsonwebtoken::errors::ErrorKind::ExpiredSignature => AppError::TokenExpired,
                _ => AppError::Unauthorized,
            })?;

        if token_data.claims.typ != "access" {
            return Err(AppError::Unauthorized);
        }

        Ok(token_data.claims)
    }

    pub fn verify_refresh_token(&self, token: &str) -> Result<RefreshTokenClaims, AppError> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[&self.issuer]);
        validation.leeway = 5;

        let token_data = decode::<RefreshTokenClaims>(token, &self.decoding, &validation).map_err(
            |e| match e.kind() {
                jsonwebtoken::errors::ErrorKind::ExpiredSignature => AppError::TokenExpired,
                _ => AppError::InvalidRefreshToken,
            },
        )?;

        if token_data.claims.typ != "refresh" {
            return Err(AppError::InvalidRefreshToken);
        }

        Ok(token_data.claims)
    }
}
