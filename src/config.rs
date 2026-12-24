//! Configuration loading and validation.
//!
//! Precedence (lowest → highest): `config/default.toml` → `UOOZER_*` env
//! vars → well-known standard env vars (`DATABASE_URL`, `CORS_ALLOWED_ORIGINS`,
//! `R2_*`, `JWT_PRIVATE_KEY_PEM`, `PRELOGIN_PEPPER`) mapped below so ops can
//! use conventional names on Cloud Run.
//!
//! Fail-fast policy: [`Settings::load`] validates itself and refuses to start
//! a misconfigured instance (empty CORS, missing production secrets) rather
//! than discovering the problem on the first request.

use std::net::SocketAddr;

use figment::{Figment, providers::Format, providers::Toml};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub environment: Environment,
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub jwt: JwtConfig,
    pub argon2: Argon2Config,
    pub bcrypt: BcryptConfig,
    pub cors: CorsConfig,
    pub rate_limit: RateLimitConfig,
    pub r2: R2Config,
    #[serde(default)]
    pub cleanup: CleanupConfig,
    #[serde(default = "default_prelogin_pepper")]
    pub prelogin_pepper: String,
    #[serde(default)]
    pub jwt_private_key_pem: String,
    #[serde(default)]
    pub storage: StorageConfig,
}

/// Deployment environment. Governs security posture: production refuses to
/// start with development fallbacks (see [`Settings::validate`]).
///
/// Values are parsed case-insensitively and accept the common short forms
/// (`prod`, `dev`) so a deployment configured with e.g. `Production` or
/// `PROD` keeps starting instead of failing configuration deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Environment {
    #[default]
    Development,
    Production,
}

impl Environment {
    pub fn is_production(&self) -> bool {
        matches!(self, Self::Production)
    }

    pub fn is_development(&self) -> bool {
        matches!(self, Self::Development)
    }
}

impl<'de> Deserialize<'de> for Environment {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "production" | "prod" => Ok(Self::Production),
            "development" | "dev" => Ok(Self::Development),
            other => Err(<D::Error as serde::de::Error>::custom(format!(
                "unknown environment {other:?} — expected production or development"
            ))),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
}

impl ServerConfig {
    pub fn socket_addr(&self) -> SocketAddr {
        format!("{}:{}", self.host, self.port)
            .parse()
            .expect("invalid server bind address")
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    /// From `DATABASE_URL`. Deliberately no hardcoded fallback: an empty
    /// value fails startup in `validate` with an explicit message.
    #[serde(default)]
    pub url: String,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout_seconds: u64,
    pub idle_timeout_seconds: u64,
    pub max_lifetime_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwtConfig {
    pub issuer: String,
    pub access_ttl_seconds: u64,
    pub refresh_ttl_seconds: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Argon2Config {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub output_len: usize,
}

#[derive(Debug, Clone, Copy, Deserialize)]
pub struct BcryptConfig {
    pub cost: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
    /// Explicit dev opt-in for a fully open CORS policy. Must never be
    /// enabled in production.
    #[serde(default)]
    pub allow_any_origin: bool,
}

impl CorsConfig {
    pub fn as_cors_layer(&self) -> tower_http::cors::CorsLayer {
        use tower_http::cors::{Any, CorsLayer};

        if self.allowed_origins.is_empty() {
            // Explicit dev opt-in ONLY. Production must fail fast instead of
            // silently allowing every origin.
            if !self.allow_any_origin {
                panic!(
                    "cors.allowed_origins is empty — refusing to start with CORS wide open. \
                     Set CORS_ALLOWED_ORIGINS (comma-separated), or \
                     UOOZER_ALLOW_ANY_CORS=1 for local development only."
                );
            }
            return CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any);
        }

        let origins: Vec<_> = self
            .allowed_origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();

        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([
                axum::http::Method::GET,
                axum::http::Method::POST,
                axum::http::Method::PUT,
                axum::http::Method::PATCH,
                axum::http::Method::DELETE,
                axum::http::Method::OPTIONS,
            ])
            .allow_headers([
                axum::http::header::AUTHORIZATION,
                axum::http::header::CONTENT_TYPE,
                axum::http::header::ACCEPT,
                "x-request-id".parse().unwrap(),
                "x-refresh-token".parse().unwrap(),
                "x-device-id".parse().unwrap(),
            ])
            .expose_headers([
                "x-request-id".parse().unwrap(),
                "x-refresh-token".parse().unwrap(),
            ])
            .allow_credentials(true)
            .max_age(std::time::Duration::from_secs(600))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RateLimitConfig {
    pub auth_per_minute: u32,
    pub api_per_minute: u32,
}

/// Periodic background maintenance. See `features/files/cleanup.rs`.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct CleanupConfig {
    /// Minutes between cleanup runs.
    #[serde(default = "default_cleanup_interval_minutes")]
    pub interval_minutes: u64,
    /// Upload invariants younger than this many hours are kept.
    #[serde(default = "default_orphan_retention_hours")]
    pub orphan_retention_hours: i64,
    /// Trash older than this many days is purged permanently.
    #[serde(default = "default_trash_retention_days")]
    pub trash_retention_days: i64,
}

impl Default for CleanupConfig {
    fn default() -> Self {
        Self {
            interval_minutes: default_cleanup_interval_minutes(),
            orphan_retention_hours: default_orphan_retention_hours(),
            trash_retention_days: default_trash_retention_days(),
        }
    }
}

fn default_cleanup_interval_minutes() -> u64 {
    60
}

fn default_orphan_retention_hours() -> i64 {
    24
}

fn default_trash_retention_days() -> i64 {
    30
}

/// Storage quotas. Canonical values live here; `config/default.toml` does not
/// repeat them. Override with `UOOZER_STORAGE__*` env vars if needed.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_user_quota_bytes")]
    pub user_quota_bytes: i64,
    #[serde(default = "default_max_file_size")]
    pub max_file_size_bytes: i64,
    /// Ceiling on a user's sealed note storage (ciphertext + nonce bytes) in
    /// the database. Defaults to `MAX_USER_NOTE_STORAGE_BYTES`.
    #[serde(default = "default_note_storage_bytes")]
    pub note_storage_bytes: i64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            user_quota_bytes: default_user_quota_bytes(),
            max_file_size_bytes: default_max_file_size(),
            note_storage_bytes: default_note_storage_bytes(),
        }
    }
}

/// Per-user storage quota (10 GiB).
pub const DEFAULT_USER_QUOTA_BYTES: i64 = 10 * 1024 * 1024 * 1024;
/// Max size of a single file (500 GiB).
pub const DEFAULT_MAX_FILE_SIZE_BYTES: i64 = 500 * 1024 * 1024 * 1024;

fn default_user_quota_bytes() -> i64 {
    DEFAULT_USER_QUOTA_BYTES
}

fn default_max_file_size() -> i64 {
    DEFAULT_MAX_FILE_SIZE_BYTES
}

fn default_note_storage_bytes() -> i64 {
    crate::features::notes::dto::MAX_USER_NOTE_STORAGE_BYTES
}

#[derive(Debug, Clone, Deserialize)]
pub struct R2Config {
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub access_key_id: String,
    #[serde(default)]
    pub secret_access_key: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default = "default_presign_ttl")]
    pub presign_ttl_seconds: u64,
}

impl R2Config {
    pub fn is_configured(&self) -> bool {
        !self.access_key_id.is_empty()
            && !self.secret_access_key.is_empty()
            && !self.bucket.is_empty()
    }

    /// The S3 endpoint to use: an explicit endpoint (MinIO, custom domain)
    /// or the account's R2 endpoint derived from the account id.
    pub fn full_endpoint(&self) -> String {
        if !self.endpoint.is_empty() {
            self.endpoint.clone()
        } else {
            format!("https://{}.r2.cloudflarestorage.com", self.account_id)
        }
    }
}

impl Settings {
    /// `figment::Error` is large but fixed by the config-loading API.
    #[allow(clippy::result_large_err)]
    pub fn load() -> Result<Self, figment::Error> {
        use figment::providers::Env;

        // 1. Base config from TOML, then UOOZER_-prefixed env overrides.
        let mut settings: Settings = Figment::from(Toml::file("config/default.toml"))
            .merge(Env::prefixed("UOOZER_").split("__"))
            .extract()?;

        // 2. Map conventional env var names onto the same fields. No values
        // are hardcoded — this is name mapping only.
        map_env_var("DATABASE_URL", |v| settings.database.url = v);
        map_env_var("CORS_ALLOWED_ORIGINS", |v| {
            settings.cors.allowed_origins = v.split(',').map(|s| s.trim().to_string()).collect();
        });
        map_env_flag("UOOZER_ALLOW_ANY_CORS", |v| {
            settings.cors.allow_any_origin = v
        });
        map_env_var("PRELOGIN_PEPPER", |v| settings.prelogin_pepper = v);
        map_env_var("JWT_PRIVATE_KEY_PEM", |v| settings.jwt_private_key_pem = v);
        map_env_var("R2_ACCOUNT_ID", |v| settings.r2.account_id = v);
        map_env_var("R2_ACCESS_KEY_ID", |v| settings.r2.access_key_id = v);
        map_env_var("R2_SECRET_ACCESS_KEY", |v| {
            settings.r2.secret_access_key = v
        });
        map_env_var("R2_BUCKET", |v| settings.r2.bucket = v);
        map_env_var("R2_ENDPOINT", |v| settings.r2.endpoint = v);

        settings.validate()?;
        Ok(settings)
    }

    /// Startup-time guard rails. Development is permissive; production must
    /// fail closed rather than run with insecure fallbacks.
    ///
    /// `figment::Error` is large but fixed by the config-loading API.
    #[allow(clippy::result_large_err)]
    fn validate(&self) -> Result<(), figment::Error> {
        if self.database.url.is_empty() {
            return Err(figment::Error::from(
                "DATABASE_URL must be set: the server refuses to fall back to a \
                 guessed database",
            ));
        }
        if self.environment.is_production() {
            if self.prelogin_pepper.is_empty() || self.prelogin_pepper == default_prelogin_pepper()
            {
                return Err(figment::Error::from(
                    "PRELOGIN_PEPPER must be set to a real secret in production",
                ));
            }
            if self.jwt_private_key_pem.is_empty() || self.jwt_private_key_pem == "dev" {
                return Err(figment::Error::from(
                    "JWT_PRIVATE_KEY_PEM must be a real Ed25519 PEM in production",
                ));
            }
            if self.cors.allow_any_origin {
                return Err(figment::Error::from(
                    "UOOZER_ALLOW_ANY_CORS must never be enabled in production",
                ));
            }
            if self.cors.allowed_origins.is_empty() {
                return Err(figment::Error::from(
                    "CORS_ALLOWED_ORIGINS must be set to explicit origins in production",
                ));
            }
        }

        Ok(())
    }
}

fn map_env_var(name: &str, apply: impl FnOnce(String)) {
    if let Ok(val) = std::env::var(name) {
        apply(val);
    }
}

fn map_env_flag(name: &str, apply: impl FnOnce(bool)) {
    if let Ok(val) = std::env::var(name) {
        apply(val == "1" || val.eq_ignore_ascii_case("true"));
    }
}

/// Development-only fallback. Production rejects it in `validate`.
fn default_prelogin_pepper() -> String {
    "default_dev_pepper_change_me".to_string()
}

fn default_presign_ttl() -> u64 {
    300
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_parsing_accepts_common_spellings() {
        let parse = |raw: &str| {
            serde_json::from_value::<Environment>(serde_json::Value::String(raw.to_string()))
        };

        assert!(parse("production").unwrap().is_production());
        assert!(parse("Production").unwrap().is_production());
        assert!(parse("PROD").unwrap().is_production());
        assert!(parse(" development ").unwrap().is_development());
        assert!(parse("Dev").unwrap().is_development());

        assert!(parse("staging").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn storage_defaults_are_the_documented_values() {
        let cfg = StorageConfig::default();
        assert_eq!(cfg.user_quota_bytes, 10 * 1024 * 1024 * 1024);
        assert_eq!(cfg.max_file_size_bytes, 500 * 1024 * 1024 * 1024);
    }

    #[test]
    fn cleanup_defaults_are_sane() {
        let cfg = CleanupConfig::default();
        assert_eq!(cfg.interval_minutes, 60);
        assert_eq!(cfg.orphan_retention_hours, 24);
        assert_eq!(cfg.trash_retention_days, 30);
    }

    #[test]
    fn r2_endpoint_derives_from_account_id() {
        let mut cfg = R2Config {
            account_id: "abc123".into(),
            access_key_id: String::new(),
            secret_access_key: String::new(),
            bucket: String::new(),
            endpoint: String::new(),
            presign_ttl_seconds: 300,
        };
        assert_eq!(
            cfg.full_endpoint(),
            "https://abc123.r2.cloudflarestorage.com"
        );
        cfg.endpoint = "http://localhost:9000".into();
        assert_eq!(cfg.full_endpoint(), "http://localhost:9000");
    }
}
