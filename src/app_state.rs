//! Shared application state.
//!
//! Owns exactly the cross-feature infrastructure: configuration, the DB
//! pool, JWT keys, object storage, rate limiters and the sync hub. Feature
//! services are constructed per request and pull whatever they need from
//! here — nothing feature-specific lives on this struct.

use std::sync::Arc;

use crate::config::Settings;
use crate::core::crypto::JwtKeyPair;
use crate::core::db::DbPool;
use crate::core::http::{IpRateLimiter, UserRateLimiter};
use crate::core::storage::Storage;
use crate::features::sync::SyncHub;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Settings>,
    pub db: DbPool,
    pub jwt_keys: Arc<JwtKeyPair>,
    pub storage: Storage,
    pub sync: SyncHub,
    pub auth_rate_limiter: Arc<IpRateLimiter>,
    pub api_rate_limiter: Arc<UserRateLimiter>,
}

impl AppState {
    /// `jwt_keys` must already be resolved (see `main.rs`): this constructor
    /// deliberately has no dev-key fallback, so a production image can never
    /// silently start with an ephemeral signing key.
    pub async fn new(
        config: Arc<Settings>,
        db: DbPool,
        jwt_keys: Arc<JwtKeyPair>,
    ) -> anyhow::Result<Self> {
        let storage = Storage::from_config(&config.r2).await?;

        Ok(Self {
            auth_rate_limiter: Arc::new(IpRateLimiter::new(config.rate_limit.auth_per_minute)),
            api_rate_limiter: Arc::new(UserRateLimiter::new(config.rate_limit.api_per_minute)),
            storage,
            sync: SyncHub::default(),
            config,
            db,
            jwt_keys,
        })
    }
}
