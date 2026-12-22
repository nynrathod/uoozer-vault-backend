//! Object storage (Cloudflare R2, S3-compatible).
//!
//! [`Storage`] is the only type the rest of the codebase touches; it owns
//! the raw [`R2Client`] and translates its failures into [`AppError`].
//! Feature modules never talk to R2 directly.

mod keys;
mod r2;

pub use keys::chunk_key;
pub use r2::R2Client;

use crate::config::R2Config;
use crate::core::error::AppError;

/// Storage facade. Constructed from configuration; when R2 credentials are
/// absent (local dev, most tests) the facade is "unconfigured" and every
/// operation returns [`AppError::ServiceUnavailable`].
#[derive(Clone)]
pub struct Storage {
    client: Option<std::sync::Arc<R2Client>>,
}

impl Storage {
    /// Builds a facade from `config`. Unconfigured credentials yield an
    /// unconfigured facade rather than an error, so local dev and tests can
    /// run without R2.
    pub async fn from_config(config: &R2Config) -> Result<Self, AppError> {
        if !config.is_configured() {
            return Ok(Self { client: None });
        }
        let client = R2Client::new(config).await?;
        Ok(Self {
            client: Some(std::sync::Arc::new(client)),
        })
    }

    /// An always-unconfigured facade. Public for tests and tooling that
    /// exercise DB-only behavior without object storage.
    pub fn disabled() -> Self {
        Self { client: None }
    }

    pub fn is_configured(&self) -> bool {
        self.client.is_some()
    }

    fn client(&self) -> Result<&R2Client, AppError> {
        self.client
            .as_ref()
            .map(|c| c.as_ref())
            .ok_or_else(|| AppError::ServiceUnavailable("storage is not configured".into()))
    }

    /// Requires storage to be configured, for callers that would otherwise
    /// silently produce unusable records.
    pub fn require_configured(&self) -> Result<(), AppError> {
        self.client().map(|_| ())
    }

    pub async fn presign_put(&self, key: &str) -> Result<String, AppError> {
        self.client()?.presign_put(key).await
    }

    pub async fn presign_get(&self, key: &str) -> Result<String, AppError> {
        self.client()?.presign_get(key).await
    }

    pub async fn put_object(&self, key: &str, data: Vec<u8>) -> Result<(), AppError> {
        self.client()?.upload_object(key, data).await
    }

    /// HEADs an object: `Some(etag)` when it exists, `None` when missing.
    pub async fn head_object(&self, key: &str) -> Result<Option<String>, AppError> {
        self.client()?.head_object(key).await
    }

    pub async fn delete_object(&self, key: &str) -> Result<(), AppError> {
        self.client()?.delete_object(key).await
    }

    pub async fn delete_objects(&self, keys: &[String]) -> Result<(), AppError> {
        self.client()?.delete_objects(keys).await
    }

    /// Fire-and-forget batch deletion used on best-effort paths (the
    /// `pending_storage_deletions` worker is the reliable backstop).
    pub async fn delete_objects_best_effort(&self, keys: &[String]) {
        if let Some(client) = &self.client
            && !keys.is_empty()
            && let Err(e) = client.delete_objects(keys).await
        {
            tracing::error!(error = ?e, "failed to batch delete R2 objects");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_storage_reports_unconfigured_and_rejects_operations() {
        let storage = Storage::disabled();
        assert!(!storage.is_configured());
        assert!(storage.presign_put("any").await.is_err());
        assert!(matches!(
            storage.require_configured(),
            Err(AppError::ServiceUnavailable(_))
        ));
    }
}
