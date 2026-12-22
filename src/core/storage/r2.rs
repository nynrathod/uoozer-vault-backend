//! Raw Cloudflare R2 (S3-compatible) client. Only [`Storage`](super::Storage)
//! should construct or call this.

use std::time::Duration;

use aws_config::Region;
use aws_sdk_s3::Client as S3Client;
use aws_sdk_s3::config::Credentials;
use aws_sdk_s3::presigning::PresigningConfig;

use crate::config::R2Config;
use crate::core::error::AppError;

pub struct R2Client {
    client: S3Client,
    bucket: String,
    presign_ttl: Duration,
}

impl R2Client {
    pub async fn new(config: &R2Config) -> Result<Self, AppError> {
        let creds = Credentials::new(
            &config.access_key_id,
            &config.secret_access_key,
            None,
            None,
            "r2-static-creds",
        );

        // `full_endpoint` resolves an explicit endpoint (MinIO, R2 via
        // custom domain) or derives the account's R2 endpoint from the
        // account id. Without it the AWS SDK would target real AWS S3.
        let endpoint = config.full_endpoint();
        if endpoint.is_empty() {
            return Err(AppError::Internal(anyhow::anyhow!(
                "R2 endpoint not configured — set R2_ENDPOINT or R2_ACCOUNT_ID"
            )));
        }

        let aws_config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .credentials_provider(creds)
            .region(Region::new("auto"))
            .endpoint_url(&endpoint)
            .load()
            .await;

        let s3_config = aws_sdk_s3::Config::from(&aws_config)
            .to_builder()
            .force_path_style(true)
            .build();

        Ok(Self {
            client: S3Client::from_conf(s3_config),
            bucket: config.bucket.clone(),
            presign_ttl: Duration::from_secs(config.presign_ttl_seconds),
        })
    }

    fn presign_config(&self) -> Result<PresigningConfig, AppError> {
        PresigningConfig::expires_in(self.presign_ttl).map_err(|e| {
            tracing::error!(error = ?e, "failed to create presign config");
            AppError::Internal(anyhow::anyhow!("storage configuration error"))
        })
    }

    pub async fn presign_put(&self, key: &str) -> Result<String, AppError> {
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .presigned(self.presign_config()?)
            .await
            .map(|p| p.uri().to_string())
            .map_err(|e| {
                tracing::error!(error = ?e, key, "failed to presign PUT");
                AppError::ServiceUnavailable("failed to generate upload URL".to_string())
            })
    }

    pub async fn presign_get(&self, key: &str) -> Result<String, AppError> {
        self.client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .presigned(self.presign_config()?)
            .await
            .map(|p| p.uri().to_string())
            .map_err(|e| {
                tracing::error!(error = ?e, key, "failed to presign GET");
                AppError::ServiceUnavailable("failed to generate download URL".to_string())
            })
    }

    /// HEAD object — returns ETag if the object exists, None if not found.
    pub async fn head_object(&self, key: &str) -> Result<Option<String>, AppError> {
        let resp = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await;

        match resp {
            Ok(head) => Ok(head.e_tag),
            Err(aws_sdk_s3::error::SdkError::ServiceError(err)) => {
                let status = err.raw().status().as_u16();

                if status == 404 {
                    Ok(None)
                } else {
                    tracing::error!(error = ?err, key, status, "R2 HEAD failed");
                    if status == 403 {
                        Err(AppError::Internal(anyhow::anyhow!("storage access denied")))
                    } else {
                        Err(AppError::ServiceUnavailable(
                            "storage temporarily unavailable".into(),
                        ))
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = ?e, key, "R2 HEAD failed (transient or network)");
                Err(AppError::ServiceUnavailable(
                    "storage temporarily unavailable".into(),
                ))
            }
        }
    }

    pub async fn delete_object(&self, key: &str) -> Result<(), AppError> {
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
            .map(|_| ())
            .map_err(|e| {
                tracing::error!(error = ?e, key, "R2 DELETE failed");
                AppError::Internal(anyhow::anyhow!("storage deletion failed"))
            })
    }

    pub async fn delete_objects(&self, keys: &[String]) -> Result<(), AppError> {
        if keys.is_empty() {
            return Ok(());
        }
        for batch in keys.chunks(1000) {
            let objects: Vec<_> = batch
                .iter()
                .map(|k| {
                    aws_sdk_s3::types::ObjectIdentifier::builder()
                        .key(k)
                        .build()
                })
                .collect::<Result<_, _>>()
                .map_err(|e| {
                    tracing::error!(error = ?e, "failed to build delete batch");
                    AppError::Internal(anyhow::anyhow!("batch delete build failed"))
                })?;

            let resp = self
                .client
                .delete_objects()
                .bucket(&self.bucket)
                .delete(
                    aws_sdk_s3::types::Delete::builder()
                        .set_objects(Some(objects))
                        .build()
                        .map_err(|e| {
                            tracing::error!(error = ?e, "failed to build Delete request");
                            AppError::Internal(anyhow::anyhow!("batch delete build failed"))
                        })?,
                )
                .send()
                .await
                .map_err(|e| {
                    tracing::error!(error = ?e, "R2 batch DELETE failed");
                    AppError::Internal(anyhow::anyhow!("batch delete failed"))
                })?;

            let errors = resp.errors();
            if !errors.is_empty() {
                for err in errors {
                    tracing::error!(error = ?err, "object delete failed");
                }
                return Err(AppError::Internal(anyhow::anyhow!(
                    "{} object(s) failed to delete",
                    errors.len()
                )));
            }
        }
        Ok(())
    }

    pub async fn upload_object(&self, key: &str, data: Vec<u8>) -> Result<(), AppError> {
        use aws_sdk_s3::primitives::ByteStream;

        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(ByteStream::from(data))
            .send()
            .await
            .map(|_| ())
            .map_err(|e| {
                tracing::error!(error = ?e, key, "R2 PUT failed");
                AppError::ServiceUnavailable("storage upload failed".to_string())
            })
    }
}
