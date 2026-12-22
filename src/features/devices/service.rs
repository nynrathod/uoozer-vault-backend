use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::core::error::AppError;
use crate::core::sealed as zk;
use crate::features::audit;

use super::dto::{DeviceResponse, SessionResponse};

#[derive(sqlx::FromRow)]
struct DeviceRow {
    device_id: Uuid,
    device_name: String,
    device_pubkey: Vec<u8>,
    created_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    session_id: Uuid,
    device_id: Uuid,
    device_name: String,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    ip_address: Option<std::net::IpAddr>,
    user_agent: Option<String>,
    revoked_at: Option<DateTime<Utc>>,
}

pub struct DeviceService {
    db: PgPool,
}

impl DeviceService {
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    pub async fn list_devices(
        &self,
        user_id: Uuid,
        current_device_id: Uuid,
    ) -> Result<Vec<DeviceResponse>, AppError> {
        let rows: Vec<DeviceRow> = sqlx::query_as(
            "SELECT device_id, device_name, device_pubkey, created_at, last_seen_at, revoked_at
             FROM devices
             WHERE user_id = $1
             ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| DeviceResponse {
                device_id: row.device_id,
                device_name: row.device_name,
                device_pubkey: zk::encode_base64(&row.device_pubkey),
                created_at: row.created_at,
                last_seen_at: row.last_seen_at,
                is_revoked: row.revoked_at.is_some(),
                is_current: row.device_id == current_device_id,
            })
            .collect())
    }

    pub async fn list_sessions(
        &self,
        user_id: Uuid,
        current_session_id: Uuid,
    ) -> Result<Vec<SessionResponse>, AppError> {
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT s.session_id, s.device_id, d.device_name,
                    s.issued_at, s.expires_at, s.ip_address, s.user_agent, s.revoked_at
             FROM sessions s
             JOIN devices d ON d.device_id = s.device_id
             WHERE s.user_id = $1
             ORDER BY s.issued_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.db)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| SessionResponse {
                session_id: row.session_id,
                device_id: row.device_id,
                device_name: row.device_name,
                issued_at: row.issued_at,
                expires_at: row.expires_at,
                ip_address: row.ip_address.map(|i| i.to_string()),
                user_agent: row.user_agent,
                is_current: row.session_id == current_session_id,
                is_revoked: row.revoked_at.is_some(),
            })
            .collect())
    }

    /// Revokes a device and every session bound to it. The current device is
    /// refused — that is what logout-with-revoke is for.
    pub async fn revoke_device(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        current_device_id: Uuid,
    ) -> Result<(), AppError> {
        if device_id == current_device_id {
            return Err(AppError::BadRequest(
                "cannot revoke the current device — use logout instead".to_string(),
            ));
        }

        let mut tx = self.db.begin().await?;

        let affected = sqlx::query(
            "UPDATE devices
             SET revoked_at = now()
             WHERE device_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(device_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if affected == 0 {
            return Err(AppError::NotFound);
        }

        sqlx::query(
            "UPDATE sessions
             SET revoked_at = now(), revoked_reason = 'device_revoked'
             WHERE device_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(device_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "device_revoked",
            &serde_json::json!({ "revoked_from_device": current_device_id }),
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn update_device_name(
        &self,
        user_id: Uuid,
        device_id: Uuid,
        new_name: &str,
    ) -> Result<(), AppError> {
        let mut tx = self.db.begin().await?;

        let affected = sqlx::query(
            "UPDATE devices SET device_name = $1, last_seen_at = now()
             WHERE device_id = $2 AND user_id = $3 AND revoked_at IS NULL",
        )
        .bind(new_name)
        .bind(device_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        if affected == 0 {
            let exists: Option<(Option<DateTime<Utc>>,)> = sqlx::query_as(
                "SELECT revoked_at FROM devices WHERE device_id = $1 AND user_id = $2",
            )
            .bind(device_id)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;

            return Err(match exists {
                None => AppError::NotFound,
                Some((Some(_),)) => AppError::DeviceRevoked,
                Some((None,)) => {
                    AppError::Internal(anyhow::anyhow!("update affected 0 rows but device exists"))
                }
            });
        }

        audit::log(
            &mut *tx,
            Some(user_id),
            Some(device_id),
            "device_renamed",
            &serde_json::json!({ "new_name": new_name }),
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }
}
