use uuid::Uuid;

/// Records a security-relevant audit event.
///
/// Works both inside a transaction (pass `&mut *tx`) and standalone (pass
/// `&pool`). The audit log is append-only — there is no UPDATE or DELETE
/// path, by design.
pub async fn log<'e, E>(
    executor: E,
    user_id: Option<Uuid>,
    device_id: Option<Uuid>,
    event_type: &str,
    metadata: &serde_json::Value,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "INSERT INTO audit_logs (user_id, device_id, event_type, event_metadata) VALUES ($1, $2, $3, $4)",
    )
    .bind(user_id)
    .bind(device_id)
    .bind(event_type)
    .bind(metadata)
    .execute(executor)
    .await?;
    Ok(())
}
