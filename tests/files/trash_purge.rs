use crate::common;
use crate::common::setup_app;
use uuid::Uuid;

/// The cleanup worker's trash purge: anything trashed before the retention
/// cutoff is hard-deleted together with its versions, chunks and shares.
#[tokio::test]
async fn purge_expired_trash_hard_deletes_old_trash() {
    let (server, pool, _guard) = setup_app().await;
    let (_, _, email, _) = common::signup_full(&server, "purge@example.com").await;
    let user_id: Uuid = sqlx::query_scalar("SELECT user_id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .unwrap();

    let file_id = common::factory::create_file_directly(&pool, user_id, None, true).await;

    // Trash it 40 days ago — beyond the 30-day retention we pass below.
    sqlx::query("UPDATE files SET deleted_at = now() - interval '40 days' WHERE file_id = $1")
        .bind(file_id)
        .execute(&pool)
        .await
        .unwrap();

    let cleanup = uoozer_vault_backend::features::files::cleanup::CleanupService::new(
        pool.clone(),
        uoozer_vault_backend::core::storage::Storage::disabled(),
    );
    let purged = cleanup.purge_expired_trash(30).await.unwrap();
    assert_eq!(purged, 1);

    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE file_id = $1")
        .bind(file_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining, 0);

    let versions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM file_versions WHERE file_id = $1")
        .bind(file_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(versions, 0);
}

/// Recent trash is left alone.
#[tokio::test]
async fn purge_expired_trash_keeps_fresh_trash() {
    let (server, pool, _guard) = setup_app().await;
    let (_, _, email, _) = common::signup_full(&server, "purge_fresh@example.com").await;
    let user_id: Uuid = sqlx::query_scalar("SELECT user_id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .unwrap();

    let file_id = common::factory::create_file_directly(&pool, user_id, None, true).await;

    let cleanup = uoozer_vault_backend::features::files::cleanup::CleanupService::new(
        pool.clone(),
        uoozer_vault_backend::core::storage::Storage::disabled(),
    );
    let purged = cleanup.purge_expired_trash(30).await.unwrap();
    assert_eq!(purged, 0);

    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE file_id = $1")
        .bind(file_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining, 1);
}
