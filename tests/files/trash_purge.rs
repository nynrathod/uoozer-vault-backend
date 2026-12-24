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

/// Orphaned versions collected by the background worker must land in the
/// pending-deletions queue: with storage unavailable, the best-effort delete
/// is a no-op and the queue entry is the only guarantee the object is
/// eventually removed.
#[tokio::test]
async fn orphan_cleanup_queues_objects_for_reliable_deletion() {
    let (server, pool, _guard) = setup_app().await;
    let (_, _, email, _) = common::signup_full(&server, "orphan_queue@example.com").await;
    let user_id: Uuid = sqlx::query_scalar("SELECT user_id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .unwrap();

    let file_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let device_id: Uuid =
        sqlx::query_scalar("SELECT device_id FROM devices WHERE user_id = $1 LIMIT 1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();

    sqlx::query(
        "INSERT INTO files (file_id, user_id, encrypted_metadata, metadata_nonce, plaintext_blake3, total_size, current_version_id)
         VALUES ($1, $2, $3, $4, $5, 1024, NULL)",
    )
    .bind(file_id)
    .bind(user_id)
    .bind(vec![0u8; 48])
    .bind(vec![0u8; 24])
    .bind(vec![0u8; 32])
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO file_versions (version_id, file_id, version_number, encryption_header, total_size, total_chunks, plaintext_blake3, created_by_device_id, is_active)
         VALUES ($1, $2, 1, $3, 1024, 1, $4, $5, false)",
    )
    .bind(version_id)
    .bind(file_id)
    .bind(vec![0u8; 24])
    .bind(vec![0u8; 32])
    .bind(device_id)
    .execute(&pool)
    .await
    .unwrap();

    let r2_key = format!("{user_id}/{file_id}/{version_id}/0/0");
    sqlx::query(
        "INSERT INTO file_chunks (version_id, chunk_index, segment_index, chunk_size, chunk_blake3, r2_key)
         VALUES ($1, 0, 0, 1041, $2, $3)",
    )
    .bind(version_id)
    .bind(vec![0u8; 32])
    .bind(&r2_key)
    .execute(&pool)
    .await
    .unwrap();

    // Age the version past the orphan cutoff.
    sqlx::query(
        "UPDATE file_versions SET created_at = now() - interval '2 days' WHERE version_id = $1",
    )
    .bind(version_id)
    .execute(&pool)
    .await
    .unwrap();

    let cleanup = uoozer_vault_backend::features::files::cleanup::CleanupService::new(
        pool.clone(),
        uoozer_vault_backend::core::storage::Storage::disabled(),
    );
    let removed = cleanup.cleanup_orphaned_versions(24).await.unwrap();
    assert_eq!(removed, 1, "the orphaned chunk's key must be collected");

    let queued: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pending_storage_deletions WHERE r2_key = $1")
            .bind(&r2_key)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(queued, 1, "a collected key must be queued for retry");

    let versions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM file_versions WHERE version_id = $1")
            .bind(version_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(versions, 0, "orphaned rows are removed");
}
