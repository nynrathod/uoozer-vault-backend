//! Regression tests for security-relevant file-domain fixes: precheck input
//! validation, chunk ETag hygiene, version scoping in download manifests,
//! size accounting on version completion and the user scope of the orphan
//! cleanup endpoint.

use crate::common;
use crate::common::{API, factory, setup_app};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

/// Inserts a file with one version row directly into the database.
/// `is_active` marks the version complete; the wrapped file key columns are
/// left NULL, which the download path treats as an incomplete upload.
async fn insert_file_with_version(
    pool: &PgPool,
    user_id: Uuid,
    total_size: i64,
    is_active: bool,
) -> (Uuid, Uuid) {
    let file_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let device_id: Uuid =
        sqlx::query_scalar("SELECT device_id FROM devices WHERE user_id = $1 LIMIT 1")
            .bind(user_id)
            .fetch_one(pool)
            .await
            .unwrap();

    sqlx::query(
        "INSERT INTO files (file_id, user_id, encrypted_metadata, metadata_nonce, plaintext_blake3, total_size, current_version_id)
         VALUES ($1, $2, $3, $4, $5, $6, NULL)",
    )
    .bind(file_id)
    .bind(user_id)
    .bind(vec![0u8; 48])
    .bind(vec![0u8; 24])
    .bind(vec![0u8; 32])
    .bind(total_size)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO file_versions (version_id, file_id, version_number, encryption_header, total_size, total_chunks, plaintext_blake3, created_by_device_id, is_active)
         VALUES ($1, $2, 1, $3, $4, 1, $5, $6, $7)",
    )
    .bind(version_id)
    .bind(file_id)
    .bind(vec![0u8; 24])
    .bind(total_size)
    .bind(vec![0u8; 32])
    .bind(device_id)
    .bind(is_active)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query("UPDATE files SET current_version_id = $1 WHERE file_id = $2")
        .bind(version_id)
        .bind(file_id)
        .execute(pool)
        .await
        .unwrap();

    (file_id, version_id)
}

// ── Precheck input validation ────────────────────────────────

#[tokio::test]
async fn precheck_rejects_negative_total_size() {
    let (server, _pool, _guard) = setup_app().await;
    let (access, _, _, _) = common::signup_full(&server, "neg_precheck@example.com").await;

    let base_url = server.url(&format!("{API}/files/precheck"));
    let url = reqwest::Url::parse_with_params(
        &base_url,
        &[
            ("plaintext_blake3", factory::random_b64(32)),
            ("total_size", "-5".to_string()),
        ],
    )
    .unwrap();

    let resp = server
        .client
        .get(url)
        .header("authorization", format!("Bearer {access}"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
}

// ── Chunk ETag hygiene ───────────────────────────────────────

#[tokio::test]
async fn verify_chunk_rejects_oversized_etag() {
    let (server, pool, _guard) = setup_app().await;
    let (access, _, _, _) = common::signup_full(&server, "big_etag@example.com").await;
    let user_id: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'big_etag@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let (file_id, version_id) = insert_file_with_version(&pool, user_id, 1024, false).await;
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

    let oversized_etag = "e".repeat(200);
    let resp = server
        .client
        .post(server.url(&format!("{API}/chunks/verify")))
        .header("authorization", format!("Bearer {access}"))
        .json(&json!({
            "version_id": version_id,
            "chunk_index": 0,
            "r2_etag": oversized_etag
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);

    let stored: Option<Option<String>> =
        sqlx::query_scalar("SELECT r2_etag FROM file_chunks WHERE version_id = $1")
            .bind(version_id)
            .fetch_optional(&pool)
            .await
            .unwrap();
    assert_eq!(
        stored.flatten(),
        None,
        "a rejected etag must not be persisted"
    );
}

// ── Download manifest version scoping ────────────────────────

#[tokio::test]
async fn download_manifest_rejects_version_from_another_file() {
    let (server, pool, _guard) = setup_app().await;
    let (access, _, _, _) = common::signup_full(&server, "scope_dl@example.com").await;
    let user_id: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'scope_dl@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let (file_a, version_a) = insert_file_with_version(&pool, user_id, 1024, true).await;
    let (_file_b, version_b) = insert_file_with_version(&pool, user_id, 2048, true).await;

    // The requested version must belong to the requested file.
    let resp = server
        .client
        .get(server.url(&format!(
            "{API}/files/{file_a}/download?version_id={version_b}"
        )))
        .header("authorization", format!("Bearer {access}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);

    // The file's own version is accepted up to the storage check, proving the
    // rejection above came from the scope rule and not from authorization.
    let control = server
        .client
        .get(server.url(&format!(
            "{API}/files/{file_a}/download?version_id={version_a}"
        )))
        .header("authorization", format!("Bearer {access}"))
        .send()
        .await
        .unwrap();
    assert_eq!(control.status(), http::StatusCode::SERVICE_UNAVAILABLE);
}

// ── Size accounting follows the active version ───────────────

#[tokio::test]
async fn completing_a_version_updates_the_file_size() {
    let (server, pool, _guard) = setup_app().await;
    let (access, _, _, _) = common::signup_full(&server, "size_follow@example.com").await;
    let user_id: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'size_follow@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let (file_id, version_id) = insert_file_with_version(&pool, user_id, 1024, false).await;
    sqlx::query("UPDATE file_versions SET total_size = 2048 WHERE version_id = $1")
        .bind(version_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO file_chunks (version_id, chunk_index, segment_index, chunk_size, chunk_blake3, r2_key)
         VALUES ($1, 0, 0, 1041, $2, $3)",
    )
    .bind(version_id)
    .bind(vec![0u8; 32])
    .bind(format!("{user_id}/{file_id}/{version_id}/0/0"))
    .execute(&pool)
    .await
    .unwrap();

    let resp = server
        .client
        .post(server.url(&format!("{API}/files/{file_id}/complete")))
        .header("authorization", format!("Bearer {access}"))
        .json(&json!({
            "version_id": version_id,
            "r2_etags": { "0": "etag-0" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::NO_CONTENT);

    let stored_size: i64 = sqlx::query_scalar("SELECT total_size FROM files WHERE file_id = $1")
        .bind(file_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        stored_size, 2048,
        "files.total_size must follow the active version"
    );
}

// ── Orphan cleanup stays user-scoped ────────────────────────

#[tokio::test]
async fn cleanup_orphans_never_touches_another_users_upload_invariants() {
    let (server, pool, _guard) = setup_app().await;
    let (access_a, _, _, _) = common::signup_full(&server, "orphan_a@example.com").await;
    let (_, _, _, _) = common::signup_full(&server, "orphan_b@example.com").await;

    let user_a: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'orphan_a@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let user_b: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'orphan_b@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let (_, orphan_a) = insert_file_with_version(&pool, user_a, 1024, false).await;
    let (_, orphan_b) = insert_file_with_version(&pool, user_b, 1024, false).await;
    for (orphan, owner) in [(orphan_a, user_a), (orphan_b, user_b)] {
        // An orphan is an inactive version no file points at: drop the link
        // the insertion helper set up, then age the version past the cutoff.
        sqlx::query(
            "UPDATE files SET current_version_id = NULL WHERE user_id = $1 AND current_version_id = $2",
        )
        .bind(owner)
        .bind(orphan)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE file_versions SET created_at = now() - interval '2 days' WHERE version_id = $1",
        )
        .bind(orphan)
        .execute(&pool)
        .await
        .unwrap();
    }

    let resp = server
        .client
        .post(server.url(&format!("{API}/files/cleanup-orphans")))
        .header("authorization", format!("Bearer {access_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);

    let a_remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM file_versions WHERE version_id = $1")
            .bind(orphan_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(a_remaining, 0, "the caller's orphan must be purged");

    let b_remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM file_versions WHERE version_id = $1")
            .bind(orphan_b)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        b_remaining, 1,
        "another user's orphan must survive a user-scoped cleanup"
    );
}

// ── Complete-upload etag hygiene ────────────────────────────

#[tokio::test]
async fn complete_upload_rejects_oversized_etag() {
    let (server, pool, _guard) = setup_app().await;
    let (access, _, _, _) = common::signup_full(&server, "big_etag2@example.com").await;
    let user_id: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'big_etag2@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let (file_id, version_id) = insert_file_with_version(&pool, user_id, 1024, false).await;
    sqlx::query(
        "INSERT INTO file_chunks (version_id, chunk_index, segment_index, chunk_size, chunk_blake3, r2_key)
         VALUES ($1, 0, 0, 1041, $2, $3)",
    )
    .bind(version_id)
    .bind(vec![0u8; 32])
    .bind(format!("{user_id}/{file_id}/{version_id}/0/0"))
    .execute(&pool)
    .await
    .unwrap();

    let resp = server
        .client
        .post(server.url(&format!("{API}/files/{file_id}/complete")))
        .header("authorization", format!("Bearer {access}"))
        .json(&json!({
            "version_id": version_id,
            "r2_etags": { "0": "x".repeat(200) }
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);

    let is_active: bool =
        sqlx::query_scalar("SELECT is_active FROM file_versions WHERE version_id = $1")
            .bind(version_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !is_active,
        "a rejected completion must not activate the version"
    );
}
