use crate::common;
use crate::common::{API, factory, setup_app};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

/// Bulk init must enforce the same folder ownership as the single-file
/// path: a user cannot attach files to another user's folder.
#[tokio::test]
async fn bulk_init_rejects_foreign_folder() {
    let (server, pool, _guard) = setup_app().await;

    // User A owns a folder.
    let (access_a, _, email_a, _) = common::signup_full(&server, "bulkown_a@example.com").await;
    let user_a: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'bulkown_a@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let folder_row = sqlx::query("INSERT INTO folders (folder_id, user_id, encrypted_metadata, metadata_nonce) VALUES ($1, $2, $3, $4) RETURNING folder_id")
        .bind(Uuid::new_v4())
        .bind(user_a)
        .bind(vec![0u8; 48])
        .bind(vec![0u8; 24])
        .fetch_one(&pool)
        .await
        .unwrap();
    let foreign_folder: Uuid = folder_row.try_get("folder_id").unwrap();
    let _ = email_a;

    // User B tries to bulk-init a file inside A's folder.
    let (access_b, _, _, _) = common::signup_full(&server, "bulkown_b@example.com").await;
    let mut req = factory::create_file_req(None);
    req["folder_id"] = json!(foreign_folder);
    let payload = json!({ "files": [req] });

    let resp = server
        .client
        .post(server.url(&format!("{API}/files/bulk-init")))
        .header("authorization", format!("Bearer {access_b}"))
        .json(&payload)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);

    // And nothing was created.
    let files: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files WHERE folder_id = $1")
        .bind(foreign_folder)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(files, 0);

    let _ = access_a;
}

/// The happy path still works with an owned folder (needs real storage,
/// like every other bulk-init success test).
#[tokio::test]
async fn bulk_init_accepts_owned_folder() {
    if std::env::var("RUN_E2E_STORAGE_TESTS").is_err() {
        return;
    }

    let (server, pool, _guard) = setup_app().await;
    let (access, _, email, _) = common::signup_full(&server, "bulkown_c@example.com").await;
    let _ = email;

    let folder_resp = server
        .client
        .post(server.url(&format!("{API}/folders")))
        .header("authorization", format!("Bearer {access}"))
        .json(&factory::create_folder_req(None))
        .send()
        .await
        .unwrap();
    assert_eq!(folder_resp.status(), 201);
    let folder_id: Uuid = folder_resp.json::<serde_json::Value>().await.unwrap()["folder_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let mut req = factory::create_file_req(None);
    req["folder_id"] = json!(folder_id);
    let payload = json!({ "files": [req] });

    let resp = server
        .client
        .post(server.url(&format!("{API}/files/bulk-init")))
        .header("authorization", format!("Bearer {access}"))
        .json(&payload)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::CREATED);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["results"][0]["file_id"].is_string());

    let _ = pool;
}
