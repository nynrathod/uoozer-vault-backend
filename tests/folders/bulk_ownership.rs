use crate::common;
use crate::common::{API, factory, setup_app};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

/// Bulk folder creation must enforce the same parent ownership as the
/// single-create path.
#[tokio::test]
async fn bulk_create_rejects_foreign_parent() {
    let (server, pool, _guard) = setup_app().await;

    // User A owns a folder.
    common::signup_full(&server, "fbulk_a@example.com").await;
    let user_a: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'fbulk_a@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let row = sqlx::query("INSERT INTO folders (folder_id, user_id, encrypted_metadata, metadata_nonce) VALUES ($1, $2, $3, $4) RETURNING folder_id")
        .bind(Uuid::new_v4())
        .bind(user_a)
        .bind(vec![0u8; 48])
        .bind(vec![0u8; 24])
        .fetch_one(&pool)
        .await
        .unwrap();
    let foreign_parent: Uuid = row.try_get("folder_id").unwrap();

    // User B tries to create folders under A's folder.
    let (access_b, _, _, _) = common::signup_full(&server, "fbulk_b@example.com").await;
    let payload = json!({ "folders": [factory::create_folder_req(Some(foreign_parent))] });

    let resp = server
        .client
        .post(server.url(&format!("{API}/folders/bulk")))
        .header("authorization", format!("Bearer {access_b}"))
        .json(&payload)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);

    // Nothing was created under the foreign parent.
    let children: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM folders WHERE parent_folder_id = $1")
            .bind(foreign_parent)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(children, 0);
}

/// A valid bulk batch still creates every folder.
#[tokio::test]
async fn bulk_create_with_owned_parent_succeeds() {
    let (server, _, _guard) = setup_app().await;
    let (access, _, _, _) = common::signup_full(&server, "fbulk_c@example.com").await;

    let parent = server
        .client
        .post(server.url(&format!("{API}/folders")))
        .header("authorization", format!("Bearer {access}"))
        .json(&factory::create_folder_req(None))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    let parent_id: Uuid = parent["folder_id"].as_str().unwrap().parse().unwrap();

    let payload = json!({ "folders": [
        factory::create_folder_req(Some(parent_id)),
        factory::create_folder_req(None),
    ]});

    let resp = server
        .client
        .post(server.url(&format!("{API}/folders/bulk")))
        .header("authorization", format!("Bearer {access}"))
        .json(&payload)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::CREATED);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body.as_array().map(Vec::len), Some(2));
}
