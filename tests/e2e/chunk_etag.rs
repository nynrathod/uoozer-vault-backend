use crate::common;

// Runs only with RUN_E2E_STORAGE_TESTS set and MinIO reachable (see
// docker-compose.yml). Uses the real presign/HEAD path end to end.

use crate::common::{API, factory, setup_app};
use serde_json::json;

#[tokio::test]
async fn verify_chunk_rejects_etag_mismatch() {
    if std::env::var("RUN_E2E_STORAGE_TESTS").is_err() {
        return;
    }

    let (server, _pool, _guard) = setup_app().await;
    let (access, _, _, _) = common::signup_full(&server, "etag_mismatch@example.com").await;

    let req = factory::create_file_req(None);
    let create_resp = server
        .client
        .post(server.url(&format!("{API}/files")))
        .header("authorization", format!("Bearer {access}"))
        .json(&req)
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), 201);

    let create_body: serde_json::Value = create_resp.json().await.unwrap();
    let version_id = create_body["version_id"].as_str().unwrap();
    let upload_url = create_body["upload_urls"][0]["presigned_url"]
        .as_str()
        .unwrap()
        .to_string();

    // Upload the real chunk.
    let put_resp = reqwest::Client::new()
        .put(&upload_url)
        .body(vec![0u8; 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 200);

    // But report a fabricated etag.
    let verify_req = json!({
        "version_id": version_id,
        "chunk_index": 0,
        "r2_etag": "fabricated_etag_that_matches_nothing"
    });
    let verify_resp = server
        .client
        .post(server.url(&format!("{API}/chunks/verify")))
        .header("authorization", format!("Bearer {access}"))
        .json(&verify_req)
        .send()
        .await
        .unwrap();

    assert_eq!(
        verify_resp.status(),
        http::StatusCode::BAD_REQUEST,
        "a mismatched etag must never mark a chunk as verified"
    );
}

#[tokio::test]
async fn verify_chunk_accepts_real_etag() {
    if std::env::var("RUN_E2E_STORAGE_TESTS").is_err() {
        return;
    }

    let (server, _pool, _guard) = setup_app().await;
    let (access, _, _, _) = common::signup_full(&server, "etag_ok@example.com").await;

    let req = factory::create_file_req(None);
    let create_resp = server
        .client
        .post(server.url(&format!("{API}/files")))
        .header("authorization", format!("Bearer {access}"))
        .json(&req)
        .send()
        .await
        .unwrap();
    let create_body: serde_json::Value = create_resp.json().await.unwrap();
    let version_id = create_body["version_id"].as_str().unwrap().to_string();
    let upload_url = create_body["upload_urls"][0]["presigned_url"]
        .as_str()
        .unwrap()
        .to_string();

    let put_resp = reqwest::Client::new()
        .put(&upload_url)
        .body(vec![0u8; 1024])
        .send()
        .await
        .unwrap();
    let etag = put_resp
        .headers()
        .get("ETag")
        .unwrap()
        .to_str()
        .unwrap()
        .trim_matches('"')
        .to_string();

    let verify_resp = server
        .client
        .post(server.url(&format!("{API}/chunks/verify")))
        .header("authorization", format!("Bearer {access}"))
        .json(&json!({ "version_id": version_id, "chunk_index": 0, "r2_etag": etag }))
        .send()
        .await
        .unwrap();

    assert_eq!(verify_resp.status(), http::StatusCode::OK);
    let body: serde_json::Value = verify_resp.json().await.unwrap();
    assert_eq!(body["uploaded"], true);
}
