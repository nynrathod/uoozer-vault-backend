use crate::common;
use crate::common::{API, factory, setup_app};
use serde_json::json;
use uuid::Uuid;

async fn create_share(
    server: &common::TestServer,
    access: &str,
    item_id: Uuid,
    access_type: &str,
) -> Uuid {
    let payload = json!({
        "encrypted_payload": factory::random_b64(64),
        "encrypted_nonce": factory::random_b64(24),
        "encryption_header": factory::random_b64(24),
        "access_type": access_type
    });
    let resp = server
        .client
        .post(server.url(&format!("{API}/files/{item_id}/shares")))
        .header("authorization", format!("Bearer {access}"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    resp.json::<serde_json::Value>().await.unwrap()["share_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// A token whose device has been revoked must not count as authenticated
/// for a restricted share — the same bar as every authenticated route.
#[tokio::test]
async fn restricted_share_rejects_token_of_revoked_device() {
    let (server, pool, _guard) = setup_app().await;

    // Attacker and victim are separate accounts.
    let (victim_access, _, _, _) =
        common::signup_full(&server, "share_rev_victim@example.com").await;
    let (attacker_access, _, attacker_email, _) =
        common::signup_full(&server, "share_rev_attacker@example.com").await;

    // Victim shares a restricted file.
    let user_id: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM users WHERE email = 'share_rev_victim@example.com'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let file_id = factory::create_file_directly(&pool, user_id, None, true).await;
    let share_id = create_share(&server, &victim_access, file_id, "restricted").await;

    // Revoke EVERY device the attacker holds, invalidating their token.
    sqlx::query("UPDATE devices SET revoked_at = now() WHERE user_id = (SELECT user_id FROM users WHERE email = $1)")
        .bind(&attacker_email)
        .execute(&pool)
        .await
        .unwrap();

    let resp = server
        .client
        .get(server.url(&format!("{API}/shares/{share_id}")))
        .header("authorization", format!("Bearer {attacker_access}"))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        http::StatusCode::UNAUTHORIZED,
        "a revoked device's token must not authenticate for a restricted share"
    );
}

/// The same token still works for a public share (it degrades to anonymous
/// at worst, which is allowed for public links).
#[tokio::test]
async fn public_share_accessible_with_revoked_token() {
    let (server, pool, _guard) = setup_app().await;
    let (owner_access, _, owner_email, _) =
        common::signup_full(&server, "share_pub_owner@example.com").await;
    let owner_id: Uuid =
        sqlx::query_scalar("SELECT user_id FROM users WHERE email = 'share_pub_owner@example.com'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let file_id = factory::create_file_directly(&pool, owner_id, None, true).await;
    let share_id = create_share(&server, &owner_access, file_id, "public").await;

    sqlx::query("UPDATE devices SET revoked_at = now() WHERE user_id = (SELECT user_id FROM users WHERE email = $1)")
        .bind(&owner_email)
        .execute(&pool)
        .await
        .unwrap();

    let resp = server
        .client
        .get(server.url(&format!("{API}/shares/{share_id}")))
        .header("authorization", format!("Bearer {owner_access}"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
}

/// Share creation validates the encrypted payload structurally: a
/// short nonce is rejected before anything is written.
#[tokio::test]
async fn share_creation_rejects_short_nonce() {
    let (server, pool, _guard) = setup_app().await;
    let (access, _, email, _) = common::signup_full(&server, "share_nonce@example.com").await;
    let user_id: Uuid = sqlx::query_scalar("SELECT user_id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .unwrap();
    let file_id = factory::create_file_directly(&pool, user_id, None, true).await;

    let payload = json!({
        "encrypted_payload": factory::random_b64(64),
        "encrypted_nonce": factory::random_b64(10),
        "access_type": "public"
    });
    let resp = server
        .client
        .post(server.url(&format!("{API}/files/{file_id}/shares")))
        .header("authorization", format!("Bearer {access}"))
        .json(&payload)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
}

/// Unknown access types are rejected instead of being stored.
#[tokio::test]
async fn share_creation_rejects_unknown_access_type() {
    let (server, pool, _guard) = setup_app().await;
    let (access, _, email, _) = common::signup_full(&server, "share_at@example.com").await;
    let user_id: Uuid = sqlx::query_scalar("SELECT user_id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&pool)
        .await
        .unwrap();
    let file_id = factory::create_file_directly(&pool, user_id, None, true).await;

    let payload = json!({
        "encrypted_payload": factory::random_b64(64),
        "encrypted_nonce": factory::random_b64(24),
        "access_type": "friends-only"
    });
    let resp = server
        .client
        .post(server.url(&format!("{API}/files/{file_id}/shares")))
        .header("authorization", format!("Bearer {access}"))
        .json(&payload)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
}
