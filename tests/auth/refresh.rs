use crate::common;
use crate::common::{API, setup_app};
use serde_json::json;

#[tokio::test]
async fn refresh_happy_path_rotates_token() {
    let (server, _pool, _guard) = setup_app().await;
    let (_, refresh_token, _, _) = common::signup_full(&server, "alice@example.com").await;

    let resp = server
        .client
        .post(server.url(&format!("{API}/auth/refresh")))
        .json(&json!({ "refresh_token": refresh_token }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["access_token"].is_string());
    assert!(body["refresh_token"].is_string());

    let new_refresh = body["refresh_token"].as_str().unwrap();
    assert_ne!(new_refresh, refresh_token);
}

#[tokio::test]
async fn refresh_replay_old_token_revokes_entire_chain() {
    let (server, pool, _guard) = setup_app().await;
    let (_, refresh_token_1, _, _) = common::signup_full(&server, "bob@example.com").await;

    let resp1 = server
        .client
        .post(server.url(&format!("{API}/auth/refresh")))
        .json(&json!({ "refresh_token": refresh_token_1 }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp1.status(), http::StatusCode::OK);
    let refresh_token_2: String = resp1.json::<serde_json::Value>().await.unwrap()["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    let resp2 = server
        .client
        .post(server.url(&format!("{API}/auth/refresh")))
        .json(&json!({ "refresh_token": refresh_token_1 }))
        .send()
        .await
        .unwrap();

    assert!(
        resp2.status() == 401,
        "Replayed old refresh token must be rejected"
    );

    let resp3 = server
        .client
        .post(server.url(&format!("{API}/auth/refresh")))
        .json(&json!({ "refresh_token": refresh_token_2 }))
        .send()
        .await
        .unwrap();

    assert!(
        resp3.status() == 401,
        "Entire refresh chain must be revoked on reuse"
    );

    let reuse_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'refresh_token_reuse'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(reuse_count > 0);
}

#[tokio::test]
async fn refresh_tampered_jwt_returns_401() {
    let (server, _pool, _guard) = setup_app().await;
    let (_, refresh_token, _, _) = common::signup_full(&server, "carol@example.com").await;

    let mut tampered = refresh_token;
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });

    let resp = server
        .client
        .post(server.url(&format!("{API}/auth/refresh")))
        .json(&json!({ "refresh_token": tampered }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refresh_garbage_string_returns_401() {
    let (server, _pool, _guard) = setup_app().await;

    let resp = server
        .client
        .post(server.url(&format!("{API}/auth/refresh")))
        .json(&json!({ "refresh_token": "not.a.real.jwt" }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);
}

/// Replaying the first token of a rotation chain must revoke the entire
/// chain, including grandchildren: revoking only the immediate successor
/// would leave the token minted after it usable.
///
/// Each request rides a distinct client IP: the auth-rate limiter allows a
/// handful of requests per minute per IP, and this scenario needs more
/// rotations than one IP affords.
#[tokio::test]
async fn refresh_replay_revokes_entire_rotation_chain() {
    let (server, _pool, _guard) = setup_app().await;
    let (_, refresh_1, _, _) = common::signup_full(&server, "chain@example.com").await;

    let rotate = |token: String, ip: u8| {
        let server = &server;
        async move {
            server
                .client
                .post(server.url(&format!("{API}/auth/refresh")))
                .header("x-forwarded-for", format!("10.1.0.{ip}"))
                .json(&json!({ "refresh_token": token }))
                .send()
                .await
                .unwrap()
        }
    };

    let resp2 = rotate(refresh_1.clone(), 1).await;
    assert_eq!(resp2.status(), 200);
    let refresh_2: String = resp2.json::<serde_json::Value>().await.unwrap()["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    let resp3 = rotate(refresh_2.clone(), 2).await;
    assert_eq!(resp3.status(), 200);
    let refresh_3: String = resp3.json::<serde_json::Value>().await.unwrap()["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Replaying the original token is detected as theft.
    let replay = rotate(refresh_1, 3).await;
    assert_eq!(replay.status(), 401);

    // Both descendants must now be dead, not just the immediate successor.
    let retry_2 = rotate(refresh_2, 4).await;
    assert_eq!(retry_2.status(), 401, "immediate successor must be revoked");

    let retry_3 = rotate(refresh_3, 5).await;
    assert_eq!(
        retry_3.status(),
        401,
        "grandchild token must be revoked too"
    );
}
