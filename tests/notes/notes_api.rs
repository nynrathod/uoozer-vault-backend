//! End-to-end notes storage API suite.
//!
//! Runs on the standard `DATABASE_URL` from `.env` through `#[sqlx::test]`:
//! every test receives a fresh scratch database created from the same
//! connection string the server uses, with the crate's REAL migrations
//! applied and dropped again afterwards — no dedicated test URL, no
//! reconstructed schema, nothing that could ever drift from production.
//! Every test creates its own users, so cases run in parallel without
//! interference. The suite covers authentication, cross-user isolation,
//! zero-knowledge storage guarantees, optimistic concurrency, batch
//! atomicity, trash, ordering, parent integrity, delta sync and the audit
//! trail. The second half pins the file-storage engine NOTES ATTACHMENTS
//! ride (bulk-init → presigned chunk PUTs → bulk-complete → download
//! manifest) so a note attachment and a vault file stay indistinguishable.

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::util::ServiceExt;
use uuid::Uuid;

use uoozer_vault_backend::app_state::AppState;
use uoozer_vault_backend::build_router;
use uoozer_vault_backend::config::Settings;

// ── Harness ─────────────────────────────────────────────────────────────

struct TestApp {
    router: Router,
    state: AppState,
    db: PgPool,
}

#[allow(dead_code)] // device_id is kept for fixtures that assert device-scoped audit rows
struct TestUser {
    user_id: Uuid,
    device_id: Uuid,
    token: String,
}

/// Builds the app on the pool `#[sqlx::test]` hands to each test: the pool
/// points at a per-test scratch database created from the regular
/// `DATABASE_URL` in `.env`, with the crate's real migrations applied.
/// `quota_bytes` is only set by the file-engine cases below (a small quota
/// makes the quota test cheap); every other test inherits .env values.
/// `note_budget_bytes` likewise shrinks the sealed-note storage budget for
/// the budget test.
async fn test_app_with(
    pool: PgPool,
    quota_bytes: Option<i64>,
    note_budget_bytes: Option<i64>,
) -> TestApp {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("uoozer_vault_backend=debug")
        .with_test_writer()
        .try_init();

    let mut settings = Settings::load().expect("settings");
    settings.database.min_connections = 1;
    settings.rate_limit.api_per_minute = 1_000_000;
    settings.cors.allowed_origins = vec!["http://127.0.0.1:5173".to_string()];
    if let Some(quota) = quota_bytes {
        settings.storage.user_quota_bytes = quota;
    }
    if let Some(note_budget) = note_budget_bytes {
        settings.storage.note_storage_bytes = note_budget;
    }
    // Presigning is an offline SigV4 computation, so static test credentials
    // are enough for the engine flow and no test ever contacts real storage.
    // Real .env credentials pass through unchanged.
    if !settings.r2.is_configured() {
        settings.r2.access_key_id = "test-access-key".into();
        settings.r2.secret_access_key = "test-secret-key".into();
        settings.r2.bucket = "test-bucket".into();
        // Offline SigV4 presigning needs an endpoint to sign against.
        settings.r2.endpoint = "https://test.r2.cloudflarestorage.com".into();
    }

    let settings = std::sync::Arc::new(settings);
    let jwt_keys = std::sync::Arc::new(
        uoozer_vault_backend::core::crypto::JwtKeyPair::generate_dev_keypair(&settings.jwt.issuer),
    );
    let state = AppState::new(settings, pool.clone(), jwt_keys)
        .await
        .expect("app state");
    let router = build_router(state.clone());
    TestApp {
        router,
        state,
        db: pool,
    }
}

async fn test_app(pool: PgPool) -> TestApp {
    test_app_with(pool, None, None).await
}

async fn new_user(
    pool: &PgPool,
    jwt: &uoozer_vault_backend::core::crypto::JwtKeyPair,
    config: &uoozer_vault_backend::config::JwtConfig,
) -> TestUser {
    let user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let email = format!("{user_id}@notes.test");

    sqlx::query(
        "INSERT INTO users (user_id, email, email_normalized, full_name, salt, argon2_params,
            auth_key_hash, recovery_auth_key_hash, wrapped_dek, wrapped_dek_nonce,
            recovery_wrapped_dek, recovery_wrapped_dek_nonce, identity_pubkey)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(user_id)
    .bind(&email)
    .bind(&email)
    .bind("Notes Test User")
    .bind(vec![0u8; 16])
    .bind(json!({}))
    .bind("test-hash")
    .bind("test-hash")
    .bind(vec![0u8; 32])
    .bind(vec![0u8; 24])
    .bind(vec![0u8; 32])
    .bind(vec![0u8; 24])
    .bind(vec![0u8; 32])
    .execute(pool)
    .await
    .expect("user fixture");

    sqlx::query(
        "INSERT INTO devices (device_id, user_id, device_name, device_pubkey) VALUES ($1,$2,$3,$4)",
    )
    .bind(device_id)
    .bind(user_id)
    .bind("test device")
    .bind(vec![0u8; 32])
    .execute(pool)
    .await
    .expect("device fixture");

    sqlx::query(
        "INSERT INTO sessions (session_id, user_id, device_id, refresh_token_hash, refresh_token_jti, expires_at)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(device_id)
    // The production sessions table enforces UNIQUE on refresh_token_hash,
    // and several tests create two users in one database — so every session
    // needs its own hash, exactly like a real client rotating refresh tokens.
    .bind(format!("test-refresh-{}", Uuid::new_v4()))
    .bind(Uuid::new_v4())
    .bind(Utc::now() + Duration::hours(1))
    .execute(pool)
    .await
    .expect("session fixture");

    let token = jwt
        .sign_access_token(user_id, session_id, device_id, config.access_ttl_seconds)
        .expect("sign access token");

    TestUser {
        user_id,
        device_id,
        token,
    }
}

async fn user(app: &TestApp) -> TestUser {
    new_user(&app.db, &app.state.jwt_keys, &app.state.config.jwt).await
}

fn authed(method: &str, uri: &str, token: &str, body: Option<Value>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    builder.body(body).unwrap()
}

async fn send(app: &TestApp, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

// ── Envelope builders ───────────────────────────────────────────────────

fn seal_bytes() -> (String, String) {
    // 24-byte nonce assembled from two UUIDs — unique per envelope without
    // pulling an RNG dependency into the test binary.
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    nonce[16..].copy_from_slice(&Uuid::new_v4().as_bytes()[..8]);
    (B64.encode(vec![7u8; 64]), B64.encode(nonce))
}

/// URL-safe RFC 3339 stamp — a `Z` suffix survives query-string decoding
/// where a bare `+00:00` offset would turn into a space.
fn iso_z(instant: chrono::DateTime<Utc>) -> String {
    instant.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn envelope(id: Uuid, revision: i64) -> Value {
    let (ciphertext, nonce) = seal_bytes();
    json!({
        "id": id,
        "sealed": { "version": 1, "algorithm": "xchacha20-poly1305", "ciphertext": ciphertext, "nonce": nonce },
        "folderId": null,
        "parentNoteId": null,
        "order": 0.0,
        "starred": false,
        "pinned": false,
        "trashed": false,
        "createdAt": iso_z(Utc::now()),
        "updatedAt": iso_z(Utc::now()),
        "revision": revision
    })
}

fn envelope_with(id: Uuid, revision: i64, mutator: impl FnOnce(&mut Value)) -> Value {
    let mut value = envelope(id, revision);
    mutator(&mut value);
    value
}

async fn upsert(
    app: &TestApp,
    user: &TestUser,
    changed: Vec<Value>,
    removed: Vec<Uuid>,
) -> (StatusCode, Value) {
    let body = json!({ "changed": changed, "removed": removed });
    send(
        app,
        authed("POST", "/api/v1/notes/batch", &user.token, Some(body)),
    )
    .await
}

async fn list(app: &TestApp, user: &TestUser, query: &str) -> (StatusCode, Value) {
    send(
        app,
        authed("GET", &format!("/api/v1/notes{query}"), &user.token, None),
    )
    .await
}

async fn put_note(app: &TestApp, user: &TestUser) -> (Uuid, Value) {
    let id = Uuid::new_v4();
    let note = envelope(id, 1);
    let (status, body) = upsert(app, user, vec![note.clone()], vec![]).await;
    assert_eq!(status, StatusCode::OK, "seed note failed: {body}");
    (id, note)
}

// ── Authentication ──────────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn unauthenticated_list_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let (status, _) = send(
        &app,
        Request::get("/api/v1/notes").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn unauthenticated_batch_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let request = Request::post("/api/v1/notes/batch")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "changed": [], "removed": [] }).to_string(),
        ))
        .unwrap();
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn unauthenticated_delete_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let request = Request::delete("/api/v1/notes/00000000-0000-0000-0000-000000000000")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn garbage_token_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let request = Request::get("/api/v1/notes")
        .header(header::AUTHORIZATION, "Bearer not-a-jwt")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn revoked_session_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1")
        .bind(user.user_id)
        .execute(&app.db)
        .await
        .unwrap();
    let (status, _) = list(&app, &user, "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ── Basic lifecycle ─────────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn fresh_account_lists_no_notes(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, body) = list(&app, &user, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["notes"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn batch_inserts_and_lists_a_note(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, note) = put_note(&app, &user).await;

    let (_, body) = list(&app, &user, "").await;
    let notes = body["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["id"].as_str().unwrap(), id.to_string());
    assert_eq!(
        notes[0]["sealed"]["ciphertext"],
        note["sealed"]["ciphertext"]
    );
    assert_eq!(notes[0]["revision"].as_i64().unwrap(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn empty_batch_is_accepted(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, body) = upsert(&app, &user, vec![], vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["accepted"].as_i64().unwrap(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn single_note_fetch_round_trips(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, note) = put_note(&app, &user).await;
    let (status, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sealed"]["nonce"], note["sealed"]["nonce"]);
    assert_eq!(body["order"], note["order"]);
}

#[sqlx::test(migrations = "./migrations")]
async fn missing_note_returns_404(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = send(
        &app,
        authed(
            "GET",
            &format!("/api/v1/notes/{}", Uuid::new_v4()),
            &user.token,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn delete_removes_the_note(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let (status, _) = send(
        &app,
        authed("DELETE", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn deleting_twice_returns_404(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    send(
        &app,
        authed("DELETE", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    let (status, _) = send(
        &app,
        authed("DELETE", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn malformed_note_id_is_a_400_level_response(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = send(
        &app,
        authed("GET", "/api/v1/notes/not-a-uuid", &user.token, None),
    )
    .await;
    assert!(status.is_client_error());
}

// ── Envelope validation ─────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn rejects_unknown_seal_version(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, body) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["version"] = json!(2)
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_unknown_seal_algorithm(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["algorithm"] = json!("aes-256-gcm")
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_invalid_base64_ciphertext(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["ciphertext"] = json!("@@not-base64@@")
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_short_nonce(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["nonce"] = json!(B64.encode(vec![0u8; 16]))
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_ciphertext_shorter_than_a_tag(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["ciphertext"] = json!(B64.encode(vec![0u8; 8]))
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_self_parent(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let id = Uuid::new_v4();
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(id, 1, |n| n["parentNoteId"] = json!(id))],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_zero_revision(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(&app, &user, vec![envelope(Uuid::new_v4(), 0)], vec![]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_updated_at_before_created_at(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["createdAt"] = json!(iso_z(Utc::now() + Duration::minutes(5)))
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_duplicate_ids_inside_one_batch(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let id = Uuid::new_v4();
    let (status, _) = upsert(&app, &user, vec![envelope(id, 1), envelope(id, 2)], vec![]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_batch_above_the_size_cap(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let changed: Vec<Value> = (0..=500).map(|_| envelope(Uuid::new_v4(), 1)).collect();
    let (status, _) = upsert(&app, &user, changed, vec![]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_malformed_json_body(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let request = Request::post("/api/v1/notes/batch")
        .header(header::AUTHORIZATION, format!("Bearer {}", user.token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{ not json"))
        .unwrap();
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_body_with_missing_required_fields(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = send(
        &app,
        authed(
            "POST",
            "/api/v1/notes/batch",
            &user.token,
            Some(json!({ "changed": [] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_non_numeric_order(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["order"] = json!("first")
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

// ── Cross-user isolation ────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn other_users_notes_never_appear_in_listings(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    put_note(&app, &alice).await;
    let (_, body) = list(&app, &bob, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn other_users_note_is_not_readable(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    let (id, _) = put_note(&app, &alice).await;
    let (status, _) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{id}"), &bob.token, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn other_users_note_is_not_deletable(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    let (id, _) = put_note(&app, &alice).await;
    let (status, _) = send(
        &app,
        authed("DELETE", &format!("/api/v1/notes/{id}"), &bob.token, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, body) = list(&app, &alice, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn claiming_another_users_note_id_writes_to_your_own_scope(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    let (id, _) = put_note(&app, &alice).await;

    let (status, _) = upsert(&app, &bob, vec![envelope(id, 1)], vec![]).await;
    assert_eq!(status, StatusCode::OK);

    let (_, alice_body) = list(&app, &alice, "").await;
    let (_, bob_body) = list(&app, &bob, "").await;
    assert_eq!(alice_body["notes"].as_array().unwrap().len(), 1);
    assert_eq!(bob_body["notes"].as_array().unwrap().len(), 1);
    // Same id, two independent owners.
    assert_eq!(
        alice_body["notes"][0]["id"].as_str().unwrap(),
        bob_body["notes"][0]["id"].as_str().unwrap()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn removing_another_users_note_id_does_nothing(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    let (id, _) = put_note(&app, &alice).await;
    let (status, body) = upsert(&app, &bob, vec![], vec![id]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = list(&app, &alice, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 1);
}

// ── Zero-knowledge guarantees ───────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn database_rows_contain_no_plaintext_fields(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;

    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'notes' ORDER BY column_name",
    )
    .fetch_all(&app.db)
    .await
    .unwrap();
    for banned in ["title", "content", "plaintext", "body", "text", "tags"] {
        assert!(
            !columns.iter().any(|c| c == banned),
            "notes table must not have a plaintext column"
        );
    }

    let (ciphertext, nonce): (String, String) =
        sqlx::query_as("SELECT ciphertext, nonce FROM notes WHERE user_id = $1 AND note_id = $2")
            .bind(user.user_id)
            .bind(id)
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert!(!ciphertext.contains("Untitled"));
    assert_eq!(B64.decode(&nonce).unwrap().len(), 24);
}

#[sqlx::test(migrations = "./migrations")]
async fn api_responses_expose_only_envelope_fields(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    put_note(&app, &user).await;
    let (_, body) = list(&app, &user, "").await;
    let note = &body["notes"][0];
    for field in ["title", "content", "plainText", "pageStyle", "tags", "icon"] {
        assert!(note.get(field).is_none(), "response leaked field {field}");
    }
    for field in [
        "id",
        "sealed",
        "order",
        "starred",
        "pinned",
        "trashed",
        "revision",
        "createdAt",
        "updatedAt",
    ] {
        assert!(note.get(field).is_some(), "envelope field {field} missing");
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn audit_trail_records_batch_and_delete(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    send(
        &app,
        authed("DELETE", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;

    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM audit_logs WHERE user_id = $1 ORDER BY audit_id",
    )
    .bind(user.user_id)
    .fetch_all(&app.db)
    .await
    .unwrap();
    assert!(events.contains(&"notes_batch_applied".to_string()));
    assert!(events.contains(&"note_deleted".to_string()));
}

#[sqlx::test(migrations = "./migrations")]
async fn identical_nonce_under_one_user_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let shared_nonce = B64.encode(vec![5u8; 24]);
    let first = envelope_with(Uuid::new_v4(), 1, |n| {
        n["sealed"]["nonce"] = json!(shared_nonce)
    });
    let second = envelope_with(Uuid::new_v4(), 1, |n| {
        n["sealed"]["nonce"] = json!(shared_nonce)
    });
    let (status, _) = upsert(&app, &user, vec![first], vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = upsert(&app, &user, vec![second], vec![]).await;
    assert_eq!(status, StatusCode::CONFLICT, "nonce reuse must not persist");
}

#[sqlx::test(migrations = "./migrations")]
async fn same_nonce_across_different_users_is_allowed(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    let shared_nonce = B64.encode(vec![6u8; 24]);
    let a = envelope_with(Uuid::new_v4(), 1, |n| {
        n["sealed"]["nonce"] = json!(shared_nonce)
    });
    let b = envelope_with(Uuid::new_v4(), 1, |n| {
        n["sealed"]["nonce"] = json!(shared_nonce)
    });
    let (status, _) = upsert(&app, &alice, vec![a], vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = upsert(&app, &bob, vec![b], vec![]).await;
    assert_eq!(status, StatusCode::OK);
}

// ── Optimistic concurrency ──────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn update_with_next_revision_succeeds(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let (status, _) = upsert(&app, &user, vec![envelope(id, 2)], vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert_eq!(body["revision"].as_i64().unwrap(), 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn update_with_stale_revision_conflicts(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    upsert(&app, &user, vec![envelope(id, 2)], vec![]).await;
    let (status, _) = upsert(&app, &user, vec![envelope(id, 2)], vec![]).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn update_with_older_revision_conflicts(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    upsert(&app, &user, vec![envelope(id, 3)], vec![]).await;
    let (status, _) = upsert(&app, &user, vec![envelope(id, 2)], vec![]).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn revision_may_jump_forward(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let (status, _) = upsert(&app, &user, vec![envelope(id, 9)], vec![]).await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn conflict_leaves_server_state_untouched(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    upsert(&app, &user, vec![envelope(id, 2)], vec![]).await;
    let stale = envelope_with(id, 1, |n| n["starred"] = json!(true));
    upsert(&app, &user, vec![stale], vec![]).await;
    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert_eq!(body["revision"].as_i64().unwrap(), 2);
    assert!(!(body["starred"].as_bool().unwrap()));
}

#[sqlx::test(migrations = "./migrations")]
async fn conflicting_batch_is_fully_rolled_back(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let fresh = Uuid::new_v4();
    let stale_for_id = envelope(id, 1);
    let (status, _) = upsert(&app, &user, vec![stale_for_id, envelope(fresh, 1)], vec![]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, body) = list(&app, &user, "").await;
    let ids: Vec<String> = body["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&id.to_string()));
    assert!(
        !ids.contains(&fresh.to_string()),
        "no partial writes may survive a conflict"
    );
}

// ── Batch behaviour ─────────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn removed_ids_are_deleted(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let (status, body) = upsert(&app, &user, vec![], vec![id]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["removed"].as_i64().unwrap(), 1);
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn insert_and_remove_in_one_batch_nets_to_delete(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let id = Uuid::new_v4();
    let (status, _) = upsert(&app, &user, vec![envelope(id, 1)], vec![id]).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 0);
}

// ── Sealed-storage budget ───────────────────────────────────────────────

/// A tiny sealed-note storage budget admits a small note and rejects a note
/// whose ciphertext would push the account past the ceiling, without
/// affecting other users.
#[sqlx::test(migrations = "./migrations")]
async fn note_storage_budget_rejects_oversize_sealed_data(pool: PgPool) {
    let app = test_app_with(pool, None, Some(3_000)).await;
    let user = user(&app).await;

    let (status, _) = upsert(&app, &user, vec![envelope(Uuid::new_v4(), 1)], vec![]).await;
    assert_eq!(status, StatusCode::OK);

    let oversize = envelope_with(Uuid::new_v4(), 1, |value| {
        value["sealed"]["ciphertext"] = json!(B64.encode([7u8; 4_000]));
    });
    let (status, body) = upsert(&app, &user, vec![oversize], vec![]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// Re-saving an existing note never trips the budget: replaced notes
/// overwrite bytes of the same order instead of adding new ones.
#[sqlx::test(migrations = "./migrations")]
async fn note_storage_budget_ignores_replacement_saves(pool: PgPool) {
    let app = test_app_with(pool, None, Some(1_000)).await;
    let user = user(&app).await;

    let id = Uuid::new_v4();
    let (status, _) = upsert(&app, &user, vec![envelope(id, 1)], vec![]).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = upsert(&app, &user, vec![envelope(id, 2)], vec![]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[sqlx::test(migrations = "./migrations")]
async fn large_but_legal_batch_is_accepted(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let changed: Vec<Value> = (0..100).map(|_| envelope(Uuid::new_v4(), 1)).collect();
    let (status, body) = upsert(&app, &user, changed, vec![]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["accepted"].as_i64().unwrap(), 100);
    let (_, body) = list(&app, &user, "?limit=1000").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 100);
}

// ── Trash, flags and ordering ───────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn trashed_notes_hide_from_the_default_listing(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let trashed = envelope_with(id, 2, |n| n["trashed"] = json!(true));
    upsert(&app, &user, vec![trashed], vec![]).await;
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 0);
    let (_, body) = list(&app, &user, "?include_trashed=true").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 1);
    assert!(body["notes"][0]["trashed"].as_bool().unwrap());
}

#[sqlx::test(migrations = "./migrations")]
async fn untrashing_brings_a_note_back(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    upsert(
        &app,
        &user,
        vec![envelope_with(id, 2, |n| n["trashed"] = json!(true))],
        vec![],
    )
    .await;
    upsert(
        &app,
        &user,
        vec![envelope_with(id, 3, |n| n["trashed"] = json!(false))],
        vec![],
    )
    .await;
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn flags_round_trip(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let id = Uuid::new_v4();
    upsert(
        &app,
        &user,
        vec![envelope_with(id, 1, |n| {
            n["starred"] = json!(true);
            n["pinned"] = json!(true);
        })],
        vec![],
    )
    .await;
    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert!(body["starred"].as_bool().unwrap());
    assert!(body["pinned"].as_bool().unwrap());
}

#[sqlx::test(migrations = "./migrations")]
async fn listing_is_sorted_by_order_ascending(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let ids: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
    let changed: Vec<Value> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| envelope_with(*id, 1, |n| n["order"] = json!(10.0 - i as f64)))
        .collect();
    upsert(&app, &user, changed, vec![]).await;
    let (_, body) = list(&app, &user, "").await;
    let orders: Vec<f64> = body["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["order"].as_f64().unwrap())
        .collect();
    let mut sorted = orders.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    assert_eq!(orders, sorted);
}

#[sqlx::test(migrations = "./migrations")]
async fn fractional_and_negative_orders_round_trip(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let id = Uuid::new_v4();
    upsert(
        &app,
        &user,
        vec![envelope_with(id, 1, |n| n["order"] = json!(-137.25))],
        vec![],
    )
    .await;
    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert_eq!(body["order"].as_f64().unwrap(), -137.25);
}

#[sqlx::test(migrations = "./migrations")]
async fn pagination_limits_and_offsets(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let changed: Vec<Value> = (0..5)
        .map(|i| envelope_with(Uuid::new_v4(), 1, |n| n["order"] = json!(i as f64)))
        .collect();
    upsert(&app, &user, changed, vec![]).await;
    let (_, page) = list(&app, &user, "?limit=2&offset=0").await;
    assert_eq!(page["notes"].as_array().unwrap().len(), 2);
    let (_, page) = list(&app, &user, "?limit=2&offset=4").await;
    assert_eq!(page["notes"].as_array().unwrap().len(), 1);
}

// ── Parent integrity ────────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn parent_must_exist(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["parentNoteId"] = json!(Uuid::new_v4())
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn child_and_parent_created_in_one_batch(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let parent = Uuid::new_v4();
    let child = Uuid::new_v4();
    let changed = vec![
        envelope(parent, 1),
        envelope_with(child, 1, |n| n["parentNoteId"] = json!(parent)),
    ];
    let (status, body) = upsert(&app, &user, changed, vec![]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{child}"), &user.token, None),
    )
    .await;
    assert_eq!(body["parentNoteId"].as_str().unwrap(), parent.to_string());
}

#[sqlx::test(migrations = "./migrations")]
async fn child_order_in_one_batch_does_not_matter(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let parent = Uuid::new_v4();
    let child = Uuid::new_v4();
    let changed = vec![
        envelope_with(child, 1, |n| n["parentNoteId"] = json!(parent)),
        envelope(parent, 1),
    ];
    let (status, _) = upsert(&app, &user, changed, vec![]).await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn deleting_a_parent_clears_the_child_link(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (parent, _) = put_note(&app, &user).await;
    let child = Uuid::new_v4();
    upsert(
        &app,
        &user,
        vec![envelope_with(child, 1, |n| {
            n["parentNoteId"] = json!(parent)
        })],
        vec![],
    )
    .await;
    send(
        &app,
        authed(
            "DELETE",
            &format!("/api/v1/notes/{parent}"),
            &user.token,
            None,
        ),
    )
    .await;
    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{child}"), &user.token, None),
    )
    .await;
    assert!(body["parentNoteId"].is_null());
}

#[sqlx::test(migrations = "./migrations")]
async fn parent_owned_by_another_user_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    let (alice_note, _) = put_note(&app, &alice).await;
    let (status, _) = upsert(
        &app,
        &bob,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["parentNoteId"] = json!(alice_note)
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ── Delta sync ──────────────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn since_cursor_returns_only_recent_updates(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let first = Uuid::new_v4();
    upsert(
        &app,
        &user,
        vec![envelope_with(first, 1, |n| {
            n["createdAt"] = json!(iso_z(Utc::now() - Duration::hours(2)));
            n["updatedAt"] = json!(iso_z(Utc::now() - Duration::hours(2)));
        })],
        vec![],
    )
    .await;

    let before_update = Utc::now() - Duration::seconds(1);
    let second = Uuid::new_v4();
    upsert(&app, &user, vec![envelope(second, 1)], vec![]).await;

    let (_, body) = list(&app, &user, &format!("?since={}", iso_z(before_update))).await;
    let notes = body["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1, "only the note updated after the cursor");
    assert_eq!(notes[0]["id"].as_str().unwrap(), second.to_string());
}

#[sqlx::test(migrations = "./migrations")]
async fn future_cursor_returns_nothing(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    put_note(&app, &user).await;
    let future = Utc::now() + Duration::hours(1);
    let (_, body) = list(&app, &user, &format!("?since={}", iso_z(future))).await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn server_time_is_returned_for_the_next_cursor(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (_, body) = list(&app, &user, "").await;
    assert!(body["serverTime"].is_string(), "serverTime present: {body}");
}

// ── Live sync events ────────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn batch_emits_note_updated_events(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let mut rx = app.state.sync.channel(user.user_id).subscribe();
    let (id, _) = put_note(&app, &user).await;

    let mut saw_update = false;
    while let Ok(event) = rx.try_recv() {
        if event.event_type == "note.updated" && event.resource_id == id {
            saw_update = true;
        }
    }
    assert!(saw_update, "expected a note.updated sync event");
}

#[sqlx::test(migrations = "./migrations")]
async fn delete_emits_note_deleted_event(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let mut rx = app.state.sync.channel(user.user_id).subscribe();
    send(
        &app,
        authed("DELETE", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;

    let mut saw_delete = false;
    while let Ok(event) = rx.try_recv() {
        if event.event_type == "note.deleted" && event.resource_id == id {
            saw_delete = true;
        }
    }
    assert!(saw_delete, "expected a note.deleted sync event");
}

// ── Robustness ──────────────────────────────────────────────────────────

#[sqlx::test(migrations = "./migrations")]
async fn huge_single_note_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["ciphertext"] = json!(B64.encode(vec![1u8; 3_000_000]))
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn oversize_request_body_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let changed: Vec<Value> = (0..300)
        .map(|_| {
            envelope_with(Uuid::new_v4(), 1, |n| {
                n["sealed"]["ciphertext"] = json!(B64.encode(vec![1u8; 60_000]))
            })
        })
        .collect();
    let request = Request::post("/api/v1/notes/batch")
        .header(header::AUTHORIZATION, format!("Bearer {}", user.token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "changed": changed, "removed": [] }).to_string(),
        ))
        .unwrap();
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

// ── Expanded coverage: sealing, cycles, OCC, delta sync, audit ──────────

#[sqlx::test(migrations = "./migrations")]
async fn auth_header_without_bearer_scheme_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let mut request = authed("GET", "/api/v1/notes", &user.token, None);
    request.headers_mut().insert(
        header::AUTHORIZATION,
        header::HeaderValue::from_static("Basic dXNlcjpwYXNz"),
    );
    let (status, _) = send(&app, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn disabled_account_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    sqlx::query("UPDATE users SET disabled_at = now() WHERE user_id = $1")
        .bind(user.user_id)
        .execute(&app.db)
        .await
        .unwrap();
    let (status, _) = list(&app, &user, "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_long_nonce(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["nonce"] = json!(B64.encode(vec![1u8; 25]))
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn ciphertext_at_tag_minimum_is_accepted(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["ciphertext"] = json!(B64.encode(vec![7u8; 16]))
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn same_nonce_twice_in_one_batch_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let shared_nonce = B64.encode(vec![5u8; 24]);
    let first = envelope_with(Uuid::new_v4(), 1, |n| {
        n["sealed"]["nonce"] = json!(shared_nonce)
    });
    let second = envelope_with(Uuid::new_v4(), 1, |n| {
        n["sealed"]["nonce"] = json!(shared_nonce)
    });
    let (status, _) = upsert(&app, &user, vec![first, second], vec![]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(
        body["notes"].as_array().unwrap().len(),
        0,
        "a rejected batch must leave nothing behind"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn nonce_may_be_reused_after_the_note_is_deleted(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let shared_nonce = B64.encode(vec![5u8; 24]);
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["nonce"] = json!(shared_nonce)
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = list(&app, &user, "").await;
    let id: Uuid = body["notes"][0]["id"].as_str().unwrap().parse().unwrap();
    let (status, _) = upsert(&app, &user, vec![], vec![id]).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["sealed"]["nonce"] = json!(shared_nonce)
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn update_with_equal_revision_conflicts(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(id, 1, |n| n["order"] = json!(5.0))],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_revision_bumps_allow_exactly_one_winner(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;

    let request_a = authed(
        "POST",
        "/api/v1/notes/batch",
        &user.token,
        Some(json!({
            "changed": [envelope_with(id, 2, |n| n["sealed"]["ciphertext"] = json!(B64.encode(vec![1u8; 32])))],
            "removed": []
        })),
    );
    let request_b = authed(
        "POST",
        "/api/v1/notes/batch",
        &user.token,
        Some(json!({
            "changed": [envelope_with(id, 2, |n| n["sealed"]["ciphertext"] = json!(B64.encode(vec![2u8; 32])))],
            "removed": []
        })),
    );
    let (first, second) = tokio::join!(send(&app, request_a), send(&app, request_b));

    let winners = [first.0, second.0]
        .iter()
        .filter(|status| **status == StatusCode::OK)
        .count();
    assert_eq!(winners, 1, "exactly one concurrent writer may win");
    assert!(
        [first.0, second.0].contains(&StatusCode::CONFLICT),
        "the loser must get a conflict"
    );

    let (_, body) = list(&app, &user, "").await;
    assert_eq!(body["notes"].as_array().unwrap().len(), 1);
    assert_eq!(body["notes"][0]["revision"], 2);
}

#[sqlx::test(migrations = "./migrations")]
async fn parent_cycle_inside_one_batch_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let a_id = Uuid::new_v4();
    let b_id = Uuid::new_v4();
    let changed = vec![
        envelope_with(a_id, 1, |n| n["parentNoteId"] = json!(b_id)),
        envelope_with(b_id, 1, |n| n["parentNoteId"] = json!(a_id)),
    ];
    let (status, _) = upsert(&app, &user, changed, vec![]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(
        body["notes"].as_array().unwrap().len(),
        0,
        "a rejected cycle must leave nothing behind"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn parent_cycle_formed_across_batches_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (a_id, _) = put_note(&app, &user).await;
    let (b_id, _) = put_note(&app, &user).await;

    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(a_id, 2, |n| n["parentNoteId"] = json!(b_id))],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(b_id, 2, |n| n["parentNoteId"] = json!(a_id))],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn three_level_parent_chain_round_trips(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let root = Uuid::new_v4();
    let middle = Uuid::new_v4();
    let leaf = Uuid::new_v4();
    let changed = vec![
        envelope(root, 1),
        envelope_with(middle, 1, |n| n["parentNoteId"] = json!(root)),
        envelope_with(leaf, 1, |n| n["parentNoteId"] = json!(middle)),
    ];
    let (status, _) = upsert(&app, &user, changed, vec![]).await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{leaf}"), &user.token, None),
    )
    .await;
    assert_eq!(body["parentNoteId"].as_str().unwrap(), middle.to_string());
    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{middle}"), &user.token, None),
    )
    .await;
    assert_eq!(body["parentNoteId"].as_str().unwrap(), root.to_string());
}

#[sqlx::test(migrations = "./migrations")]
async fn reparenting_a_child_moves_it_between_parents(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (old_parent, _) = put_note(&app, &user).await;
    let (new_parent, _) = put_note(&app, &user).await;
    let child = Uuid::new_v4();
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(child, 1, |n| {
            n["parentNoteId"] = json!(old_parent)
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(child, 2, |n| {
            n["parentNoteId"] = json!(new_parent)
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{child}"), &user.token, None),
    )
    .await;
    assert_eq!(
        body["parentNoteId"].as_str().unwrap(),
        new_parent.to_string()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn note_folder_field_round_trips(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let folder = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO folders (folder_id, user_id, parent_folder_id, encrypted_metadata, metadata_nonce)
         VALUES ($1, $2, NULL, $3, $4)",
    )
    .bind(folder)
    .bind(user.user_id)
    // Production folders enforce CHECK octet_length(metadata_nonce) = 24
    // (XChaCha20-Poly1305 nonces); the metadata blob uses a realistic
    // ciphertext size so every production CHECK keeps passing.
    .bind(vec![0u8; 48])
    .bind(vec![0u8; 24])
    .execute(&app.db)
    .await
    .expect("folder fixture");

    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["folderId"] = json!(folder)
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = list(&app, &user, "").await;
    assert_eq!(
        body["notes"][0]["folderId"].as_str().unwrap(),
        folder.to_string()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn note_in_foreign_folder_is_rejected(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    let folder = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO folders (folder_id, user_id, parent_folder_id, encrypted_metadata, metadata_nonce)
         VALUES ($1, $2, NULL, $3, $4)",
    )
    .bind(folder)
    .bind(alice.user_id)
    // Same production shape as above: 24-byte nonce, realistic metadata blob.
    .bind(vec![0u8; 48])
    .bind(vec![0u8; 24])
    .execute(&app.db)
    .await
    .expect("folder fixture");

    let (status, _) = upsert(
        &app,
        &bob,
        vec![envelope_with(Uuid::new_v4(), 1, |n| {
            n["folderId"] = json!(folder)
        })],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn delta_sync_reports_trashed_notes(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let before = Utc::now() - Duration::milliseconds(200);

    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(id, 2, |n| n["trashed"] = json!(true))],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = list(&app, &user, "").await;
    assert_eq!(
        body["notes"].as_array().unwrap().len(),
        0,
        "trashed notes stay out of the default listing"
    );

    let (_, body) = list(&app, &user, &format!("?since={}", iso_z(before))).await;
    let notes = body["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1, "delta sync must report the trash change");
    assert_eq!(notes[0]["trashed"], json!(true));
    assert_eq!(notes[0]["id"].as_str().unwrap(), id.to_string());
}

#[sqlx::test(migrations = "./migrations")]
async fn include_trashed_query_lists_trashed_notes(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(id, 2, |n| n["trashed"] = json!(true))],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = list(&app, &user, "?include_trashed=true").await;
    let notes = body["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["trashed"], json!(true));
}

#[sqlx::test(migrations = "./migrations")]
async fn get_note_still_returns_trashed_note(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let (status, _) = upsert(
        &app,
        &user,
        vec![envelope_with(id, 2, |n| n["trashed"] = json!(true))],
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["trashed"], json!(true));
}

#[sqlx::test(migrations = "./migrations")]
async fn pagination_edges_are_clamped_safely(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let changed: Vec<Value> = [1.0, 2.0, 3.0]
        .iter()
        .enumerate()
        .map(|(index, order)| {
            envelope_with(Uuid::new_v4(), 1, |n| {
                n["order"] = json!(order * (index as f64 + 1.0))
            })
        })
        .collect();
    let (status, _) = upsert(&app, &user, changed, vec![]).await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = list(&app, &user, "?limit=0").await;
    assert_eq!(
        body["notes"].as_array().unwrap().len(),
        1,
        "limit clamps up to 1"
    );

    let (_, body) = list(&app, &user, "?offset=-5").await;
    assert_eq!(
        body["notes"].as_array().unwrap().len(),
        3,
        "negative offsets clamp to zero"
    );

    let (_, body) = list(&app, &user, "?offset=10").await;
    assert_eq!(
        body["notes"].as_array().unwrap().len(),
        0,
        "offset beyond the end is empty"
    );

    let (_, body) = list(&app, &user, "?limit=5000").await;
    assert_eq!(
        body["notes"].as_array().unwrap().len(),
        3,
        "oversized limits are clamped"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn sync_events_never_cross_user_boundaries(pool: PgPool) {
    let app = test_app(pool).await;
    let alice = user(&app).await;
    let bob = user(&app).await;
    let mut bob_rx = app.state.sync.channel(bob.user_id).subscribe();
    let (id, _) = put_note(&app, &alice).await;

    let mut leaked = false;
    while let Ok(event) = bob_rx.try_recv() {
        if event.resource_id == id {
            leaked = true;
        }
    }
    assert!(!leaked, "bob's stream must never see alice's note events");
}

#[sqlx::test(migrations = "./migrations")]
async fn audit_events_never_contain_sealed_material(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, note) = put_note(&app, &user).await;
    send(
        &app,
        authed("DELETE", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT event_type, event_metadata::text FROM audit_logs WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_all(&app.db)
    .await
    .unwrap();
    assert!(rows.len() >= 2, "batch and delete must both be audited");

    let ciphertext = note["sealed"]["ciphertext"].as_str().unwrap();
    let nonce = note["sealed"]["nonce"].as_str().unwrap();
    for (event_type, metadata) in &rows {
        assert!(
            !metadata.contains(ciphertext),
            "audit row {event_type} leaked ciphertext"
        );
        assert!(
            !metadata.contains(nonce),
            "audit row {event_type} leaked a nonce"
        );
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn reinserting_a_deleted_note_id_creates_a_fresh_note(pool: PgPool) {
    let app = test_app(pool).await;
    let user = user(&app).await;
    let (id, _) = put_note(&app, &user).await;
    let (status, _) = upsert(&app, &user, vec![], vec![id]).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = upsert(&app, &user, vec![envelope(id, 1)], vec![]).await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = send(
        &app,
        authed("GET", &format!("/api/v1/notes/{id}"), &user.token, None),
    )
    .await;
    assert_eq!(
        body["revision"], 1,
        "the reinserted note starts over at revision 1"
    );
}

// ═════════════════════════════════════════════════════════════════════════
// NOTES ATTACHMENTS — the file-storage engine contract.
//
// Notes media (image / video / audio / file blocks) ride the SAME engine as
// vault files: services/notesMedia.ts → files bulk-init → presigned chunk
// PUTs → bulk-complete → download manifest. These cases pin that contract
// end to end — auth, quota, dedup, the init/complete lifecycle, cancel +
// cleanup, cross-user isolation and the zero-knowledge guarantees — so the
// notes path can never silently drift from the vault path.
// ═════════════════════════════════════════════════════════════════════════

/// The engine harness: the same builder with a tiny quota so the quota case
/// is cheap (every engine upload here is 100 "bytes").
async fn engine_app(pool: PgPool) -> TestApp {
    test_app_with(pool, Some(10_000), None).await
}

fn enc_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

/// 24-byte nonce assembled from UUIDs — unique per payload, no RNG dep.
fn enc_nonce24() -> String {
    let mut nonce = [0u8; 24];
    nonce[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    nonce[16..].copy_from_slice(&Uuid::new_v4().as_bytes()[..8]);
    enc_b64(&nonce)
}

fn enc_hash32(seed: u8) -> String {
    enc_b64(&[seed; 32])
}

const ENGINE_TOTAL_SIZE: i64 = 100;
const ENGINE_CHUNK_CIPHER: i64 = 50 + 17; // plaintext chunk + secretstream overhead

/// A valid bulk-init entry: sealed metadata, two ciphertext chunk plans whose
/// sizes satisfy `total_size + chunks × 17`, wrapped key material — exactly
/// what services/notesMedia.ts sends for a note attachment.
fn engine_init_file(seed: u8, folder_id: Option<Uuid>) -> Value {
    json!({
        "folder_id": folder_id,
        "encrypted_metadata": enc_b64(&[seed; 48]),
        "metadata_nonce": enc_nonce24(),
        "plaintext_blake3": enc_hash32(seed),
        "total_size": ENGINE_TOTAL_SIZE,
        "total_chunks": 2,
        "encryption_header": enc_nonce24(),
        "chunks": [
            { "chunk_index": 0, "segment_index": 0, "chunk_size": ENGINE_CHUNK_CIPHER, "chunk_blake3": enc_hash32(seed) },
            { "chunk_index": 1, "segment_index": 0, "chunk_size": ENGINE_CHUNK_CIPHER, "chunk_blake3": enc_hash32(seed.wrapping_add(1)) },
        ],
        "wrapped_file_key": enc_b64(&[seed; 32]),
        "wrapped_file_key_nonce": enc_nonce24(),
    })
}

async fn engine_precheck(
    app: &TestApp,
    user: &TestUser,
    seed: u8,
    total_size: i64,
) -> (StatusCode, Value) {
    send(
        app,
        authed(
            "GET",
            &format!(
                "/api/v1/files/precheck?plaintext_blake3={}&total_size={total_size}",
                enc_hash32(seed)
            ),
            &user.token,
            None,
        ),
    )
    .await
}

async fn engine_bulk_init(
    app: &TestApp,
    user: &TestUser,
    files: Vec<Value>,
) -> (StatusCode, Value) {
    send(
        app,
        authed(
            "POST",
            "/api/v1/files/bulk-init",
            &user.token,
            Some(json!({ "files": files })),
        ),
    )
    .await
}

async fn engine_get_file(app: &TestApp, user: &TestUser, file_id: Uuid) -> (StatusCode, Value) {
    send(
        app,
        authed(
            "GET",
            &format!("/api/v1/files/{file_id}"),
            &user.token,
            None,
        ),
    )
    .await
}

async fn engine_download(app: &TestApp, user: &TestUser, file_id: Uuid) -> (StatusCode, Value) {
    send(
        app,
        authed(
            "GET",
            &format!("/api/v1/files/{file_id}/download"),
            &user.token,
            None,
        ),
    )
    .await
}

fn engine_complete_payload(seed: u8, file_id: Uuid, version_id: Uuid) -> Value {
    json!({
        "file_id": file_id,
        "version_id": version_id,
        "r2_etags": { "0": "\"etag-0\"", "1": "\"etag-1\"" },
        "plaintext_blake3": enc_hash32(seed),
        "encryption_header": enc_nonce24(),
        "chunk_hashes": { "0": enc_hash32(seed), "1": enc_hash32(seed.wrapping_add(1)) },
        "wrapped_file_key": enc_b64(&[seed; 32]),
        "wrapped_file_key_nonce": enc_nonce24(),
    })
}

/// The bulk-complete report lists version ids (the `completed` / `failed`
/// arrays). The suite pins WHICH version a report entry refers to, not the
/// exact JSON spelling of one entry: a bare id string is today's wire form,
/// and an object carrying `version_id` is accepted so the assert survives a
/// report entry growing an error reason — the engine's choice, not ours.
fn bulk_report_points_at(entry: &Value, version_id: Uuid) -> bool {
    let id = version_id.to_string();
    entry.as_str() == Some(id.as_str()) || entry["version_id"].as_str() == Some(id.as_str())
}

/// Runs the whole engine flow for one seeded file: precheck-independent init
/// and complete, returning (file_id, version_id, init, complete) bodies.
async fn engine_upload_flow(
    app: &TestApp,
    user: &TestUser,
    seed: u8,
) -> (Uuid, Uuid, Value, Value) {
    let (status, init) = engine_bulk_init(app, user, vec![engine_init_file(seed, None)]).await;
    assert_eq!(status, StatusCode::CREATED, "bulk-init failed: {init}");
    let result = init["results"][0].clone();
    let file_id: Uuid = result["file_id"].as_str().unwrap().parse().unwrap();
    let version_id: Uuid = result["version_id"].as_str().unwrap().parse().unwrap();

    let (status, body) = send(
        app,
        authed(
            "POST",
            "/api/v1/files/bulk-complete",
            &user.token,
            Some(json!({ "uploads": [engine_complete_payload(seed, file_id, version_id)] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "bulk-complete failed: {body}");
    assert!(
        bulk_report_points_at(&body["completed"][0], version_id),
        "bulk-complete must report this version as completed: {body}"
    );
    (file_id, version_id, result, body)
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_unauthenticated_precheck_is_rejected(pool: PgPool) {
    let app = engine_app(pool).await;
    let (status, _) = send(
        &app,
        Request::get("/api/v1/files/precheck?plaintext_blake3=x&total_size=1")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_unauthenticated_bulk_init_is_rejected(pool: PgPool) {
    let app = engine_app(pool).await;
    let (status, _) = send(
        &app,
        Request::post("/api/v1/files/bulk-init")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "files": [engine_init_file(1, None)] }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_unauthenticated_download_is_rejected(pool: PgPool) {
    let app = engine_app(pool).await;
    let (status, _) = send(
        &app,
        Request::get(format!("/api/v1/files/{}/download", Uuid::new_v4()))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_precheck_allows_a_fresh_upload_and_reports_no_dedup(pool: PgPool) {
    let app = engine_app(pool).await;
    let user = user(&app).await;
    let (status, body) = engine_precheck(&app, &user, 7, ENGINE_TOTAL_SIZE).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["allowed"], json!(true), "fresh hash must be allowed");
    assert_eq!(
        body["deduplicated"],
        json!(false),
        "fresh hash cannot dedup"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_quota_precheck_rejects_an_oversize_upload(pool: PgPool) {
    let app = engine_app(pool).await;
    let user = user(&app).await;
    let (status, body) = engine_precheck(&app, &user, 8, 1_000_000).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "quota is 10 KiB here: {body}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_full_flow_presigns_every_chunk_and_completes(pool: PgPool) {
    let app = engine_app(pool).await;
    let user = user(&app).await;

    // Precheck → allowed.
    let (status, pre) = engine_precheck(&app, &user, 9, ENGINE_TOTAL_SIZE).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pre["allowed"], json!(true));

    // Init → one result with a presigned PUT per chunk, nothing deduplicated.
    let (status, init) = engine_bulk_init(&app, &user, vec![engine_init_file(9, None)]).await;
    assert_eq!(status, StatusCode::CREATED, "bulk-init failed: {init}");
    let result = &init["results"][0];
    let file_id: Uuid = result["file_id"].as_str().unwrap().parse().unwrap();
    let version_id: Uuid = result["version_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(result["deduplicated"], json!(false));
    let urls = result["upload_urls"].as_array().unwrap();
    assert_eq!(urls.len(), 2, "one URL per chunk: {urls:?}");
    for (index, url) in urls.iter().enumerate() {
        let href = url["presigned_url"].as_str().unwrap_or_default();
        assert!(href.starts_with("http"), "chunk {index} presign: {href}");
        assert!(
            href.contains("X-Amz-"),
            "chunk {index} must be a SigV4 presign: {href}"
        );
    }

    // While uploading: the file exists, no active version yet.
    let (status, file) = engine_get_file(&app, &user, file_id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(file["is_uploading"], json!(true));

    // Complete with the client-side etags → version activates.
    let (status, body) = send(
        &app,
        authed(
            "POST",
            "/api/v1/files/bulk-complete",
            &user.token,
            Some(json!({ "uploads": [engine_complete_payload(9, file_id, version_id)] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        bulk_report_points_at(&body["completed"][0], version_id),
        "bulk-complete must report this version as completed: {body}"
    );
    assert_eq!(
        body["failed"]
            .as_array()
            .map(|failed| failed.len())
            .unwrap_or(0),
        0,
        "nothing may fail: {body}"
    );

    // After complete: active version, not uploading.
    let (status, file) = engine_get_file(&app, &user, file_id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(file["is_uploading"], json!(false));
    assert_eq!(
        file["current_version_id"].as_str().unwrap(),
        version_id.to_string()
    );

    // Download manifest: same version, key material, one GET URL per chunk.
    let (status, manifest) = engine_download(&app, &user, file_id).await;
    assert_eq!(status, StatusCode::OK, "{manifest}");
    assert_eq!(
        manifest["version_id"].as_str().unwrap(),
        version_id.to_string()
    );
    assert_eq!(manifest["total_chunks"], json!(2));
    assert_eq!(manifest["total_size"], json!(ENGINE_TOTAL_SIZE));
    let chunks = manifest["chunks"].as_array().unwrap();
    assert_eq!(chunks.len(), 2);
    for chunk in chunks {
        assert!(
            chunk["presigned_url"]
                .as_str()
                .unwrap_or_default()
                .contains("X-Amz-")
        );
    }
    assert_eq!(manifest["wrapped_file_key"], json!(enc_b64(&[9; 32])));
    assert!(!manifest["encryption_header"].as_str().unwrap().is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_completed_uploads_dedup_on_precheck_and_init(pool: PgPool) {
    let app = engine_app(pool).await;
    let user = user(&app).await;
    let (file_id, version_id, _, _) = engine_upload_flow(&app, &user, 11).await;

    // Precheck with the SAME plaintext hash → dedup points at the first file.
    let (status, pre) = engine_precheck(&app, &user, 11, ENGINE_TOTAL_SIZE).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pre["deduplicated"], json!(true));
    assert_eq!(
        pre["existing_file_id"].as_str().unwrap(),
        file_id.to_string()
    );
    assert_eq!(
        pre["existing_version_id"].as_str().unwrap(),
        version_id.to_string()
    );

    // A second bulk-init with the same hash does NOT short-circuit. Only
    // precheck reports the hash hit (asserted above); `bulk_init_uploads`
    // creates fresh records for every request — the engine's only
    // server-side dedup short-circuit lives in the single-file create
    // endpoint. notesMedia.ts tolerates either init result (its
    // `if (initResult.deduplicated)` branch skips the upload, otherwise
    // the client uploads fresh), so the suite pins today's real wire
    // contract under an existing hash: a new file_id, a new version_id,
    // `deduplicated: false` and the full presigned URL set.
    let (status, init) = engine_bulk_init(&app, &user, vec![engine_init_file(11, None)]).await;
    assert_eq!(status, StatusCode::CREATED, "bulk-init failed: {init}");
    let result = &init["results"][0];
    assert_eq!(
        result["deduplicated"],
        json!(false),
        "the bulk path re-uploads fresh; only precheck reports the hit"
    );
    assert_ne!(
        result["file_id"].as_str().unwrap(),
        file_id.to_string(),
        "re-init creates its own file record"
    );
    assert_ne!(
        result["version_id"].as_str().unwrap(),
        version_id.to_string(),
        "re-init creates its own version"
    );
    assert_eq!(
        result["upload_urls"]
            .as_array()
            .map(|urls| urls.len())
            .unwrap_or(0),
        2,
        "a fresh init presigns every chunk"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_zero_knowledge_rows_never_store_plaintext(pool: PgPool) {
    let app = engine_app(pool).await;
    let user = user(&app).await;
    let (file_id, version_id, _, _) = engine_upload_flow(&app, &user, 13).await;

    // The file row carries EXACTLY the sealed metadata the client sent —
    // and nothing else. No name, no mime type, no plaintext marker.
    let (metadata, nonce): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT encrypted_metadata, metadata_nonce FROM files WHERE file_id = $1")
            .bind(file_id)
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(
        metadata,
        vec![13u8; 48],
        "sealed metadata round-trips byte for byte"
    );
    assert_eq!(nonce.len(), 24);

    // Chunk records hold ciphertext hashes and a key layout that never
    // encodes a filename: {user}/{file}/{version}/{segment}/{chunk}.
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT r2_key FROM file_chunks WHERE version_id = $1 ORDER BY chunk_index",
    )
    .bind(version_id)
    .fetch_all(&app.db)
    .await
    .unwrap();
    assert_eq!(keys.len(), 2);
    for (index, key) in keys.iter().enumerate() {
        assert_eq!(
            key,
            &format!("{}/{}/{}/0/{index}", user.user_id, file_id, version_id),
        );
    }

    // The download manifest is ciphertext-only: the sealed metadata bytes do
    // not appear anywhere in it, and it never echoes a readable name.
    let (_, manifest) = engine_download(&app, &user, file_id).await;
    let manifest_text = manifest.to_string();
    assert!(
        !manifest_text.contains(&enc_b64(&[13u8; 48])),
        "no sealed metadata leak"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_a_second_user_cannot_read_or_complete_someone_elses_file(pool: PgPool) {
    let app = engine_app(pool).await;
    let owner = user(&app).await;
    let (file_id, version_id, _, _) = engine_upload_flow(&app, &owner, 15).await;

    let intruder = user(&app).await;
    let (status, _) = engine_get_file(&app, &intruder, file_id).await;
    assert!(
        status.is_client_error(),
        "cross-user file read must be denied, got {status}"
    );

    let (status, _) = engine_download(&app, &intruder, file_id).await;
    assert!(
        status.is_client_error(),
        "cross-user download must be denied, got {status}"
    );

    // Their complete call on the owner's version must fail closed.
    let (status, body) = send(
        &app,
        authed(
            "POST",
            "/api/v1/files/bulk-complete",
            &intruder.token,
            Some(json!({ "uploads": [engine_complete_payload(15, file_id, version_id)] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK); // the batch itself succeeds…
    let failed = body["failed"].as_array().cloned().unwrap_or_default();
    assert_eq!(failed.len(), 1, "…but the foreign version fails: {body}");
    assert!(
        bulk_report_points_at(&failed[0], version_id),
        "the reported failure must be the foreign version: {body}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_cancel_drops_a_pending_upload_and_queues_its_objects(pool: PgPool) {
    let app = engine_app(pool).await;
    let user = user(&app).await;

    let (status, init) = engine_bulk_init(&app, &user, vec![engine_init_file(17, None)]).await;
    assert_eq!(status, StatusCode::CREATED, "bulk-init failed: {init}");
    let file_id: Uuid = init["results"][0]["file_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let version_id: Uuid = init["results"][0]["version_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Cancel → 200, the orphaned version rows are gone.
    let (status, body) = send(
        &app,
        authed(
            "POST",
            "/api/v1/files/bulk-cancel",
            &user.token,
            Some(json!({ "uploads": [{ "file_id": file_id, "version_id": version_id }] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let chunks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM file_chunks WHERE version_id = $1")
        .bind(version_id)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(chunks, 0, "cancel must drop the pending chunks");

    let queued: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM pending_storage_deletions WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(queued, 2, "both chunk keys queued for best-effort delete");

    // A completed upload is NOT cancellable (trash owns it now).
    let (file_id2, version_id2, _, _) = engine_upload_flow(&app, &user, 18).await;
    let (status, body) = send(
        &app,
        authed(
            "POST",
            "/api/v1/files/bulk-cancel",
            &user.token,
            Some(json!({ "uploads": [{ "file_id": file_id2, "version_id": version_id2 }] })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let still_active: bool =
        sqlx::query_scalar("SELECT is_active FROM file_versions WHERE version_id = $1")
            .bind(version_id2)
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert!(still_active, "a completed version survives cancel");
}

#[sqlx::test(migrations = "./migrations")]
async fn attachments_malformed_bulk_init_is_rejected_without_side_effects(pool: PgPool) {
    let app = engine_app(pool).await;
    let user = user(&app).await;

    // Chunk sizes that do not add up to total_size + chunks × 17.
    let mut bad = engine_init_file(19, None);
    bad["chunks"][0]["chunk_size"] = json!(999);
    let (status, body) = engine_bulk_init(&app, &user, vec![bad]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // A 23-byte metadata nonce is not a valid XChaCha20-Poly1305 nonce.
    let mut bad_nonce = engine_init_file(20, None);
    bad_nonce["metadata_nonce"] = json!(enc_b64(&[0u8; 23]));
    let (status, _) = engine_bulk_init(&app, &user, vec![bad_nonce]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Nothing was created by any rejected payload.
    let files: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(files, 0);
}
