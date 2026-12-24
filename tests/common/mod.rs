use reqwest::Client;
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use uoozer_vault_backend::app_state::AppState;
use uoozer_vault_backend::build_router;
use uoozer_vault_backend::config::Settings;

pub const API: &str = "/api/v1";

/// Resolves the database the integration suite runs on. The URL must come
/// from the environment (`TEST_DATABASE_URL`, or `.env.test` which the
/// harness loads below): there is deliberately no default, because the
/// suite truncates every table in the database it connects to. Any database
/// whose name is not clearly a throwaway test database is refused. This
/// runs before any connection, migration or truncate, so the suite can
/// never wipe real data regardless of how the environment is configured.
fn resolve_test_database_url() -> String {
    let url = std::env::var("TEST_DATABASE_URL").unwrap_or_default();
    if url.trim().is_empty() {
        panic!(
            "TEST_DATABASE_URL is not set: the test suite refuses to guess a \
             database because it truncates every table in the one it connects \
             to.\nSet it in .env.test or the environment to a throwaway \
             database whose name contains `test`, for example \
             postgres://postgres:postgres@localhost:5432/uoozer_vault_test. \
             See .env.test.example for a template."
        );
    }
    let name = database_name(&url).unwrap_or_default();
    if !name.to_ascii_lowercase().contains("test") {
        panic!(
            "refusing to run the test suite against database `{name}`: \
             the suite truncates every table in it.\nSet TEST_DATABASE_URL to \
             a throwaway database whose name contains `test`."
        );
    }
    url
}

/// `postgres://user:pass@host:port/dbname?params` → `dbname`.
fn database_name(url: &str) -> Option<&str> {
    url.rsplit_once('/')?.1.split('?').next()
}

/// Creates the test database named by `TEST_DATABASE_URL` if the server does
/// not have it yet, so a fresh checkout can run the suite without manual
/// setup. Best effort: only fatal if the subsequent connect fails too.
/// Connection options (query parameters) are preserved on the administrative
/// connection.
async fn ensure_database_exists(db_url: &str) {
    let Some((prefix, rest)) = db_url.rsplit_once('/') else {
        return;
    };
    let (name, query) = match rest.split_once('?') {
        Some((name, query)) => (name, Some(query)),
        None => (rest, None),
    };
    if name.is_empty() {
        return;
    }
    let admin_url = match query {
        Some(query) => format!("{prefix}/postgres?{query}"),
        None => format!("{prefix}/postgres"),
    };
    let Ok(pool) = PgPool::connect(&admin_url).await else {
        return;
    };
    let escaped = name.replace('"', "\"\"");
    if let Err(e) = sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"CREATE DATABASE "{escaped}""#
    )))
    .execute(&pool)
    .await
    {
        let msg = e.to_string();
        if !msg.contains("already exists") {
            eprintln!("warning: could not create test database `{name}`: {msg}");
        }
    }
}

pub struct TestServer {
    pub client: Client,
    pub addr: SocketAddr,
}

impl TestServer {
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

/// This guard holds a Postgres advisory lock.
/// It prevents parallel test runners (like nextest) from deadlocking.
pub struct TestGuard {
    _conn: sqlx::pool::PoolConnection<sqlx::Postgres>,
}

impl Drop for TestGuard {
    fn drop(&mut self) {
        // Connection drops here, automatically releasing the advisory lock
    }
}

#[allow(dead_code)]
pub async fn setup_app() -> (TestServer, PgPool, TestGuard) {
    dotenvy::from_filename(".env.test").ok();

    let db_url = resolve_test_database_url();
    ensure_database_exists(&db_url).await;

    unsafe {
        std::env::set_var("DATABASE_URL", &db_url);
        std::env::set_var("JWT_PRIVATE_KEY_PEM", "dev");
        std::env::set_var(
            "PRELOGIN_PEPPER",
            "test_pepper_only_for_tests_DO_NOT_USE_IN_PROD",
        );
    }

    let pool = PgPool::connect(&db_url)
        .await
        .expect("Failed to connect to test DB");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Failed to run migrations");

    let mut lock_conn = pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(20240101)")
        .execute(&mut *lock_conn)
        .await
        .expect("Failed to acquire advisory lock");

    sqlx::query(
        "TRUNCATE TABLE audit_logs, file_chunks, file_versions, files, folders, notes, item_shares, pending_signups, pending_storage_deletions, sessions, devices, users CASCADE"
    )
    .execute(&pool)
    .await
    .expect("Failed to truncate tables");

    let mut settings = Settings::load().expect("Failed to load Settings");

    settings.argon2.m_cost = 4096;
    settings.argon2.t_cost = 1;
    settings.bcrypt.cost = 4;

    settings.rate_limit.auth_per_minute = 5;
    settings.rate_limit.api_per_minute = 10;

    // Same origin the notes fixture pins: keeps the suite independent of
    // any local .env files.
    settings.cors.allowed_origins = vec!["http://127.0.0.1:5173".to_string()];

    // If this env var is set, use real MinIO for E2E tests
    if std::env::var("RUN_E2E_STORAGE_TESTS").is_ok() {
        settings.r2.access_key_id = "minioadmin".to_string();
        settings.r2.secret_access_key = "minioadmin".to_string();
        settings.r2.bucket = "uoozer-vault".to_string();
        settings.r2.endpoint = "http://localhost:9000".to_string();
    } else {
        settings.r2.access_key_id = String::new();
        settings.r2.secret_access_key = String::new();
    }

    let settings = Arc::new(settings);
    // Tests sign tokens with an ephemeral dev key (JWT_PRIVATE_KEY_PEM=dev
    // above); no key file is written.
    let jwt_keys = Arc::new(
        uoozer_vault_backend::core::crypto::JwtKeyPair::generate_dev_keypair(&settings.jwt.issuer),
    );
    let state = AppState::new(settings, pool.clone(), jwt_keys)
        .await
        .expect("Failed to create AppState");

    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    (
        TestServer { client, addr },
        pool,
        TestGuard { _conn: lock_conn },
    )
}

#[allow(dead_code)]
pub async fn signup_full(server: &TestServer, email: &str) -> (String, String, String, String) {
    use serde_json::json;

    let init_resp = server
        .client
        .post(server.url(&format!("{API}/auth/signup/init")))
        .json(&json!({ "email": email }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status(), http::StatusCode::OK);
    let init_body: serde_json::Value = init_resp.json().await.unwrap();
    let token = init_body["signup_token"].as_str().unwrap().to_string();

    let mut payload = factory::signup_complete_req(email);
    payload["signup_token"] = json!(token);

    let resp = server
        .client
        .post(server.url(&format!("{API}/auth/signup/complete")))
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::CREATED);

    let body: serde_json::Value = resp.json().await.unwrap();
    let access = body["access_token"].as_str().unwrap().to_string();
    let refresh = body["refresh_token"].as_str().unwrap().to_string();
    let auth_key = payload["auth_key"].as_str().unwrap().to_string();

    (access, refresh, email.to_string(), auth_key)
}

#[allow(dead_code)]
pub mod assertions;

#[allow(dead_code)]
pub mod factory;
