//! Binary entry point: resolve configuration, start the server.

use std::sync::Arc;

use uoozer_vault_backend::app_state::AppState;
use uoozer_vault_backend::config::Settings;
use uoozer_vault_backend::core::crypto::JwtKeyPair;
use uoozer_vault_backend::core::db;
use uoozer_vault_backend::run;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Load .env before loading settings.
    let _ = dotenvy::dotenv();

    // ── Configuration (validated: refuses insecure production setups) ──
    let settings = Settings::load()?;
    init_tracing(&settings);

    tracing::info!(
        environment = ?settings.environment,
        "starting Uoozer Vault backend"
    );

    // ── JWT signing key ────────────────────────────────────────
    // Exactly one dev-key path: when the PEM is unset (or "dev") in
    // development, reuse the persisted dev key or generate a new one. This
    // runs before the settings are frozen behind an Arc.
    let jwt_keys = Arc::new(resolve_jwt_keypair(&settings)?);

    // ── Database ────────────────────────────────────────────────
    let db_pool = db::create_pool(&settings.database).await?;
    sqlx::migrate!("./migrations").run(&db_pool).await?;
    tracing::info!("database migrations applied");

    // ── Application state & server ─────────────────────────────
    let settings = Arc::new(settings);
    let addr = settings.server.socket_addr();
    let state = AppState::new(settings, db_pool, jwt_keys).await?;

    tracing::info!(%addr, "server listening");

    run(state, addr).await?;

    Ok(())
}

/// Resolves the signing key. Production requires a real PEM (enforced by
/// `Settings::validate`); development falls back to a persisted dev key so
/// restarts do not invalidate every session.
fn resolve_jwt_keypair(settings: &Settings) -> anyhow::Result<JwtKeyPair> {
    if !settings.jwt_private_key_pem.is_empty() && settings.jwt_private_key_pem != "dev" {
        return JwtKeyPair::from_pem(&settings.jwt_private_key_pem, &settings.jwt.issuer)
            .map_err(Into::into);
    }

    let dev_key_path = std::path::Path::new("dev_jwt_key.pem");
    let pem = match std::fs::read_to_string(dev_key_path) {
        Ok(existing) => {
            tracing::info!("reusing persisted dev JWT signing key");
            existing
        }
        Err(_) => {
            let pem = JwtKeyPair::generate_dev_pem();
            std::fs::write(dev_key_path, &pem)?;
            tracing::info!("generated and persisted new dev JWT signing key");
            pem
        }
    };

    Ok(JwtKeyPair::from_pem(&pem, &settings.jwt.issuer)?)
}

fn init_tracing(settings: &Settings) {
    use tracing_subscriber::{EnvFilter, fmt};

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    if settings.environment.is_production() {
        fmt()
            .with_env_filter(env_filter)
            .json()
            .with_current_span(true)
            .init();
    } else {
        fmt()
            .with_env_filter(env_filter)
            .pretty()
            .with_target(false)
            .init();
    }
}
