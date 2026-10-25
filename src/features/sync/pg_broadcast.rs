//! Cross-instance SSE fan-out via Postgres LISTEN/NOTIFY.
//! The in-process DashMap only reached clients on the same instance;
//! pg_notify bridges all Cloud Run instances.

use crate::app_state::AppState;
use sqlx::postgres::PgListener;
use tracing::{error, warn};

const CHANNEL: &str = "uoozer_sync_events";

/// Spawn once per process at startup (called from lib.rs `run`).
pub async fn spawn_pg_bridge(state: AppState) {
    let mut listener = match PgListener::connect_with(&state.db).await {
        Ok(l) => l,
        Err(e) => {
            error!(error = ?e, "pg_broadcast: LISTEN connect failed — SSE stays single-instance");
            return;
        }
    };
    if let Err(e) = listener.listen(CHANNEL).await {
        error!(error = ?e, "pg_broadcast: LISTEN subscribe failed");
        return;
    }

    tokio::spawn(async move {
        loop {
            match listener.recv().await {
                Ok(notification) => {
                    let Ok(wire) =
                        serde_json::from_str::<crate::app_state::WireEvent>(notification.payload())
                    else {
                        warn!("pg_broadcast: malformed notification payload");
                        continue;
                    };
                    // Skip our own notifications — already delivered locally.
                    if wire.origin == state.instance_id {
                        continue;
                    }
                    if let Some(tx) = state.sse_channels.get(&wire.user_id) {
                        let _ = tx.send(wire.event);
                    }
                }
                Err(e) => {
                    warn!(error = ?e, "pg_broadcast: recv error — reconnecting");
                    let mut reconnected = false;
                    // listen() takes &mut self — the binding must be `mut l`.
                    if let Ok(mut l) = PgListener::connect_with(&state.db).await {
                        if l.listen(CHANNEL).await.is_ok() {
                            listener = l;
                            reconnected = true;
                        }
                    }
                    if !reconnected {
                        // Postgres still unreachable — sleep so we don't
                        // hot-loop reconnect attempts.
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                }
            }
        }
    });
}
