//! In-process event hub for per-user SSE fan-out.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use tokio::sync::broadcast;
use uuid::Uuid;

/// A change event delivered to a user's connected devices over SSE.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SyncEvent {
    pub seq: u64,
    pub event_type: String,
    pub resource_type: String,
    pub resource_id: Uuid,
    pub payload: serde_json::Value,
}

impl SyncEvent {
    /// Builds an event; `seq` is assigned by [`SyncHub::publish`].
    pub fn new(
        event_type: impl Into<String>,
        resource_type: impl Into<String>,
        resource_id: Uuid,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            seq: 0,
            event_type: event_type.into(),
            resource_type: resource_type.into(),
            resource_id,
            payload,
        }
    }
}

#[derive(Clone, Default)]
pub struct SyncHub {
    inner: Arc<HubInner>,
}

struct HubInner {
    channels: DashMap<Uuid, broadcast::Sender<SyncEvent>>,
    seq: AtomicU64,
}

impl Default for HubInner {
    fn default() -> Self {
        Self {
            channels: DashMap::new(),
            seq: AtomicU64::new(0),
        }
    }
}

impl SyncHub {
    /// Returns the per-user broadcast channel, creating it on first use.
    /// Channels are cheap (capacity-bound ring buffers) and are keyed by
    /// user, so they never leak across accounts.
    pub fn channel(&self, user_id: Uuid) -> broadcast::Sender<SyncEvent> {
        self.inner
            .channels
            .entry(user_id)
            .or_insert_with(|| broadcast::channel(100).0)
            .clone()
    }

    /// Assigns the next sequence number and delivers the event to every
    /// subscriber of `user_id`. Sending is best-effort: a user with no
    /// live SSE connection simply drops the event (they will refetch on
    /// next load).
    pub fn publish(&self, user_id: Uuid, event: SyncEvent) {
        let seq = self.inner.seq.fetch_add(1, Ordering::SeqCst);
        let event = SyncEvent { seq, ..event };

        if let Some(tx) = self.inner.channels.get(&user_id) {
            let _ = tx.send(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn publish_assigns_monotonic_sequence_numbers() {
        let hub = SyncHub::default();
        let user = Uuid::new_v4();
        let mut rx = hub.channel(user).subscribe();

        hub.publish(
            user,
            SyncEvent::new("created", "note", Uuid::new_v4(), serde_json::json!({})),
        );
        hub.publish(
            user,
            SyncEvent::new("updated", "note", Uuid::new_v4(), serde_json::json!({})),
        );

        let first = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        assert_eq!(first.seq, 0);
        assert_eq!(second.seq, 1);
    }

    #[tokio::test]
    async fn events_never_cross_users() {
        let hub = SyncHub::default();
        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();

        let mut bob_rx = hub.channel(bob).subscribe();
        hub.publish(
            alice,
            SyncEvent::new("created", "note", Uuid::new_v4(), serde_json::json!({})),
        );

        assert!(bob_rx.try_recv().is_err());
    }
}
