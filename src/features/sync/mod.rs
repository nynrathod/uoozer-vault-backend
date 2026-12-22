//! Real-time sync: server-sent events fanned out to a user's connected
//! devices.
//!
//! The [`SyncHub`] is the single publication path for change events. Every
//! feature (files, folders, notes) publishes through it, which guarantees
//! one sequence counter and one delivery behavior for all resource types.
//!
//! Delivery is in-process only. The service is deployed on a single Cloud
//! Run instance (max-instances 1), which keeps the free-tier footprint and
//! makes every SSE subscriber reachable from every request. If horizontal
//! scaling is ever introduced, fan-out must gain a cross-instance transport
//! (e.g. Postgres LISTEN/NOTIFY) — until then, do not raise max-instances
//! or events will be missed on other instances.

pub mod handlers;
pub mod hub;
pub mod routes;

pub use hub::{SyncEvent, SyncHub};
