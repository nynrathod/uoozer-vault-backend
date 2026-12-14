//! Notes feature: zero-knowledge note storage.
//!
//! Layout follows the shared feature template — `dto` (wire format +
//! validation), `service` (storage logic), `handlers` and `routes` (HTTP
//! surface), `tests` (unit suite; the DB-backed API suite lives in
//! `tests/notes_api.rs`). New encrypted workspaces (chat, tasks, ...) can
//! copy this module and reuse `core::sealed` for their blob validation.

pub mod dto;
pub mod handlers;
pub mod routes;
pub mod service;
#[cfg(test)]
mod tests;

pub use dto::{NoteBatch, NoteEnvelope, NotesListResponse};
