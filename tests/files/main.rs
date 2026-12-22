//! Files API tests: CRUD, upload lifecycle, chunks, downloads, bulk ops,
//! trash and the cleanup worker.

#[path = "../common/mod.rs"]
mod common;

mod bulk;
mod bulk_ownership;
mod cancel_cleanup;
mod chunk_verification;
mod chunks;
mod cleanup;
mod crud;
mod delete_idempotent;
mod download;
mod edge_cases;
mod trash_purge;
mod upload_edge_cases;
mod upload_validation;
