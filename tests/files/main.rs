//! Files API tests: CRUD, upload lifecycle, chunks, downloads, bulk ops,
//! trash, the cleanup worker and security-regression coverage.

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
mod security_regressions;
mod trash_purge;
mod upload_edge_cases;
mod upload_validation;
