//! End-to-end flows. Storage-dependent tests require RUN_E2E_STORAGE_TESTS=1
//! and a reachable MinIO (docker compose up minio).

#[path = "../common/mod.rs"]
mod common;

mod chunk_etag;
mod concurrency;
mod full_flows;
mod real_storage;
