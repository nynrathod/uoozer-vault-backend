//! Files: encrypted blob storage with chunked, resumable, versioned uploads.
//!
//! Layout: `dto` (wire format + validation), `handlers`/`routes` (HTTP
//! surface), `service/` (business logic split by upload, download and
//! deletion), `cleanup` (background maintenance worker). Chunk-level
//! endpoints live here too — chunks are the transport detail of a file
//! version, not a separate domain.

pub mod cleanup;
pub mod dto;
pub mod handlers;
pub mod routes;
pub mod service;
