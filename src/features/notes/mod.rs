//! Notes: zero-knowledge note storage.
//!
//! A note on the wire is an envelope: client-encrypted content plus the
//! small set of non-sensitive flags the server needs to list, order and
//! trash notes without ever seeing their contents.

pub mod dto;
pub mod handlers;
pub mod routes;
pub mod service;
#[cfg(test)]
mod tests;

pub use dto::{NoteBatch, NoteEnvelope, NotesListResponse};
