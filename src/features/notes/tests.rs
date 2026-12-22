//! Unit tests for the notes wire format.
//! These run without a database; the end-to-end suite lives in
//! `tests/notes_api.rs` and runs on the standard `DATABASE_URL` through
//! `#[sqlx::test]` — fresh scratch database per test, dropped afterwards.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use uuid::Uuid;
use validator::Validate;

use crate::core::error::AppError;
use crate::core::sealed::{SEALED_ALGORITHM_XCHACHA20_POLY1305, SealedBlob};
use crate::features::notes::dto::{MAX_NOTES_PER_BATCH, NoteBatch, NoteEnvelope};

fn sealed(ciphertext_len: usize, nonce: [u8; 24]) -> SealedBlob {
    SealedBlob {
        version: 1,
        algorithm: SEALED_ALGORITHM_XCHACHA20_POLY1305.to_string(),
        ciphertext: B64.encode(vec![9u8; ciphertext_len]),
        nonce: B64.encode(nonce),
    }
}

fn envelope(id: Uuid, revision: i64) -> NoteEnvelope {
    let now = Utc::now();
    NoteEnvelope {
        id,
        sealed: sealed(64, [3u8; 24]),
        folder_id: None,
        parent_note_id: None,
        order: 0.0,
        starred: false,
        pinned: false,
        trashed: false,
        created_at: now,
        updated_at: now,
        revision,
    }
}

mod envelope_validation {
    use super::*;

    #[test]
    fn accepts_a_well_formed_envelope() {
        assert!(envelope(Uuid::new_v4(), 1).validate().is_ok());
    }

    #[test]
    fn rejects_self_parent() {
        let id = Uuid::new_v4();
        let mut note = envelope(id, 1);
        note.parent_note_id = Some(id);
        match note.validate() {
            Err(AppError::BadRequest(msg)) => assert!(msg.contains("own parent")),
            other => panic!("expected BadRequest, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn rejects_nan_order() {
        let mut note = envelope(Uuid::new_v4(), 1);
        note.order = f64::NAN;
        assert!(note.validate().is_err());
    }

    #[test]
    fn rejects_infinite_order() {
        let mut note = envelope(Uuid::new_v4(), 1);
        note.order = f64::INFINITY;
        assert!(note.validate().is_err());
    }

    #[test]
    fn rejects_zero_revision() {
        assert!(envelope(Uuid::new_v4(), 0).validate().is_err());
    }

    #[test]
    fn rejects_negative_revision() {
        assert!(envelope(Uuid::new_v4(), -3).validate().is_err());
    }

    #[test]
    fn rejects_updated_before_created() {
        let mut note = envelope(Uuid::new_v4(), 1);
        note.created_at = Utc::now();
        note.updated_at = Utc::now() - Duration::seconds(10);
        assert!(note.validate().is_err());
    }

    #[test]
    fn accepts_updated_equal_created() {
        let now = Utc::now();
        let mut note = envelope(Uuid::new_v4(), 1);
        note.created_at = now;
        note.updated_at = now;
        assert!(note.validate().is_ok());
    }

    #[test]
    fn rejects_foreign_parent_only_via_integrity_check() {
        // A parent that is a *different* note is structurally fine; the
        // service validates its existence against the database.
        let mut note = envelope(Uuid::new_v4(), 1);
        note.parent_note_id = Some(Uuid::new_v4());
        assert!(note.validate().is_ok());
    }

    #[test]
    fn rejects_broken_seal() {
        let mut note = envelope(Uuid::new_v4(), 1);
        note.sealed.algorithm = "rot13".to_string();
        assert!(note.validate().is_err());
    }
}

mod batch_validation {
    use super::*;

    #[test]
    fn accepts_normal_batch() {
        let batch = NoteBatch {
            changed: (0..5).map(|_| envelope(Uuid::new_v4(), 1)).collect(),
            removed: vec![Uuid::new_v4()],
        };
        assert!(batch.validate().is_ok());
    }

    #[test]
    fn accepts_empty_batch() {
        let batch = NoteBatch {
            changed: vec![],
            removed: vec![],
        };
        assert!(batch.validate().is_ok());
    }

    #[test]
    fn rejects_duplicate_ids_in_changed() {
        let id = Uuid::new_v4();
        let batch = NoteBatch {
            changed: vec![envelope(id, 1), envelope(id, 2)],
            removed: vec![],
        };
        assert!(batch.validate().is_err());
    }

    #[test]
    fn rejects_oversized_changed_list() {
        let batch = NoteBatch {
            changed: (0..=MAX_NOTES_PER_BATCH)
                .map(|_| envelope(Uuid::new_v4(), 1))
                .collect(),
            removed: vec![],
        };
        assert!(batch.validate().is_err());
    }

    #[test]
    fn rejects_oversized_removed_list() {
        let batch = NoteBatch {
            changed: vec![],
            removed: (0..=MAX_NOTES_PER_BATCH).map(|_| Uuid::new_v4()).collect(),
        };
        assert!(batch.validate().is_err());
    }

    #[test]
    fn accepting_exactly_the_batch_limit() {
        let batch = NoteBatch {
            changed: (0..MAX_NOTES_PER_BATCH)
                .map(|_| envelope(Uuid::new_v4(), 1))
                .collect(),
            removed: vec![],
        };
        assert!(batch.validate().is_ok());
    }
}

mod wire_format {
    use super::*;

    #[test]
    fn envelope_json_uses_camel_case() {
        let note = envelope(Uuid::new_v4(), 4);
        let json = serde_json::to_value(&note).unwrap();
        assert!(json.get("folderId").is_some());
        assert!(json.get("parentNoteId").is_some());
        assert!(json.get("createdAt").is_some());
        assert!(json.get("updatedAt").is_some());
        assert!(json.get("revision").is_some());
        assert!(json.get("sealed").is_some());
    }

    #[test]
    fn envelope_round_trips_through_json() {
        let note = envelope(Uuid::new_v4(), 7);
        let json = serde_json::to_string(&note).unwrap();
        let back: NoteEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, note.id);
        assert_eq!(back.revision, note.revision);
        assert_eq!(back.sealed.ciphertext, note.sealed.ciphertext);
    }

    #[test]
    fn parses_frontend_shaped_payload() {
        let raw = serde_json::json!({
            "changed": [{
                "id": Uuid::new_v4().to_string(),
                "sealed": {
                    "version": 1,
                    "algorithm": "xchacha20-poly1305",
                    "ciphertext": base64::engine::general_purpose::STANDARD.encode(vec![1u8; 64]),
                    "nonce": base64::engine::general_purpose::STANDARD.encode(vec![2u8; 24])
                },
                "folderId": null,
                "parentNoteId": null,
                "order": -42.5,
                "starred": true,
                "pinned": false,
                "trashed": false,
                "createdAt": "2026-01-01T00:00:00.000Z",
                "updatedAt": "2026-01-02T00:00:00.000Z",
                "revision": 3
            }],
            "removed": []
        });
        let batch: NoteBatch = serde_json::from_value(raw).expect("frontend payload parses");
        assert_eq!(batch.changed.len(), 1);
        assert!(batch.changed[0].starred);
        assert_eq!(batch.changed[0].order, -42.5);
        assert_eq!(batch.changed[0].revision, 3);
        assert!(batch.validate().is_ok());
        assert!(batch.changed[0].validate().is_ok());
    }

    #[test]
    fn rejects_non_rfc3339_timestamps() {
        let note = envelope(Uuid::new_v4(), 1);
        let mut raw = serde_json::to_value(&note).unwrap();
        raw["createdAt"] = serde_json::json!("yesterday");
        let parsed: Result<NoteEnvelope, _> = serde_json::from_value(raw);
        assert!(parsed.is_err());
    }

    #[test]
    fn plaintext_never_appears_in_serialized_envelope() {
        let note = envelope(Uuid::new_v4(), 1);
        let json = serde_json::to_string(&note).unwrap();
        for word in ["title", "content", "plainText", "pageStyle", "tags"] {
            assert!(
                !json.contains(&format!("\"{word}\"")),
                "serialized envelope must not carry plaintext field {word}"
            );
        }
    }
}

mod seal_limits {
    use super::*;

    #[test]
    fn nonce_must_be_exactly_24_bytes() {
        let mut note = envelope(Uuid::new_v4(), 1);
        note.sealed.nonce = B64.encode(vec![0u8; 24]);
        assert!(note.validate().is_ok());
        note.sealed.nonce = B64.encode(vec![0u8; 16]);
        assert!(note.validate().is_err());
    }
}
