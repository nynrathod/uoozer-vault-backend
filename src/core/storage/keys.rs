//! R2 object key layout — the single owner of the on-disk naming scheme.
//!
//! Layout: `{user_id}/{file_id}/{version_id}/{segment_index}/{chunk_index}`
//! Flat, never encodes a filename or folder name, and starts with the owner
/// so listings and audits are per-user by construction.
use uuid::Uuid;

pub fn chunk_key(
    user_id: Uuid,
    file_id: Uuid,
    version_id: Uuid,
    segment_index: i32,
    chunk_index: i32,
) -> String {
    format!(
        "{}/{}/{}/{}/{}",
        user_id, file_id, version_id, segment_index, chunk_index
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_key_format_is_correct() {
        let user_id = Uuid::new_v4();
        let file_id = Uuid::new_v4();
        let version_id = Uuid::new_v4();
        let key = chunk_key(user_id, file_id, version_id, 2, 5);
        let parts: Vec<&str> = key.split('/').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0], user_id.to_string());
        assert_eq!(parts[1], file_id.to_string());
        assert_eq!(parts[2], version_id.to_string());
        assert_eq!(parts[3], "2");
        assert_eq!(parts[4], "5");
    }

    #[test]
    fn chunk_key_never_contains_filename() {
        let key = chunk_key(Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), 0, 0);
        assert!(!key.contains("file"));
        assert!(!key.contains("name"));
        assert!(!key.contains("."));
        assert!(!key.contains("\\"));
    }
}
