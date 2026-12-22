-- Files, file versions and chunks: chunked, resumable, versioned uploads.
--
-- Files carry encrypted metadata + a pointer to the current version.
-- `plaintext_blake3` is computed by the client on the PLAINTEXT file and
-- enables same-user dedup (skip re-upload when the hash matches).
-- Cross-user dedup is explicitly NOT supported (different DEKs → different
-- ciphertext).

CREATE TABLE files (
    file_id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               UUID         NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    folder_id             UUID         REFERENCES folders(folder_id) ON DELETE CASCADE,

    -- Encrypted metadata (filename, mime type, size, ...)
    encrypted_metadata    BYTEA        NOT NULL,
    metadata_nonce        BYTEA        NOT NULL,

    -- Plaintext BLAKE3 hash (same-user dedup; client-computed)
    plaintext_blake3      BYTEA        NOT NULL,
    total_size            BIGINT       NOT NULL,

    -- Points to the active version
    current_version_id    UUID,

    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
    deleted_at            TIMESTAMPTZ,

    CONSTRAINT metadata_nonce_length CHECK (length(metadata_nonce) = 24),
    CONSTRAINT total_size_nonneg CHECK (total_size >= 0)
);

CREATE INDEX idx_files_user_id ON files (user_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_files_folder ON files (folder_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_files_user_blake3 ON files (user_id, plaintext_blake3) WHERE deleted_at IS NULL;

-- File versions: each upload creates a new version.
-- Versioning = new chunk set + pointer swap. Restoring = pointer swap.
-- All versions are retained indefinitely (no auto-pruning).
CREATE TABLE file_versions (
    version_id            UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id               UUID         NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,

    version_number        INTEGER      NOT NULL,
    total_size            BIGINT       NOT NULL,
    total_chunks          INTEGER      NOT NULL,
    plaintext_blake3      BYTEA        NOT NULL,

    -- secretstream header (crypto_secretstream_xchacha20poly1305 init
    -- header), 24 bytes; needed by the client to start decryption.
    encryption_header     BYTEA        NOT NULL,

    -- Wrapped File Key: lets a file be shared without sharing the DEK.
    wrapped_file_key      BYTEA,
    wrapped_file_key_nonce BYTEA,

    -- Which device created this version
    created_by_device_id  UUID         NOT NULL REFERENCES devices(device_id),

    is_active             BOOLEAN      NOT NULL DEFAULT false,
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT version_number_positive CHECK (version_number > 0),
    CONSTRAINT total_chunks_positive CHECK (total_chunks > 0),
    CONSTRAINT encryption_header_length CHECK (length(encryption_header) = 24),
    UNIQUE (file_id, version_number)
);

CREATE INDEX idx_file_versions_file_id ON file_versions (file_id);
CREATE INDEX idx_file_versions_active ON file_versions (file_id) WHERE is_active = true;

-- Circular dependency: files.current_version_id → file_versions.
ALTER TABLE files
    ADD CONSTRAINT fk_files_current_version
    FOREIGN KEY (current_version_id) REFERENCES file_versions(version_id) ON DELETE SET NULL;

-- File chunks: each chunk is an independent R2 object.
-- R2 key layout: {user_id}/{file_id}/{version_id}/{segment_index}/{chunk_index}
-- `chunk_blake3` is the hash of the CIPHERTEXT chunk (upload verification).
-- Server never sees plaintext chunk content.
CREATE TABLE file_chunks (
    chunk_id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    version_id            UUID         NOT NULL REFERENCES file_versions(version_id) ON DELETE CASCADE,

    chunk_index           INTEGER      NOT NULL,
    segment_index         INTEGER     NOT NULL DEFAULT 0,
    chunk_size            BIGINT       NOT NULL,
    chunk_blake3          BYTEA        NOT NULL,

    -- R2 object metadata
    r2_key                TEXT         NOT NULL,
    r2_etag               TEXT,
    uploaded_at           TIMESTAMPTZ,

    created_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),

    CONSTRAINT chunk_size_positive CHECK (chunk_size > 0),
    CONSTRAINT chunk_index_nonneg CHECK (chunk_index >= 0),
    CONSTRAINT segment_index_nonneg CHECK (segment_index >= 0),
    UNIQUE (version_id, chunk_index)
);

CREATE INDEX idx_file_chunks_version ON file_chunks (version_id);
CREATE INDEX idx_file_chunks_upload_pending ON file_chunks (version_id) WHERE uploaded_at IS NULL;
