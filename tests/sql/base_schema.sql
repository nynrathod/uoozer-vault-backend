-- Reconstructed base schema for the notes API test harness.
-- The production migration history lives in the main repository; this file
-- recreates, idempotently, only the tables the notes endpoints touch so the
-- suite can run against any empty database.

CREATE TABLE IF NOT EXISTS users (
    user_id uuid PRIMARY KEY,
    email text NOT NULL UNIQUE,
    email_normalized text NOT NULL UNIQUE,
    full_name text NOT NULL,
    salt bytea NOT NULL,
    argon2_params jsonb NOT NULL,
    auth_key_hash text NOT NULL,
    recovery_auth_key_hash text NOT NULL,
    wrapped_dek bytea NOT NULL,
    wrapped_dek_nonce bytea NOT NULL,
    recovery_wrapped_dek bytea NOT NULL,
    recovery_wrapped_dek_nonce bytea NOT NULL,
    identity_pubkey bytea NOT NULL,
    disabled_at timestamptz
);

CREATE TABLE IF NOT EXISTS devices (
    device_id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    device_name text NOT NULL,
    device_pubkey bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz,
    revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES devices (device_id) ON DELETE CASCADE,
    -- Mirrors production: refresh token hashes are globally unique.
    refresh_token_hash text NOT NULL UNIQUE,
    refresh_token_jti uuid NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    ip_address text,
    user_agent text,
    revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS folders (
    folder_id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    parent_folder_id uuid REFERENCES folders (folder_id) ON DELETE SET NULL,
    encrypted_metadata bytea NOT NULL,
    -- Mirrors production: XChaCha20-Poly1305 nonces are always 24 bytes
    -- (create_folder validates the same length before inserting).
    metadata_nonce bytea NOT NULL CONSTRAINT metadata_nonce_length
        CHECK (octet_length(metadata_nonce) = 24),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id bigserial PRIMARY KEY,
    user_id uuid,
    device_id uuid,
    event_type text NOT NULL,
    event_metadata jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
