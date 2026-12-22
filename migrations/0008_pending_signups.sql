-- Pending signups: the two-phase signup (init → complete) holds the salt
-- and KDF parameters between the two calls. Expired rows are purged by the
-- cleanup worker.

CREATE TABLE pending_signups (
    signup_token     TEXT PRIMARY KEY,
    email            TEXT NOT NULL,
    email_normalized TEXT NOT NULL,
    salt             BYTEA NOT NULL,
    argon2_params    JSONB NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_pending_signups_expiry ON pending_signups (expires_at);
