-- Storage deletion safety net: every object scheduled for deletion is
-- recorded in the SAME transaction that deletes the DB rows; a worker
-- retries (with HEAD confirmation) until the object is gone.

CREATE TABLE pending_storage_deletions (
    id              BIGSERIAL   PRIMARY KEY,
    r2_key          TEXT        NOT NULL UNIQUE,
    user_id         UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts        INTEGER     NOT NULL DEFAULT 0,
    last_attempt_at TIMESTAMPTZ,
    last_error      TEXT
);

CREATE INDEX idx_pending_deletions_created ON pending_storage_deletions (created_at);
