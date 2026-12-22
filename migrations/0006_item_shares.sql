-- Shares: public links to encrypted files and folders.
-- `encrypted_payload` is the share-wrapped key material — opaque to the
-- server, re-wrapped by the owner when a share is created.
-- `access_type`: 'public' (anyone with the link) or 'restricted'
-- (requires a valid account token).

CREATE TABLE item_shares (
    share_id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id        UUID         NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    item_id              UUID         NOT NULL,
    item_type            TEXT         NOT NULL CHECK (item_type IN ('file', 'folder')),

    encrypted_payload    BYTEA        NOT NULL,
    encrypted_nonce      BYTEA        NOT NULL,
    encryption_header    BYTEA,

    access_type          TEXT         NOT NULL DEFAULT 'public',
    created_at           TIMESTAMPTZ  NOT NULL DEFAULT now(),
    expires_at           TIMESTAMPTZ,
    revoked_at           TIMESTAMPTZ
);

CREATE INDEX idx_item_shares_owner ON item_shares (owner_user_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_item_shares_item ON item_shares (item_id, item_type);
CREATE INDEX idx_item_shares_expires ON item_shares (expires_at);
