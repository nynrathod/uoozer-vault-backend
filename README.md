# Uoozer Vault Backend

Zero-knowledge file and note vault. The server brokers **client-encrypted
blobs only**: it never holds a key, never sees plaintext, and stores just
enough non-sensitive metadata (hashes, nonces, layout flags) to list,
dedup and sync data. If the database leaks, user data stays encrypted.

- **Files** — chunked, resumable, versioned uploads to Cloudflare R2 with
  same-user dedup (client-computed BLAKE3) and per-file wrapped keys.
- **Folders** — encrypted metadata trees with cycle-safe moves.
- **Notes** — zero-knowledge envelopes with optimistic concurrency
  (`revision`) and delta sync.
- **Shares** — public or token-gated links carrying a re-wrapped payload.
- **Auth** — Argon2id (client-side KDF) + bcrypt Auth Key verification,
  Ed25519 JWT access tokens, rotating refresh tokens with reuse detection,
  device management.

## Stack

Rust (edition 2024) · Axum 0.8 · SQLx 0.9 + PostgreSQL · Cloudflare R2
(S3-compatible) · deployed on Cloud Run.

## Quickstart

```bash
cp .env.example .env            # fill in DATABASE_URL and secrets
docker compose up               # backend + MinIO (S3 stand-in)
```

Or natively:

```bash
cargo run --release             # needs a reachable PostgreSQL
```

The server reads `config/default.toml`, then `UOOZER_*` env vars, then the
conventional names (`DATABASE_URL`, `CORS_ALLOWED_ORIGINS`, `R2_*`,
`JWT_PRIVATE_KEY_PEM`, `PRELOGIN_PEPPER`). Production refuses to start
without a real JWT key, a real pepper and explicit CORS origins
(see `src/config.rs` → `Settings::validate`).

## Testing

Tests need PostgreSQL; every suite spins the real router.

```bash
export TEST_DATABASE_URL=postgres://postgres:admin@localhost:5432/uoozer_vault
export CORS_ALLOWED_ORIGINS=http://localhost:5173
cargo test
```

- `tests/<feature>/` — API tests per feature (`auth/`, `files/`, `folders/`,
  `notes/`, `shares/`, `devices/`, `sync/`, `audit/`).
- `tests/http/` — middleware, rate limits and the error envelope format.
- `tests/crypto/` — crypto primitives incl. property tests.
- `tests/e2e/` — full flows; storage-dependent tests run only with
  `RUN_E2E_STORAGE_TESTS=1` and MinIO up.
- `tests/stress/` — k6 load script. `tests/bruno-collection/` — manual API
  exploration.

## Layout

```
src/
  main.rs           # bootstrap: config → JWT key → DB → serve
  lib.rs            # run(), router composition
  config.rs         # Settings + env mapping + startup validation
  app_state.rs      # shared state (db, storage, jwt, sync hub, limiters)
  core/
    error.rs        # AppError — the one error funnel
    db.rs           # pool factory
    sealed.rs       # ZK wire primitives (single source for every feature)
    crypto/         # jwt · passwords · hashing
    http/           # auth middleware · headers · rate limits · logging
    storage/        # R2 client · Storage facade · key layout
  features/
    auth/            devices/         files/
    folders/         notes/           shares/
    sync/            audit/
migrations/          # versioned history, one file per schema change
```

Feature layout convention: `dto.rs` (wire + validation) · `service.rs`
(business logic) · `handlers.rs` · `routes.rs`. Chunk endpoints live in
`features/files` — chunks are the transport detail of a file version.

## Zero-knowledge invariants

- Client encrypts everything (XChaCha20-Poly1305); server does structural
  validation only (`core/sealed.rs`).
- Nonces are exactly 24 bytes; a unique index enforces one nonce per user
  across all notes, so nonce reuse cannot be persisted.
- Refresh tokens are stored as SHA-256 hashes, rotated on every use;
  replaying a rotated token revokes the whole chain.
- Every file/chunk key starts with the owner's UUID; downloads are
  user-scoped, filtered SQL.

## Cloud Run notes

Deployed as a **single instance** (max-instances 1) to stay inside the free
tier and keep SSE delivery correct — the sync hub fans out in-process.
See `src/features/sync/mod.rs` before scaling horizontally.

## Status

This is a working POC, not a finished product. It has not been security-audited, and I am not a cryptographer. The primitives are boring on purpose - libsodium, BLAKE3, Argon2id - but the surrounding engineering (session revocation, key rotation, edge cases) is exactly the part audits tend to find problems in. Don't keep the only copy of anything important on it yet.

### AI Disclosure

This project was developed with the assistance of AI tools. All AI-generated output was reviewed, adapted, and integrated into the project as needed.

## License

AGPL-3.0-or-later.
