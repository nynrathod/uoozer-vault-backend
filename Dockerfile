# ── Build stage ──────────────────────────────────────────────
FROM rust:slim-bookworm AS builder

WORKDIR /app

# pkg-config + libssl-dev: the AWS SDK links OpenSSL
RUN apt-get update && apt-get install -y \
        pkg-config \
        libssl-dev \
        && rm -rf /var/lib/apt/lists/*

# Copy manifests first for dependency layer caching
COPY Cargo.toml Cargo.lock ./

# Dummy sources (both main.rs and lib.rs — this crate has both) so cargo
# compiles and caches all dependencies in one Docker layer
RUN mkdir -p src \
        && echo 'fn main() {}' > src/main.rs \
        && echo '' > src/lib.rs \
        && cargo build --release \
        && rm -rf src

# Real source + migrations
COPY src ./src
COPY migrations ./migrations

# Touch forces rebuild of the app crate; deps come from the cache layer
RUN touch src/main.rs src/lib.rs && cargo build --release

# ── Runtime stage ────────────────────────────────────────────
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
        ca-certificates \
        libssl3 \
        && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/target/release/uoozer-vault-backend .
COPY --from=builder /app/migrations ./migrations

# Required: Settings::load() reads config/default.toml
COPY config ./config

EXPOSE 8080

CMD ["./uoozer-vault-backend"]
