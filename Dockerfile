# syntax=docker/dockerfile:1

# Stage 1: Build static-linked release binary for ghostshard-courier
FROM rust:1-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin ghostshard-courier

# Stage 2: Minimal non-root runtime image (zero accounts, zero secrets, RAM-only dead-drop)
FROM debian:bookworm-slim AS runtime

RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin courier \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/ghostshard-courier /usr/local/bin/ghostshard-courier

USER courier:courier
EXPOSE 8799

ENV GHOSTSHARD_COURIER_BIND=0.0.0.0:8799
ENV GHOSTSHARD_COURIER_MAX_SHARDS=50000
ENV GHOSTSHARD_COURIER_TTL_HOURS=72

ENTRYPOINT ["/usr/local/bin/ghostshard-courier"]
