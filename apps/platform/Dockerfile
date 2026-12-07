FROM rust:1.85-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/vaultly-platform /usr/local/bin/vaultly-platform
# Run as an unprivileged user.
RUN useradd --system --uid 10001 --home /nonexistent --shell /usr/sbin/nologin platform \
    && mkdir -p /data && chown -R platform:platform /data
USER platform
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health >/dev/null || exit 1
ENV PLATFORM_DATA_DIR=/data
CMD ["vaultly-platform"]
