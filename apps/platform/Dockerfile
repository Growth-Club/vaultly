# Pinned by digest; Dependabot (docker ecosystem) proposes updates. Builder and
# runtime must stay on the same Debian release (trixie) so the binary's glibc
# matches. Keep Cargo.toml's rust-version in step with the builder tag.
FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=builder /app/target/release/vaultly-platform /usr/local/bin/vaultly-platform
# Run as an unprivileged user.
RUN useradd --system --uid 10001 --home /nonexistent --shell /usr/sbin/nologin platform \
    && mkdir -p /data && chown -R platform:platform /data
USER platform
EXPOSE 8080
# Listen on all container interfaces so a published port can reach the
# service. Publish on loopback only (`-p 127.0.0.1:8080:8080`) unless a TLS
# reverse proxy fronts it.
ENV PLATFORM_BIND=0.0.0.0 \
    PLATFORM_PORT=8080 \
    PLATFORM_DATA_DIR=/data
# Probes /health with the same PLATFORM_BIND/PLATFORM_PORT as the service.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["vaultly-platform", "healthcheck"]
CMD ["vaultly-platform"]
