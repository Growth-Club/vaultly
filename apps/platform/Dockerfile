# Build from the repository root with its allowlisted .dockerignore.
# Update both stages and the portable image together.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates clang-19 curl git python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY workspace.blood ./
COPY scripts/blood/sdk.py scripts/blood/sdk.sha256 scripts/blood/
RUN python3 scripts/blood/sdk.py /opt/blood
COPY LICENSE package.lock ./
COPY scripts/blood/platform_build.blood scripts/blood/
COPY apps/platform/blood/*.blood apps/platform/blood/
COPY apps/platform/native/*.blood apps/platform/native/
COPY packages/wire/*.blood packages/wire/
ENV BLOOD_CC=/usr/bin/clang-19 BLOOD_CPU=generic GIT_TERMINAL_PROMPT=0
RUN /opt/blood/blood run scripts/blood/platform_build.blood -- /opt/blood /out

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=builder /out/vaultly-platform /usr/local/bin/vaultly-platform
COPY --from=builder /out/THIRD-PARTY-NOTICES.txt /usr/share/doc/vaultly-platform/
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
