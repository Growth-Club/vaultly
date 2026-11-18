# Vaultly Platform

Private, self-hostable platform services for Vaultly (team control plane).

## Self-hosted

```bash
cp .env.example .env       # set strong, DIFFERENT viewer/admin tokens
docker compose up -d
```

The service exposes:

| Endpoint | Access | Purpose |
|---|---|---|
| `GET /health` | public | liveness/version probe |
| `GET /v1/me` | viewer or admin | identity, plan, and role |
| `GET /v1/status` | viewer or admin | service status |
| `GET /v1/admin/events` | admin only | persistent audit events (JSON lines) |
| `GET /v1/admin/record?label=...` | admin only | append an audit event (201) |

By default the container publishes only on `127.0.0.1:8080`. For remote access,
put a TLS-terminating reverse proxy in front and change the port mapping
deliberately — do not expose the plain HTTP port directly to the internet.

Connect the CLI:

```bash
vaultly platform login --url http://localhost:8080 --token <PLATFORM_TOKEN>
vaultly platform status
```

## Configuration

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PLATFORM_TOKEN` | **yes** | — | Viewer bearer token for `/v1/me` and `/v1/status` |
| `PLATFORM_ADMIN_TOKEN` | no | — | Admin bearer token for `/v1/admin/*`; endpoints disabled when unset |
| `PLATFORM_DATA_DIR` | no | `/data` | Directory for the persistent `events.jsonl` audit log |
| `PLATFORM_BIND` | no | `127.0.0.1` | Bind address |
| `PLATFORM_PORT` | no | `8080` | Bind port |
| `RUST_LOG` | no | `info` | Log level |

Tokens are loaded once at startup and compared with a constant-time byte loop.
The admin token must differ from the viewer token. Docker Compose reads `.env`
via `env_file` and binds the container to `0.0.0.0` internally so the host port
mapping can reach it; the audit log is stored in the `platform-data` volume.

## Development

```bash
export PLATFORM_TOKEN=local-viewer-token PLATFORM_ADMIN_TOKEN=local-admin-token
export PLATFORM_DATA_DIR=./data
cargo run
curl -H "Authorization: Bearer $PLATFORM_TOKEN" http://localhost:8080/v1/me
curl -H "Authorization: Bearer $PLATFORM_ADMIN_TOKEN" http://localhost:8080/v1/admin/events
```

`cargo test` runs unit tests for token handling, roles, address parsing,
persistence, and response payloads. CI additionally builds the service and
runs an HTTP smoke check covering the 401/403 paths and event persistence.

## Continuous integration

GitHub Actions runs Rust formatting, Clippy, tests, a locked build, and local
HTTP smoke checks on pushes and pull requests to `main`, or by manual dispatch.
The authoritative gate is GitHub-hosted (`ubuntu-latest`). A second job still
runs the same checks on this repository's dedicated Linux NUC runner (labels
`self-hosted`, `Linux`, `X64`, `nuc`, `data2`,
`repo-growth-club-vaultly-platform`) but is non-blocking, so a runner outage
can no longer hold up merges. The public Vaultly CLI repository has separate
workflows.
