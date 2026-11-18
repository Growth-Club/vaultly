# Vaultly Platform

Private, self-hostable platform services for Vaultly (team control plane).

## Self-hosted

```bash
cp .env.example .env       # set a strong PLATFORM_TOKEN
docker compose up -d
```

The service exposes:

- `GET /health` — public liveness/version probe
- `GET /v1/me` — authenticated identity/plan (requires `Authorization: Bearer <PLATFORM_TOKEN>`)

By default the container publishes only on `127.0.0.1:8080`. For remote access, put a
TLS-terminating reverse proxy in front and change the port mapping deliberately — do not
expose the plain HTTP port directly to the internet.

Connect the CLI:

```bash
vaultly platform login --url http://localhost:8080 --token <PLATFORM_TOKEN>
vaultly platform status
```

## Configuration

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PLATFORM_TOKEN` | **yes** | — | Bearer token accepted by `/v1/me`; the process refuses to start without it |
| `PLATFORM_BIND` | no | `127.0.0.1` | Bind address |
| `PLATFORM_PORT` | no | `8080` | Bind port |
| `RUST_LOG` | no | `info` | Log level |

Docker Compose reads `.env` via `env_file` and binds the container to `0.0.0.0` internally
so the host port mapping can reach it.

## Development

```bash
export PLATFORM_TOKEN=local-dev-token
cargo run
curl -H "Authorization: Bearer $PLATFORM_TOKEN" http://localhost:8080/v1/me
```

`cargo test` runs unit tests for token handling, address parsing, and response payloads.
CI additionally builds the service and runs an HTTP smoke check (including the 401 path).

## Continuous integration

GitHub Actions runs Rust formatting, Clippy, tests, a locked build, and local HTTP smoke
checks on pushes and pull requests to `main`, or by manual dispatch. CI uses this
repository's dedicated Linux NUC runner on data2, with labels `self-hosted`, `Linux`,
`X64`, `nuc`, `data2`, and `repo-growth-club-vaultly-platform`. The public Vaultly CLI
repository has separate workflows.
