# Vaultly Platform

Self-hostable platform services for Vaultly (team control plane).

This app lives in the Vaultly monorepo under `apps/platform/`. Run the
commands below from that directory (or prefix npm commands with
`npm --prefix apps/platform`).

## Cloudflare Workers

The Worker implements the same five HTTP endpoints as the Docker service.
One SQLite-backed Durable Object per Worker environment stores the manual
audit log. A new deployment starts with an empty log. CLI vaults stay local.

From `apps/platform/`, install Node.js 22.12 or newer and run the preflight checks.

```sh
npm ci
npm run test:worker
npm run check:worker
```

For a local Worker, create `.dev.vars` with a random `PLATFORM_TOKEN` and
optionally a different `PLATFORM_ADMIN_TOKEN`. Run `npm run dev` and use
the loopback URL printed by Wrangler.

To launch both the website and Platform from your desktop, sign in with the
GitHub CLI and run this command from `apps/platform/` with Python 3.
It fills missing Actions secrets, starts both workflows, and waits for their
results. Enter the Cloudflare account ID, scoped deployment token, and a viewer
token saved in your password manager when prompted.

```sh
python3 scripts/launch-cloudflare.py
```

If the Cloudflare credentials are already in Vaultly, append
`--vault <vault-name>` to sync them directly. This uses the vault's
`github_sync` permission and desktop unlock. The viewer token can also be
synced from the same vault.

To deploy only Platform from GitHub, set the production environment secrets
`CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN`, and `PLATFORM_TOKEN` in
this repository (create the `production` environment if it does not exist).
Use a random printable viewer token and keep a copy for your
desktop login. Set a distinct `PLATFORM_ADMIN_TOKEN` if you need admin access.
Run **Deploy Platform to Cloudflare** from the Actions tab on `main`.

For a workstation release, select your intended account in Wrangler and supply
the same viewer token through your secret manager. The release command uploads
the Worker with its viewer secret, provisions the audit storage, prints the
workers.dev URL, and verifies health, viewer identity, and authenticated status.

```sh
npx wrangler whoami
npm run release:worker
```

Copy the deployed HTTPS URL from Wrangler. Check `/health`, then use the same
URL on your desktop to connect the terminal dashboard.

```sh
VAULTLY_HUMAN_MODE=1 vaultly human approve
VAULTLY_HUMAN_MODE=1 vaultly platform login --url <HTTPS_URL>
VAULTLY_HUMAN_MODE=1 vaultly
```

Enter `/platform status` and confirm the owner prompt to check service status. Enter your viewer token during login. A Cloudflare account token is used only by the
deployment tooling.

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
| `GET /v1/admin/events?limit=100&offset=0` | admin only | audit events as a JSON array (stored as JSONL); `limit` is clamped to 1–1000 |
| `POST /v1/admin/record` with `{"label":"..."}` | admin only | append an audit event (201) |

By default the container publishes only on `127.0.0.1:8080`. For remote access,
put a TLS-terminating reverse proxy in front and change the port mapping
deliberately — do not expose the plain HTTP port directly to the internet.

All API responses carry `Cache-Control: no-store`, `X-Content-Type-Options:
nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a
restrictive `Content-Security-Policy`; `401` responses include a `Bearer`
challenge.

Connect the CLI:

```bash
VAULTLY_HUMAN_MODE=1 vaultly platform login --url http://localhost:8080
VAULTLY_HUMAN_MODE=1 vaultly platform status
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
curl -X POST -H "Authorization: Bearer $PLATFORM_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"label":"manual-check"}' http://localhost:8080/v1/admin/record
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
`repo-growth-club-vaultly`) but is non-blocking and only runs once the runner
is registered (repo variable `NUC_RUNNER_READY`), so a runner outage can no
longer hold up merges. The CLI app in `apps/cli/` has separate CI and release
workflows.
