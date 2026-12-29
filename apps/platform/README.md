# Vaultly Platform

An optional, self-hosted service for teams that want one shared place for
audit events and vault names. Free forever (MIT). No account, no paid tiers —
run it on your own machine.

**You do not need it to use Vaultly.** The CLI and the MCP server work on their
own, and send nothing here by themselves. It is early: the CLI can sign in, show
the service's status, send its receipts when you ask it to, and list the events.
Vault names are recorded through the HTTP API below. It stores labels, times and
names. There is no endpoint for a credential value.

This app lives in the Vaultly monorepo under `apps/platform/`. Run the
commands below from that directory (or prefix npm commands with
`npm --prefix apps/platform`).

## Self-host with Docker (one command)

Anyone can self-host the Platform — no account, nothing to buy. With Docker
Engine and Compose v2 installed:

```sh
git clone https://github.com/Growth-Club/vaultly.git
cd vaultly/apps/platform
./self-host.sh
```

The script generates random viewer/admin tokens into `.env` (mode `600`) on
first run, builds and starts the service on `http://127.0.0.1:8080`, waits
for `/health`, and prints the CLI login commands. Re-running it reuses the
existing `.env`. The service binds loopback only; put a TLS-terminating
reverse proxy in front for remote access. Prefer to configure everything by
hand? See [Self-hosted](#self-hosted) below.

## Cloudflare Workers

The Worker implements the same six core HTTP endpoints as the Docker service,
plus a list of vault names in D1. Each Worker environment stores the audit log
in one SQLite-backed Durable Object. Upgrades and rollbacks that keep the same
Durable Object namespace preserve the log and receipt IDs. CLI vaults stay local.

The D1 database (`vaultly-platform`, binding `DB`) holds team/account metadata,
registered vault names, and an index of audit events. The instance tokens
only list and register vaults in the `self-hosted` team. Registration creates
the team if needed and saves the vault name in a single D1 transaction.
The events API reads from the Durable Object even if a write to the D1 index
fails. D1 never holds vault contents, secret values, master passwords or
provider tokens. Wrangler provisions the database from the binding name on
first deploy, then the release script applies the Drizzle migrations in
`packages/db/migrations`.

```sh
npm run db:migrate:local     # local Wrangler D1
npm run db:migrate:remote    # deployed D1 (needs CLOUDFLARE_* credentials)
```

The [Worker](cloudflare/blood) uses the shared [Platform model](blood)
and [D1 registry](../../packages/db/blood). Blood defines the bound D1
statements and the SQL for receipt batches. The [Cloudflare adapter](cloudflare/blood.mjs)
runs both receipt statements in one Durable Object transaction. When an ID
occurs more than once, only its first event is recorded. Set up
the [pinned Blood SDK and WASM linker](../../docs/engineering/15-blood-port.md#run-the-checks-locally)
first. Use Node.js 22.19 or newer with Wrangler 4.177.0.

```sh
npm ci --ignore-scripts
npm run test:worker
npm run check:worker
```

`test:worker` builds the module and runs the bundled Worker in workerd with
isolated SQLite storage. It exercises the migrations, overlapping vault names
in two teams, concurrent receipt batches and recovery from failed writes.
It also tests the bundled module's release checks with simulated binding
lists, deployment reports and HTTP responses. Blood checks the expected
viewer and admin bindings and selects the HTTPS origin from the latest
deployment for this Worker. The [release adapter](scripts/worker-checks.mjs)
uses that origin for all four probes and refuses redirects.
`check:worker` checks the adapter and Blood package, builds the module and
runs Wrangler locally in dry-run mode.
Keep the compatibility date and workerd version in step.

To verify the exact JavaScript and WASM files from a local build, use a
fresh directory. The bundler checks that Wrangler preserved the WASM bytes
and leaves out source maps.

```sh
output=$(mktemp -d)
npm run build:worker
node scripts/bundle-worker.mjs "$output/worker"
npm run test:worker -- --bundle "$output/worker"
```

For a local Worker, create `.dev.vars` with a random `PLATFORM_TOKEN` and
optionally a different `PLATFORM_ADMIN_TOKEN`. Run `npm run dev` and use
the loopback URL printed by Wrangler.

To launch both the website and Platform from your desktop, sign in with the
GitHub CLI and run this command from `apps/platform/` with Python 3.
It fills missing secrets in the `production` environment (it never writes
repository-level secrets, which a workflow on any branch could read), starts
both workflows, and waits for their results. It warns about any
repository-level `CLOUDFLARE_*` copies left from earlier versions; delete them
with `gh secret delete <NAME> --repo Growth-Club/vaultly`. Enter the
Cloudflare account ID, scoped deployment token, and a viewer token saved in
your password manager when prompted.

```sh
python3 scripts/launch-cloudflare.py
```

The script targets the repository of the current checkout (from `gh repo
view`); pass `--repo OWNER/NAME` to choose another one, such as a fork.

If the Cloudflare credentials are already in Vaultly, append
`--vault <vault-name>` to sync them directly with `vaultly cf
sync-github-secret`. The viewer token can also be synced from the same vault.
Run the script at your own terminal after `VAULTLY_HUMAN_MODE=1 vaultly human
approve` with `VAULTLY_HUMAN_MODE=1` set, or grant the agent-mode CLI
`github_sync` with one sync rule per key, for example
`VAULTLY_HUMAN_MODE=1 vaultly policy grant cli-agent --op github_sync --vault
<vault-name> --sync-key CLOUDFLARE_API_TOKEN --sync-dest Growth-Club/vaultly
--sync-env production`.

To deploy only Platform from GitHub, set the production environment secrets
`CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN`, and `PLATFORM_TOKEN` in
this repository (create the `production` environment if it does not exist).
Use a random printable viewer token and keep a copy for your
desktop login. Set a distinct `PLATFORM_ADMIN_TOKEN` if you need admin access.
Run **Deploy Platform to Cloudflare** from the Actions tab on `main`
after the [parity workflow](../../.github/workflows/blood-parity.yml)
succeeds on a push of the same commit. The deployment job verifies the
module digest and tests the downloaded Worker with local storage. The release
script loads that same module to validate the configuration and check the
deployed version, viewer identity, service status and D1 registry.
Tokens must be visible ASCII without spaces, and published example values
(such as those starting with `replace-with-`) are refused: the release fails
and a Worker configured with one answers every request with 503.

To rotate a token, update the environment secret and run the workflow again.
To revoke admin access, delete the `PLATFORM_ADMIN_TOKEN` environment secret
and run the workflow again: the release deletes the admin secret from the
Worker (`wrangler deploy` alone would keep it) and fails unless the Worker's
bound secret names match the release environment. For a workstation release,
leave `PLATFORM_ADMIN_TOKEN` unset to the same effect, or run
`npx wrangler secret delete PLATFORM_ADMIN_TOKEN` yourself.

For a workstation release, select your intended account in Wrangler and supply
the same viewer token through your secret manager. The release command uploads
the Worker with its viewer secret, provisions the audit storage, prints the
workers.dev URL, and verifies health, viewer identity, and authenticated status.

```sh
npx wrangler whoami
npm run build:worker
npm run test:worker -- --blood
npm run test:contract -- worker blood
npm run release:worker -- --blood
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
cp .env.example .env       # set PLATFORM_TOKEN (and optionally a DIFFERENT PLATFORM_ADMIN_TOKEN)
docker compose up -d
```

The service refuses to start while `PLATFORM_TOKEN` is empty, while either
token contains spaces or non-ASCII characters, still has an example value
(for example one starting with `replace-with-`), or when the two tokens are
equal. Generate tokens with `openssl rand -hex 32`.

The Dockerfile uses the repository root as its context. Its [allowlist](../../.dockerignore)
keeps local environment files, data directories and build outputs out of
the context. The builder installs the pinned Blood compiler and compiles the
three native packages. The runtime image contains the program and notices.
Without Compose, publish the port on loopback only.

```bash
docker build -t vaultly-platform -f Dockerfile ../..
docker run -d --env-file .env -p 127.0.0.1:8080:8080 -v platform-data:/data vaultly-platform
```

The service exposes:

| Endpoint | Access | Purpose |
|---|---|---|
| `GET /health` | public | liveness/version probe |
| `GET /v1/me` | viewer or admin | identity, plan, and role |
| `GET /v1/status` | viewer or admin | service status |
| `GET /v1/admin/events?limit=100&after=0` | admin only | audit events, oldest first, as a JSON array of `{id, ts, label}` |
| `POST /v1/admin/record` with `{"label":"..."}` | admin only | append an audit event (201) |
| `POST /v1/admin/receipts` with `{"events":[{"id","ts","label"}]}` | admin only | add finished operations, each id once; answers `{"recorded","known"}` |
| `GET /v1/vaults` | viewer or admin | list registered vault names (Worker + D1 only) |
| `PUT /v1/admin/vaults` with `{"name":"..."}` | admin only | register or update vault metadata (Worker + D1 only) |

### Activity from the CLI

`vaultly platform send` posts its receipts to `/v1/admin/receipts`, and `vaultly
platform activity` reads `/v1/admin/events`. Both need the admin token. The
[CLI reference](../cli/docs/cli-reference.md#team-activity) lists what is sent and
what is not.

- One request holds 1 to 100 events. `id` has 8 to 64 letters, digits, `_` or `-`.
  `ts` is the time in seconds, as the sender states it. `label` is one line of at
  most 256 bytes, as for `/v1/admin/record`.
- **Any other field is refused** (`400 invalid events`), not ignored. Then no event
  of the request is recorded.
- Each new `id` is recorded once, in request order. Existing IDs and later
  occurrences in the same batch count as `known`. On Docker, each submission
  scans the log for the IDs in that batch. Memory used for duplicate detection
  depends on the batch size.
- The service cannot judge what a label says. The CLI checks it for stored values
  before it sends it.

### Docker service or Worker

`npm run test:contract` runs one list of HTTP cases against either of them. They
answer alike, with these differences:

| | Docker service | Cloudflare Worker |
|---|---|---|
| Runs | On your machine, without any account | In your Cloudflare account |
| Vault names (`/v1/vaults`, `/v1/admin/vaults`) | 404 | Yes, in D1 |
| Events are stored in | `events.jsonl` in the `platform-data` volume | A Durable Object, with an index in D1 |
| Unsafe or missing tokens | Refuses to start | Answers 503 to every request |
| Internal error | 500 with a reference to the log entry | 503 |
| TLS | Your reverse proxy | Cloudflare |
| Backup | Copy the volume, see below | Export D1 with Wrangler; read the events through the API |

### Back up, restore and upgrade the Docker service

```bash
docker compose stop
docker run --rm -v platform_platform-data:/data -v "$PWD":/backup debian:trixie-slim \
  tar -czf /backup/platform-data.tar.gz -C /data .
docker compose start
```

Compose prefixes the volume with the project's directory name (`docker volume
ls` shows it). To restore, unpack the archive into an empty volume with the
same ownership (`tar -xpzf`, uid 10001) before the first start. To upgrade,
pull the new source and run `./self-host.sh` again: it rebuilds the image and
keeps `.env` and the volume.

`/v1/admin/events` pagination: `limit` (default 100) is clamped to 1–1000.
Page with the `after` cursor, passing the `id` of the last event already
received; an empty page means you have read everything. `offset` is still
accepted but must be at most 1,000,000 and cannot be combined with `after`.
Each parameter may appear once and must be a non-negative integer; anything
else returns `400 Invalid pagination` (after authentication, so anonymous
callers still get 401 and viewers 403). The Docker service and the Worker
apply the same rules.

By default the container publishes only on `127.0.0.1:8080`. For remote access,
put a TLS-terminating reverse proxy in front and change the port mapping
deliberately — do not expose the plain HTTP port directly to the internet.
Rate limiting (429 with `Retry-After`) belongs in that proxy or in a
Cloudflare rate-limiting rule; leave `/health` outside it. The service itself
closes connections that do not send a complete request head within 10
seconds (this also ends idle keep-alive connections), answers `408` when a
request takes longer than 30 seconds, serves at most 256 connections at once,
and on `SIGTERM` (`docker stop`) stops accepting and drains open requests for
up to 8 seconds. Internal errors return a generic `500` body with a reference
that matches the server log entry.

All API responses carry `Cache-Control: no-store`, `X-Content-Type-Options:
nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a
restrictive `Content-Security-Policy`; `401` responses include a `Bearer`
challenge.

Connect the CLI:

```bash
VAULTLY_HUMAN_MODE=1 vaultly platform login --url http://localhost:8080
VAULTLY_HUMAN_MODE=1 vaultly platform status
VAULTLY_HUMAN_MODE=1 vaultly platform send --preview   # needs the admin token without --preview
```

## Configuration

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `PLATFORM_TOKEN` | **yes** | — | Viewer bearer token for `/v1/me` and `/v1/status` |
| `PLATFORM_ADMIN_TOKEN` | no | — | Admin bearer token for `/v1/admin/*`, which `vaultly platform send` and `activity` use; endpoints disabled when unset |
| `PLATFORM_DATA_DIR` | no | `/data` | Directory for the persistent `events.jsonl` audit log |
| `PLATFORM_BIND` | no | `127.0.0.1` (`0.0.0.0` in the image) | Bind address: an IPv4 or IPv6 literal (`::`, `::1` and `[::1]` all work) |
| `PLATFORM_PORT` | no | `8080` | Bind port |
| `RUST_LOG` | no | `info` | One log level: `error`, `warn`, `info`, `debug`, `trace` or `off` |

At `info` the service logs startup, the method, path and status of rejected
requests (401/403), and a reference for each failed event store operation.
`debug` and `trace` currently log the same details as `info`. The service
omits the `Authorization` header and request bodies from these logs.

The container health check runs `vaultly-platform healthcheck`, which probes
`/health` on the configured `PLATFORM_BIND`/`PLATFORM_PORT`.

Tokens are loaded once at startup and compared with a constant-time byte loop.
The admin token must differ from the viewer token. Docker Compose reads `.env`
via `env_file` and binds the container to `0.0.0.0` internally so the host port
mapping can reach it; the audit log is stored in the `platform-data` volume.

## Development

The Blood implementation shares a [model](blood) across the
[native service](native) and [Worker](cloudflare/blood). The
[parity guide](../../docs/engineering/15-blood-port.md) covers local service,
storage, D1, Worker and container tests using disposable data.

After [preparing the SDK](../../docs/engineering/15-blood-port.md#run-the-checks-locally),
run the following from `apps/platform`. The checks create their own loopback
service, temporary data and test tokens.

```bash
npm ci --ignore-scripts
npm run build:native
python3 scripts/ci-smoke.py
npm run test:contract -- binary
npm run test:worker
npm run test:contract -- worker
```

The native service builds to `target/blood/vaultly-platform`. To check a
different executable, pass its absolute path after `binary`. To check the
local Docker image, run these commands without starting Compose.

```bash
docker build -t vaultly-platform:ci -f Dockerfile ../..
sh scripts/ci-image-smoke.sh vaultly-platform:ci
npm run test:contract -- image vaultly-platform:ci
```

The image check verifies the unprivileged user, health probe and clean
shutdown under the Compose restrictions. The contract suite checks HTTP
responses, authorization, persistence and restart behavior for each target.

## Continuous integration

[Platform CI](../../.github/workflows/platform-ci.yml) checks the Blood
packages, schema, migrations, native service, source image and Worker.
The GitHub-hosted job is the merge check. The optional NUC job runs native
and image checks outside pull requests when `NUC_RUNNER_READY` is enabled.
The [parity workflow](../../.github/workflows/blood-parity.yml) compares the
implementations and tests Worker upgrades and rollbacks on shared storage.
