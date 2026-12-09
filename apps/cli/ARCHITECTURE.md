# Vaultly Architecture

This document describes the Rust implementation in `rust/`. Earlier versions
of this file described a TypeScript-era design with an HTTP/REST server, a
template library and a remote Worker backup. None of those exist in this
repository (a vestigial optional `backup` field in `config.json` is all that
remains of the remote backup). The interactive terminal (TUI) does exist; see
below.

## Ground truth

Line and test counts change with every commit, so this file does not quote
them. Measure them from `apps/cli/rust/`:

```bash
git ls-files 'crates/**/*.rs' | xargs wc -l          # lines of Rust, per file
cargo +stable test --locked --workspace -- --list     # test list (platform-dependent)
cargo +stable test --locked -p vaultly --features test-hooks -- --list   # adds the end-to-end CLI suite
```

The test count depends on the platform: some keychain tests are Linux- or
macOS-only, and the Linux Secret Service round-trip test is `#[ignore]`d.

| Fact | Value |
|---|---|
| Crates | 3 (`vaultly-core`, `vaultly`, `vaultly-mcp`) |
| Core modules | `engine`, `vault`, `deploy`, `policy`, `crypto`, `scrubber`, `keychain`, `generate`, `error`, `env_names`, `master_password`, `output_guard` (plus private `keychain_linux` and test-only `test_support`) |
| MCP tools | 38 (the `tools/list` table in `vaultly-mcp/src/lib.rs`) |
| CLI subcommands | 40 top-level clap subcommands in `vaultly/src/main.rs`, counting the unix-only `tui` (39 elsewhere); nested subcommands (`cf`, `target`, `policy`, `human`, `keychain`, `trash`, `platform`, `schedule`, `mcp`) are not counted |
| Interfaces | MCP over stdio (JSON-RPC 2.0), the `vaultly` CLI, and the unix-only interactive terminal (TUI) |
| Not implemented | HTTP/REST server, templates, remote Worker backup |

## Interfaces

### MCP server (`vaultly-mcp`)

A hand-rolled JSON-RPC 2.0 server speaking over stdio. It advertises 38 tools,
including vault CRUD, history/rollback/trash, Cloudflare discovery and
DNS/Worker operations, owner-gated GitHub/Vercel secret sync, and deployment
operations. There is no agent `run` tool and no secret-reference interpolation
at the MCP boundary. No tool returns raw secret values. Every tool and
resource payload passes a final redaction step (`redact.rs`) that fails
closed. Every call runs as the agent identity `mcp-agent`.

### CLI (`vaultly`)

40 top-level clap subcommands (39 without the unix-only `tui`):

- Vault lifecycle: `init`, `add`, `get`, `list`, `inspect`, `stats`,
  `delete`, `env`, `run`, `export`, `import`, `generate` (alias `gen`),
  `rotate`, `expire`, `passwd`, `trash`, `history`, `rollback`, `diff`.
- Cloudflare: `cf` (`add`, `list`, `remove`, `zones`, `pages`, `d1`, `r2`,
  `kv`, `secrets`, `versions`, `dns`, `sync-github-secret`,
  `sync-vercel-env`).
- Deployment: `target` (`add`, `adopt`, `list`, `remove`), `preflight`,
  `deploy`, `exec`.
- Owner and policy: `human` (`approve`, `revoke`, `status`), `policy`
  (`list`, `grant`, `revoke`, `seal`), `keychain` (`store`, `remove`,
  `status`), `kill`, `unlock`.
- Integrations and maintenance: `mcp` (server, `install`), `platform`,
  `audit`, `backup`, `restore`, `schedule`, `status`, `doctor`,
  `completions`, `version`, `tui`.

The CLI runs in agent mode (identity `cli-agent`) unless
`VAULTLY_HUMAN_MODE=1` is set **and** an unexpired owner approval exists **and**
stdin is a terminal. Value-revealing and policy-changing commands read the
master password from the terminal.

`vaultly run` (human-only) spawns a child with `env_clear()`, injects only
approved secrets with shell-safe names, and scrubs its output. `read_value`
is not available to agents.

### Interactive terminal (`vaultly tui`, unix only)

Bare `vaultly` on a terminal (or `vaultly tui`) opens a command prompt with
inline `/` suggestions and a metadata-only vault browser. It is built on
rustix termios (`tui.rs`, `tui/`), routes every command through the same CLI
code paths, and never shows secret values.

## Security layer (`vaultly-core`)

- **Crypto** (`crypto.rs`): AES-256-GCM envelopes with a 16-byte nonce,
  PBKDF2-SHA256 at 600k iterations with a per-store salt, `Zeroizing` keys, a
  password verifier. Store format 3 binds every vault, history, trash and
  verifier file to its kind and name as associated data and records the KDF
  in `config.json`; older stores migrate once at unlock.
- **Storage** (`vault.rs`): atomic 0600 writes in a 0700 directory, a
  persistent `.write.lock` file opened with `create(true)` and held with a
  kernel `flock` (shared for reads, exclusive for writes, with a deadline),
  soft delete with trash/history and their caps, crash-safe encrypted
  `backup`/`restore` and rekey snapshots. The backup payload includes
  `config.json` (salt/verifier) so it can be restored into a fresh
  `VAULTLY_DIR`.
- **Policy engine** (`policy.rs`): an operation that no rule allows is denied,
  but the built-in default for agents is broad: `list`, `read_keys`, `write`,
  `delete` and read-only `cf_api`. Everything else (`deploy`, `run`,
  `cf_write`, `export_encrypted`, `github_sync`, `secret_sync`,
  `delete_vault`, `read_value`, `admin`) needs an owner grant in the sealed
  `agent-policy.json`, optionally per vault (`vault_operations`). The only
  key-level allowlists are for outbound sync (`sync_rules`, narrowed by
  `allowed_sync_keys`/`allowed_sync_destinations`). `VAULTLY_AGENT_POLICY`
  can only narrow. Rate limits are per agent (60/min default, lower only).
- **Scrubber** (`scrubber.rs`, `output_guard.rs`): exact, URL/base64/quoted
  and partial-echo redaction for subprocess and agent-mode CLI output;
  char-boundary-safe for multibyte secrets. The MCP server's final step
  (`vaultly-mcp/src/redact.rs`) matches only long, high-entropy whole values.
- **Session**: 60-minute CLI / 120-minute MCP TTL, optional idle auto-lock,
  key wiped on lock/TTL/drop, persistent killswitch that only the owner
  clears (`vaultly unlock`), SHA-256 hash-chained JSON audit log (`audit.log`,
  five rotated generations) with an HMAC-keyed head anchor (`audit.anchor`).
- **OS unlock**: macOS Keychain (`keychain.rs`) and Linux Secret Service over
  encrypted D-Bus (`keychain_linux.rs`). Linux agent auto-unlock is an
  explicit owner opt-in.
- **Owner approval**: `vaultly human approve` mints an expiring approval in
  the OS credential store, MAC'd with a key derived from the vault key.

None of this isolates processes that run as the owner's OS user; see
[docs/threat-model.md](docs/threat-model.md).

## Deployment (`deploy.rs`)

`DeploymentTarget` records bind to one Cloudflare account and pin the
digests of the Wrangler config, `package.json`, `.npmrc` and the lockfile.
`deploy_target` runs the repository's credential-free build, then publishes
either a Worker (through the repository's `npm run deploy` with scoped
credentials) or a Pages deployment (uploaded by Vaultly). For Pages, the
static asset manifest is built with Wrangler's BLAKE3 asset-key algorithm;
an advanced-mode worker (`_worker.js`, or the target repository's single-file
`worker.bundle.js` in the `_worker.js/` layout) is attached as
`_worker.bundle` alongside `_routes.json`/`_headers`/`_redirects`. Maintenance scripts (`exec`) come from
a fixed allowlist and need the `run` grant.

## Release

`.github/workflows/release.yml` builds three `.tar.gz` artifacts:
`x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`,
each with a `.sha256` file and a signed GitHub build-provenance attestation
(from v1.2.4). There is no Windows target, Docker image, Homebrew tap update,
SBOM or cosign signature. `Formula/vaultly.rb` is maintained by hand.

## Crate layout

```
rust/
├── crates/vaultly-core/   engine, vault, deploy, policy, crypto, scrubber,
│                          output_guard, env_names, master_password,
│                          keychain, keychain_linux, generate, error,
│                          test_support
├── crates/vaultly/        CLI (main.rs), prompt.rs, tui.rs + tui/;
│                          tests: cli.rs (needs `test-hooks`), agent_gate.rs,
│                          secret_boundary.rs
└── crates/vaultly-mcp/    lib.rs, redact.rs, main.rs; tests: mcp_e2e.rs
```
