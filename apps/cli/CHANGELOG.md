# Changelog

> Current implementation (v1.2.3): 38 MCP tools, 38 CLI commands, 240 tests.
> Earlier entries describe the original TypeScript design (TUI, HTTP/REST
> server, 14 templates); those components were not part of the Rust port and
> ARCHITECTURE.md now documents the code that actually ships.

## 1.2.3

- The CLI and the self-hostable platform now ship from one public repository
  (`apps/cli/` and `apps/platform/`), with both project histories preserved.
- No CLI behaviour changed in this release; the binaries are built from the
  merged tree and are interchangeable with 1.2.2.

## 1.2.2

- Linux auto-unlock through Secret Service over an encrypted D-Bus session; no external `secret-tool` program is required. Saved keys are bound to the canonical vault-store directory. Agent reads do not trigger keyring unlock prompts, and custom stores remain opt-in.
- Agent-mode MCP startup fails promptly when no unlock source is available; a native terminal password prompt requires explicit owner human mode.
- CLI unlock failures distinguish missing/empty input, rejected environment or saved passwords, and unreadable vault state. Failed unlocks never recommend a macOS-only fix on Linux and never reveal a password.
- Credential-store status and setup messages name the actual backend. Failed owner-facing key storage exits nonzero.


All notable changes to Vaultly are documented here, grouped by release.
Format follows [Keep a Changelog](https://keepachangelog.com/) and
[Conventional Commits](https://www.conventionalcommits.org/). The current
source version, per `rust/Cargo.toml` (`[workspace.package].version`), is
**1.2.3**.

## [Unreleased]

### Changed

- `github_sync` and `secret_sync` are no longer default agent operations; owners
  must grant them explicitly. Policy-load failures now fail closed instead of
  falling back to the broad default policy.

### Security

- Kernel `flock` write locking with one lock per transaction; rekey now includes
  history/trash sidecars and recovers interrupted generations on unlock.
- Atomic 0600 config/audit writes, fail-closed backup enumeration, duplicate-name
  restore rejection, and staged restore rollback.
- Human mode now requires a terminal; agent-mode CLI operations carry an explicit
  caller context; subprocess executables come from a trusted PATH; GitHub sync
  writes the credential to `gh` stdin.
- macOS Keychain uses Security.framework (no password in argv) with
  canonical-store-scoped identity; killswitch reports real deletion failures.
- Human-only CLI commands require an OS-credential-store approval token minted
  by `vaultly human approve` and revocable by `vaultly human revoke` or `kill`.
- Outbound sync supports owner allowlists for source keys and destinations;
  `github_sync` and `secret_sync` remain default-deny.
- Scrubber covers lowercase/form URL encoding, URL-safe and unpadded base64,
  JSON-escaped and Unicode-normalized values; the redaction marker cannot
  reintroduce a secret. Interrupted restores recover and clean up snapshots.
- Encryption validates key/IV/tag/salt lengths; JSON responses are scrubbed
  structurally; a final recursive MCP response scrubber redacts any stored
  credential echoed through results or errors; short secrets are redacted;
  MCP export/import are confined to `VAULTLY_DIR/exports`.
- Adopted Wrangler configs are digest-pinned; D1 name/UUID drift is refused;
  migration guard tokens in comments no longer mark SQL safe; Pages uploads
  exclude sensitive filenames and reject symlinked output roots.

### Added
- `purge:test-accounts` as an approved mutating target maintenance script
  (`exec`/`deploy_target_exec`, typed confirm word `PURGE`). The script
  resolves from the repository's own `package.json` and implements its own
  population assertions, verified pre-delete backup, explicit dependent-row
  deletes, and zero-remain proof; Vaultly adds identity binding, the `run`
  policy gate, migration-verdict fail-closed checks, scrubbing, and audit.

## [1.2.0] - 2026-09-30

First tagged release of the Rust port, which is now the only codebase (the
TypeScript implementation was removed). Highlights:

### Added

- **Storage discovery** — `vaultly cf d1|r2|kv <ACCOUNT>` and the MCP tools
  `cf_d1_list`, `cf_r2_list`, `cf_kv_list` list D1 databases, R2 buckets, and
  Workers KV namespaces in the vault's account (names and non-secret ids, never
  stored values). Read-only, `GET`-only, always account-scoped, mirroring
  `cf_zones` / `cf_workers_list`. The agent surface is now 31 tools.
- **End-to-end provisioning** — `vaultly target adopt --create` (MCP:
  `deploy_target_adopt` with `allowCreate`) registers a target whose
  Worker/Pages resource does not exist yet (audited as provisioning), and
  the first deploy creates it: Workers via the repository's own `npm run
  deploy`, with missing D1 databases / R2 buckets from the config's own
  `d1_databases` / `r2_buckets` bindings provisioned in the vault-bound
  account first (new D1 ids patched back into the config, `remote: true`
  R2 references skipped). Only config-declared names in that account can
  ever be created; no values reach the agent.
- **Owner-managed agent policy grants** — the CLI and MCP server now load
  `agent-policy.json` from the vault directory on startup (explicit
  `VAULTLY_AGENT_POLICY` still wins on conflict). This makes the documented
  human grant effective: e.g. granting `run` to an agent scoped to one
  vault enables approval-gated maintenance (`vaultly exec <ID>
  migrate:apply --confirm APPLY`, typed word still required per run).
  Group/other-writable grant files are refused fail-closed so an agent
  cannot widen its own permissions.
- **Target preflight** — `vaultly preflight <ID>` and the MCP
  `deploy_target_preflight` tool report worker existence, worker secret
  names, and per-D1-database applied/pending migrations with safety verdicts
  (destructive statements refused unless guarded by `_migration_guard_abort`).
  Read-only, allowed by default, no credential values.
- **Approved maintenance execution** — `vaultly exec <ID> <script>` and the
  MCP `deploy_target_exec` tool run one allowlisted repository script
  (`check:migrations`, `backup:d1`, `backup:verify`, `migrate:apply`,
  `watchdog`, `smoke`) resolved from the repo's own `package.json` with the
  target's Cloudflare scope (plus `D1_BACKUP_*` keys when the vault holds
  them). Mutating scripts require the typed confirmation word and pass
  Vaultly's own pending-migration safety verdicts fail-closed. Gated on the
  `run` policy operation, which stays default-deny for agents
  (`policy_denied` until a human grants it).
- **Agent-safe failure output** — Worker deploy and build failures now include
  scrubbed stdout/stderr tails (already secret-scrubbed), so agents can
  diagnose guard refusals without a human re-run.
- **GitHub secret sync** — `vaultly cf sync-github-secret` and the MCP
  `github_secret_sync` tool copy one vault credential into a GitHub Actions
  repository secret via the human's existing `gh` login. The value is never
  returned, logged, or placed on a command line; repo/secret names are
  strictly validated; gated by the new default-allowed `github_sync` policy
  op. Lets agents keep CI credentials fresh without handling secret values.
- **CLI exports** — `vaultly env <vault>` emits shell export statements and
  `vaultly run <vault> -- <cmd>` runs a command with injected (then cleared)
  environment, with output scrubbed of any secret values.
- **MCP server** (`vaultly mcp`) — 31 agent-safe tools covering vault
  operations, Cloudflare discovery, write-only Worker secrets, and validated
  deployment. No tool returns a raw secret value.
- **`cf_accounts` MCP tool** — discover which vaults hold Cloudflare
  credentials (account name + auth method + per-account scope), so agents can
  pick an account without guessing vault names. Inspects key names only —
  never values. `health=true` verifies each credential live.
- **`cf_account_label` MCP tool** — set/clear/read a human-readable alias on a
  Cloudflare account vault (non-secret, stored in plaintext).
- **Interactive TUI** (`vaultly` / `vaultly tui`) — human-only menu UI built on
  ratatui, routing all actions through the same audited, encrypted engine.
- **Cloudflare management** — dynamically add/manage unlimited accounts with
  API tokens or global keys, list zones/DNS, deploy Workers, and manage Worker
  secrets (write-only values).
- **Template vaults** — 14 templates to scaffold a vault for common services.
- **HTTP/REST server** (`vaultly serve`) — local axum edge for agents and CI,
  bearer-token authenticated, reusing the same `VaultEngine`, policy, and audit
  pipeline as the CLI and MCP server. No endpoint returns a raw secret value.
- **Secret generation & rotation** — `vaultly gen` and `vaultly rotate`
  produce CSPRNG secrets (URL/shell-safe alphabet); `rotate --expired` renews
  every expired key in a batch. Both are agent-safe (never print values).
- **Secret expiry** — secrets support TTL / RFC3339 expiry; expired keys are
  flagged in metadata and refused by `run` unless `force=true`.
- **Shell completions** — `vaultly completions <shell>` generates or installs
  bash/zsh/fish completion scripts.
- **Diagnostics** — `vaultly doctor` checks initialization, config validity,
  permissions, keychain, and audit health; `--json` for machine-readable output;
  exits non-zero on errors.

### Changed

- Migrated the entire codebase to Rust: `vaultly-core`, `vaultly` (CLI/TUI/HTTP),
  and `vaultly-mcp` crates in a single Cargo workspace.
- `VaultEngine::run` and `run_command` now take a `RunOptions` struct
  (`cwd`, `timeout_ms`, `allowed_keys`) instead of separate parameters.

### Fixed

- **Cloudflare health checks no longer report working credentials as broken** —
  `cf_health` / `cf_accounts --health` trusted a single call to the user-level
  `/user/tokens/verify` endpoint, which rejects account-scoped API tokens with
  HTTP 401 even when every account operation succeeds. Health now probes the
  account, then zones, then the user-level endpoint, and reports the first
  success (or every failure, with Cloudflare's own error text) instead of
  `Token status: unknown`.
- **Shell completions** — `vaultly completions <shell>` (generate to stdout)
  and `--install` (write to the shell's completion directory, honoring
  `VAULTLY_COMPLETIONS_DIR`) were documented and called by `install.sh` but were
  never implemented, so the installer aborted at that step. Implemented with
  `clap_complete`; `--install` is human-only because it writes outside the
  vault directory.
- Workspace-boundary refusals for `deploy_target` / `deploy_target_exec` now
  name the repository that owns the target, so an agent knows where to re-run
  the command.
- Worker secret `set` now sends the explicit `secret_text` type Cloudflare
  requires; the unit test asserting the old body shape was stale and now
  matches.
- Updated all `run`/`run_command` call sites (CLI, TUI, MCP, HTTP server) to
  match the new `RunOptions` signature — the workspace now builds cleanly.
- `vaultly doctor` now returns a non-zero exit code when any ERROR finding is
  present.
- **Encrypted export/import** — `vaultly export --encrypted <vault> <file>` and
  `vaultly import --encrypted <file> [--vault name]` produce and consume a
  self-contained AES-256-GCM blob that carries its own salt, making it portable
  across any vaultly instance that knows the master password.
- **MCP encrypted tools** — `vault_export_encrypted` and `vault_import_encrypted`
  (2 new MCP tools) let agents safely transfer vaults between instances
  without ever exposing plaintext values.

### Security & reliability

- **Reliability / audit chain** — `audit.log` is a hash-chained, structured
  JSON trail (1 MiB rotation) whose integrity can be verified; a deterministic
  backup checksum detects corruption on restore.
- **Hardened parsing** — fuzzing of malformed vault files never panics; restore
  rejects unsupported versions and invalid hex before touching disk.
- **Policy engine** — per-agent allowed operations and rate limiting
  (`VAULTLY_MAX_OPS_PER_MINUTE`, default 60); raw-secret reads excluded from
  default agent policies.

### Testing

- Workspace-wide tests covering crypto round-trips, sanitization, audit-chain
  integrity, restore validation, fuzz cases, `VaultError` conversions,
  secret-injection on timeout, vault-existence checks, audit rotation,
  custom timeouts, key allowlists, encrypted export/import round-trips, and
  scrubber edge cases; CI runs `cargo test`, `cargo clippy`, and `cargo fmt`.

### Documentation

- Rewrote `ARCHITECTURE.md` with accurate LOC, test counts, data-flow
  diagrams, and file map.
- Updated `README.md` command cheat-sheet, `docs/cli-reference.md`, and
  `docs/threat-model.md` to reflect all current commands and features.

## [0.1.0] - Initial

First tagged release of Vaultly. Provides the core feature set that the Rust
port preserves:

- Encrypted credential storage with AES-256-GCM + PBKDF2-SHA256
  (600,000 iterations) and a hash-chained audit log.
- CLI for init / add / get / list / delete / env / run / import / template /
  cf / keychain / backup / restore / protect / mcp / kill / status.
- macOS Keychain auto-unlock, session TTL auto-lock, and emergency killswitch.
- Agent-first model: agents can use secrets (via scrubbed `run`) but cannot
  read raw values.

[Unreleased]: https://github.com/Growth-Club/vaultly/compare/0.1.0...HEAD
[0.1.0]: https://github.com/Growth-Club/vaultly/releases/tag/0.1.0
