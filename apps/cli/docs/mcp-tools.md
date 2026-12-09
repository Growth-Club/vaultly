# Vaultly MCP tools

`vaultly mcp` exposes a deliberately small, agent-safe interface over stdio.
It supports 38 tools: encrypted personal credentials with history/trash,
Cloudflare discovery and DNS/Worker inspection, write-only Worker secrets,
owner-gated GitHub/Vercel secret sync, validated deployment targets, read-only
target preflight, and approved target maintenance execution. The default
agent policy allows `list`, `read_keys`, `write`, `delete` and read-only
`cf_api`. Outbound sync, deployment (`deploy`: adoption, preflight and
deploy), provider-side Cloudflare changes (`cf_write`), maintenance execution
(`run`) and encrypted export (`export_encrypted`) are denied by default. The
owner grants them to `mcp-agent` (the identity of every MCP tool call), e.g.
`VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-example`.
The owner can instead start a server under its own identity with
`vaultly mcp --agent <name>` (`vaultly mcp install --agent <name>` writes it
into the client configuration); its calls then use the `<name>` policy entry,
`policy_info` reports it, and no tool argument can change it.
Grants live in the owner's sealed `agent-policy.json`; `VAULTLY_AGENT_POLICY`
in the server's environment can only narrow them.

No tool returns a raw credential. Agents never receive the master password,
Cloudflare token, or any other stored secret. A human unlocks Vaultly once via
OS credential store (macOS Keychain or Linux Secret Service; on Linux after an
explicit owner opt-in); the MCP process performs the approved operation
locally. The server's session lasts 120 minutes. While the owner's killswitch
is set, `vault_unlock` and startup unlock are refused and a running server
wipes its key; only the owner re-opens the vault (`human approve`, then
`vaultly unlock`).

The server takes its environment from the owner's MCP client configuration.
It honours `VAULTLY_TRUSTED_PATH` and the proxy variables (`HTTPS_PROXY`,
`HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`) set there; the agent-mode CLI ignores
both.

## Credential tools

| Tool | Purpose |
|---|---|
| `vault_list` | List vault names |
| `vault_keys` | List key names and expiry metadata; never values |
| `vault_meta` | Inspect vault metadata and key names |
| `vault_status` | Show lock/session status |
| `vault_add` | Write a credential; write-only confirmation |
| `vault_delete` | Delete one credential |
| `vault_generate` | Generate and store a credential without returning it |
| `vault_rotate` | Rotate one existing credential or all expired ones; never creates a key, keeps each credential's lifetime, and rejects `key` with `expired=true` |
| `vault_import` | Import a JSON object of credentials; values are never echoed |
| `vault_export_encrypted` | Export an encrypted portable blob; needs the owner-granted `export_encrypted` op |
| `vault_import_encrypted` | Import an encrypted portable blob (agents: only into its source vault) |
| `vault_lock` | Wipe the in-memory encryption key |
| `vault_unlock` | Unlock through OS credential store (macOS Keychain or Linux Secret Service); refused while the killswitch is set |
| `vault_audit` | Read the hash-chained audit trail without values |
| `vault_trash_list` | List soft-deleted credentials (metadata only) |
| `vault_trash_restore` | Restore one soft-deleted credential |
| `vault_history` | List versions of one credential |
| `vault_rollback` | Restore an earlier version of one credential |

Encrypted export/import accept a plain file name and confine it to
`VAULTLY_DIR/exports`; paths, symlinks, and files over 10 MiB are rejected.

All credential names and values are validated before storage; `vault_import`
accepts string values only (at most 1000 entries, 8 MiB of JSON). Expiry may be
provided as either `ttlSeconds` (a non-negative whole number) or `expiresAt`
(RFC 3339, stored in UTC), never both; invalid values are rejected. Without an
explicit expiry, `vault_rotate` renews the previous lifetime from now.
`vault_audit` returns the newest matching entries; `vault` must be the exact
name of a listable vault, `after` must be RFC 3339, and while the session is
locked entry details are withheld. Plaintext export,
raw secret reads, and arbitrary credential-injected commands are not part of
the agent interface. A value supplied in a tool request is visible to the
caller by definition; use `vault_generate` or `vault_rotate` when the caller
must not see the generated value.

## Cloudflare tools

| Tool | Purpose |
|---|---|
| `cf_accounts` | List configured Cloudflare credential vaults; optional health check |
| `cf_account_label` | Read or set non-secret account metadata |
| `cf_health` | Verify one Cloudflare credential set |
| `cf_zones` | List zones/domains |
| `cf_pages_projects` | Discover Pages projects |
| `cf_workers_list` | Discover Workers |
| `cf_d1_list` | Discover D1 databases (names and ids) |
| `cf_r2_list` | Discover R2 buckets (names) |
| `cf_kv_list` | Discover Workers KV namespaces (titles and ids) |
| `cf_dns_list` | List DNS records for a zone |
| `cf_worker_versions` | List Worker versions |
| `cf_secrets` | List, set, or delete Worker secrets; values are write-only; set/delete need the owner-granted `cf_write` op |

Cloudflare credentials remain inside Vaultly's authenticated request path. API
responses are scrubbed before they are returned to the agent.

## Resources and protocol

`resources/list` and `resources/read` expose two metadata-only resources:
`vaultly://policy` (effective agent grants) and `vaultly://status` (lock and
killswitch state, vault names, platform, version). An unknown URI is error
`-32002`. The server speaks MCP `2025-06-18` (and `2024-11-05`), one JSON-RPC
message per line, at most 16 MiB; batches are rejected with `-32600`, unknown
tools and non-object arguments are `-32602`, and a present argument of the
wrong type is a tool error rather than a silent default.

Every tool and resource response passes a final redaction boundary. It
replaces exact occurrences (in known encodings) of long, high-entropy stored
values — current, history and trash — with `[REDACTED]`, never touches the
JSON-RPC envelope or tool schemas, and leaves text the agent itself sent in
the same request unchanged, so it cannot be used to test guesses. Short or
low-entropy values are not matched here. If any vault cannot be read the
response is withheld (`code: "redaction_unavailable"`), and a password change
made outside the session locks it.

## Approved deployment tools

| Tool | Purpose |
|---|---|
| `deploy_targets` | List registered target metadata |
| `deploy_target_adopt` | Discover, verify, and idempotently register a target from a local Wrangler config (`allowCreate` provisions missing resources on first deploy); needs the owner-granted `deploy` op |
| `deploy_target` | Deploy one target by ID; needs the owner-granted `deploy` op. Pages builds are scanned for stored values (including `.gz`/`.br` assets) and refused with a fixed message; adopted Workers are verified through the API after the deploy script; credential-receiving `npm`/`node` must match the owner's pins (`vaultly target pin`) |
| `deploy_target_preflight` | Read-only check: worker existence, secret names, per-D1-database applied/pending migrations with safety verdicts; needs the owner-granted `deploy` op |
| `deploy_target_exec` | Run one approved maintenance script (`check:migrations`, `backup:d1`, `backup:verify`, `migrate:apply`, `watchdog`, `smoke`, `purge:test-accounts`); every script needs the owner-granted `run` op; mutating scripts also need the typed confirm |
| `github_secret_sync` | Copy one vault credential into a GitHub Actions repo secret; owner-granted `github_sync` required; value never returned |
| `vercel_env_sync` | Copy one vault credential into a Vercel environment; owner-granted `secret_sync` required |
|  | Outbound sync additionally honors optional owner allowlists `allowed_sync_keys` and `allowed_sync_destinations` in `agent-policy.json` |

Agents normally call `deploy_target_adopt` with a selected Cloudflare vault and
the directory's default Wrangler config (`wrangler.jsonc`, `wrangler.json` or
`wrangler.toml`) inside the current workspace. Adoption pins the digests of
`package.json`, `.npmrc` and the lockfile; agent deploy/exec refuse to spawn
credentialed npm when they drift until the owner re-adopts in human mode
(an agent re-adoption refreshes the config digest but never re-pins).
`allowCreate` is stored on the target and is required for any D1/R2 creation. The account ID comes only from
that vault, the project/provider come only from the config, and the live
Cloudflare account must contain the resource — unless `allowCreate` is passed,
which registers a provisioning target whose Worker/Pages resource is created
on first deploy (missing D1/R2 bindings from the config are provisioned first).
The agent cannot supply an account ID, project name, arbitrary command, or
outside-workspace path.

`vaultly target add` remains a legacy human-only fallback for repositories that
cannot be discovered from Wrangler configuration.

For Pages, Vaultly builds without Cloudflare credentials and performs the
Cloudflare upload internally. For Workers, Vaultly invokes the fixed target
deployment path with only the target's approved Cloudflare scope.

The owner-granted `deploy` operation authorizes this fixed subprocess; it
does not enable generic `Run`. Agent targets must exactly match registered metadata and reside
inside the server's current working directory, which must be a repository
root (it holds `.git` or `package.json`; `/` and the home directory are
refused). Start the server from the target repository root. Agent Worker targets require dynamic adoption and exactly one
default Wrangler config. Permissions, target/config identity, account identity
and unlock state are rechecked after the build. Expired subprocess credentials
are rejected, and authenticated execution records a `DEPLOY_RUN` audit event.

## Target preflight and maintenance execution

`deploy_target_preflight` answers "is this target safe to deploy?" without
mutating anything: it reports whether the Worker exists, which secret names
are set, and — for every D1 database bound in the target's Wrangler config —
applied vs pending migrations with per-file safety verdicts (destructive
statements are refused unless guarded by a `_migration_guard_abort`
trigger, mirroring the repository migration-gate convention).

`deploy_target_exec` reads `package.json` and runs npm in the registered
target's `project_dir`. A parent workspace package cannot supply a missing
target script, and the canonical target must remain inside the MCP workspace.
It runs one approved maintenance script against the target (`check:migrations`,
`backup:d1`, `backup:verify`, `migrate:apply`, `watchdog`, `smoke`,
`purge:test-accounts`). The
agent supplies only the target ID, the script name, and — for mutating
scripts — the typed confirmation word (`APPLY`, `BACKUP`, `PURGE`); command bodies
come from the repo, never from agent input. Execution re-validates the
target exactly like a deploy, runs with a cleared environment plus a fixed
credential key set (one Cloudflare auth method plus the account ID, and
`D1_BACKUP_*` only for `backup:d1`, `backup:verify`, `migrate:apply` and
`watchdog`), refuses agent runs when the `package.json`, `.npmrc` or lockfile
pinned at adoption has changed, scrubs output, audits (`EXEC_RUN`/`EXEC`), and — for mutating
scripts — independently refuses on pending destructive-but-unguarded
migrations or unverifiable migration state (fail closed, defense in depth
alongside the repository's own guards).

Execution is gated on the `run` operation, which is NOT in the default agent
op set: agents receive `policy_denied` until a human grants it, e.g.
`VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op run --vault
cf-example`, which applies to that vault only. Grant `run` only to agents
that may perform production database maintenance.

These checks do not sandbox a malicious deployment script that receives a
Cloudflare token. The pins cover `package.json`, `.npmrc` and the lockfile,
not the files scripts call or `node_modules`, so whoever can edit the
workspace controls what runs: grant `deploy` and `run` only for reviewed
repositories (see the threat model).
See [the implementation plan](validated-deployment-plan.md).

## Policy and lifecycle

| Tool | Purpose |
|---|---|
| `policy_info` | Show effective agent limits and allowed operations, the caller identity and whether the owner's policy file is sealed |

Unknown and retired tool names return a structured error and do not terminate
the server. `vault_run`, `cf_deploy`, and `cf_pages_deploy` are intentionally
not advertised; calls using those compatibility names are rejected.

Add the server to an MCP client:

```json
{
  "mcpServers": {
    "vaultly": {
      "command": "vaultly",
      "args": ["mcp"]
    }
  }
}
```

## Error codes

A failed tool call returns `isError: true` and a stable `code`:

| Code | Meaning |
|---|---|
| `policy_denied` | The agent policy does not allow the operation (the message names the grant), the killswitch is set, or a target/workspace check refused the request |
| `rate_limit` | The per-agent rate limit (default 60 per minute) is exhausted |

Protocol errors (malformed JSON-RPC, unknown methods, tools and resources,
invalid params, oversized messages) are charged to the same per-agent rate
limit as tool calls and audited as `MCP_PROTOCOL_ERROR` (one entry per error
kind per minute, with a count of the suppressed ones). Once the budget is
spent the server answers with JSON-RPC error `-32000` instead. Error responses
never echo the agent's input through the redaction boundary, so a correct and
an incorrect guess of a stored value produce the same response.
| `locked`, `session_expired`, `not_initialized`, `already_initialized`, `wrong_password` | Unlock and session state |
| `stale_key` | The master password changed after this server unlocked; restart it |
| `vault_not_found`, `vault_empty`, `secret_not_found`, `invalid_vault_name`, `invalid_key_name`, `value_too_large`, `required_field`, `invalid_request` | Invalid or missing input |
| `vault_corrupt`, `config_corrupt`, `crypto`, `decrypt`, `key_derivation`, `io`, `json`, `audit` | Storage, crypto or audit failure (audit writes fail closed) |
| `store_busy`, `backup_conflict`, `recovery_pending`, `invalid_store_dir` | Store lock, restore and directory state |
| `integrity_violation` | A vault, history or trash file is older than the store's seal records, or a removed file reappeared; the owner must inspect it (`vaultly integrity`). Stop and report it |
| `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `unknown_secret_action` | Cloudflare request or credential problems |
| `provider_error` | Vercel or another non-Cloudflare provider failed |
| `command_spawn`, `command_failed` | A deploy or maintenance subprocess could not start or exited non-zero (output is scrubbed) |
| `preflight_incomplete` | Preflight could not check everything; do not read it as "nothing pending" |
| `redaction_unavailable` | The response was withheld because a vault could not be read for redaction |

Protocol errors use JSON-RPC codes: `-32700` (parse), `-32600` (invalid
request or batch), `-32601` (unknown method), `-32602` (unknown tool or bad
arguments) and `-32002` (unknown resource).

## Tests

The integration suite in `apps/cli/rust/crates/vaultly-mcp/tests/mcp_e2e.rs` verifies
the tool list, write-only behavior, locking, audit integrity, and unknown-tool
handling.
