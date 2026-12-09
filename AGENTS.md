# Vaultly agent contract

Vaultly is the credential boundary for human and AI work. Agents may request
approved operations, but they must never receive a stored credential, master
password, or arbitrary credential-injected child process.

This repository is a monorepo: the CLI and MCP server live in `apps/cli/`,
the website in `apps/web/`, the self-hostable Platform service in
`apps/platform/`, and the shared Drizzle/D1 schema in `packages/db/`.

## Agent-visible MCP surface

The server advertises 38 tools:

- Vault metadata and lifecycle: `vault_list`, `vault_keys`, `vault_meta`,
  `vault_status`, `vault_audit`, `vault_lock`, `vault_unlock`,
  `vault_trash_list`, `vault_trash_restore`, `vault_history`, `vault_rollback`.
- Write-only credentials: `vault_add`, `vault_delete`, `vault_generate`,
  `vault_rotate`, `vault_import`, `vault_export_encrypted`,
  `vault_import_encrypted`. Encrypted export needs the owner-granted
  `export_encrypted` operation, and agents may import a blob only back into
  the vault it came from.
- Cloudflare discovery and write-only secret management: `cf_accounts`,
  `cf_account_label`, `cf_health`, `cf_zones`, `cf_pages_projects`,
  `cf_workers_list`, `cf_d1_list`, `cf_r2_list`, `cf_kv_list`, `cf_dns_list`,
  `cf_worker_versions`, `cf_secrets`.
- Approved deployment: `deploy_targets`, `deploy_target_adopt`, `deploy_target`.
  A Pages deploy is refused (fixed message, no paths) when the build output,
  including `.gz`/`.br` assets, holds a stored value; only the owner can
  override. An adopted Worker deploy fails when the post-deploy API check
  finds the Worker, a route or a custom domain not matching the pinned config.
  Credentialed spawns (`npm`, `npx`, `gh`, their interpreter) are refused when
  the program differs from the owner's pin (`vaultly target pin`); report the
  error and let the owner re-pin.
  Adoption and deployment need the owner-granted `deploy` operation.
- Read-only target preflight: `deploy_target_preflight` (worker existence,
  secret names, per-D1-database applied/pending migrations with safety
  verdicts — no mutations). It is part of the deployment workflow and also
  needs the `deploy` grant.
- Approved maintenance execution: `deploy_target_exec` runs one allowlisted
  repository script (`check:migrations`, `backup:d1`, `backup:verify`,
  `migrate:apply`, `watchdog`, `smoke`, `purge:test-accounts`) resolved from
  the repo's own `package.json`. Every script, read-only or not, needs the
  human-granted `run` operation, because each one runs repository code with
  Cloudflare credentials; the default agent policy denies it
  (`policy_denied`). Mutating scripts also need the typed confirm word
  (`APPLY`, `BACKUP`, `PURGE`). `D1_BACKUP_*` keys reach only `backup:d1`,
  `backup:verify`, `migrate:apply` and `watchdog`. There is deliberately no
  generic run: the agent supplies only target ID + script name, never a
  command.
- Value-blind outbound sync: `github_secret_sync` copies one vault credential
  into a GitHub Actions repository secret via the human's `gh` login, and
  `vercel_env_sync` copies one into a Vercel environment. Both are denied by
  default and require an explicit owner grant; the value is never returned,
  logged, or placed on a command line.
- Policy: `policy_info` (effective operations, caller identity and whether
  the owner's policy file is sealed).
- Resources (metadata only): `vaultly://policy` and `vaultly://status` via
  `resources/list` / `resources/read`.
- Protocol errors (malformed JSON-RPC, unknown methods, tools or resources,
  invalid params) count against the agent rate limit and are audited.

`vault_run`, generic Cloudflare API calls, arbitrary Pages deployment, and all
unrelated Cloudflare product APIs are not exposed. Compatibility calls for
retired deploy/run names are rejected.

## Deployment protocol

Legacy fallback: a human may register a fully explicit target once:

```bash
VAULTLY_HUMAN_MODE=1 vaultly target add <ID> \
  --provider pages --vault cf-example \
  --account-id <ACCOUNT_ID> --project <PROJECT> \
  --project-dir <DIR> --build-command 'npm run build' \
  --output-dir <DIST> --branch main
```

Agents granted `deploy` may also adopt a target dynamically from a Wrangler
config in the current workspace. The selected Cloudflare vault is the only
account source; the project name is read from the config and verified against
that account:

```bash
vaultly target adopt --vault cf-example --config apps/api/wrangler.jsonc --json
# First-time provisioning (resource does not exist yet):
vaultly target adopt --vault cf-example --config apps/api/wrangler.jsonc --create --json
```

With `--create` (MCP: `allowCreate`), adoption registers a provisioning
target and the first deploy creates it end to end: the Worker via the
repository's own `npm run deploy`, plus any missing D1 databases / R2
buckets declared in the config's own bindings (new D1 ids patched back into
the config). Only config-declared names in the vault-bound account can ever
be created.

For Workers, adoption requires an `npm run deploy` script so repository
predeploy guards run with Vaultly's scoped Cloudflare environment. Pages and
Workers are both supported, and adoption is idempotent. D1/R2 creation
requires a target adopted with `--create`.

Adoption pins the digests of `package.json`, `.npmrc` and the nearest
lockfile. If they change, agent `deploy` and `exec` refuse to run npm with
credentials until the owner re-adopts in human mode
(`VAULTLY_HUMAN_MODE=1 vaultly target adopt ...`). An agent re-adoption
refreshes the config digest, compatibility settings and `--create` flag but
never re-pins. Targets saved before pinning existed need one human
re-adoption before agents can deploy or exec them. Agents then use:

```bash
vaultly target list --json
vaultly preflight <ID> --json
vaultly deploy <ID> --json
# Maintenance (needs human-granted `run` op + typed confirm):
vaultly exec <ID> migrate:apply --confirm APPLY --json
```

Recommended agent order for a production release: preflight first (shows
exactly which migrations are pending and their safety verdicts), then exec
the guarded maintenance script when migrations are pending, then deploy.
`preflight` is read-only but, like adoption and `deploy`, returns
`policy_denied` until a human grants the `deploy` operation; `exec` needs the
`run` operation. Both grants are scoped to the Cloudflare vault
(`VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault
cf-example`). Worker secret set/delete and DNS changes likewise need the
`cf_write` grant; reads use the default `cf_api`.

The target record remains the authorization. Dynamic adoption cannot accept an
account ID, project name, arbitrary command, or path outside the current
workspace. It verifies the live Pages project or Worker exists in the selected
vault's account before saving metadata (unless `--create`). Pages builds
receive an empty environment; Vaultly performs the authenticated Cloudflare
upload internally. Worker deploys run the repository's fixed `npm run deploy`
script with only the scoped Cloudflare credentials.

Run CLI/MCP from the target repository root: agent adoption, deploy and exec
refuse a working directory without `.git` or `package.json` (and `/` or the
home directory). Agent deployments require exact registered
metadata and a canonical target directory inside that root; Worker targets need
dynamic adoption and exactly one default Wrangler config. `Deploy` permits the
fixed deployment subprocess without enabling generic `Run`; `Exec` permits only
the closed maintenance-script allowlist (still gated on the separately granted
`run` operation plus typed confirmations for mutations). Vaultly rechecks
permissions, registration, config and account after building. Expired selected
credentials are rejected. Keep repository scripts and deployment dependencies
reviewed: scoped subprocess credentials are available to that code. The pins
cover `package.json`, `.npmrc` and the lockfile, not files those scripts call
or `node_modules`, so whoever can edit the workspace can still change what a
deploy runs; grant `deploy` and `run` only for reviewed repositories.

## Secret rules

- Never call `vaultly get`, `vaultly env`, plaintext export, or arbitrary shell
  execution to inspect credentials.
- Credential writes are write-only and must never be repeated in output.
- Use `vault_keys` for names and expiry metadata only.
- Use `cf_health` to validate credentials without exposing them.
- Report operation, target ID, status, and safe error details clearly to the
  next agent. Do not copy secrets into messages, logs, or issue comments.
- If dynamic adoption is rejected, stop and report the validation or live
  discovery error; do not invent account IDs, project names, or credentials.
- If a call returns `integrity_violation` (a vault file is older than the
  store's seal records, or a removed file reappeared), stop and report it.
  Only the owner can inspect and accept the files (`vaultly integrity`).

## Unlock and communication

The human configures the OS credential store once (macOS Keychain or Linux Secret Service) with:

```bash
VAULTLY_HUMAN_MODE=1 vaultly init             # first run only; no approval needed
VAULTLY_HUMAN_MODE=1 vaultly human approve    # typed password; expires after 15 min
VAULTLY_HUMAN_MODE=1 vaultly keychain store
```

On Linux, `keychain store` asks the owner to opt in to agent auto-unlock after
a warning: Secret Service lets any process of the same user read the stored
master password while the keyring is unlocked. Without that opt-in, agent CLI
and MCP processes do not read it.

Agent operations beyond the default (`list`, `read_keys`, `write`, `delete`,
read-only `cf_api`) are owner grants in `agent-policy.json`: `deploy`
(adoption, preflight, deploy), `cf_write` (Worker secret set/delete, DNS
changes), `run` (every `exec` script), `export_encrypted`,
`github_sync`/`secret_sync` (plus an exact sync rule) and `delete_vault`.
`policy grant`/`revoke` seal the file with an HMAC keyed from the vault key;
after a hand edit the owner runs `VAULTLY_HUMAN_MODE=1 vaultly policy seal`.
An unsealed file can only narrow the default, and a bad seal denies every
agent. `VAULTLY_AGENT_POLICY` can only narrow the owner's grants, in the CLI
and in MCP. MCP calls run as `mcp-agent` (or the identity the owner set with
`vaultly mcp --agent <name>` in the client configuration; agents cannot
change it), the agent-mode CLI as `cli-agent`. Named entries must state
`allowed_vaults`, and `forbid_global_key` refuses Cloudflare calls, deploy
and exec when only the global API key is available:

```bash
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-example
```

A `policy_denied` error names the grant the owner needs. Do not ask for the
master password or try to obtain a grant yourself; report the denial.

Owner approvals (`human approve`) expire after 15 minutes by default, need
the master password typed at the terminal, and are refused in agent mode.
`get`, `env`, plaintext `export`, `run`, `backup`, `policy grant/revoke/seal`
and `unlock` also need the typed password. Agents never run these.

If an operation fails with the killswitch message, stop and report it. Only
the owner re-opens the vault, at a terminal:
`VAULTLY_HUMAN_MODE=1 vaultly human approve`, then
`VAULTLY_HUMAN_MODE=1 vaultly unlock`.

MCP and agent-mode CLI processes then unlock through the OS credential store
without asking the agent for the password. In CI, `VAULTLY_MASTER_PASSWORD`
may be supplied to the Vaultly process only. Vaultly never forwards the master
password to a build or returns it over MCP. The agent-mode CLI ignores
`VAULTLY_TRUSTED_PATH` and proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`,
`ALL_PROXY`, `NO_PROXY`); the owner sets those in the MCP client configuration.

Same-UID trust: an agent that runs code as the owner's OS user, with a
terminal or the desktop session bus, is a trusted operator. The approval MAC
and the sealed policy raise the bar but do not stop a process that can read
the stored master password. Run untrusted agents as a separate OS user or in
a sandbox (see `apps/cli/docs/threat-model.md`).

Every operation is audited locally. Agents should communicate in structured
terms: `targetId`, `provider`, `status`, `deploymentId`, `url`, and safe error
code (for example `policy_denied`, `locked`, `rate_limit`, `cloudflare_error`,
`provider_error`, `command_failed`, `preflight_incomplete`,
`redaction_unavailable`, `stale_key`, `store_busy`; the full list is in
`apps/cli/docs/mcp-tools.md`). Raw token values are never valid communication
data.


Linux (since 1.2.2) uses encrypted Secret Service sessions and a canonical-store identity. Custom stores still require explicit `VAULTLY_ALLOW_KEYCHAIN=1`. Agent reads never unlock a locked desktop keyring. Default tests must not touch real credential stores; the separately opted-in ignored Linux round-trip test uses only a synthetic key scoped to a temporary directory. Use `cargo +stable` (Linux dependencies require Rust 1.89+) and leave the user's global toolchain unchanged.
