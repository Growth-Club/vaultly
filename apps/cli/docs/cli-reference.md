# Vaultly CLI reference

Vaultly is a local encrypted credential store for personal credentials and
Cloudflare. Agent mode is the default. Human-only commands require
`VAULTLY_HUMAN_MODE=1`; agents never receive raw secret values.

## Interactive terminal

Run `vaultly` to open an interactive command session on macOS or Linux. Press `/` to search
the CLI command tree or type a full command, such as `/target list --json`.
Use ↑/↓ to highlight a suggestion and Tab to insert it. Type `-` after a
command to see its options. For example, `/target list --j` completes to
`/target list --json`. You can also move the cursor back and complete a flag
while keeping the arguments after it. Enter submits the command. If an argument
is missing, its name appears beneath the draft so you can fill it in.
Ctrl-W erases the preceding word, Ctrl-U erases to the start of the line, and
Ctrl-K erases to the end. Esc clears the draft.
Use `/help <command>` for arguments and options, and `/quit` to exit.
Use `/vaults` to open the metadata browser and Esc to return to the prompt.
Command output stays in terminal scrollback. For a running `/mcp` stdio server,
press Ctrl-D on an empty line to close its input and return. Explicit `vaultly tui` also opens the session. With redirected input or
output, bare `vaultly` prints CLI help.

## Human setup

```bash
VAULTLY_HUMAN_MODE=1 vaultly init            # an empty store; no approval needed yet
VAULTLY_HUMAN_MODE=1 vaultly human approve   # typed password; expires after 15 min (--minutes N, max 1440)
VAULTLY_HUMAN_MODE=1 vaultly keychain store  # Linux: confirms the same-user auto-unlock opt-in
VAULTLY_HUMAN_MODE=1 vaultly add personal EXAMPLE_TOKEN   # value from a hidden prompt
```

`VAULTLY_HUMAN_MODE=1` grants owner mode only with an unexpired approval for
this store and a terminal; otherwise the command is blocked and the message
names `vaultly human approve`. `human approve` itself is refused in agent mode
and asks for the master password typed at the terminal. `get`, `env`,
plaintext `export`, `run`, `backup`, `policy grant/revoke/seal` and `unlock`
also need the typed password (never the OS credential-store copy or
`VAULTLY_MASTER_PASSWORD`); `delete <vault>`, `cf remove` and `restore` ask
for it too.

## Agent grants

MCP tool calls run as `mcp-agent`; the agent-mode CLI runs as `cli-agent`.
The owner can run an MCP server under its own identity with
`vaultly mcp --agent <name>` (`vaultly mcp install --agent <name>` writes it
into the client configuration); entries under that name then apply. Named
entries must state `allowed_vaults` (a sealed entry without it gets no
vaults); `"forbid_global_key": true` refuses Cloudflare calls, deploy and exec
for that agent when only the global API key and email are available.
The default allows `list`, `read_keys`, `write`, `delete` and `cf_api`
(read-only Cloudflare calls). Everything else is an owner grant: `deploy`
(target adoption, preflight, deploy), `cf_write` (Worker secret set/delete,
DNS upsert/delete), `run` (every `exec` script), `export_encrypted`,
`github_sync`/`secret_sync` (with an exact `--sync-*` rule) and
`delete_vault`. `policy grant`/`revoke`/`seal` seal `agent-policy.json`; an
unsealed file only narrows the default. `VAULTLY_AGENT_POLICY` can only
narrow these grants.

```bash
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-example
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op cf_write --vault cf-example
VAULTLY_HUMAN_MODE=1 vaultly policy grant cli-agent --op run --vault cf-example
VAULTLY_HUMAN_MODE=1 vaultly policy revoke mcp-agent --op deploy
VAULTLY_HUMAN_MODE=1 vaultly policy seal     # sign a hand-edited agent-policy.json
vaultly policy list
```

`vaultly kill` (human mode) writes the killswitch marker, clears the OS
credential-store entry and revokes the approval. Agent unlocks are refused
until the owner re-opens the vault at a terminal:

```bash
VAULTLY_HUMAN_MODE=1 vaultly human approve
VAULTLY_HUMAN_MODE=1 vaultly unlock            # typed password
VAULTLY_HUMAN_MODE=1 vaultly keychain store    # for agent auto-unlock again
```

Never use `vaultly init` to recover: on an existing store it deletes every
vault.

Human-only operations include initialization, plaintext reads/exports,
deletion, Cloudflare account registration, and legacy explicit target
registration. Agents manage credentials through the write-only MCP tools and
use dynamic target adoption. The OS credential store (macOS Keychain / Linux
Secret Service) is the preferred unlock bridge for agents.

## Core commands

| Command | Purpose |
|---|---|
| `vaultly init` | Create the local encrypted store |
| `vaultly add <VAULT> <KEY>` | Store or update a credential from a hidden prompt (`--ttl`/`--expires` optional). `-k/--key` still works; `-v` warns because argv values land in shell history and the process list. `--value-stdin` reads the value from the first stdin line; owner presence and every confirmation then use the controlling terminal, so it works from an owner's shell (`pass show x | VAULTLY_HUMAN_MODE=1 vaultly add app KEY --value-stdin`) but not from a process without a terminal |
| `vaultly get <VAULT> <KEY>` | Read a credential in human mode only |
| `vaultly list [VAULT] [--json]` | List vaults or credential names |
| `vaultly inspect <VAULT>` | Show metadata and credential names |
| `vaultly stats` | Show aggregate metadata |
| `vaultly status` | Show lock/session status |
| `vaultly delete <VAULT> [KEY]` | Delete a credential (to the trash) or a whole vault (typed password; an encrypted copy goes to `deleted-vaults/`) |
| `vaultly env <VAULT> [--keys A,B]` | Print shell `export` lines (human-only, typed password). Keys that are not shell identifiers or that name code-executing variables (`PATH`, `LD_*`, `NODE_OPTIONS`, `BASH_ENV`, ...) are skipped unless named with `--keys` |
| `vaultly run <VAULT> [--keys A,B] -- <CMD>` | Run a command with injected values (human-only, typed password; same name filtering as `env`; injected and skipped names go to stderr) |
| `vaultly import <FILE> [--vault NAME]` | Import personal credentials (.env, .json, .yaml, .csv; `--encrypted` for an export blob) |
| `vaultly export <VAULT> <FILE> [--encrypted] [--force]` | Plaintext export (human-only, typed password) or an encrypted portable blob; refuses an existing file unless `--force` |
| `vaultly generate [-l N] [-s]` (alias `gen`) | Print a fresh random value (16–4096 characters) in any mode; it is not stored. Agents should use `vault_generate`/`vault_rotate`, which never return the value |
| `vaultly rotate <VAULT> <KEY>` / `--expired` | Replace an existing credential without displaying it. Never creates a key unless `--create`; the old value goes to history; the credential keeps its lifetime unless `--ttl`/`--expires`/`--no-expiry` |
| `vaultly backup <FILE>` / `vaultly restore <FILE>` | Encrypted backup bundle (typed password) / restore it (human-only; asks for the password; restored vaults are re-sealed). A bundle made under another key (another store, or before `passwd`) is refused unless `--reencrypt`: Vaultly then asks for the backup's master password (or reads it with `--backup-password-stdin`), verifies both passwords, decrypts with the backup's key and re-seals under the live key. `--replace` also removes live vaults the backup does not contain, inside the same snapshot/rollback protocol, and needs the typed word `REPLACE` (prompt or `--confirm REPLACE`; `--yes` does not cover it). `--json` prints `{file, restored, removed, reencrypted}` |
| `vaultly integrity [--json]` | Owner-only: check the vault-set seal (rolled-back, reappearing or missing files); exits 1 on issues. `--accept --confirm ACCEPT` (human-only, typed password) re-seals the files as they are |
| `vaultly policy list\|grant\|revoke\|seal` | Inspect or change the sealed agent policy |
| `vaultly human approve\|revoke\|status` | Mint, revoke or show the expiring owner approval |
| `vaultly keychain store\|remove\|status` | Manage OS credential-store auto-unlock (macOS Keychain / Linux Secret Service) |
| `vaultly kill` | Killswitch: stop every Vaultly process, clear the credential-store entry, revoke the approval |
| `vaultly unlock` | Re-open the vault after `kill` (owner, typed password) |
| `vaultly completions <SHELL> [--install]` | Print or install shell completions (bash/zsh/fish) |
| `vaultly doctor [--json]` | Diagnose local setup |
| `vaultly version` | Print the installed version |

## Cloudflare commands

```text
vaultly cf add [NAME] [-t TOKEN] [-a ACCOUNT_ID]
vaultly cf list
vaultly cf remove <NAME>
vaultly cf zones <NAME>
vaultly cf pages <NAME>
vaultly cf d1 <NAME>
vaultly cf r2 <NAME>
vaultly cf kv <NAME>
vaultly cf secrets <NAME> <SCRIPT> [--list|--set <SECRET> --value-stdin|--delete <SECRET>]
vaultly cf versions <NAME> <SCRIPT>
vaultly cf dns list|upsert|delete ...       # upsert updates with PATCH; --no-proxied
vaultly cf sync-github-secret --from-vault <VAULT> --from-key <KEY> --repo <OWNER/NAME> --secret <NAME>
vaultly cf sync-vercel-env --from-vault <VAULT> --from-key <KEY> --project <PROJECT> [--target production]
```

Worker secret set/delete and DNS upsert/delete are provider-side changes:
agents need the owner-granted `cf_write` operation. Listings use the default
read-only `cf_api`.

Copy one vault credential into a GitHub Actions repository secret. The value
travels vault -> `gh` only (via the human's existing `gh` login) and is never
shown, logged, or placed on a command line. Repo must be `owner/name`;
secret names are `A-Z, 0-9, _`. Agents may use it: authorization is enforced
by the `github_sync` policy op, which is denied by default and must be granted
by the owner together with an exact sync rule
(`policy grant cli-agent --op github_sync --vault <VAULT> --sync-key <KEY> --sync-dest <OWNER/NAME>`).

Cloudflare credentials are stored in normal Vaultly vaults using the `cf-`
prefix. Account/project selection for deployments is never taken from agent
arguments.

## Target-bound deployment

Legacy explicit target registration (only for repositories that cannot be
discovered from Wrangler configuration):

```bash
VAULTLY_HUMAN_MODE=1 vaultly target add <ID> \
  --provider pages \
  --vault cf-example \
  --account-id <32-CHAR-ACCOUNT-ID> \
  --project <PAGES-PROJECT> \
  --project-dir <LOCAL-PROJECT-DIR> \
  --build-command 'npm run build' \
  --output-dir <BUILD-OUTPUT-DIR> \
  --branch main
```

Then an agent may run only the following. Preflight and deploy need the
owner-granted `deploy` operation, and `exec` needs `run`:

```bash
vaultly target list --json
vaultly preflight <ID> --json
vaultly deploy <ID> --json
# Maintenance scripts (needs human-granted `run` op + typed confirm):
vaultly exec <ID> migrate:apply --confirm APPLY --json
```

### Agent-safe dynamic adoption

An agent with the `deploy` grant can derive a target from a local Wrangler
config without receiving or choosing a Cloudflare account ID:

```bash
vaultly target adopt \
  --vault cf-example \
  --config apps/api/wrangler.jsonc \
  --json
# First-time provisioning (resource does not exist yet):
vaultly target adopt \
  --vault cf-example \
  --config apps/api/wrangler.jsonc \
  --create \
  --json
```

Vaultly resolves the account from the selected vault, reads the Worker or Pages
identity from the config, verifies the resource exists in that account, and
saves an idempotent target. The config must be the directory's single default
Wrangler config inside the current workspace. For agents the workspace (the
working directory) must be a repository root holding `.git` or
`package.json`; `/` and the home directory are refused. Worker adoption requires
`npm run deploy`, preserving repository predeploy guards. Adoption pins the
digests of `package.json`, `.npmrc` and the lockfile; when they change, agent
`deploy`/`exec` refuse to run npm with credentials until the owner re-adopts
with `VAULTLY_HUMAN_MODE=1` (agent re-adoption refreshes the config digest and
`--create` flag but keeps the old pins). Targets saved before pinning need one
human re-adoption. No raw credential is returned to the agent.

With `--create`, adoption registers a target whose resource does not exist
yet (audited as provisioning); the first deploy then creates it end to end:
Workers are created by the repository's own `npm run deploy`, and missing D1
databases / R2 buckets declared in the config's `d1_databases` / `r2_buckets`
bindings are provisioned in the vault-bound account first (new D1 ids are
patched back into the config). Only config-declared names in that account can
ever be created, and only for a target adopted with `--create`; a real
`database_id` is verified against the account and never replaced, and R2
`jurisdiction` is honored. `remote: true` R2 references are skipped.

The target record is validated and stored separately from secrets. The agent
cannot override its account ID, project, branch, paths, or build command.
Pages builds run without Cloudflare environment variables; Vaultly performs the
authenticated upload itself.

### Pages pre-publication scan and source maps

Before a Pages upload, every asset, the Pages worker and the routing files are
scanned for any value stored in any vault (raw and encoded forms).
Pre-compressed assets (`.gz`, `.br`, and gzip detected by its magic bytes) are
decompressed up to 64 MiB and scanned as well. An asset that expands beyond
that limit (a decompression bomb) or does not decompress is a refusal, never a
skip. Agents get a fixed refusal message. The owner (human mode) also sees the
flagged asset paths, and after review can publish anyway:

```bash
VAULTLY_HUMAN_MODE=1 vaultly deploy <ID> --allow-secret-in-output   # asks to type PUBLISH; audited
```

Targets registered from this version on leave `*.map` source maps (also
`.map.gz`/`.map.br`) out of the upload. The owner opts in per target with
`--source-maps publish` on `target add` or a human-mode `target adopt`
(`--source-maps skip` reverts). Targets registered by earlier versions keep
publishing source maps (they are scanned like every asset) until the owner
chooses. Skipped maps are counted in the result (`skippedSourceMaps`) and the
audit log.

### Worker post-deploy verification

For an adopted Worker (one with a pinned Wrangler config), Vaultly checks the
result after `npm run deploy` exits successfully. It re-verifies the config
digest, then reads (GET only) the account's Worker list, the Worker's custom
domains, and the routes of each declared zone. The deploy fails, with a
`DEPLOY status=failed reason=post_deploy_mismatch` audit entry, when the
Worker named in the config was not updated by this deploy, or a declared route
or custom domain is missing or bound to another Worker. Checks the token cannot
read are recorded as unverified (`DEPLOY_VERIFY status=partial`) and do not
fail the deploy. Only top-level `route`/`routes` are checked, not `env.<name>`
routes.

### Pinned credential-receiving executables

`npm`, `npx` (deploy and `exec`) and `gh` (GitHub sync) receive credentials.
The owner pins the program each resolves to, plus its `#!` interpreter (for
example `node`), by canonical path and SHA-256:

```bash
VAULTLY_HUMAN_MODE=1 vaultly target pin            # npm, npx, gh (whichever resolve)
VAULTLY_HUMAN_MODE=1 vaultly target pin npm        # one command
vaultly target pin --show --json                   # status per program; changes nothing
```

A human-mode `target adopt` pins `npm` and `npx` as well. The pin file
(`executable-pins.json`) is sealed with a key derived from the vault key.
Agent deploys, `exec` runs and GitHub syncs are refused when a pinned program
or interpreter no longer matches its pin. An npm or node upgrade also changes
the hash; the error tells the owner to review the change and re-run
`VAULTLY_HUMAN_MODE=1 vaultly target pin`. Unpinned programs still run, with a
warning and an `EXEC_PIN status=unpinned` audit entry. A pin file edited
without the master key refuses every agent spawn until the owner re-pins. A
master-password change re-seals it. Owners are not checked.

### Preflight and maintenance execution

```bash
vaultly preflight <ID> --json
vaultly exec <ID> <script> [--confirm WORD] --json
```

`preflight` is read-only but needs the `deploy` grant: worker existence, worker
secret names, and per-D1-database applied/pending migrations with safety
verdicts. Run it before any deploy or migration. An inconclusive preflight
(an API or migration-listing error) sets `complete: false`, lists `errors`,
and exits 1.

`exec` reads `package.json` and runs npm in the registered target's
`project_dir`. The target must remain inside the workspace, which for agents
must be a repository root (`.git` or `package.json`). Scripts
defined only in a parent package are not used; expose the intended maintenance
entry point in the target package.

The approved scripts (`check:migrations`, `backup:d1`, `backup:verify`,
`migrate:apply`, `watchdog`, `smoke`, `purge:test-accounts`) run with the target's Cloudflare scope
(one auth method plus the account ID) plus `D1_BACKUP_*` keys for
`backup:d1`, `backup:verify`, `migrate:apply` and `watchdog` when the vault
holds them; `purge:test-accounts`, `check:migrations` and `smoke` get the
Cloudflare scope only (run `backup:d1` before a purge). Every script, read-only
or not, needs the `run` operation (default-deny for agents; the owner grants
it with `policy grant`). Mutating scripts also require the typed confirmation
(`APPLY` for `migrate:apply`, `BACKUP` for `backup:d1`, `PURGE` for
`purge:test-accounts`) and fail closed on unsafe or unverifiable migration
state. Migration backup keys are added once by a human:

```bash
VAULTLY_HUMAN_MODE=1 vaultly add <cf-vault> D1_BACKUP_R2_BUCKET
VAULTLY_HUMAN_MODE=1 vaultly add <cf-vault> D1_BACKUP_PASSPHRASE
```

## Agent unlock

For local agents, run `VAULTLY_HUMAN_MODE=1 vaultly keychain store` once
(after `init` and `human approve`). On Linux that is an explicit opt-in after a
warning: while the keyring is unlocked, any process of your user can read the
stored master password, so use it only when agents run as a different user or
in a sandbox. For isolated CI, set `VAULTLY_MASTER_PASSWORD` in the process
environment. Vaultly never passes the master password to a child process and
never prompts in agent mode.

In agent mode the CLI ignores `VAULTLY_TRUSTED_PATH` and the proxy variables
(`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`) for provider and
Platform requests; set them in the MCP client configuration or a human-mode
shell.
