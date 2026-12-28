# Vaultly agent contract

Vaultly is the credential boundary for human and AI work. Agents request
approved operations. They never receive a stored credential, the master
password, or a process of their choice with credentials in it.

This repository is a monorepo: the CLI and MCP server are in `apps/cli/`, the
website in `apps/web/`, the self-hostable Platform in `apps/platform/`, and the
shared D1 schema in `packages/db/`.

## Rules

- Never call `vaultly get`, `vaultly env`, plaintext export, or arbitrary shell
  execution to inspect credentials.
- Credential writes are write-only. Never repeat a value in output, messages,
  logs or issue comments.
- Use `vault_keys` for names and expiry dates, and `cf_health` to check that a
  credential works.
- Never ask for the master password, turn on owner mode
  (`VAULTLY_HUMAN_MODE=1`), run an owner command, or edit the policy. Your
  permissions change only when the owner changes them.
- If something is refused, report it. Do not look for a way around it.

## What agents can do

The MCP server has 45 tools. [apps/cli/docs/mcp-tools.md](apps/cli/docs/mcp-tools.md)
has the generated table with the permission each one needs. The ones marked
*unreleased* there are in the source tree only.

| Purpose | Tools |
|---|---|
| Who am I, what may I do | `policy_info` (pass a `tool` to ask about one call), `project_check` |
| Look | `vault_list`, `vault_keys`, `vault_meta`, `vault_status`, `vault_audit`, `vault_history`, `vault_trash_list`, `receipt_list`, `deploy_targets` |
| Store and replace credentials | `vault_add`, `vault_generate`, `vault_rotate`, `vault_import` |
| Undo and recover | `vault_delete` (moves to the trash), `vault_trash_restore`, `vault_rollback`, `vault_export_encrypted`, `vault_import_encrypted` (only back into the vault it came from) |
| Session | `vault_unlock`, `vault_lock` |
| Ask the owner for one operation | `approval_request`, `approval_list`, `approval_cancel` |
| Read Cloudflare | `cf_health`, `cf_accounts`, `cf_zones`, `cf_pages_projects`, `cf_workers_list`, `cf_worker_versions`, `cf_d1_list`, `cf_r2_list`, `cf_kv_list`, `cf_dns_list`; `cf_account_label` names an account locally |
| Worker secrets | `cf_secrets` (lists names; sets and deletes) |
| Deploy | `deploy_target_adopt`, `deploy_target_preflight`, `deploy_target`, `deploy_target_exec` |
| Copy one credential outward | `github_secret_sync`, `vercel_env_sync`, `secret_copy` (GitLab, Render, Supabase) |
| Rotate a password at its provider | `secret_rotate_provider` (Neon) |

There is no tool that reads a value, runs a command you supply, or sends an
arbitrary provider request. The retired names `vault_run`, `cf_deploy` and
`cf_pages_deploy` are refused and name their replacement.

The CLI without `VAULTLY_HUMAN_MODE=1` follows the same policy as the MCP
server, under the identity `cli-agent`.

## Permissions

In a new store agents may `list`, `read_keys`, `write` and use the read-only
`cf_api`. A store made before that default also allows `delete`. `policy_info`
says what applies to you. The owner grants the rest:

| Operation | Needed for |
|---|---|
| `delete` | Moving a credential to the trash. No approval covers it: report it |
| `deploy` | Adopting a target, preflight and deploy |
| `cf_write` | Setting or deleting Worker secrets, DNS changes |
| `run` | Every `deploy_target_exec` script, read-only ones too |
| `github_sync`, `secret_sync` | Outbound copies, each also with a rule for that exact copy |
| `provider_rotate` | Resetting a password at its provider. The grant has to name the role |
| `export_encrypted` | An encrypted export file |

A `policy_denied` error names the operation, the reason and what would help.
Then either report it, or, when it says an approval can help, file one:
`approval_request` with the exact tool call and a short, honest `reason`. A
request grants nothing. The owner decides at a terminal or on a paired phone. Tell the user that a
request is waiting and give its id, check `approval_list` later, and withdraw a
request you no longer need with `approval_cancel`. An approval covers exactly
the call it shows, so file it when target and commit are final.

## Deploying

A deployment target is a registered record: provider, account, project,
directory, build command, branch. You supply only its id. If the project has no
target yet, adopt it from its Wrangler config:

```bash
vaultly target adopt --vault cf-example --config apps/api/wrangler.jsonc --json
# When the Worker, Pages project, D1 database or R2 bucket does not exist yet:
vaultly target adopt --vault cf-example --config apps/api/wrangler.jsonc --create --json
```

For a static site on Netlify, give `--config netlify.toml` and the vault with
`NETLIFY_AUTH_TOKEN`; the project must be linked to its site
([guide](apps/cli/docs/netlify.md)). It has no migrations or scripts, so skip
step 2.

The account comes from the vault and the names from the config. If adoption is
rejected, stop and report the error. Do not invent account ids, project names
or credentials. Then, in this order:

1. **Preflight.** `deploy_target_preflight`, or `vaultly preflight <ID> --json`.
   Follow `nextActions` when `readiness` is not `ready`. It lists pending D1
   migrations with a safety verdict for each.
2. **Migrate**, when migrations are pending: `deploy_target_exec` with
   `migrate:apply` and `confirm: APPLY`. The scripts are `check:migrations`,
   `backup:d1` (`BACKUP`), `backup:verify`, `migrate:apply` (`APPLY`),
   `watchdog`, `smoke`, `purge:test-accounts` (`PURGE`) and
   `wrangler:pages-deploy` (`DEPLOY`). There is no way to run anything else.
3. **Deploy.** `deploy_target`, or `vaultly deploy <ID> --json`.
4. **Report the receipt**, not a guess. `succeeded` means the provider confirmed
   it. `submitted` means it is not finished: say so, and check the provider
   before you deploy again. `unverified` names what could not be checked. When
   `retry` is `check_first`, or the state is `unknown`, the provider may already
   have acted: look at its current state before you repeat anything.

Work from the target repository's root (with `.git` or `package.json`); `/` and
the home directory are refused. These refusals are for the owner, so report
them: the lockfile, `package.json` or `.npmrc` changed since the target was
adopted; `npm` or `gh` no longer matches the program the owner pinned; the
build output contains a stored value; the vault has only the global API key and
the policy forbids using it.

Repository code that runs with credentials can read them. That is true of a
Worker's `npm run deploy` and of every script. Keep deployment scripts and
their dependencies reviewed.

## When something stops you

| Error code | Do this |
|---|---|
| `locked` | Call `vault_unlock` once. If that fails, ask the owner to unlock |
| `policy_denied` with the killswitch message | Stop. The owner has halted all work, and only the owner re-opens the vault |
| `policy_denied`, "is paused until" | Stop. Too many of your calls were refused. Tell the owner what you were trying to do |
| `integrity_violation` | Stop and report it. A vault file is older than it should be, or a removed one is back. Only the owner can inspect and accept the files |
| `credential_expired` | Report which credential. The owner gets a new value from the provider |
| `rate_limit` | Wait a minute, and make fewer calls |
| `redaction_unavailable` | The answer was withheld because it could not be checked for secrets. Report it |
| `preflight_incomplete` | Something could not be checked. That is not "nothing pending" |

Every code is explained in
[mcp-tools.md](apps/cli/docs/mcp-tools.md#errors). Report in structured terms:
operation, target id, status, deployment id, URL and error code. Every
operation is recorded in a local audit log.

## Owner commands

For reference. Agents never run these. Each needs `VAULTLY_HUMAN_MODE=1`, a
terminal and the typed master password. Only `kill` and taking back an approval
work without the password.

```bash
VAULTLY_HUMAN_MODE=1 vaultly init                 # once
VAULTLY_HUMAN_MODE=1 vaultly keychain store       # lets agents unlock without a password
VAULTLY_HUMAN_MODE=1 vaultly approvals            # requests waiting for a decision
VAULTLY_HUMAN_MODE=1 vaultly phone pair --url ...  # approve on a phone, then `phone serve`
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-example
VAULTLY_HUMAN_MODE=1 vaultly target adopt ...     # also accepts changed package files
VAULTLY_HUMAN_MODE=1 vaultly target pin           # accepts a new npm or gh
VAULTLY_HUMAN_MODE=1 vaultly target accept-migration ...  # an applied migration whose file is lost
VAULTLY_HUMAN_MODE=1 vaultly integrity            # inspect, then --accept
VAULTLY_HUMAN_MODE=1 vaultly kill                 # stop everything; `unlock` re-opens
```

The policy is sealed with a key derived from the vault key: an edited file can
only narrow the default until the owner seals it again, and a wrong seal denies
every agent. `VAULTLY_AGENT_POLICY` can only narrow it too. MCP calls run as
`mcp-agent`, or as the name the owner set with `vaultly mcp --agent <name>`;
agents cannot change it.

**Same-user trust.** An agent that runs code as the owner's OS user can reach
what that user can reach, including the stored master password on Linux while
the keyring is unlocked. The policy limits what goes through Vaultly; it is not
a sandbox. Run an agent you do not trust as another OS user, in a container, or
behind the experimental `vaultly broker`. See the
[threat model](apps/cli/docs/threat-model.md).

## Working on this repository

- The CLI, Platform and website are written in Blood. `workspace.blood` pins the
  compiler: install it in a private directory with `scripts/blood/sdk.py` and run
  `blood check`, `blood lint` and `blood test`, each with `--frozen`. The
  [workspace guide](docs/engineering/15-blood-port.md) has every command.
- The Rust original is only a reference for the parity checks, exported from Git
  history by `scripts/blood/reference.sh`. Use `cargo +stable` for it and leave
  the user's global toolchain unchanged.
- Turn on the Git hooks once per clone: `git config core.hooksPath .githooks`.
  Do not skip them with `--no-verify`.
- No AI attribution in commits or pull requests: no `Co-Authored-By` line for an
  assistant and no "Generated with" line. A hook and CI refuse them.
- Default tests must not touch a real credential store. The ignored Linux
  round-trip test in the reference uses one synthetic key in a temporary
  directory; run it only when the owner asks. A custom store needs `VAULTLY_ALLOW_KEYCHAIN=1` to use
  the OS credential store at all.
- Use made-up values, temporary directories and simulated providers. Never test
  against a real vault or account.
- Tool contracts live in `apps/cli/blood/src/contract.blood`, commands in
  `apps/cli/blood/src/cli_data.blood`. `scripts/blood/check_sources.py` compares
  them with the reference and checks the documentation tables. It fails when a
  document names a tool that does not exist, misses one, or states a wrong count.
  [CONTRIBUTING.md](apps/cli/CONTRIBUTING.md#reference-and-documentation) shows how
  to write the tables again.
