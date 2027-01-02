# Vaultly MCP tools

`vaultly mcp` serves 45 tools over stdio. They let an agent use credentials
through approved operations. No tool returns a stored credential, the master
password, or any part of either.

The tables on this page reflect the [server registry](../blood/src/contract.blood)
and are checked against the [pinned reference](../../../scripts/blood/reference.py).
Tools marked *(new in 1.3.0)*
need at least that version, and *(unreleased)* ones are in the source tree only;
the latest release, 1.3.0, has the others.
`vaultly capabilities` prints the same list for the binary you run, and
`vaultly capabilities --json` prints it for programs.

## How a call is decided

Every call runs under one policy identity: `mcp-agent`, or the name in
`vaultly mcp --agent <name>`. The owner sets that name in the client
configuration. Nothing a client sends can change it.

1. **Default.** In a store made by this version, an agent may `list`,
   `read_keys`, `write` and use the read-only `cf_api`. `vaultly init` writes
   that into the owner's policy file. A store without a policy file, as 1.3.0
   and older made it, also allows `delete`. `write` covers replacing a
   credential; the earlier value stays in the history.
2. **Grants.** `delete`, `deploy`, `cf_write`, `run`, `export_encrypted`,
   `github_sync`, `secret_sync` and `provider_rotate` need an owner grant. A
   grant can cover every vault, one vault or one deployment target, and can end
   after a set time. A grant for `provider_rotate` has to name the role.
3. **Approvals.** Without a grant, an agent can ask for one call with
   `approval_request`. The owner decides with `vaultly approvals`. An approval
   covers exactly the call it shows. It works once, or for a time the owner
   chooses (24 hours at most). It stops working when anything that matters
   about the call changes: the target, its account, project, directory, build
   command, revision or script. No approval covers `delete`.
4. **Deny rules and blocked agents** win over grants and approvals. So does a
   pause: an agent that is refused 20 times within 10 minutes can do nothing for
   30 minutes, unless the owner ends it with `vaultly agent unblock`.

`policy_info` with a `tool` answers for one call: allowed or not, why, and
what the owner would have to do. Grants live in the owner's sealed
`agent-policy.json`. `VAULTLY_AGENT_POLICY` in the server's environment can
only narrow them.

## Tools

<!-- generated: tools -->

### Metadata

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `vault_list` | List the vaults you may see. Names only. | `list` (default) | nothing |
| `vault_keys` | List credential names and expiry dates in one vault. Never values. | `read_keys` (default) | nothing |
| `vault_meta` | Show whether a vault exists, its size and its credential names. Never values. | `read_keys` (default) | nothing |
| `vault_status` | Show lock and session state, the vaults you may see, and how many of their credentials are expired or expire within 14 days. | none | nothing |
| `vault_audit` | Read recent audit entries for vaults you may see. verify=true only checks the hash chain. For the outcome of one operation use receipt_list. | `list` (default) | nothing |
| `policy_info` | Show who you are and what you may do in each vault. Pass tool (and vaultName or targetId) to learn whether one call is allowed, why, and what the owner would have to do. | none | nothing |
| `project_check` *(new in 1.3.0)* | Compare this repository's vaultly.json with the vaults: for each environment, which required credentials are missing or expired and which deployment targets it has. Names only. | `list` (default), `read_keys` for the credential names of an environment | nothing |
| `receipt_list` *(new in 1.3.0)* | Show what deploys, scripts, copies, Worker secret changes and exports did: state, what was verified, and whether a retry is safe. Newest first. | `list` (default) | nothing |

### Credential writes

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `vault_add` | Store a credential you already hold. It replaces an existing one of that name (the old version stays in history) and is never returned. If you do not need to know the value, use vault_generate. | `write` (default) | this machine, can remove or replace |
| `vault_generate` | Generate a random credential and store it. The value is never returned. | `write` (default) | this machine, can remove or replace |
| `vault_rotate` | Replace one stored credential, or all expired ones (expired=true), with new random values. This changes only Vaultly's copy, so use it for values your own software reads from Vaultly, never for a credential that a provider issued. The old version stays in history. Keeps the credential's lifetime unless you pass an expiry. | `write` (default), `read_keys` for expired=true | this machine, can remove or replace |
| `vault_import` | Store several credentials from one JSON object of strings. Values are never returned. | `write` (default) | this machine, can remove or replace |
| `vault_delete` | Move one credential to the trash. vault_trash_restore brings it back. May need the owner's delete grant. | `delete` (default in older stores) | this machine, can remove or replace |

### Recovery

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `vault_history` | List the earlier versions of one credential: dates only, never values. | `read_keys` (default) | nothing |
| `vault_rollback` | Make an earlier version of a credential the current one again. Changes only Vaultly's copy. | `write` (default) | this machine, can remove or replace |
| `vault_trash_list` | List deleted credentials that can be restored: names and dates only. | `read_keys` (default) | nothing |
| `vault_trash_restore` | Bring one deleted credential back from the trash. | `write` (default) | this machine |
| `vault_export_encrypted` | Write a whole vault to an encrypted file in Vaultly's exports directory. Agents can import it only back into the same vault. | `export_encrypted`; or one approval | this machine |
| `vault_import_encrypted` | Restore credentials from a file made by vault_export_encrypted, into the vault it came from. Expiry dates are kept. | `write` (default) | this machine, can remove or replace |

### Session, approvals and labels

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `vault_lock` | Lock Vaultly now and wipe the key from memory. | none | this machine |
| `vault_unlock` | Unlock through the operating system's credential store, if the owner set that up. You never handle the password. Refused while the killswitch is set. | none | this machine |
| `approval_request` *(new in 1.3.0)* | Ask the owner to approve one call you may not make yourself. Pass the tool and the arguments you would use, without any credential value. Nothing runs: the owner decides at their terminal (`vaultly approvals`). Then make the same call; approval_list shows the decision. | `list` (default) | this machine |
| `approval_list` *(new in 1.3.0)* | Show your own approval requests and the owner's decisions. | none | nothing |
| `approval_cancel` *(new in 1.3.0)* | Withdraw one of your open requests, or give up an approval you no longer need. | none | this machine |
| `cf_account_label` | Read or set a note such as "client A" on a Cloudflare vault. Not secret. | `read_keys` (default), `write` for setting a label | this machine |

### Cloudflare discovery

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `cf_accounts` | List vaults that hold Cloudflare credentials and what you may do with each. health=true also asks Cloudflare whether they work. | `list` (default), `cf_api` for health=true | nothing |
| `cf_health` | Ask Cloudflare whether one vault's credentials work. | `cf_api` (default) | nothing |
| `cf_zones` | List the account's domains with their zone ids. | `cf_api` (default) | nothing |
| `cf_dns_list` | List the DNS records of one zone. | `cf_api` (default) | nothing |
| `cf_pages_projects` | List Pages projects by name. | `cf_api` (default) | nothing |
| `cf_workers_list` | List Workers by name. | `cf_api` (default) | nothing |
| `cf_worker_versions` | List the versions of one Worker: ids, dates and authors. | `cf_api` (default) | nothing |
| `cf_d1_list` | List D1 databases: names and ids. | `cf_api` (default) | nothing |
| `cf_r2_list` | List R2 buckets by name. | `cf_api` (default) | nothing |
| `cf_kv_list` | List Workers KV namespaces: titles and ids. | `cf_api` (default) | nothing |

### Provider changes

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `cf_secrets` | List the secret names of one Worker, or set or delete one. A value you set is never returned, and Cloudflare cannot give the old one back. | `cf_api` (default), `cf_write` for set and delete; or one approval | the provider, can remove or replace |
| `secret_rotate_provider` *(unreleased)* | Reset the password of a Neon role and store the new one, with the NEON_API_KEY of the same vault. Name every credential that holds this password: a Postgres address keeps the rest, any other value is the password itself. The old password stops working and open connections drop. The value is never returned. | `provider_rotate`, `write` for storing the new password; or one approval | the provider, can remove or replace |

### Deployment

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `deploy_targets` | List the registered deployment targets and whether you may deploy each one now. | none | nothing |
| `deploy_target_adopt` | Register the Pages project or Worker of a Wrangler config, or the Netlify site of a netlify.toml, in this workspace as a deployment target. Account and project come from the vault and the config, never from you. Registration pins package.json, .npmrc and the lockfile. allowCreate=true registers a Cloudflare resource that does not exist yet; its first deploy creates it. | `deploy`, `cf_api` for the live check of a Cloudflare account | this machine |
| `deploy_target_preflight` | Check one target without changing anything: whether it is ready, what is missing, which migrations are pending and whether they are safe, and what to do next. | `deploy`, `cf_api` for the live check of a Cloudflare account | nothing |
| `deploy_target` | Build and deploy one registered target. You cannot choose its account, project, branch or command. status "submitted" means the provider has not finished: it is not a success yet. The receipt says what was verified. | `deploy`, `cf_api` for the Cloudflare account lookup and upload; or one approval | the provider, can remove or replace |

### Maintenance

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `deploy_target_exec` | Run one approved script from the target's package.json. You choose only the script; scripts that change something also need their confirm word (APPLY for migrate:apply, BACKUP for backup:d1, PURGE for purge:test-accounts, DEPLOY for wrangler:pages-deploy). | `run`, `deploy` for wrangler:pages-deploy, `cf_api` for the migration check of scripts that change something; or one approval | the provider, can remove or replace |

### Outbound sync

| Tool | What it does | Permission | Changes |
|---|---|---|---|
| `github_secret_sync` | Copy one credential into a GitHub Actions secret through the owner's gh login. The value goes from the vault to gh and is never returned. | `github_sync`; or one approval | the provider, can remove or replace |
| `vercel_env_sync` | Copy one credential into a Vercel environment variable, using the VERCEL_TOKEN of the same vault. The value is never returned. | `secret_sync`; or one approval | the provider, can remove or replace |
| `secret_copy` *(unreleased)* | Copy one credential into a GitLab CI/CD variable, a Render environment variable or a Supabase Edge Function secret, using that service's token from the same vault (GITLAB_TOKEN, RENDER_API_KEY, SUPABASE_ACCESS_TOKEN). The value is never returned. | `secret_sync`; or one approval | the provider, can remove or replace |

<!-- end: tools -->

## Results

Every result has text for the model and the same facts as
`structuredContent`, which matches the tool's `outputSchema`. An unknown
argument, or one of the wrong type, is refused and never ignored.

Through the experimental broker, `deploy_target` and `deploy_target_preflight` work
for Pages and Netlify targets when the client is connected with `vaultly broker
connect` and that program runs in the target's repository. It builds there and sends
the files ([what that means](threat-model.md#a-deployment-through-the-broker)).

Operations with consequences end with a **receipt**: deploys, maintenance
scripts, outbound copies, Worker secret changes, encrypted exports and vault
deletions. `receipt_list` shows them later. A receipt has one of these states:

| State | Meaning |
|---|---|
| `succeeded` | It finished, and everything Vaultly can check about it holds |
| `submitted` | The provider accepted it and was still working when Vaultly stopped waiting. Not a success yet |
| `unverified` | It ran, but part of the result could not be checked. The receipt names that part |
| `failed` | It did not complete. The receipt says whether the provider may already have changed something |
| `denied` | Policy refused it, and nothing ran |
| `unknown` | The log shows a start and no outcome: the process ended early or is still running. Or the provider's answer was lost, and Vaultly could not find out what it did |

`verification` says what the state rests on: `confirmed` (read back from the
provider), `accepted` (the provider acknowledged a write it never shows again,
such as a secret), `partial`, `pending`, `exit_code_only` (a script ended with
0) or `not_checked`.

### Searching receipts (unreleased)

Use `receipt_list` with exact filters for `agent` and `operation` alongside
`operationId`, `vault`, `targetId` and `state`. Use `owner` for operations by
the owner. The optional RFC 3339 range includes `from` and excludes `before`,
using the first recorded event for each operation.

For lists and summaries, the optional `retry` filter accepts `safe`,
`check_first` or `no_advice`. It matches the recorded recommendation.
Use `no_advice` for operations with none, including incomplete records.
This read-only filter never repeats an operation or grants permission.

```json
{"agent":"mcp-agent","operation":"deploy","from":"2026-12-01T00:00:00Z","before":"2026-12-02T00:00:00Z","limit":10}
```

`totalMatches` counts only the visible matches in the retained audit log.
Results are newest first, with a default `limit` of 10 and a maximum of 100.
If the result has `nextOffset`, repeat the same query with `offset` set to
that number. Each page reads the current log. Keep a fixed end time to
exclude new operations. A refusal before an operation starts has no
`operationId`. Report a false `chainIntact` to the owner.

For an incident report without identifiers, set `summaryOnly` to `true` and
omit `limit` and `offset`. The result keeps `entries` empty. `totalMatches`,
`byState` and `retry` count all matching operations the caller may see.
Only explicit retry recommendations contribute to `safe` or `checkFirst`.
`noAdvice` gives no assurance about retrying. Check the provider before
repeating any operation with an unknown outcome.

```json
{"operation":"deploy","retry":"check_first","summaryOnly":true,"from":"2026-12-01T00:00:00Z","before":"2026-12-02T00:00:00Z"}
```

## Credentials

- Values go in, never out. `vault_generate` and `vault_rotate` create values
  inside Vaultly, for a caller who must not see them. A value an agent passes
  to `vault_add` or `cf_secrets` is known to that agent by definition.
- `vault_rotate` replaces Vaultly's copy. It does not change the credential at
  the provider that issued it. `secret_rotate_provider` does, at Neon.
- An expiry is `ttlSeconds` (a non-negative whole number) or `expiresAt`
  (RFC 3339), never both. A rotated credential keeps its lifetime unless the
  call passes a new one. At the exact expiry time, Vaultly marks the credential
  expired and refuses operations that need to use it (`credential_expired`).
- `vault_import` accepts one JSON object of strings: at most 1,000 entries and
  8 MiB.
- Encrypted exports and imports take a plain file name in
  `<store>/exports`. Paths, links and files over 10 MiB are refused, and an
  agent can import a file only into the vault it came from.

## Deployment

`deploy_target_adopt` registers the Pages project or Worker that a Wrangler
config in the workspace describes. The account comes from the chosen vault,
the project and provider from the config, and the resource must exist in that
account. With `allowCreate` it may be missing: the first deploy then creates
it, together with the D1 databases and R2 buckets the config names. The agent
never supplies an account, a project, a path outside the workspace or a
command.

Adoption pins `package.json`, `.npmrc` and the lockfile. When one of them
changes, agents cannot run npm with credentials until the owner adopts the
target again. An agent can adopt again to refresh the config, but that never
changes the pins.

- **Pages.** The build runs without any credential. Vaultly scans the output
  (also `.gz` and `.br` files) for stored values, refuses to publish if it
  finds one, uploads the files itself, and asks Cloudflare for about a minute
  whether the deployment is live.
- **Workers.** Vaultly runs the repository's own `npm run deploy` with the
  target's scoped Cloudflare credentials, then compares the live Worker, its
  routes and custom domains with the adopted config.
- **Preflight.** `deploy_target_preflight` changes nothing. `readiness` is
  `ready`, `needs_attention`, `credential_expired`, `missing_configuration`,
  `blocked` or `incomplete`. `checks` gives the reason for each part and
  `nextActions` what to do. It also lists pending D1 migrations with a safety
  verdict for each file.
- **Scripts.** `deploy_target_exec` runs one script from the target's own
  `package.json`: `check:migrations`, `backup:d1`, `backup:verify`,
  `migrate:apply`, `watchdog`, `smoke`, `purge:test-accounts` or
  `wrangler:pages-deploy`. Scripts that change something also need their
  confirm word: `APPLY`, `BACKUP`, `PURGE` or `DEPLOY`. They are refused while
  a pending migration is destructive without a guard, when the migration state
  cannot be read, or when a database has applied a migration whose file is
  missing and the owner has not accepted that. `D1_BACKUP_*` credentials reach only `backup:d1`,
  `backup:verify`, `migrate:apply` and `watchdog`.

A Worker deploy and every maintenance script run repository code that receives
credentials. Whoever can edit that code can read them. Grant `deploy` and
`run` only for repositories you review; see the
[threat model](threat-model.md).

The server must start in the root of the target repository, a directory with
`.git` or `package.json`. `/` and the home directory are refused.

## Outbound sync

`github_secret_sync` and `vercel_env_sync` copy one credential to one
destination. Besides the operation, an agent needs a rule for exactly that
copy: vault, credential, destination, name and environment
(`vaultly policy grant <agent> --op github_sync --vault … --sync-key … --sync-dest …`),
or an approval for it. `vercel_env_sync` needs an explicit `target`; there is no
default, so nothing reaches production by omission. `vaultly sync status` shows
which copies are older than the credential in the vault.

## Rotation at the provider

`secret_rotate_provider` resets the password of a Neon role with the
`NEON_API_KEY` of the same vault and stores the new one. `keys` names every
credential that holds this password. In a Postgres address only the password
changes; any other value is replaced as a whole. An address that belongs to
another role or branch is refused before anything changes.

- **Permission.** An approval for the exact role and credentials, or a grant
  that names the role:
  `vaultly policy grant <agent> --op provider_rotate --vault … --target neon:<project>/<branch>/<role>`.
  With a grant the agent also needs `write` in the vault, which is a default.
- **What to do afterwards.** `outdatedCopies` lists copies at other services
  that have the old password: copy the credential again. Which other
  credentials of the vault contain it is shown to the owner only: the answer
  would confirm an agent's guess.
- **`submitted`**: the vault has the new password, and Neon is still applying
  it. Until then the old one works.
- **An error with `retry: check_first`** says what Neon did. The password may
  have changed while the vault has the old one. Report it at once: the same
  rotation, run again, sets another password and stores it. A used approval
  does not cover that second run.

## Session

The owner unlocks Vaultly once through the operating system's credential store
(macOS Keychain, or Linux Secret Service after an explicit opt-in). A server
session lasts 120 minutes. While the owner's killswitch is set, unlocking is
refused and running servers wipe their key.

The server honours `VAULTLY_TRUSTED_PATH` in the owner's MCP client
configuration. The agent-mode CLI ignores that setting. The Blood server
uses direct HTTP connections. See the [environment settings](config.md)
for the proxy behavior of each build.

## Protocol

One JSON-RPC message per line, at most 16 MiB; batches are refused. Two forms
of MCP work on the same connection:

- the `initialize` handshake, for revisions `2025-11-25`, `2025-06-18` and
  `2024-11-05`;
- the stateless revision `2026-07-28`: each request names its protocol version
  in `_meta`, and `server/discover` replaces the handshake.

Resources: `vaultly://policy` is the caller's own permissions, and
`vaultly://status` the lock state, vault names, platform and version.

Retired names (`vault_run`, `cf_deploy`, `cf_pages_deploy`) are not listed.
Calling one returns an error that names the replacement.

## Check the tool list

An agent believes what a server says about its tools. A changed or fake server
can use that: the same names, with descriptions that tell the agent to do
something else. To notice it, compare the list with one you trust. Every tool has
a fingerprint, and so has the whole list:

```bash
vaultly capabilities                                 # the last line is the list's fingerprint
vaultly capabilities --json                          # every tool with its own; save this in a file
vaultly capabilities --schemas                       # full definitions in the Blood candidate
vaultly capabilities --verify tools.json             # later: what changed since then?
vaultly capabilities --verify <FINGERPRINT>          # only whether it changed
```

The Blood candidate's `--schemas` report contains `schemaVersion` (currently
1), the CLI `version`, the list `fingerprint` and the `tools` array. Each entry
has the input and output schemas from the full stdio list. The report works
offline in an empty directory. Use `--schemas` on its own. The list describes
the available calls. Use `policy_info` to check a particular agent's permissions.

Save the output of `vaultly capabilities --schemas` to `tools.json`. For
example, find the input schema for a read-only request and compare it
with the arguments you plan to send.

```bash
jq '.tools[] | select(.name == "vault_keys") | .inputSchema' tools.json
```

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_keys","arguments":{"vaultName":"acme"}}}
```

`--verify` exits with 0 when the lists are the same, with 1 when they differ and
names the tools, and with 2 when the file cannot be used. It also takes a file
with a server's own answer to `tools/list`. It then computes the fingerprints from
the definitions in that answer and names the fields that differ. This is how to
check a server that is running. New versions change descriptions, so compare lists
of the same version.

From the release after 1.3.0 on, each release has the file
`vaultly-tools-vX.Y.Z.json` with the same signed build provenance as the archives
([how to verify it](../../../SECURITY.md#verifying-a-release)).

The answer to `tools/list` has the fingerprint of its own list in the result's
`_meta`, as `dev.usevaultly/toolsFingerprint`. Through the experimental broker the
list is shorter, so its fingerprint differs.

What this protects against, and what not:

- **It helps** when a server with other tools, descriptions, schemas or
  annotations takes Vaultly's place, and somebody compares.
- **No client that we know compares by itself.** Without that comparison nothing
  is noticed.
- **A fingerprint proves nothing about who states it.** A malicious program can
  print any fingerprint, also in `_meta` and in its own `capabilities --verify`.
  Compute it from the definitions the server sent, with a `vaultly` you trust.
- **It covers descriptions, not behaviour.** A program with the same list can
  still do something else; the signed archive is the check for that. The server's
  general `instructions` text is not part of the list.

A tool's fingerprint is the SHA-256 of its definition in `tools/list` without
`_meta`, as JSON with sorted keys and no spaces. The list's is the SHA-256 of
`{"<tool>":"sha256:<digest>",…}`, written the same way.

## Redaction

Every tool and resource answer passes a final check that replaces long,
high-entropy stored values (current, history and trash, in the usual
encodings) with `[REDACTED]`. Text the agent sent in the same request is left
alone, so the check cannot be used to test guesses. If a vault cannot be read,
the whole answer is withheld (`redaction_unavailable`). Short and low-entropy
values are not matched here; no tool returns them in the first place.

## Errors

A failed tool call has `isError: true` and a stable `code`, which the text
repeats. A refusal also has `denial`: the operation, the reason and the next
step.

<!-- generated: error codes -->

| Code | Meaning |
|---|---|
| `policy_denied` | The agent policy does not allow the operation (the message names the grant or the approval to ask for), the killswitch is set, or a target or workspace check refused the request |
| `rate_limit` | The per-agent limit (60 calls a minute unless the owner changed it) is used up, or too many approval requests are open |
| `locked`, `session_expired`, `not_initialized`, `already_initialized`, `wrong_password` | Unlock and session state |
| `stale_key` | The master password changed after this process unlocked; restart it |
| `vault_not_found`, `vault_empty`, `secret_not_found`, `invalid_vault_name`, `invalid_key_name`, `value_too_large`, `required_field`, `invalid_request` | Invalid or missing input: a wrong argument, a missing confirm word, a build that is missing or too large. Correct it and call again |
| `credential_expired` | A credential the operation needs is past its expiry date. The owner must store a new one from the provider |
| `vault_corrupt`, `config_corrupt`, `crypto`, `decrypt`, `key_derivation`, `io`, `json`, `audit` | Storage, crypto or audit failure (audit writes fail closed) |
| `store_busy`, `backup_conflict`, `recovery_pending`, `invalid_store_dir` | Store lock, restore and directory state |
| `integrity_violation` | A vault, history or trash file is older than the store's seal records, or a removed file reappeared. Stop and report it; only the owner can inspect it (`vaultly integrity`) |
| `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `unknown_secret_action` | Cloudflare request or credential problems |
| `provider_error` | Vercel, GitLab, Render, Supabase, Neon or another provider failed |
| `command_spawn`, `command_failed` | A deploy or maintenance program could not start or exited non-zero (its output is scrubbed) |
| `preflight_incomplete` | Preflight could not check everything. Do not read it as "nothing pending" |
| `redaction_unavailable` | The response was withheld because a vault could not be read to check it for credentials |

<!-- end: error codes -->

Protocol errors use JSON-RPC codes: `-32700` (parse), `-32600` (invalid
request or batch), `-32601` (unknown method), `-32602` (unknown tool or bad
arguments), `-32002` (unknown resource; `-32602` in revision `2026-07-28`) and
`-32022` (unsupported protocol version). They count against the same limit as
tool calls and are audited as `MCP_PROTOCOL_ERROR`. Once the limit is used up,
the answer is `-32000`.

## Connect a client

See [client setup](clients.md).
