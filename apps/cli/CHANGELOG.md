# Changelog

All notable changes to Vaultly are documented here, grouped by release.
Format follows [Keep a Changelog](https://keepachangelog.com/) and
[Conventional Commits](https://www.conventionalcommits.org/). The source
version lives in [the Blood CLI contract](blood/src/contract.blood).

## [Unreleased]

### Added

- `vaultly demo --practice` offers four interactive approval questions in
  a terminal. It uses fictional requests and saves no answers.
- `vaultly capabilities --schemas` exports the full MCP input and output
  schemas offline with the CLI version and tool list fingerprint.

### Upgrading from 1.3.0

1. **Existing stores keep their permissions.** Only a store made by `vaultly
   init`, or by `restore` in an empty directory, starts narrower (see below). To make an older store the same:
   `VAULTLY_HUMAN_MODE=1 vaultly policy revoke '*' --op delete`.
2. **`vaultly init` now writes `agent-policy.json`.** If you replace that file
   with your own afterwards, agents are refused until you run `vaultly policy
   seal`. Until now such a file could narrow the default without a seal.

### Changed

- Phone approval cards show the request deadline and explain how one use
  and repeated use affect later revisions of a deployment or script.
- The [Blood workspace](../../docs/engineering/15-blood-port.md) builds the CLI,
  MCP server, Platform, website and D1 registry. The source installer builds
  from this checkout. Published installers continue to use the last release
  until the native parity checks pass.
- The release and deployment scripts are now one Blood program,
  [`vaultly-release`](../../packages/release). `vaultly-release launch` replaces
  `launch-cloudflare.py`. The deployed Worker no longer contains the release checks.
- **Proxy settings.** The Blood CLI and MCP server connect directly to
  providers and the Platform. Networks that require an HTTP proxy may
  prevent these requests from completing.
- The Cloudflare Worker now records a batch of receipts in two SQL statements
  inside one transaction. Repeated IDs keep the first event. The release
  checks and Worker use the same Blood configuration rules.
- `vaultly sync status` reads each source vault once, even when several
  destinations use it. `vaultly health` and `vaultly project check` reuse
  the sorted list of credential names for lookups.
- The native Platform checks for duplicate receipts by tracking only the
  IDs in the incoming batch (up to 100). Memory for duplicate detection
  stays bounded as the audit log grows.
- `vaultly receipts` and `receipt_list` support fixed time ranges, paging
  and a count of visible matches. Agents can filter by caller and operation
  and see the earliest visible audit entry. A denial with no operation ID
  now omits that field in JSON. Invalid page sizes return an error.
- **Agents start with less in a new store.** `vaultly init` writes and seals a
  policy that lets every agent see names, store and replace credentials, and
  read Cloudflare, but not delete. `init` says so, and `vaultly policy grant '*'
  --op delete` gives the earlier default back. `restore` into an empty directory
  does the same, because a backup holds no permissions.
- A refusal says when no approval can allow the operation.
- Each call in which an agent names one credential to use or change it leaves a
  `CREDENTIAL_CALL` audit entry with the tool and the name, also when the call
  is refused.
- `vaultly rotate` and `vault_rotate` refuse `NEON_API_KEY` and
  `NETLIFY_AUTH_TOKEN`, where a random value would not work.
- A deploy whose answer from Netlify was lost ends in the state `unknown`, with
  the advice to check first. Until now only a process that ended early did.

- `vaultly env`, `run` and `export` fail when `--keys` names a credential that
  the vault does not hold. Until now they left it out without a word.
- `vaultly backup` asks before it replaces an existing file.
- The website goes out after the parity run for a push to `main` has passed.

### Added

- `vaultly receipts --summary` and `receipt_list` with `summaryOnly: true`
  count outcomes and retry recommendations across all visible matches.
  Reports omit names, IDs and individual receipts.
- Filter visible receipts and reports by recorded retry advice with
  `--retry` or MCP `retry`. Choose `safe`, `check_first` or `no_advice`.
- **Windows, experimental.** The source builds on Windows x64 and passes its tests
  there. Private files have an access list with only your user, children run in a
  job object, owner commands need a real console, and Windows Credential Manager
  can hold the master password after an opt-in. `vaultly broker` and `vaultly
  tui` refuse to run there. There is no Windows release
  ([what differs](docs/threat-model.md#on-windows-experimental)).
- **Deployments through the experimental broker** (Linux) for Pages projects and
  static Netlify sites. `vaultly broker connect` builds as the agent's user and
  sends the finished files. The broker opens nothing in the repository: it checks
  a private copy and uploads that. Which commit was built is the agent's
  statement, and the approval and the receipt say so (`builtBy`,
  `claimedRevision`). Workers and maintenance scripts stay refused
  ([limits](docs/threat-model.md#a-deployment-through-the-broker)). Tested against
  a simulated provider only. Both sides need this version.
- **Team activity.** `vaultly platform send` sends the receipts since the last time
  to a self-hosted Platform, and `--preview` shows exactly what would leave the
  computer: the operation's id, the time, and one line with the agent, operation,
  target, vault and result. Credential names, destinations and addresses are never
  sent, and nothing is sent when a name contains a stored value. `vaultly platform
  activity` lists what everyone sent. Both need the Platform's admin token and a
  Platform with the new endpoint `POST /v1/admin/receipts`, which records each
  operation once ([what is sent](docs/cli-reference.md#team-activity)).
- **A short install command:** `curl -fsSL https://usevaultly.dev/install.sh | bash`
  finds the newest release and runs its installer. Downloads that stall are given
  up after 15 seconds and tried again.
- **A bill of materials with each release.** `vaultly-<target>-vX.Y.Z.cdx.json`
  lists the crates in the program for that platform with version, licence and
  checksum, in the CycloneDX format, and has the same signed build provenance as
  the archives.
- **Approve on a phone.** `vaultly phone pair` pairs a phone with a one-time link,
  and `vaultly phone serve` serves a page that lists what agents ask for. You
  approve with a fingerprint, a face or the phone's code. The phone signs the
  exact operation, and the engine checks that signature when an agent uses the
  approval. The page answers on this computer only and needs an HTTPS address in
  front of it, for example from Tailscale
  ([how to](docs/cli-reference.md#approving-on-a-phone)). An older version cannot
  read `approvals.json` while it holds an approval from a phone.
- **Static sites on Netlify.** `vaultly target adopt --config netlify.toml`, or
  `deploy_target_adopt`, registers the site a project is linked to. `preflight`
  and `deploy` then work as they do for Pages: a build without credentials, a
  search for stored values, an upload by Vaultly, and success only when the site
  serves the deploy. Functions, build plugins and rules in `netlify.toml` are
  refused by name instead of being left out ([guide](docs/netlify.md)). Tested
  against a simulated Netlify only. An older version cannot read the list of
  targets while it holds a Netlify site.
- **Copies to GitLab, Render and Supabase.** `vaultly sync copy` and the tool
  `secret_copy` put one credential into a GitLab CI/CD variable, a Render
  environment variable or a Supabase Edge Function secret, with that service's
  token from the same vault. Rules and approvals name the service
  (`gitlab:acme/web`), so none fits a project of the same name elsewhere. A new
  GitLab variable is protected, masked and hidden; an existing one keeps its
  settings. Tested against a simulated service only.
- **Rotation at Neon.** `vaultly rotate <VAULT> <KEY> --at-provider
  neon:<project>/<branch>/<role>` and the tool `secret_rotate_provider` reset
  the password of a Neon role and store the new one, in connection addresses
  and as a plain password. The result says which copies still have the old one
  and, to the owner, which other credentials of the vault do. An agent needs an
  approval, or the new operation `provider_rotate` granted for exactly this
  role; `*` and a grant for a whole vault do not count. When Neon's answer is lost, Vaultly
  reads the password back, or reports the outcome as `unknown`. Tested against
  a simulated Neon only.
- **`vaultly scan`** finds stored values that lie in plain text in a project,
  for example in an old `.env` or in the address of a Git remote. It names the
  file, the line and the credential, never the value, and exits with 1 when it
  finds one. For the owner only.
- **Trap credentials.** `vaultly trap add <VAULT> <KEY>` stores a made-up
  credential that nobody has a reason to use. When an agent names it in a call
  that would use, change or delete it, also a refused one, `vaultly status`,
  `vaultly health` and the terminal interface show you which agent, which tool
  and when. Agents see an ordinary credential and get ordinary answers. It does
  not notice a value that is used outside Vaultly; see the
  [command reference](docs/cli-reference.md#traps).
- **Linux on ARM64.** Releases have a build for it, and the installer picks it.
- **Fingerprints of the agent tools.** `vaultly capabilities` ends with the
  fingerprint of the tool list, `--json` has one for each tool, and `--verify`
  compares the program with a saved list or with a server's answer to
  `tools/list` and names what changed. The server states the fingerprint in the
  `_meta` of `tools/list`, and releases carry the list as an attested file. It
  shows changed descriptions to whoever compares; no client does so by itself
  ([details](docs/mcp-tools.md#check-the-tool-list)).
- **An agent that is refused 20 times within 10 minutes is paused for 30
  minutes.** `vaultly status`, `health`, `agent list` and the interactive
  terminal tell the owner, who can end the pause with `vaultly agent unblock` or
  stop the agent for good with `vaultly agent block`.

### Fixed

- **A damaged vault file no longer locks the owner out.** `unlock` reports it,
  records `INTEGRITY_ALERT` and opens a session. `restore` replaces damaged,
  missing and older files. A history or trash file that cannot be read is moved
  aside and recorded as `SIDECAR_QUARANTINE`. Links and unknown names in the
  vault directories are left alone.
- **`vaultly kill` works while another process holds the store**, and with a
  malformed policy file. Uploads to Pages and Netlify release the store between
  files, and check the policy again before each one.
- An MCP answer is still checked for secrets when the session expires during
  the call.
- **Migration checks read table names in single quotes.** `DROP TABLE 'users'`
  counted as safe. A statement whose table cannot be read is never guarded.
- A YAML import keeps the quotes of nested values such as `"true"` and `"01234"`,
  and reads `!!str null` as text.
- `vaultly add` with an empty prompt changes nothing.
- A signal at a hidden prompt restores the terminal's echo. The options that
  read a password or token from stdin work from an owner's shell with a pipe,
  and refuse a terminal, which would show it.
- `rotate --expired` says what it rotated when it has to stop. `export` counts
  the secrets it wrote, and its receipt follows the file.
- `approval_cancel` also gives up an approval that was not used yet.
- Refusals are throttled per agent, and refused broker connections per user, so
  neither can hide another entry in the audit log.
- A Cloudflare `POST`, `PATCH` or `DELETE` with a lost answer is not sent again.
- More invisible characters are refused in names and reasons. Names from
  Cloudflare cannot carry terminal codes into the CLI's output.
- An import keeps an entry with an expiry date that cannot be read.
- The Worker's D1 index of audit events catches up after an outage, without
  delaying the request.
- The installer refuses a release without attestations when
  `VAULTLY_REQUIRE_ATTESTATION` is set. A manual deployment of a commit without
  a passed parity run fails instead of ending green.
- A delayed background refresh on the phone can no longer replace a newer
  approval decision or lock the screen after a successful update.
- If the phone cannot reload the list after a decision, **Refresh** reloads
  it without sending the decision again. An incomplete pairing link now
  prompts you to reopen the link or scan the QR code again.
- At the exact expiry time, credential metadata now reports the same
  expired status as `vaultly health` and `vaultly project check`.
- On the Cloudflare Worker, a failed receipt batch no longer makes an empty
  audit log appear populated. If the first vault registration fails, the
  Worker also rolls back team creation.
- Website tabs now share theme changes. Guide progress resumes syncing
  after a temporary storage read failure and keeps unsaved edits when a
  write or reset fails. The homepage demo pauses in hidden tabs and lets you press
  Play when reduced motion is on.
- The installer no longer calls an archive untrusted when the GitHub CLI is too
  old to check it, like the one in Ubuntu 24.04. It warns, as it does without
  one, and `VAULTLY_REQUIRE_ATTESTATION=1` still refuses. It also says that it is
  downloading.
- Through the broker, `approval_request` for a deploy or a script made the broker
  read files of the agent's repository as the user that owns the store. It now
  opens none, and refuses requests for tools it does not offer.
- `vaultly mcp` listens for a request to stop before it reads the first message.
  Until now one that came right at the start ended the process at once, without
  the orderly shutdown.

## [1.3.0] - 2026-12-25

Agents can ask for one exact operation, and every operation with consequences
ends in a receipt. Owner commands no longer need `human approve` first.

### Upgrading from 1.2.4

The store format does not change. Existing policies, targets and scripts keep
working, with these exceptions:

1. **Exit code 3.** `vaultly deploy` now exits with 3 and `"status":
   "submitted"` when Cloudflare had not finished after about a minute. 1.2.4
   reported success as soon as Cloudflare had accepted the upload.
2. **`vaultly preflight` exits with 1 when a deploy would be refused**, not only
   when a check could not be made.
3. **Unknown tool arguments are refused.** An MCP call with a misspelled
   argument used to run without it.
4. **`vercel_env_sync` needs `target`.** In the CLI, `--target` still falls back
   to production, with a warning.
5. **Preflight, adoption and deploy also need `cf_api`.** It is a default
   operation; only a policy that removed it is affected.
6. **`vaultly rotate` refuses the Cloudflare and Vercel credentials** that
   Vaultly itself uses, and `rotate --expired` leaves them alone and exits
   with 1. A random value in their place never worked.
7. **`vaultly schedule print` needs `--vault`.**
8. **`vaultly expire` looks 14 days ahead** instead of 7, like every other
   report.
9. **`mcp install --client vscode`** writes `~/.copilot/mcp-config.json`. VS Code
   drops `.vscode/mcp.json` in February 2027; `--path .vscode/mcp.json` still
   writes that format.
10. **`policy grant`, `revoke`, `deny` and `agent …` refuse a policy file that
    was edited by hand** and not sealed. They used to seal it as it was. Read
    it, then run `vaultly policy seal`.
11. **`vaultly cf dns upsert` refuses to choose** when several records share the
    name and type and none has the new content.
12. **Going back to 1.2.4:** it refuses a policy file that uses the new fields
    (`scoped_grants`, `denied_operations`, `blocked`) and then denies every
    agent. Remove them first.

### Added

- **`vaultly target accept-migration`.** The owner can accept one migration that a
  D1 database has applied and whose SQL file is lost. Until now such an entry
  blocked every later migration for good. See
  [the procedure](docs/cloudflare.md#a-migration-is-applied-but-its-file-is-lost).
- **Approvals.** An agent without a grant files a request for one exact call
  (`approval_request`, `vaultly approvals request`). The owner sees what it
  would do and approves it once, approves it for up to 24 hours, or denies it
  (`vaultly approvals`, or `a` in the interactive terminal). The approval is
  sealed and covers only that operation: another target, account, project,
  branch, revision, script or destination needs a new one.
- **Receipts.** Deploys, maintenance scripts, outbound copies, Worker secret
  changes, encrypted exports and vault deletions end with a receipt: what
  allowed the operation, its state (`succeeded`, `submitted`, `unverified`,
  `failed`, `denied`, `unknown`), what the provider confirmed, and whether it is
  safe to repeat. `vaultly receipts`, `receipt_list`.
- **Permissions for each agent.** `vaultly agent list|inspect|add|block|unblock`,
  the profiles `read-only`, `developer`, `deployer` and `ci`, grants for one
  target or a limited time (`policy grant --target --for`), `policy deny`,
  `--dry-run`, `policy explain` and `policy validate`.
- **Project manifest.** `vaultly.json` names the vault, credentials and targets
  of each environment. `vaultly project init|check|diff` and `project_check`
  report what is missing. It grants nothing and has no default environment.
- **`vaultly health` and `vaultly sync status`**: what expires within 14 days,
  what uses it, and which copies are older than the vault.
- **Preflight answers "can this be deployed now"**: `readiness`, the reason for
  each check, the next actions, required credentials and Worker secrets, and
  what a deploy would change.
- **`vaultly demo`** plays the whole workflow on a made-up project with a
  simulated provider. It needs no store and leaves nothing behind.
- **`vaultly capabilities`** lists every agent tool with its permission, effect
  and errors, also as JSON and Markdown.
- **Interactive terminal**: approval requests, activity, health and targets next
  to the vault browser, a filter, and unlocking with the typed password.
- **Client setup** for Claude Code, Codex, Gemini CLI, OpenCode and Zed, next to
  Claude Desktop, Cursor and VS Code.
- **MCP** revisions 2025-11-25 and 2026-07-28 (stateless), structured results
  that match a declared output schema, and tool annotations.
- **`vaultly backup --check`** opens a backup without restoring it, and
  **`vaultly trash restore <VAULT>`** brings back a deleted vault.
- **`vaultly cf pages-bindings`** lists the bindings and variables of a Pages
  project by name.
- **Pages deploys set the project's D1 bindings** from the Wrangler config, right
  before the deployment and only for the environment it goes to.
- **The maintenance script `wrangler:pages-deploy`**, for projects that publish
  with Wrangler. It needs `run` and `deploy` and the confirm word `DEPLOY`, and
  Vaultly scans the build output first.
- **Experimental: `vaultly broker`** (Linux) serves agents that run as another
  OS user, so that they cannot read the store. See the threat model for its
  limits. `vaultly doctor` says which mode is active.

### Changed

- **Owner commands take the typed master password directly.** `vaultly human
  approve` is optional and only saves typing it again for a while. This also
  makes owner commands work on Linux machines without a desktop keyring.
- `vaultly kill` asks for a `y` instead of an approval, and `vaultly unlock`
  needs only the typed password.
- `vaultly status` works while the vault is locked or missing, for owners and
  agents.
- `init` asks once about the credential store and names the next steps.
- `policy_info`, `vaultly://policy` and the agent-mode `policy list` show an
  agent its own permissions only.
- `vault_meta` no longer returns the path of the store.
- Refusals carry the reason, the operation and the next step as data, and error
  text ends with its code. New code: `credential_expired`.
- **`invalid_request` instead of `policy_denied`** for everything the caller can
  correct alone: malformed names and DNS records, a missing confirm word, a build
  that is missing, empty or too large.
- `rotate` says that only Vaultly's copy changed, and what still has the old
  value.

### Fixed

- `vaultly restore` works on a new machine, with the backup's password alone. In
  1.2.4 it needed an approval that only an existing store could give.
- Undoing `vaultly delete <VAULT>`: the advice to move the file back made the
  store refuse to work, because a file that reappears looks like tampering.
- `cf_pages_projects`, `cf_d1_list`, `cf_r2_list` and `cf_kv_list` answered
  differently for a vault the agent may not see and one that does not exist.
- Setting a label with `cf_account_label` needed only `write`. It now needs
  `read_keys` too, like reading one.
- The interactive terminal ignored `VAULTLY_MASTER_PASSWORD`.
- An interrupted `run`, `exec` or `deploy` could exit with 1 instead of the
  status of its signal, such as 143 for SIGTERM.
- `vaultly health` and the interactive terminal counted a started day as a whole
  one: a credential that expired an hour ago had "expired 1 day(s) ago".
- The final check of the output slowed every agent-mode command and the start of
  the MCP server: by 0.4 seconds of processor time with 1,000 stored credentials
  and by 8 seconds and 470 MB of memory with 10,000. It now takes 0.02 and 0.5
  seconds, and 63 MB.
- While one process wrote in a loop, most calls of the others failed with
  `store_busy` after three seconds. Processes now line up, and wait for up to
  ten. An unlock that had to give up also reported a false `INTEGRITY_ALERT`.
- `vaultly init` could not reset a store that had been in use: it took files
  such as the rate limit or the policy seal for somebody else's. It keeps
  encrypted exports. `vaultly doctor` now checks the permissions of every file
  in the store.
- `vaultly completions --install` and `vaultly doctor --fix` need only a `y`, and
  `install.sh` no longer tries to install completions, which could not work.
- `vaultly … | head` ended with a crash report when `head` had read enough.
- **Owner commands that agents can use too ran as `cli-agent`** without an earlier
  `human approve`: `target adopt`, `deploy`, `exec`, `rotate` and others. Adopting
  a target again, the way to accept changed package files, was refused by the
  policy. They now ask for the master password and run as the owner.
- `vaultly audit` and `policy list` show the owner everything, also after `kill`.
- `vaultly init` can reset a store whose password is forgotten, and `integrity
  --accept` asks for the password once.
- **`vaultly delete <VAULT>` could lose the vault and its copy** when the store's
  seal was damaged or the disk failed in the middle. It now checks the seal
  first, and keeps the copy whenever the vault is gone.
- **A credential stored after an interrupted `restore` or `passwd` was lost** at
  the next unlock, which rolled the store back. Such writes are now refused with
  `recovery_pending` until the store is unlocked again.
- `vault_history` and `vault_trash_list` reported a false `integrity_violation`
  when another process wrote at the same moment.
- `approvals revoke --all` did not stop an operation that was already running on
  a one-time approval.
- The first deploy of a Worker with a new D1 database went live and was then
  reported as failed.
- Pages projects with a `functions/` directory were published without their
  functions. They are now refused, with the script that can publish them, and
  bindings other than D1 are named as not checked.
- `vercel_env_sync` reported success when Vercel had refused the variable.
- `vaultly broker` kept running without a key after its session had ended. It now
  stops with a message.
- The Linux release binary printed a `GLIBC_2.39` warning at every start on
  Ubuntu 22.04, Debian 12 and RHEL 9. It is now built on Debian 12, and packaging
  refuses a binary that needs more than glibc 2.34.

### Security

- Answers no longer reveal the names of vaults, targets or agents that the
  caller may not see.
- A Wrangler config that names another Cloudflare account than the vault is
  refused. Wrangler would have published to that account.
- Output of builds and scripts is searched for replaced and deleted values too,
  and so is a Pages build before it is published. If a vault cannot be read, the
  command does not start.
- Changing the owner policy no longer seals edits made outside Vaultly.
- `_headers`, `_redirects` and `_routes.json` are published exactly as they were
  searched for stored values.

## [1.2.4] - 2026-12-09

This is the first release with the patched TLS roots (see Security). Every
release from v1.2.0 to v1.2.3 trusts a distrusted certificate authority:
upgrade.

### Upgrading from 1.2.3

Most steps need the owner at a terminal. Run them in this order.

1. **Back up first.** The vault format migrates once to v4 at the first
   unlock after upgrading (with a fresh salt). Older Vaultly versions cannot
   read the migrated store. Take `VAULTLY_HUMAN_MODE=1 vaultly backup <file>`
   with 1.2.3 before you upgrade.
2. **Onboarding order is `init` → `human approve` → `keychain store`.** An
   empty store can be initialized without an approval; every other owner
   command needs one.
3. **Approvals now expire and need the typed master password.**
   `VAULTLY_HUMAN_MODE=1 vaultly human approve` asks for the master password
   at the terminal (never the stored copy), is refused in agent mode, and
   expires after 15 minutes by default (`--minutes` up to 1440). An approval
   minted by an older version is rejected; mint a new one.
4. **Linux: re-run `VAULTLY_HUMAN_MODE=1 vaultly keychain store`** to keep
   agent auto-unlock. Auto-unlock from Secret Service is now an explicit owner
   opt-in behind a same-user warning; until you opt in again, agent CLI and
   MCP processes do not read the saved password.
5. **Seal an existing `agent-policy.json`.** Run
   `VAULTLY_HUMAN_MODE=1 vaultly policy seal` (or any `policy grant` /
   `policy revoke`, which seal too). An unsealed file can only narrow the
   built-in default.
6. **Grant `deploy` and `cf_write` explicitly if agents need them.**
   Deploys (including target adoption and preflight) and provider-side
   Cloudflare changes are no longer default agent operations, for example
   `VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-example`.
   Encrypted export needs `export_encrypted`.
7. **Re-adopt existing deploy targets in human mode** to pin their package
   files: `VAULTLY_HUMAN_MODE=1 vaultly target adopt --vault <cf-vault> --config <wrangler config>`.
   Targets saved by earlier versions have no pins, and agents cannot deploy
   or exec them until this one human re-adoption.
8. **`vaultly restore` asks for the master password**, and refuses a backup
   whose salt or verifier differ from the live store.
9. Owners who route provider traffic through a proxy: the agent-mode CLI now
   ignores `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`/`NO_PROXY`. Set the proxy in
   the MCP client configuration (the MCP server honours it) or use human mode.
   Likewise set `VAULTLY_TRUSTED_PATH` only in the MCP server configuration or
   a human-mode shell; the agent-mode CLI ignores it.
10. Scripts that parse `expire --json` or `trash list --json`, or that relied
    on `rotate` creating missing keys, need the changes listed under Breaking
    changes.
11. **Pin the programs that receive credentials:**
    `VAULTLY_HUMAN_MODE=1 vaultly target pin` (npm, npx, gh and their
    interpreter). Unpinned programs still run with a warning; after an npm or
    node upgrade, re-run it, or agent deploys are refused.
12. **Give every named agent-policy entry an `allowed_vaults`.** In the
    sealed file an entry other than `*` without it now gets no vaults (its
    per-vault `vault_operations` grants still apply). `policy list` and
    `doctor` name such entries; add `"allowed_vaults": [...]` (or `"*"`) and
    run `VAULTLY_HUMAN_MODE=1 vaultly policy seal`.
13. **Start the MCP server (or agent-mode CLI) from a repository root.**
    Agent adoption, deploy and exec need `.git` or `package.json` in the
    working directory, not only a directory other than `/` or `$HOME`.

### Security

- A `#!/usr/bin/env <interpreter>` program is checked against the
  interpreter the child will actually run (the first one on its PATH).
  If that copy is group/world-writable or owned by another user, the spawn
  is refused instead of a later, trusted copy being checked and pinned.
- **Pinned credential-receiving executables (1.16).** `vaultly target pin`
  (owner only; human-mode `target adopt` pins npm/npx too) records the
  canonical path and SHA-256 of `npm`, `npx`, `gh` and their `#!`
  interpreter in a sealed `executable-pins.json`. Agent deploys, `exec` runs
  and GitHub syncs are refused when a pinned program no longer matches, with
  the exact re-pin command. Unpinned programs warn and are audited
  (`EXEC_PIN`). A master-password change re-seals the pins.
- **Pages scan covers compressed assets; owner override (3.4).** `.gz`/`.br`
  assets (and gzip by magic bytes) are decompressed up to 64 MiB and scanned;
  a decompression bomb or undecodable compressed asset is refused. The owner
  sees the flagged paths (agents get a fixed message) and can publish anyway
  with `vaultly deploy <ID> --allow-secret-in-output` (human mode, typed
  `PUBLISH`, audited). New targets skip `*.map` source maps unless the owner
  opts in with `--source-maps publish`; existing targets keep publishing them.
- **Worker post-deploy verification (4.8).** After `npm run deploy`, adopted
  Worker targets are checked through read-only API calls: the Worker named in
  the pinned config was updated by this deploy, and its declared routes and
  custom domains point at it. A mismatch fails the deploy and is audited.
- **MCP protocol errors are rate-limited and audited (7.12).** Malformed
  JSON-RPC, unknown methods/tools/resources and invalid params count against
  the per-agent rate limit (`-32000` once spent) and are audited as
  `MCP_PROTOCOL_ERROR`, throttled per kind. A regression test asserts that
  correct and incorrect guesses of stored values produce identical
  responses.
- **Human-mode `vaultly audit` scrubs the display (3.12).** When the store
  unlocks without a prompt (OS credential store or `VAULTLY_MASTER_PASSWORD`),
  displayed entries also pass the final scrubber.
- **Explicit owner context.** Every engine operation names its caller; the
  owner is `CallerContext::owner()`, and there is no longer a "missing context
  means human" default that an accidental `None` could hit. CLI paths that
  are not in verified human mode run as `cli-agent`.
- **Owner-chosen MCP identity.** `vaultly mcp --agent <name>` (and
  `vaultly mcp install --agent <name>`, which writes it into the client
  configuration) runs every tool call of that server under the policy entry
  `<name>` (`[A-Za-z0-9_.-]`, at most 64 characters). Nothing an agent sends
  over the protocol changes it. It selects a policy, it does not
  authenticate: a same-user process can start a server under any name.
- **Fail-closed audit.** State-changing operations write their attributed
  audit entry before the change and are refused when it cannot be written
  (`<ACTION>_FAILED` records a mutation that then fails). A denial whose
  `DENY` entry cannot be written returns an `Audit` error instead of
  dropping the record silently.
- **Audit details are not a value oracle.** Audit details are no longer run
  through the value scrubber, which redacted an agent-chosen vault or key
  name only when it equalled a stored value; only fields that can hold a
  value (owner-typed build command, Platform URL) are scrubbed.
- **`forbid_global_key`.** An optional per-entry policy setting refuses an
  agent's Cloudflare API calls, deploys and maintenance exec when the vault
  has no scoped `CLOUDFLARE_API_TOKEN`, only the user-level global API key and
  email, and refuses that agent's GitHub or Vercel sync of
  `CLOUDFLARE_API_KEY`. The refusal is audited as a denial.
- **Repository-root workspace.** Agent adoption, deploy and exec require
  `.git` or `package.json` at the workspace root (`/` and the home directory
  stay refused).
- **`init` reset under the store lock.** The reset deletes the store only
  under the exclusive store lock, after re-checking that `config.json` is
  still the one the owner confirmed.
- **TLS roots (RUSTSEC-2026-0381/0382).** v1.2.0 to v1.2.3 trust the
  distrusted emSign ECC Root CA - G3 with no distrust check in
  rustls-webpki, so an on-path attacker could impersonate api.cloudflare.com
  or api.vercel.com. The lockfile now has webpki-roots 1.0.12, rustls-webpki
  0.103.17, rustls 0.23.48, url 2.5.9 and serde_json 1.0.157, plus tokio
  1.54.1 and rustix 1.1.6 (unsound advisories) and replacements for yanked
  serde 1.0.229 and pin-project-lite 0.2.17. All are semver-compatible and
  build on the 1.89 MSRV. **Cut 1.2.4 from this lockfile**, then point
  `Formula/vaultly.rb` at v1.2.4 (the release job summary prints the url and
  sha256).
- **No proxy choice for agents.** In the agent-mode CLI, provider HTTP
  clients (Cloudflare, Vercel, GitHub API) and the Platform client ignore the
  proxy environment variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`,
  `NO_PROXY`), so an agent cannot route provider tokens through a proxy it
  chose. The MCP server and the human-mode CLI still honour the proxy in
  their environment; for the MCP server that environment comes from the
  owner's client configuration. Provider requests have connect and total
  timeouts.
- **Owner mode cannot be switched on by environment.** `VAULTLY_HUMAN_APPROVING`
  is no longer read, and `VAULTLY_ALLOW_NON_TTY_HUMAN` exists only in test
  builds (Cargo feature `test-hooks`), so `VAULTLY_HUMAN_MODE=1` always needs
  an unexpired owner approval for this store and a terminal. When it is set
  without them, the block message says why and names `vaultly human approve`.
- **Expiring, password-confirmed approvals.** `vaultly human approve` is
  refused in agent mode and needs the master password typed at the terminal.
  The approval names its store, expires (15 minutes by default, `--minutes`
  up to 1440) and carries a MAC keyed from the vault key that is verified
  after unlock; a forged or foreign approval is revoked.
- **Typed password for value-revealing and policy-changing commands.** `get`,
  `env`, plaintext `export`, `run`, `backup`, `policy grant`/`revoke`/`seal`,
  `unlock` and `human approve` read the master password from the terminal,
  never from the OS credential store or `VAULTLY_MASTER_PASSWORD`. `delete
  <vault>`, `cf remove` and `restore` also ask for it.
- **Sealed agent policy.** `agent-policy.json` is sealed with an HMAC keyed
  from the vault key (`agent-policy.json.mac`), written by `policy grant`,
  `policy revoke` and the new `policy seal`. The seal is checked at unlock and
  whenever the file changes. An unsealed file can only narrow the built-in
  default (agents are warned); a bad seal denies every agent. Unknown fields
  and `null` lists are rejected.
- **Narrow-only overrides.** `VAULTLY_AGENT_POLICY` can only narrow the
  owner's grants, in the agent-mode CLI and in the MCP server (it previously
  replaced the owner's entry for that agent). `VAULTLY_MAX_OPS_PER_MINUTE`
  can only lower the limit. In the agent-mode CLI, `VAULTLY_TRUSTED_PATH` is
  ignored and the rate limit is shared across invocations (`rate-limit.json`);
  denied calls are not charged.
- **Killswitch.** Unlocking no longer clears it. Agents (CLI unlock, MCP
  `vault_unlock` and MCP startup) are refused while it is set, and a running
  MCP server wipes its key when it sees the marker. The owner re-opens with
  `VAULTLY_HUMAN_MODE=1 vaultly human approve`, then
  `VAULTLY_HUMAN_MODE=1 vaultly unlock` (typed password). `vaultly kill`
  reports each step (marker, credential store, approval) and exits 1 if any
  fails; `human revoke` likewise reports credential-store failures.
- **Linux auto-unlock is an owner opt-in.** Secret Service has no
  per-application access control, so `VAULTLY_HUMAN_MODE=1 vaultly keychain
  store` (and `init`) shows a same-user readability warning and records the
  opt-in (`keychain-auto-unlock.json`, bound to the store) only after
  confirmation. `keychain status` and `doctor` show the state; `keychain
  remove` withdraws it.
- **macOS Keychain.** Items are created with Vaultly's access list and
  replaced (delete and add), never updated in place; the legacy unscoped item
  is migrated or deleted. Platform tokens and owner approvals are scoped per
  store on macOS and Linux.
- **Vault format v4.** AES-GCM associated data binds each vault, history,
  trash and verifier file to its kind and name and authenticates its header
  (`label`, `updatedAt`, a write generation), so a file cannot be swapped
  into another vault and an edited label fails closed. The KDF parameters are
  recorded in the config. Existing v1–v3 stores migrate once at unlock
  (fresh salt) and then refuse older-format files; stores written by a newer
  Vaultly are refused with an "Upgrade Vaultly" error. Decrypted values are
  held in zeroizing buffers.
- **Rollback detection.** `config.json` carries a vault-set seal: the write
  generation of every vault, history and trash file plus tombstones for
  removed ones, under an HMAC keyed from the vault key and updated under the
  store lock on every write. A single file replaced by an older copy, or a
  removed file put back, is refused as an integrity violation (MCP code
  `integrity_violation`), reported at unlock and audited as
  `INTEGRITY_ALERT` (an alert that cannot be written is an audit failure,
  and a key-changing rewrite re-seals the vault set, the owner policy and
  the executable pins together, rolling all three back on failure). `vaultly integrity` lists the issues;
  `VAULTLY_HUMAN_MODE=1 vaultly integrity --accept --confirm ACCEPT` (typed
  master password) re-seals the files as they are. Limitation: rolling back
  the whole store, `config.json` included, to an older consistent copy cannot
  be detected locally.
- **Master password handling.** `VAULTLY_MASTER_PASSWORD` is captured into a
  wiping buffer, overwritten and unset at startup (CLI and MCP), so children
  never inherit it; processes are non-dumpable on Linux and core dumps are
  disabled. `init` rejects a value ending in a newline.
- **MCP redaction cannot be used as an oracle.** Protocol errors no longer
  echo method names, tool names or URIs; text the agent sent in the same
  request is returned unchanged; and only long, high-entropy stored values are
  matched, as whole values in their known encodings (no prefix, suffix or
  window fragments). The marker is always `[REDACTED]`. The redaction set
  covers current, history and trash values, is rebuilt when any vault file
  changes (also from other processes), keeps every value seen until lock, and
  fails closed: if a vault cannot be read the response is withheld
  (`redaction_unavailable`). Redaction never rewrites the JSON-RPC envelope,
  `protocolVersion`, `serverInfo` or tool schemas. A master-password change
  made outside the session locks it; while locked, `vault_audit` withholds
  entry details.
- **Agent-mode CLI output** passes through a final scrubber built from every
  vault value and covering known encodings and partial echoes. Build failure
  and timeout tails, `vaultly run` output and audit details are redacted
  against all vault values, overlapping or adjacent
  matches merge into one marker, and values stay redacted for one response
  after a session expires. Pages deployments are refused when the build
  output contains a stored value.
- **Unsafe variable names.** `vaultly run` and `vaultly env` skip keys that
  are not shell identifiers or that name code-executing variables (`PATH`,
  `LD_*`, `NODE_OPTIONS`, `BASH_ENV`, `PYTHON*`, `GIT_*`, ...) unless the
  owner names them with `--keys`, print the injected and skipped names on
  stderr, and quote values correctly. Agents cannot store such keys.
- **Package pinning.** Target adoption (and `target add`) records digests of
  `package.json`, `.npmrc` and the nearest lockfile. Agent `deploy`/`exec`
  refuse to run npm with credentials when they changed; only a human
  re-adoption re-pins. Agent workspaces may not be the filesystem root or the
  home directory.
- **Policy scope.** Vault names must be canonical (`[A-Za-z0-9_-]`); aliases
  are rejected before policy checks. Per-vault grants (`--vault`) are stored
  in `vault_operations`, so a grant on one vault no longer applies to the
  agent's other vaults. Agents see only vaults they may list in `list`,
  `stats`, `expire`, `cf list`, `target list`, `trash list` and `schedule
  print`; `audit` and `vault_audit` filter on a structured, exact `vault`
  field; `inspect` checks policy before printing file metadata. Out-of-scope
  Cloudflare account calls are denied before any credential is decrypted. An
  agent unlock never extends the session TTL and is audited as that agent.
  Agent role names match case-insensitively. Trash listings never serialize
  values.
- **Outbound sync.** Vercel sync rejects an expired `VERCEL_TOKEN`. For
  agents, `gh` runs with the owner's home and config directory, and the sync
  is refused if that config redirects the API.
- **Audit integrity.** The audit log keeps five rotated generations, each
  chained to the previous one. An unlocked session maintains an
  HMAC-authenticated head anchor (`audit.anchor`), so truncation, deletion and
  re-forging are detected; a torn last line from a crash is quarantined and
  logged as `AUDIT_REPAIR` instead of reading as tampering. Audit writes are
  fail-closed: mutations record their entry before committing, and
  subprocesses, GitHub/Vercel syncs and Worker-secret changes do not start
  without one; syncs, Worker-secret calls and mutating Cloudflare calls also
  record their outcome.
- **Store hardening.** `VAULTLY_DIR` must be a non-empty absolute UTF-8 path
  (anything else exits 2). Store directories are created with mode 0700, the
  lock file and audit log are never opened through a symlink, symlinked vault
  files are ignored, and deletes and renames are fsynced (filesystems without
  directory fsync produce a warning). Sessions that unlocked before `vaultly
  passwd` are refused with `stale_key` and their key wiped.
- **Files.** Plaintext and encrypted `export` create the file with
  `O_EXCL|O_NOFOLLOW` and mode 0600, verify owner and mode, and refuse an
  existing path unless `--force` (atomic replace). MCP encrypted export/import
  file names reject `:`, Windows device names, leading/trailing dots and
  control characters; exports go through a 0600 temp file and rename (never
  through a symlink), and imports are opened without following symlinks and
  size-checked on the opened file. Pages uploads refuse symlinks (including
  `_worker.js`, `_headers`, `_redirects`, `_routes.json` and output-dir
  components) and read files without following links, with size and count
  limits.
- **Subprocesses.** Ctrl-C, SIGTERM and SIGHUP during `deploy`, `exec` or
  `run` stop the credentialed child's process group (SIGTERM, then SIGKILL)
  before exiting 130/143/129; on Linux the direct child also gets
  `PR_SET_PDEATHSIG`. `exec` scripts get one Cloudflare auth method plus the
  account ID, and `D1_BACKUP_*` only for `backup:d1`, `backup:verify`,
  `migrate:apply` and `watchdog`; npm uses `--script-shell=/bin/sh`.
- **Releases.** Signed build-provenance attestations for every archive and
  for `install-release.sh`; the installer verifies them with `gh attestation
  verify` when the GitHub CLI is logged in, warns loudly when it cannot, and
  fails when `VAULTLY_REQUIRE_ATTESTATION=1`. Release binaries build from a
  clean target directory and `CARGO_HOME` with an explicit toolchain. Every CI
  action is pinned to a full commit SHA with least `permissions`.
- **Platform.** `.env.example` no longer ships working placeholder tokens
  (`PLATFORM_TOKEN` is empty). The Docker service refuses to start, and the
  Worker answers 503, while a token is a published example value (for example
  one starting with `replace-with-`) or contains spaces or non-ASCII
  characters. Worker releases revoke admin access when `PLATFORM_ADMIN_TOKEN`
  is unset and fail unless the bound secret names match.
  `launch-cloudflare.py` writes Cloudflare credentials only to the
  `production` environment and warns about leftover repository-level copies.
- Added `SECURITY.md` (private vulnerability reporting) and
  `.github/CODEOWNERS`.

### Breaking changes

- A named agent-policy entry (not `*`) that omits `allowed_vaults` gets no
  vaults in the sealed file (it used to get every vault).
- The agent workspace (process working directory) must be a repository root
  with `.git` or `package.json`; a directory holding several repositories is
  refused.
- `VaultEngine` methods take `&CallerContext` instead of
  `Option<&CallerContext>`; embedders pass `CallerContext::owner()` for the
  human owner.

- `deploy` is no longer a default agent operation; target adoption and
  preflight need it too. Provider-side Cloudflare changes (Worker secret
  set/delete, DNS upsert/delete) need the new `cf_write` operation, and
  `cf_api` is read-only. Encrypted export needs the new `export_encrypted`
  operation, and agents can import a blob only back into its source vault.
  `policy_denied` messages name the grant needed.
- Outbound sync (`github_sync`, `secret_sync`) also needs an exact sync rule
  (`policy grant --sync-key/--sync-dest/--sync-name/--sync-env/--sync-team`).
- Targets saved before package pinning need one human re-adoption before
  agents can deploy or exec them. D1/R2 creation requires a target adopted
  with `--create`; adoption requires the directory's single default Wrangler
  config.
- `rotate` (CLI) and `vault_rotate` (MCP) replace existing credentials only:
  a missing key or vault is an error (CLI `--create` opts in). MCP rejects
  `key` together with `expired=true`.
- `expire --json` is now `{credentials, hiddenVaults, errors}` and `trash
  list --json` is `{vaults, hiddenVaults, errors}` (both were bare arrays).
- `delete`, `cf remove`, `trash purge`, `inspect`, `trash list`, `expire`,
  `stats` and `status` exit 1 on not-found or per-vault errors and name
  unreadable vaults (policy-hidden vaults are counted, never named).
- `trash purge` is human-only and needs `delete_vault`.
- The vault format is v4 after the first unlock; older Vaultly versions
  cannot read the store. A file replaced by an older copy now fails closed
  (`integrity_violation`) until the owner runs `vaultly integrity --accept`.
- `restore` asks for the master password and refuses a backup whose
  salt/verifier differ from the live store (`backup_conflict`, unless
  `--reencrypt`) or a config-less backup into an empty directory. Restored
  vaults are re-sealed with fresh generations, and `restore --json` adds
  `removed` and `reencrypted`.
- RUN audit details are `vault=… program="…" args=N secrets=[KEY,…]`; BUILD
  details are `target=<id> program="<name>" args=N` (no command line).
  `CF_SECRETS_RESULT` reads `status=success|failed http=N` or `status=error`.
- `gen`/`rotate` lengths must be 16–4096 and symbol mode uses only the
  URL-unreserved `-._~`; MCP `vault_generate` length is limited to 1–1024.
- `--value` without `--set`, contradictory `cf secrets` actions and
  `platform login --token` with `--token-stdin` fail at parse time (exit 2).
- The end-to-end `cli` test suite needs `cargo test -p vaultly --features
  test-hooks`.
- Platform: `/v1/admin/events` `offset` above 1,000,000, `offset` combined
  with `after`, and repeated pagination parameters return 400. `RUST_LOG`
  takes a single level.

### Added

- `vaultly unlock`: owner-only re-open after `vaultly kill` (typed password).
- `vaultly policy seal`, per-vault grants (`vault_operations`), exact
  `sync_rules`, and the `cf_write` and `export_encrypted` operations.
  `policy grant` warns about identities Vaultly never assigns (only
  `mcp-agent`, `cli-agent` and `*` apply) and prints the effective
  operations; `policy revoke` exits 1 when nothing changed; `policy list`
  and MCP `policy_info` show the caller identities and the seal status.
- `add` takes the key positionally (`-k/--key` still works) and reads the
  value from a hidden prompt or `--value-stdin`. `cf secrets --value-stdin`.
- `env --keys A,B` emits only the named keys; naming a sensitive key there is
  the owner override.
- `rotate --ttl/--expires/--no-expiry`; `schedule print --ttl` adds a fixed
  lifetime to the printed job. MCP `vault_generate` and `vault_rotate` accept
  `ttlSeconds`/`expiresAt`.
- `export --force` (atomic replace).
- Global `--no-color`; `-q` hides decorative output (list headers, banners,
  next-step hints).
- New `--json` on `status`, `inspect`, `stats`, `trash restore` and `cf
  list|zones|pages|d1|r2|kv`.
- `audit -n 0` shows all entries.
- `cf dns upsert --no-proxied`.
- Preflight reports `complete`, `errors` and the available maintenance
  scripts.
- MCP error codes `invalid_request`, `provider_error`, `cloudflare_error`,
  `command_spawn`, `preflight_incomplete`, `redaction_unavailable`,
  `stale_key`, `store_busy`, `backup_conflict`, `recovery_pending` and
  `invalid_store_dir`.
- New audit entries: `ROTATE`, `READ_ALL` (bulk plaintext reads),
  `EXPORT_PLAINTEXT`, `META`, `HISTORY`, `TARGET_ADD`, `TARGET_REMOVE`,
  `AUDIT_REPAIR`. Audit entries carry a structured `vault` field.
- `delete <vault>` keeps an encrypted copy in `deleted-vaults/`.
- `vaultly integrity [--json]` checks the vault-set seal;
  `integrity --accept --confirm ACCEPT` (human, typed master password)
  accepts the current files. Restore gains `--replace` (typed `REPLACE`;
  removes live vaults the backup does not contain, inside the snapshot
  protocol) and `--reencrypt` (`--backup-password-stdin` or a prompt): a
  backup made under another key is decrypted with the backup's password and
  re-sealed under the live key, only after both passwords verify. Restore
  stays human-only.
- Outcome audit entries after each outbound call: `GITHUB_SYNC_RESULT`
  (`status=success|failed exit=N`), `VERCEL_SYNC_RESULT`
  (`status=success|failed http=N`), `CF_SECRETS_RESULT`, and `CF_API_RESULT`
  for mutating `cloudflare_api` and raw R2/KV calls. Never values.
- Platform: `/v1/admin/events` events carry an `id`, and an `after` cursor
  pages by it. The image has a built-in `vaultly-platform healthcheck`.
- `policy grant` writes `allowed_vaults` for every named entry it creates or
  edits (inherited from `*`, else `"*"`; `[]` for an existing entry that
  omitted it, so the edit never widens it). Loading validates that every
  `vault_roles` value names a defined role.
- `vaultly mcp --agent <name>`, `vaultly mcp install --agent <name>` and
  `vaultly-mcp --agent <name>`; configured names are recorded in
  `agent-identities.json` so `policy grant`/`policy list`/`doctor` stop
  warning about them.
- Test suites: the CLI tests run the binary with a cleared environment
  (plus `VAULTLY_DIR`, the password, a temporary `HOME` and per-test
  variables), and the core tests exercise the production trusted-PATH
  resolution (fixtures replace the trusted directories, never the ambient
  `PATH`).
- Test suites: `agent_gate` runs the CLI without the test hook and checks
  that human-only commands stay blocked in agent mode; `secret_boundary`
  checks value-blind output.

### Changed

- **Rotation** keeps the credential's lifetime (a new expiry the same
  distance from now), moves the old value to history and is audited as
  `ROTATE`; a backdated expiry with no lifetime to carry needs
  `--ttl`/`--expires`/`--no-expiry`. `rotate --expired` checks the caller's
  `write` permission, records the agent in the audit log and exits 1 if any
  key fails; MCP reports partial progress.
- **Encrypted export (format 2)** uses the unlocked store key and records the
  salt and KDF: exporting needs no password, importing into the same store
  needs none, and another store imports it with the master password. Older
  exports still import with the master password. Import checks policy and
  unlock state before decrypting, keeps expiry and honors `--dry-run`;
  `import --encrypted` rejects `--delete-after` at parse time.
- **Import** uses a real dotenv parser (multi-line quoted values, escapes,
  inline comments, `export`), strict CSV (header row skipped, quoted values)
  and detects duplicate JSON keys; unparseable lines are reported by line
  number without echoing content. Values replaced by an import (CLI or
  `vault_import`) are kept in history. `--delete-after` overwrites in place
  without following symlinks, refuses when lines were skipped, exits non-zero
  if removal fails, and no longer claims secure deletion. `vault_import`
  rejects non-string values, more than 1000 entries or more than 8 MiB of
  JSON; the core import also size-checks converted values.
- **Prompts** go to stderr (passwords through the terminal), so `$(vaultly get
  …)` and `vaultly env > file` capture only data. Argv values (`add -v`, `cf
  add --token/--api-key`, `cf secrets --value`) print a warning. Empty prompt
  answers and terminal read errors no longer store or send an empty
  credential; a blank `cf add` prompt keeps the stored value.
- **Onboarding**: `setup.sh` runs `vaultly init`, then `vaultly human
  approve`, then `vaultly keychain store`, uses `set -euo pipefail`, and no
  longer stores a placeholder GitHub token or recommends `add -v <secret>`.
  An owner at a terminal can `init` an empty store without an approval.
  `init` on an existing store needs the store path typed back and removes only
  Vaultly's own files, refusing when the directory holds anything else.
- **Messages** name the actual credential store (macOS Keychain / Linux
  Secret Service) instead of "Keychain". `init` no longer claims the password
  is never stored. Killswitch messages give the owner recovery (`human
  approve`, then `vaultly unlock`), never `init`, and tell agents to stop and
  report. A "not found in the trusted PATH" error names
  `VAULTLY_TRUSTED_PATH`; on macOS `/opt/homebrew/bin` is a fixed trusted
  directory.
- **Audit reading**: `audit -n N` and MCP `vault_audit` return the newest N
  matches across every rotated generation; `--after` is parsed as RFC 3339
  (invalid input exits 2); tampering is always warned about but only
  `--verify` exits 1. MCP `vault_audit` `lines: 0` returns none and `vault`
  must be the exact name of a listable vault. `RUN` entries record the
  program, the argument count and the injected key names, not argv.
- **Expiry** values are validated and normalized to UTC on write;
  unparseable expiry is treated as expired. `VAULTLY_AUTO_LOCK_MINUTES` is
  bounded and the idle auto-lock applies to every operation. `--ttl` and
  `--days` are range-checked.
- **Storage limits**: trash is capped at 500 entries per vault and history at
  100 versions per key and 2,000 per vault. Deleting a vault also deletes its
  history and trash; purging the trash also removes the purged values from
  history, so `vault_rollback` cannot bring them back; restoring from trash
  removes the entry. History and trash write errors fail the write, and a
  corrupt sidecar is moved aside and audited.
- **RustCrypto**: vaultly-core moved to aes-gcm 0.11, pbkdf2 0.13, sha2 0.11
  and hmac 0.13 (the generation secret-service already uses), removing the
  duplicate aes, cipher, digest, hmac and sha2 lines from the lock. The vault
  format is unchanged: the known-answer tests and a checked-in store written
  by the previous crates pin it.
- **Backup and restore**: restore and rekey share one crash-safe protocol
  (settle any interrupted snapshot under the store lock, record the config
  generation and a count-and-hash manifest, mark the snapshot `committed` or
  `rolled_back`, remove it before releasing the lock). Recovery deletes only
  vaults the interrupted restore created, never replays a snapshot from
  another key generation, and leaves invalid or older-version snapshots in
  place with a warning. New backups carry a version 2 checksum over config and
  vaults (version 1 and unchecksummed backups are still accepted). `backup`
  captures config and vaults under one lock and fails when the store is busy;
  `backup` and `mcp install --write` replace their file atomically. `passwd`
  reminds the owner to restart running MCP servers.
- **Deploy**: Wrangler TOML is parsed with a real TOML parser and JSONC
  accepts trailing commas; env-scoped D1 bindings, `migrations_dir`,
  `migrations_pattern` and `migrations_table` are honored; the D1 id patch
  touches only the matching top-level binding and refreshes the recorded
  digest; a real `database_id` is verified against the account (by id and
  name) and never replaced; R2 `jurisdiction` is honored; provisioning is
  serialized with a bounded lock wait. Agent re-adoption refreshes the config
  digest, compatibility settings and `allowCreate` but never re-pins.
- **Migration gate**: a SQLite-faithful tokenizer (comments, string literals
  and quoted identifiers no longer hide or fake statements); `ALTER TABLE ...
  DROP COLUMN`, `TRUNCATE` and `DELETE FROM` are destructive; a guard trigger
  must name each affected table; unparseable SQL is refused; the `0047`
  exemption is removed. `migrate:apply` refuses targets with no D1 binding,
  migrations that do not match the configured pattern, and applied
  migrations missing locally.
- **Cloudflare client**: request timeouts; listings page through all results
  (bounded, with a truncation note); Worker/secret names are validated and
  `.`/`..` path segments rejected; `cf dns upsert` normalizes the name against
  the zone and updates with PATCH (keeping unspecified fields). Pages uploads
  are batched, content types come from `mime_guess`, and `worker.bundle.js` is
  the worker only in the `_worker.js/` layout.
- **MCP protocol**: batches and malformed requests get `-32600` (with the
  request id when readable), responses are ignored, unknown tools and
  non-object arguments are `-32602`, unknown resources are `-32002`,
  `initialize` answers only with supported protocol versions, input lines are
  capped at 16 MiB, and a non-UTF-8 line is `-32700` instead of a silent exit.
  Wrong-typed arguments are errors instead of silent defaults (notably
  `target` for `vercel_env_sync` and `environment` for `github_secret_sync`);
  `ttlSeconds`/`expiresAt` are validated (integral floats accepted, RFC 3339
  normalized to UTC). SIGTERM/SIGINT give an in-flight call up to 5 s, then
  the key is wiped and the process exits, even while stdin stays open.
- **`doctor`** checks and `--fix`es every store path (directory, `vaults/`,
  `history/`, `trash/`, config, audit, policy, targets, `platform.json`, lock
  files) and reports an unsafe or malformed `agent-policy.json` as a finding
  instead of exiting. `platform logout` always removes `platform.json` (and
  any legacy token in it) and treats an absent or unavailable credential store
  as nothing to delete. `mcp install` without `--write` prints only the
  Vaultly entry, never the rest of an existing client config.
- **Installers**: `install.sh` no longer falls back to `cargo install vaultly`
  from crates.io (Vaultly is not published there), exits when the same version
  is installed, refuses downgrades unless `VAULTLY_FORCE_REINSTALL=1`, warns
  about PATH shadowing, builds with rustup's stable toolchain, checks Rust
  1.89+, and skips completions with a hint until `vaultly human approve` has
  run instead of aborting. `install-release.sh` reports when the Linux binary
  cannot run (it needs glibc 2.34 or newer) instead of a misleading version
  mismatch.
- **Build and CI**: the crates inherit the workspace `rust-version`, so an old
  toolchain gets a clear "requires rustc 1.89" error. The Homebrew formula
  builds v1.2.3, the first tag with the monorepo layout (it pointed at v1.2.0,
  which could not build). CI jobs have timeouts, PR concurrency and
  `--locked`; new jobs check the 1.89 MSRV, audit all four lockfiles
  (cargo-deny with `deny.toml`, `npm audit`) on every change and nightly,
  lint and build the website before merge, shellcheck and smoke-run the
  installers, and build the Homebrew formula. Dependabot covers cargo, npm,
  GitHub Actions and Docker. The website deploy is split so the build job
  holds no secrets and the deploy job runs in the `production` environment.
- **Tests** use a fast, test-only KDF through the `insecure-test-kdf` dev
  feature (release builds always use 600,000 PBKDF2 rounds). The `cli` suite
  sets the environment per child process, so its tests run in parallel and
  one failure no longer poisons the rest; the GitHub-sync engine test no
  longer mutates `PATH`; the rate-limit test no longer depends on
  `VAULTLY_MAX_OPS_PER_MINUTE`; the MCP end-to-end suite starts the server
  with a cleared environment; vaultly-core tests clean up their temporary
  store directories.
- **Platform**: the Docker image listens on `0.0.0.0` (`PLATFORM_BIND`;
  publish it with `-p 127.0.0.1:8080:8080`), uses the built-in health check
  instead of curl, and builds on digest-pinned Rust 1.99.1 / Debian trixie
  images. The service times out slow request heads and idle keep-alives
  (10 s) and slow requests (30 s, 408), caps connections at 256, drains on
  SIGTERM, writes each audit event in one write and repairs a torn final
  line, logs 401/403 and the causes of 500s (whose bodies are now generic,
  with a reference), streams the event log instead of loading it whole, and
  accepts IPv6 `PLATFORM_BIND` values such as `::1`. It checks
  authentication before pagination (401/403 instead of 400). Dependencies
  were updated to axum 0.8, tower-http 0.6, serde_json 1.0.157 and wrangler
  4.172.1, which fixes the `ws` advisory GHSA-37g9-w4hg-h9qr.

### Fixed

- `add --value-stdin` works from an owner's shell: with it, owner presence
  and every confirmation use the controlling terminal instead of stdin, so
  piped input can never answer a prompt.
- Agent-facing help and the killswitch message now say that `target adopt`
  and `preflight` need the deploy grant, and that recovery after `kill` is
  `human approve` followed by `unlock`. `doctor` names the actual credential
  store on Linux.
- `scripts/launch-cloudflare.py` (Platform) targets the current checkout's
  repository, or `--repo OWNER/NAME`, instead of a hardcoded upstream.
- A stored value equal to `0` or `2.0` no longer breaks every MCP response.
- A busy store is reported as `store_busy`, not as "no vaults".
- Preflight that cannot complete exits 1 (CLI) or is an MCP error
  (`preflight_incomplete`) instead of reading as "nothing pending".
- A non-2xx Cloudflare answer is an error, not an empty list; transport and
  decoding failures are `cloudflare_error` and Vercel failures
  `provider_error` instead of `policy_denied`; `health` reports rate limits
  and transport errors as errors.
- `target add` and `target remove` update the registry in one locked
  transaction and fail on a registry that cannot be loaded, instead of
  replacing it.
- `backup` no longer writes an empty backup when the store is busy.
- Subprocess output read before a timeout is kept; output still held by a
  detached descendant is marked incomplete. Config patches keep file mode and
  refuse symlinks. Lossy target-id sanitization adds a hash suffix.
- `exec --confirm` help lists every confirm word, including `PURGE`; the
  help states that every script needs `run`.
- TUI truncation counts terminal columns (CJK, emoji) instead of characters,
  and the browser disables autowrap while drawing.
- Library: `set_agent_policies` replaces the policy set instead of merging it.

### Notes

- History note: when the monorepo was assembled, main's CLI history was
  re-created with identical trees but without the original commit
  signatures, so the v1.2.0 and v1.2.2 tags are no longer ancestors of main.
  Those tags still point at the original signed commits and are kept for
  provenance; do not delete them.

## [1.2.3] - 2026-12-07

- The CLI and the self-hostable platform now ship from one public repository
  (`apps/cli/` and `apps/platform/`), with both project histories preserved.
- No CLI behaviour changed in this release; the binaries are built from the
  merged tree and are interchangeable with 1.2.2.

## [1.2.2] - 2026-12-02

### Added

- Interactive terminal: bare `vaultly` (or `vaultly tui`) on a macOS or Linux
  terminal opens a command prompt with inline `/` suggestions and a
  metadata-only vault browser, built on rustix termios (unix only).
- `purge:test-accounts` as an approved mutating target maintenance script
  (`exec`/`deploy_target_exec`, typed confirm word `PURGE`). The script
  resolves from the repository's own `package.json` and implements its own
  population assertions, pre-delete backup, explicit dependent-row deletes,
  and zero-remain proof; Vaultly adds identity binding, the `run` policy
  gate, migration-verdict fail-closed checks, scrubbing, and audit. It
  receives the Cloudflare credentials only, not the `D1_BACKUP_*` keys, so
  run `backup:d1` first.

### Changed

- `github_sync` and `secret_sync` are no longer default agent operations;
  owners must grant them explicitly. Policy-load failures now fail closed
  instead of falling back to the broad default policy.

### Security

- Linux auto-unlock through Secret Service over an encrypted D-Bus session; no
  external `secret-tool` program is required. Saved keys are bound to the
  canonical vault-store directory. Agent reads do not trigger keyring unlock
  prompts, and custom stores remain opt-in.
- Agent-mode MCP startup fails promptly when no unlock source is available; a
  native terminal password prompt requires explicit owner human mode.
- CLI unlock failures distinguish missing/empty input, rejected environment or
  saved passwords, and unreadable vault state. Failed unlocks never recommend
  a macOS-only fix on Linux and never reveal a password.
- Credential-store status and setup messages name the actual backend. Failed
  owner-facing key storage exits nonzero.
- Kernel `flock` write locking with one lock per transaction; rekey now
  includes history/trash sidecars and recovers interrupted generations on
  unlock.
- Atomic 0600 config/audit writes, fail-closed backup enumeration,
  duplicate-name restore rejection, and staged restore rollback.
- Human mode now requires a terminal; agent-mode CLI operations carry an
  explicit caller context; subprocess executables come from a trusted PATH;
  GitHub sync writes the credential to `gh` stdin.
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
  target's Cloudflare scope (plus `D1_BACKUP_*` keys for the backup, migrate
  and watchdog scripts when the vault holds them). Mutating scripts require the typed confirmation word and pass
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
- **Cloudflare management** — dynamically add/manage unlimited accounts with
  API tokens or global keys, list zones/DNS, deploy Workers, and manage Worker
  secrets (write-only values).
- **Secret generation & rotation** — `vaultly gen` and `vaultly rotate`
  produce CSPRNG secrets (URL/shell-safe alphabet); `rotate --expired` renews
  every expired key in a batch. Both are agent-safe (never print values).
- **Secret expiry** — secrets support TTL / RFC3339 expiry; expired keys are
  flagged in metadata and refused by `run` unless `force=true`.
- **Shell completions** — `vaultly completions <shell>` generates or installs
  bash/zsh/fish completion scripts.
- **Diagnostics** — `vaultly doctor` checks initialization, config validity,
  permissions and the keychain, and reports whether the audit log exists and
  its size (it does not verify the hash chain; use `vaultly audit --verify`);
  `--json` for machine-readable output; exits non-zero on errors.

### Changed

- Migrated the entire codebase to Rust: `vaultly-core`, `vaultly` (CLI),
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
- Updated all `run`/`run_command` call sites (CLI and MCP) to match the new
  `RunOptions` signature — the workspace now builds cleanly.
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

- Rewrote `ARCHITECTURE.md` to describe the code that ships.
- Updated `README.md` command cheat-sheet, `docs/cli-reference.md`, and
  `docs/threat-model.md` to reflect all current commands and features.

## 0.1.0 (TypeScript, untagged)

First tagged release of Vaultly. Provides the core feature set that the Rust
port preserves:

- Encrypted credential storage with AES-256-GCM + PBKDF2-SHA256
  (600,000 iterations) and a hash-chained audit log.
- CLI for init / add / get / list / delete / env / run / import / template /
  cf / keychain / backup / restore / protect / mcp / kill / status.
- macOS Keychain auto-unlock, session TTL auto-lock, and emergency killswitch.
- Agent-first model: agents can use secrets (via scrubbed `run`) but cannot
  read raw values.

[Unreleased]: https://github.com/Growth-Club/vaultly/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/Growth-Club/vaultly/releases/tag/v1.3.0
[1.2.4]: https://github.com/Growth-Club/vaultly/releases/tag/v1.2.4
[1.2.3]: https://github.com/Growth-Club/vaultly/releases/tag/v1.2.3
[1.2.2]: https://github.com/Growth-Club/vaultly/releases/tag/v1.2.2
[1.2.0]: https://github.com/Growth-Club/vaultly/releases/tag/v1.2.0
