# Vaultly threat model

Vaultly protects personal credentials and Cloudflare credentials on a local
machine while allowing agents to perform approved actions.

## Boundary

```text
Agent ── MCP / agent-mode CLI ──> Vaultly ──> Cloudflare / Vercel / GitHub API
                                  │
                                  ├── Pages build (no credentials)
                                  └── Worker deploy, exec script, gh sync
                                      (scoped credentials; owner grant)
```

The agent can see names, metadata, safe operation results, and scrubbed API
responses. The Vaultly process holds the derived encryption key and
constructs authenticated provider requests. Owner-granted Worker deploys and
maintenance scripts run repository code that receives scoped credentials.

## Trust model: the owner's OS user

Vaultly is a policy boundary for requests that arrive through MCP or the
agent-mode CLI. It is **not** an isolation boundary between processes that
run as the same OS user.

- An agent, or code it starts, that runs under the owner's UID **and** can
  drive a terminal (a pty) or reach the desktop session bus is a trusted
  operator. It can read what the owner's user can read: the Linux Secret
  Service item once the owner opted in to auto-unlock, the files in
  `~/.vaultly`, and the environment of a CI step that sets
  `VAULTLY_MASTER_PASSWORD`. With the master password it can decrypt every
  vault offline, mint owner approvals and seal its own policy.
- The expiring approval token, the typed-password requirement for owner
  commands and the sealed `agent-policy.json` raise the bar for an agent that
  only uses Vaultly's interfaces. They do not stop a same-UID process that can
  read the stored master password or keystrokes on the owner's terminal.
- Recommendation: run untrusted agents, and any build or deploy code they can
  edit, as a **separate OS user or in a sandbox** without access to the
  owner's terminal, session bus, keyring or `~/.vaultly`. Talk to Vaultly only
  through the MCP server the owner starts. On Linux, opt in to auto-unlock only
  under that arrangement.

## Protections

- Vault files use AES-256-GCM and are written atomically with restrictive file
  permissions.
- The master password is never stored in a vault file, audit record, child
  process, or MCP response.
- The OS credential store (macOS Keychain / Linux Secret Service) provides the
  human-to-agent unlock bridge; the agent does not handle the password. On
  macOS, items are created with Vaultly's own access list and are replaced
  (deleted and re-added) rather than updated in place.
- On Linux, Secret Service has no per-application access control: any
  same-user process can read the saved master password while the keyring is
  unlocked. Agent auto-unlock there is therefore an explicit owner opt-in
  with a warning. Without process isolation (a different user or a sandbox
  without session-bus access) the opt-in does not protect the vault from
  code an agent can run as the owner.
- Vault, history, trash and verifier files (format v4) bind their path,
  kind and header (`label`, `updatedAt`, write generation) as AES-GCM
  associated data, so a file cannot be swapped into another vault and an
  edited label fails closed. Older stores migrate once at unlock and then
  refuse older-format files; a downgraded `config.version` does not reopen
  them. The KDF and its parameters are recorded in the store config.
- Rollback: the config's vault-set seal (HMAC keyed from the vault key)
  records every file's write generation and tombstones removed files. A
  single file replaced by an older copy, or a removed file put back, fails
  closed (`integrity_violation`) and is audited as `INTEGRITY_ALERT`; only the
  owner can accept the current files (`vaultly integrity --accept`, typed
  password). Residual risk: a same-user process that rolls back the whole
  store, `config.json` included, to an older consistent copy is not detected
  (there is no off-machine counter). A label carried over from a format-3
  file is authenticated from the migration onwards, not before it.
- `VAULTLY_MASTER_PASSWORD` is removed from the process environment at
  startup and never reaches child processes; a brief `/proc/<pid>/environ`
  window between exec and startup remains.
- Agent-mode CLI output is routed through a final scrubber built from every
  current, history and trash value of every vault; build failure tails,
  and `vaultly run` output are redacted against all vault values, not only
  injected ones. Audit details are not: they hold agent-chosen identifiers,
  and redacting those only when they equal a stored value would make the log
  a guessing oracle. Only audit fields that can hold a value (an owner-typed
  build command, the Platform URL) are scrubbed.
- Agents cannot store keys named after code-executing environment variables
  (`NODE_OPTIONS`, `BASH_ENV`, `LD_*`, ...). `vaultly run` and `vaultly env`
  skip such keys and any key that is not a shell identifier unless the owner
  names them with `--keys`.
- Credential values are write-only on the MCP surface. Key listing returns
  names and expiry metadata only.
- Write-only protects stored values from later agent reads; it cannot hide a
  raw value that a human or another system first places in an agent request.
  `vault_generate` and `vault_rotate` create values inside Vaultly without
  returning them.
- Cloudflare responses are scrubbed for credential echoes. The MCP server's
  final redaction matches only long, high-entropy stored values (current,
  history and trash) as whole values in known encodings, never touches text
  the agent sent in the same request (so it cannot be used to test guesses),
  and withholds the response (`redaction_unavailable`) when a vault cannot be
  read. Short or low-entropy values are not matched there.
- In the agent-mode CLI, provider HTTP clients (Cloudflare, Vercel, GitHub
  API) and the Platform client ignore `HTTPS_PROXY`, `HTTP_PROXY`,
  `ALL_PROXY` and `NO_PROXY`, so an agent cannot route provider tokens through
  a proxy it chose. The MCP server and the human-mode CLI honour the proxy in
  their environment; for the MCP server that is the owner's client
  configuration. TLS uses the bundled webpki roots; releases before 1.2.4
  still trust a distrusted root (RUSTSEC-2026-0381/0382), so upgrade.
- The audit log is hash-chained and records operation metadata, not values.
  The chain continues across rotated generations, and an unlocked session
  keeps an HMAC-authenticated head anchor (keyed from the master key), so
  deleting, reordering, truncating or re-forging anchored entries is detected
  by `vaultly audit --verify` and `vault_audit`. Entries appended after the
  last keyed write (for example by a locked CLI) are chained but not yet
  anchored; a same-UID process can remove those tail entries undetected.
- Mutations write their audit record before committing and abort when it
  cannot be written; credential-bearing subprocesses, outbound syncs and
  Worker-secret changes do not start without their audit record, and record
  their outcome afterwards. Engine-level operations write their attributed
  (agent-named) entry before the change and are refused when it cannot be
  written; an unrecordable denial returns an `Audit` error.
- The MCP identity (`vaultly mcp --agent <name>`) is chosen by the owner in
  the client configuration and cannot be changed over MCP, but it selects a
  policy entry rather than authenticating: a same-user process that can start
  `vaultly mcp` can start it under any configured name.
- A session that unlocked before `vaultly passwd` is refused (`stale_key`) and
  its key wiped, instead of writing vaults under the old key.
- Cloudflare requests use bounded retries for transient failures.
- Deployment is target-bound and owner-granted. Adoption, preflight and
  deploy need the `deploy` operation, and every `exec` script needs `run`;
  neither is in the default agent policy. Dynamic adoption derives the
  provider, project, local path, and build command from a Wrangler config;
  the account comes from the selected vault and the live resource is verified
  before registration. The agent supplies only a target ID after adoption.
  Adoption pins `package.json`, `.npmrc` and the lockfile; agent deploys and
  exec runs refuse when they changed, and only a human re-adoption re-pins.
- Pages builds run with an empty environment. Arbitrary credential-injected
  commands and generic Cloudflare API tools are not available to agents.
- Input names, paths, account IDs, target IDs, and output directories are
  validated before use; symlinked deployment assets are rejected.

## Residual risks

- A compromised host can inspect the Vaultly process memory; host compromise is
  outside the local encryption boundary.
- A human can intentionally register an unsafe deployment target. Registration
  is therefore restricted to validated target adoption or explicit human
  registration, and target metadata is validated before persistence.
- Worker deployment necessarily gives the repository's deployment tooling the
  approved Cloudflare credential scope, and `exec` scripts get the same scope
  (plus `D1_BACKUP_*` for the backup, migrate and watchdog scripts). Agents
  cannot read the value through Vaultly, but the `npm run deploy` script and
  its dependencies run with that credential in their environment. The package
  pins cover `package.json`, `.npmrc` and the lockfile only, not the files
  those scripts call or `node_modules`, and an agent with the `deploy` grant
  supplies the Wrangler config from its workspace. Treat a Worker's deploy and
  maintenance scripts as agent-controlled code, not as trusted tooling:
  whoever can edit the workspace can read the scoped credential at deploy
  time. Grant `deploy` and `run` only for repositories you review, and scope
  the Cloudflare token to the one account and the minimum products it
  deploys.
- A weak master password reduces the protection of encrypted files.
- `VAULTLY_HUMAN_MODE=1` requires an owner approval stored in the OS
  credential store by the interactive `vaultly human approve` command, plus a
  real terminal and a live confirmation prompt. Minting the approval needs the
  master password typed at the terminal; it is refused in agent mode. The
  approval names its store, expires (15 minutes by default, `--minutes` up to
  24 hours) and carries a MAC keyed from the vault key that is checked after
  unlock, so a process that can only write the credential store cannot forge
  one. A same-user process that can read the stored master password can
  derive the key and mint one (see the trust model above). `vaultly human
  revoke` and the killswitch revoke it immediately.
- Value-revealing and policy-changing owner commands (`get`, `env`, plaintext
  `export`, `run`, `backup`, `policy grant/revoke/seal`, `unlock`) need the
  master password typed at the terminal, never the OS credential-store copy or
  `VAULTLY_MASTER_PASSWORD`. A process that controls the owner's terminal and
  knows the password remains a trusted operator; use OS/sandbox isolation and
  the MCP surface for untrusted agents.
- A same-user process can also drive the owner's terminal or read the
  stored master password (macOS Keychain within its access list, Linux Secret
  Service after the opt-in), so none of these gates is a defence against code
  already running as the owner.
- `agent-policy.json` is sealed with an HMAC keyed from the vault key. A
  process that can edit the file but does not know the master password cannot
  seal it: an unsealed file can only narrow the built-in default, and a bad
  seal denies every agent. A same-user process that can read the stored
  master password can seal any policy. Residual risk: an older sealed file and
  its seal can be restored together (no rollback counter).
- The killswitch marker stops every Vaultly process. Agents cannot clear it by
  unlocking; only the owner can, at a terminal:
  `VAULTLY_HUMAN_MODE=1 vaultly human approve`, then
  `VAULTLY_HUMAN_MODE=1 vaultly unlock` (typed password). `vaultly kill`
  itself runs in human mode, so it needs a valid approval.
- `VAULTLY_HUMAN_MODE=1` has no environment-only bypass in release builds. The
  `VAULTLY_ALLOW_NON_TTY_HUMAN` switch used by the integration tests exists
  only in binaries built with the non-default `test-hooks` Cargo feature.
- `VAULTLY_AGENT_POLICY` can only narrow the owner's `agent-policy.json`
  (CLI and MCP). In the agent-mode CLI the agent controls the environment, so
  `VAULTLY_TRUSTED_PATH` and the proxy variables are ignored and the rate
  limit is persisted in the store.
- Subprocess executables are resolved from a fixed trusted PATH (or the owner's
  explicit `VAULTLY_TRUSTED_PATH` in the MCP server or a human-mode CLI), and GitHub sync writes the credential to
  `gh` stdin rather than its environment. Repository scripts are not
  sandboxed; see the Worker deployment risk above.
- The owner pins the programs that receive credentials (`npm`, `npx`, `gh`
  and their `#!` interpreter) by canonical path and SHA-256 in a file sealed
  with a vault-key-derived HMAC (`vaultly target pin`). Agent-initiated
  credentialed spawns are refused on a mismatch or a bad seal; unpinned
  programs only warn. Limits: the check runs just before the spawn, so a
  same-user process that swaps the binary in between wins the race; modules
  an entry script loads (npm's own `lib/`, the repository's
  `node_modules/.bin/wrangler`) are not pinned.
- Provisioning is serialized both in-process (Tokio mutex) and across processes
  (kernel `flock` on `.provision.lock`), so two Vaultly processes cannot race
  to create the same D1/R2 resource.
- Read paths take a shared `flock`; rekey holds the exclusive lock for the whole
  generation swap, so readers cannot observe a half-committed vault set.
- macOS Keychain is exercised by a synthetic scoped round-trip test on the
  macOS CI runner; Linux Secret Service has an opt-in round-trip test. Real
  keychain runtime behavior cannot be exercised on the Linux host.

## Verification

Run the workspace checks from `apps/cli/rust/` with Rust 1.89 or newer:

```bash
cargo +stable check --locked --workspace
cargo +stable test --locked --workspace
cargo +stable test --locked -p vaultly --features test-hooks   # end-to-end CLI suite
```

The MCP integration suite verifies that values never appear in agent output,
retired tools are rejected, locks work, and the audit chain remains intact.
