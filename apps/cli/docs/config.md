# Vaultly local storage

Vaultly stores its local state under `~/.vaultly` by default. Set
`VAULTLY_DIR` for an isolated store or CI workspace.

```text
~/.vaultly/
├── config.json                 # store format, salt, verifier, KDF, idle auto-lock
├── agent-policy.json           # owner-managed per-agent operation grants
├── agent-policy.json.mac       # its seal (HMAC keyed from the vault key)
├── approvals.json              # approval requests and your sealed decisions
├── phones.json                 # phones that may approve: name, page and public key, sealed
├── agent-identities.json       # names given out with `mcp install --agent`
├── audit.log                   # hash-chained audit log; receipts are part of it
├── audit.log.1 … audit.log.5   # rotated generations (each chains to the next)
├── audit.anchor                # head anchor, HMAC keyed from the master key
├── deployment-targets.json     # non-secret validated deployment targets
├── keychain-auto-unlock.json   # Linux only: the owner's auto-unlock opt-in
├── rate-limit.json             # agent-mode CLI rate-limit window
├── refusals.json               # refused calls of each agent, and pauses
├── executable-pins.json        # owner pins of npm/npx/gh/node (path + SHA-256), sealed
├── killswitch                  # present while `vaultly kill` is in effect
├── platform.json               # Platform URL and the last operation sent there (the token is in the OS credential store)
├── vaults/                     # encrypted credential files
├── history/                    # encrypted previous versions (100 per key, 2,000 per vault)
├── trash/                      # encrypted soft-deleted secrets (500 per vault)
├── deleted-vaults/             # encrypted copies for `trash restore <vault>`
├── exports/                    # MCP encrypted export/import files; a reset keeps them
├── .write.lock, .queue.lock    # empty: one process writes, one is next, the rest line up
├── .provision.lock             # empty: one process at a time creates cloud resources
├── agent-policy.lock, approvals.lock, agent-identities.lock, phones.lock   # empty: one change at a time
├── broker.lock                 # the running broker, if there is one (experimental)
└── broker-builds/              # builds that agents sent to the broker, deleted after the deploy
```

`config.json` holds `version` (store format, currently 4), `salt`,
`verifier`, `createdAt`, the optional `kdf` descriptor (algorithm and
iterations; absent means PBKDF2-SHA256 at 600,000), the optional
`autoLockMinutes` (idle auto-lock, set at `init` from
`VAULTLY_AUTO_LOCK_MINUTES`), the `vaultSet` seal and a vestigial optional
`backup` field that nothing writes any more. Agent policy is not stored there;
see below. A store created by an older Vaultly migrates once to format 4 at
the first unlock
(fresh salt; take a backup first), and older Vaultly versions cannot read it
afterwards. [example-config.json](example-config.json) shows the shape; it is
JSONC (it has comments), so it cannot be used as `config.json` as-is.

Format 4 authenticates each encrypted file's header (`label`, `updatedAt` and
a write `generation`) as AES-GCM associated data. `vaultSet` records the
latest generation of every vault, history and trash file, and a tombstone for
each removed one, under an HMAC keyed from the vault key; every write updates
it under the store lock. A file older than its record, a removed file that
reappears, or a seal edited without the key is an integrity violation: reads
and writes of the affected vault fail closed, unlock warns, and the event is
audited as `INTEGRITY_ALERT`. `vaultly integrity` lists the issues, and
`VAULTLY_HUMAN_MODE=1 vaultly integrity --accept --confirm ACCEPT` (typed
master password) re-seals the files as they are. A rollback of the whole
store, `config.json` included, to an older consistent copy cannot be detected
locally; keep off-machine backups for that.

Files are created with restrictive permissions and written atomically. Vault
files contain ciphertext only. Deployment targets contain account/project
metadata but never Cloudflare tokens. Symlinked vault files are not listed or
followed.

Which credentials are [traps](cli-reference.md#traps) is part of the encrypted
vault files, so there is no list in the store. An older Vaultly opens such a
vault and keeps the mark when it changes something, except when it restores the
trap from the trash. It gives no warnings, and shows an agent the creation date
of a trap with a small `z` at the end.

`vaultly restore` and `vaultly passwd` stage their changes in a
`.restore-backup-*` or `.rekey-backup-*` snapshot inside the store. The
snapshot is removed before the command finishes; one is left only after a
crash, and the next unlock settles it under the store lock. A snapshot that
cannot be settled safely (an invalid manifest, a different key generation, or
a restore snapshot from an older Vaultly version) is left in place, reported on stderr, and blocks
new restores and rekeys until it is resolved.

## Agent policy grants

`agent-policy.json` is the owner-managed grant mechanism: per-agent
operation allowlists, optionally scoped to specific vaults. Both the CLI
and the MCP server load it automatically, and running servers follow a change
at once. You rarely need to edit it: `agent add`, `agent block`,
`policy grant`, `policy deny` and `policy revoke` write it, `agent inspect` and
`policy explain` say what it means, and `policy validate` finds mistakes in it.

Agent identities: every MCP tool call runs as `mcp-agent`, every agent-mode
CLI call as `cli-agent`, and the `*` entry is the default for both. The owner
can give one MCP server its own identity with `vaultly mcp --agent <name>`
(`[A-Za-z0-9_.-]`, at most 64 characters); `vaultly mcp install --agent
<name>` writes that into the client configuration and records the name in
`agent-identities.json`. The agent cannot choose or change it over MCP; it
selects a policy entry and is not authentication (a same-user process can
start a server under any name). An entry under any other name applies to no
caller (`policy grant`, `policy list` and `doctor` warn).

An entry can hold:

| Field | Meaning |
|---|---|
| `allowed_vaults` | `"*"` or a list of vault names |
| `allowed_operations` | `"*"` or a list, for every allowed vault |
| `vault_operations` | Extra operations for one vault: `{"cf-example": ["deploy"]}` |
| `scoped_grants` | Narrower grants: `operation`, `vault`, and optionally `targets` and `expires_at` |
| `denied_operations` | Operations refused in a vault, or in every vault under `"*"`. A deny rule wins over every grant and approval. Rules in the `*` entry apply to every agent |
| `blocked` | `true` stops this agent. In the `*` entry it stops every agent |
| `sync_rules`, `allowed_sync_keys`, `allowed_sync_destinations` | The exact outbound copies `github_sync` and `secret_sync` may make |
| `roles`, `vault_roles` | A named set of operations, and the vaults it limits |
| `max_ops_per_minute` | The rate limit; it can only be lowered |
| `forbid_global_key` | See below |

An unknown field makes the file invalid, and an invalid file denies every
agent. Vaultly 1.2.4 and older do not know `scoped_grants`,
`denied_operations` and `blocked`, so they refuse a file that uses them instead
of ignoring a rule. [agent-policy.example.json](agent-policy.example.json)
shows a complete file.

Every named entry (not `*`) must state `allowed_vaults` (`"*"` or a list).
`policy grant` always writes it: a new entry inherits the `*` entry's value,
else `"*"`. In the sealed file a named entry without it gets **no vaults**
(only its per-vault `vault_operations` grants apply), and `policy list` and
`doctor` name it; an existing entry like that is written as `[]` by the next
grant, so the edit never widens it. Every `vault_roles` value must name a
role defined in `roles`, or the file does not load.

`"forbid_global_key": true` in an entry (or in `*`, or in a narrow-only
`VAULTLY_AGENT_POLICY` file) refuses that agent's Cloudflare API calls,
deploys and maintenance exec whenever the vault has no scoped
`CLOUDFLARE_API_TOKEN`, so only the user-level global API key and email could
authenticate them. It also refuses that agent's GitHub or Vercel sync of
`CLOUDFLARE_API_KEY`. The global key reaches every account of its user. The
refusal is audited as a `DENY` entry; the owner is never affected.

**What agents may do before you change anything.** `vaultly init`, and `restore`
in an empty directory, write a sealed policy file with one `*` entry: `list`, `read_keys`, `write` and `cf_api`
(read-only Cloudflare API calls) in every vault, and not `delete`. To allow that
too, or to take it away in an older store:

```bash
VAULTLY_HUMAN_MODE=1 vaultly policy grant '*' --op delete
VAULTLY_HUMAN_MODE=1 vaultly policy revoke '*' --op delete
```

An agent with an entry of its own follows that entry, so name that agent instead
of `*`.

A store **without** a policy file has the built-in default, which also allows
`delete`. These are stores made by 1.3.0 or older whose owner never changed a
permission. Removing the policy file brings the built-in default back.

`write` covers a new credential and a new value for an existing one. Vaultly has
no separate permission for the two: a replaced value stays in the history, and
`vaultly rollback` brings it back. If `init` or `restore` finds an `agent-policy.json` in
the directory, it keeps the file, does not seal it, and says so.

These always need an explicit grant:
`deploy` (target adoption, preflight and deploy), `cf_write` (Worker secret set/delete, DNS upsert/delete),
`run` (maintenance `exec`), `export_encrypted`, `github_sync`/`secret_sync` and
`provider_rotate`, which counts only in a `scoped_grants` entry whose `targets`
name the role (`neon:<project>/<branch>/<role>`). (`delete_vault` is a valid name too, for deny
rules, but no agent tool or command deletes a vault.)

```bash
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-example
VAULTLY_HUMAN_MODE=1 vaultly policy grant cli-agent --op github_sync --vault app \
  --sync-key API_TOKEN --sync-dest owner/repo --sync-env production
VAULTLY_HUMAN_MODE=1 vaultly policy revoke mcp-agent --op deploy
```

A grant with `--vault` is recorded only for that vault (`vault_operations`),
so it never leaks onto the agent's other vaults. Outbound sync additionally
needs an exact sync rule (vault, key, destination, name, environment, team).

The file is sealed: `policy grant`, `revoke` and `seal` write an HMAC keyed
from the vault key to `agent-policy.json.mac`. The seal is verified when the
vault is unlocked and again whenever the file changes. A file without a seal
(hand-edited or written before 1.2.4) can only narrow the built-in default, and
agents are warned until the owner runs `VAULTLY_HUMAN_MODE=1 vaultly policy
seal`. A file whose seal does not match denies every agent operation. In both
cases `policy seal` is the only command that accepts the file: `policy grant`
and the others refuse, so that they never turn somebody else's edit into your
grant. Read the file first (`vaultly policy list`). A
malformed, group/other-writable or symlinked file is refused. These commands
need the master password typed at the terminal.

`VAULTLY_AGENT_POLICY` (any process) can only narrow these grants: an
operation must be allowed by both, so an agent cannot grant itself anything by
pointing the variable at its own file.

A confirm word, as in `vaultly exec <ID> migrate:apply --confirm APPLY`, guards
against a slip. It is not an approval: the agent types it. The permission comes
from the `run` grant, or from an approval for that one script.

The agent rate limit (default 60 operations per minute, per agent) is a
sliding window. In the agent-mode CLI it is shared across invocations through
`rate-limit.json` in the store.

An agent whose calls are refused by the policy 20 times within 10 minutes is
paused for 30 minutes: every call is refused with the basis `paused`. This holds
for its name in all its processes. Such a series is a sign of a confused or
hijacked agent, and every refusal tells it something. `vaultly status`,
`vaultly health`, `vaultly agent list` and the interactive terminal show the
pause, and the audit log has an `AGENT_PAUSED` entry. End it early with
`VAULTLY_HUMAN_MODE=1 vaultly agent unblock <NAME>`. Calls refused by the rate
limit, malformed calls, and calls during the pause do not count.

## Environment variables

| Variable | Purpose |
|---|---|
| `VAULTLY_DIR` | Override the local store directory. Must be a non-empty absolute UTF-8 path; any other value is a fatal error (exit 2) |
| `VAULTLY_MASTER_PASSWORD` | Non-interactive process-only unlock source (removed from the environment at startup; never inherited by children) |
| `VAULTLY_HUMAN_MODE=1` | Ask for owner mode in one command. It also needs a terminal and the typed master password, or an unexpired `vaultly human approve` for the commands that accept one |
| `VAULTLY_AGENT_MODE=0` | Compatibility opt-out; human mode is clearer |
| `VAULTLY_ALLOW_KEYCHAIN=1` | Explicitly allow the OS credential store with custom `VAULTLY_DIR` |
| `VAULTLY_MAX_OPS_PER_MINUTE` | Lower the agent rate limit (it cannot raise the default of 60; values that are not a positive integer are ignored) |
| `VAULTLY_AGENT_POLICY` | Load an additional, narrow-only agent policy file in every process (see above) |
| `VAULTLY_TRUSTED_PATH` | Extra directories, searched after the fixed system directories, for `npm`, `gh` and other executables that receive credentials. **Warning:** every executable in these directories runs with credentials, so list only directories that you control and that agents cannot write. Set it only in the MCP server's configuration or a human-mode shell; the agent-mode CLI ignores it. Use it when `npm`/`node` live under nvm, volta or fnm; on macOS `/opt/homebrew/bin` is already a fixed directory. A "not found in the trusted PATH" error names this variable. Pin the programs found there with `VAULTLY_HUMAN_MODE=1 vaultly target pin`, so agents are refused if one is later replaced (see cli-reference.md, "Pinned credential-receiving executables"). |
| `VAULTLY_AUTO_LOCK_MINUTES` | Idle auto-lock in minutes (0 or unset disables it, at most 43,200). Read only by `vaultly init`, which records it as `autoLockMinutes`; changing it later has no effect |
| `VAULTLY_PLATFORM_TOKEN` | Platform token for `vaultly platform login` instead of the hidden prompt (prefer the prompt or `--token-stdin`) |
| `VAULTLY_COMPLETIONS_DIR` | Base directory for `vaultly completions <shell> --install` |
| `NO_COLOR` | Disable colored output (same as `--no-color`) |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` | Honoured by the MCP server (from the owner's client configuration) and the human-mode CLI. **Ignored by the agent-mode CLI** for provider HTTP clients (Cloudflare, Vercel, GitHub API) and the Platform client, so an agent cannot route provider tokens through a proxy it chose |

The master password is never persisted in `config.json`, passed to builds, or
returned through MCP.

Agent identities are `mcp-agent` for MCP tool calls (or the owner's
`vaultly mcp --agent <name>` from the client configuration) and `cli-agent`
for every agent-mode CLI call. No environment variable changes them. Test builds also read `VAULTLY_ALLOW_NON_TTY_HUMAN`, but only with the
non-default `test-hooks` Cargo feature; release builds ignore it.


## Windows (experimental)

The store is `%USERPROFILE%\.vaultly`, with the files described above. Only your
user is on their access lists; `vaultly doctor` checks that, and `--fix` repairs
it. In PowerShell, owner mode for one session is `$env:VAULTLY_HUMAN_MODE = "1"`.

Vaultly looks for programs in `%ProgramFiles%\nodejs`,
`%ProgramFiles%\GitHub CLI`, `%ProgramFiles%\Git\cmd` and the system directory,
then in `VAULTLY_TRUSTED_PATH`, whose entries are separated by `;`. A vault cannot
have the name of a device, such as `con` or `nul`.

`vaultly keychain store` keeps the master password in Windows Credential Manager.
It is an opt-in with the same warning as on Linux: every program of your user can
read the entry. It can be at most 2,560 bytes long. `vaultly demo` needs Git for
Windows, whose shell runs the demo's stand-ins for `npm` and `gh`.
`vaultly schedule print` knows cron and systemd, not the Task Scheduler.

What differs in protection, and what does not work, is in the
[threat model](threat-model.md#on-windows-experimental).

## Linux desktop auto-unlock

Vaultly (since 1.2.2) supports Linux Secret Service (GNOME Keyring, or a compatible desktop service) directly through encrypted D-Bus sessions. No `secret-tool` executable is required. Build this version with a current stable Rust toolchain; its Linux cryptography dependencies require Rust 1.89 or newer.

The owner runs `VAULTLY_HUMAN_MODE=1 vaultly keychain store` in a desktop terminal (after `init`) and enters the existing vault's master password at Vaultly's hidden prompt. A custom store also needs its exact `VAULTLY_DIR` and the explicit `VAULTLY_ALLOW_KEYCHAIN=1` opt-in on that command and subsequent CLI/MCP launches. This does not change the master password, recreate the vault, or grant deployment/maintenance permissions.

Because Secret Service has no per-application access control, storing the key on Linux is an explicit owner opt-in: `keychain store` (and `init`) shows a same-user warning and records the opt-in only after the owner confirms. While the login keyring is unlocked, any process running as the owner's user, including build/deploy scripts and agent-started commands, can read the saved master password. Use it only where agents and untrusted build code run as a different user or in a sandbox without session-bus access. Without the opt-in, agent CLI/MCP processes do not read the saved key; `vaultly keychain status` and `vaultly doctor` show the current state, and `vaultly keychain remove` withdraws it.

Linux entries are scoped to the canonical store directory. A different store cannot obtain the saved key. Automatic agent reads use already-unlocked entries only; a locked desktop keyring must be unlocked by its owner. Custom test stores remain isolated by default. The optional ignored Linux backend round-trip test creates and removes one synthetic entry bound to a temporary directory; it never reads or changes a production master password.

`VAULTLY_MASTER_PASSWORD` remains a process-only alternative. At startup the CLI and MCP server copy it into a wiping buffer, overwrite it in their environment block and unset it, so child processes never inherit it; the process is also marked non-dumpable on Linux. It remains readable to same-user processes through `/proc/<pid>/environ` for the moment between exec and that first instruction, and in the environment of the shell or CI step that set it. A value ending in a newline is rejected by `vaultly init`. An empty value and a rejected value produce different errors. A successful invocation does not persist a separate global unlock session. Agents must not collect passwords, enable human mode, modify policy, or read raw credential values.
