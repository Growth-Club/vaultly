<div align="center">

# 🔐 Vaultly

### Agent-first encrypted credential manager

**AI agents can _use_ your secrets. They can never _read_ them.**

[![Rust](https://img.shields.io/badge/Rust-1.89-000000?logo=rust&logoColor=white)](https://rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](../../LICENSE)
[![MCP](https://img.shields.io/badge/MCP-38_tools-8A2BE2)](#ai-agent-integration-mcp)
[![Cloudflare](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com)
[![Security](https://img.shields.io/badge/encryption-AES--256--GCM-red)](#security)

</div>

---

## ✨ Overview

Your AI agents need credentials to deploy, call APIs, and manage infrastructure —
but you don't want them **reading** your tokens. Vaultly sits between your agents
and your secrets:

```
Agent: "Deploy my Worker to Cloudflare"
         │
         ▼
    ┌─────────┐     ┌──────────────┐     ┌────────────┐
    │  Agent   │────▶│   Vaultly    │────▶│  Cloudflare │
    │          │◀────│  (scrubbed)  │◀────│   API       │
    └─────────┘     └──────────────┘     └────────────┘
     sees: "✅ Deployed"    holds credential   real API call
     never sees: token ●    returns status     response
```

Agents request approved operations through Vaultly. Pages builds receive no
Cloudflare credentials; Vaultly performs the upload and returns structured
status. Worker deployment necessarily runs trusted repository tooling with the
target's scoped credentials, which are never returned to the agent. The policy
engine lets you grant agents fine-grained operations without exposing raw values.

## 🚀 Quickstart

On x86-64 Linux with glibc 2.34 or newer, or macOS (Intel and Apple silicon), download the
versioned installer with curl. It verifies the release archive, installs into
`~/.local/bin`, and leaves your vault data in place.

```bash
curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.2.3/install-release.sh -o install-release.sh && bash install-release.sh v1.2.3
export PATH="$HOME/.local/bin:$PATH"
vaultly
```

The bare `vaultly` command opens the TUI. Type `/` to browse commands.
v1.2.3 trusts a distrusted TLS root (RUSTSEC-2026-0381); install v1.2.4 or
newer as soon as it is released. To build from source (Rust 1.89 or newer) and
initialize a vault, use the commands below.

```bash
# 1. Install from source
rustup update stable
git clone https://github.com/Growth-Club/vaultly.git
cd vaultly/apps/cli/rust
cargo +stable build --release --locked -p vaultly
install -Dm755 target/release/vaultly ~/.local/bin/vaultly   # or anywhere on PATH

# 2. Owner bootstrap, at your own terminal, in this order:
VAULTLY_HUMAN_MODE=1 vaultly init             # master password; no approval needed yet
VAULTLY_HUMAN_MODE=1 vaultly human approve    # typed password; valid for 15 minutes
VAULTLY_HUMAN_MODE=1 vaultly keychain store   # agent auto-unlock (Linux: explicit opt-in)

# 3. Add a credential (the value is read from a hidden prompt)
VAULTLY_HUMAN_MODE=1 vaultly add github GITHUB_TOKEN

# 4. Read it back (humans only, typed password; blocked in agent mode)
VAULTLY_HUMAN_MODE=1 vaultly get github GITHUB_TOKEN

# 5. Grant deploys for one Cloudflare vault (agents cannot deploy by default)
VAULTLY_HUMAN_MODE=1 vaultly policy grant cli-agent --op deploy --vault cf-gateandtech

# 6. Let an agent adopt a target from a local Wrangler config, then deploy by ID
vaultly target adopt --vault cf-gateandtech --config apps/api/wrangler.jsonc --json
vaultly deploy <ADOPTED_TARGET_ID> --json

# 7. Set up the MCP server for your AI tool
vaultly mcp                          # add to your tool's MCP config (see below)
```

Upgrading from 1.2.3? Read the upgrade checklist in [CHANGELOG.md](CHANGELOG.md).

### Interactive terminal

Run `vaultly` in a macOS or Linux terminal. Type `/` for inline command
suggestions. Use ↑/↓ to select a command and Tab to complete it. Enter runs
the command and leaves its output in terminal scrollback. The prompt shows
the selected command’s arguments. For example, type `/target list --j` and
press Tab to complete `--json`. If an argument is missing, the prompt shows
what to add and keeps your draft.

Try `/list demo --json`, `/target list`, or `/help platform`. At an empty
prompt, ↑ recalls previous command names. Arguments are excluded from recall.
Use `/vaults` to browse local vaults and key names, Esc to return, and
`/quit` to end the session. CLI subcommands also work directly in scripts.

For authenticated Platform status, run `VAULTLY_HUMAN_MODE=1 vaultly human approve`,
log in with `VAULTLY_HUMAN_MODE=1 vaultly platform login --url <HTTPS_URL>`, and
start `VAULTLY_HUMAN_MODE=1 vaultly`. Enter `/platform status` at the prompt.

### Linux desktop unlock

Vaultly supports Linux Secret Service over encrypted D-Bus (since 1.2.2). Build with a current stable Rust toolchain (`cargo +stable build --release --locked`, Rust 1.89 or newer for Linux dependencies). The owner stores the existing vault master password once with `VAULTLY_HUMAN_MODE=1 vaultly keychain store` (after `init` and `human approve`; upgraders from 1.2.3 must run it again to opt in). For a custom store, set `VAULTLY_DIR` and explicitly opt in with `VAULTLY_ALLOW_KEYCHAIN=1`. After the owner confirms a warning, agent CLI/MCP calls auto-unlock from that store's saved key without receiving its value; without that opt-in, agent processes on Linux do not read the saved key.

> **Warning:** Linux Secret Service has no per-application access control. While the login keyring is unlocked, any process running as your user (including build/deploy scripts and commands an agent starts) can read the saved master password. Opt in only where agents and untrusted build code run as a different user or in a sandbox without access to your session bus. `vaultly keychain remove` withdraws the opt-in.

See [Linux setup](docs/config.md#linux-desktop-auto-unlock). A locked desktop keyring requires owner interaction; no plaintext fallback is used.

### Human and agent unlock modes

Vaultly runs in agent mode by default. Human-only commands run with
`VAULTLY_HUMAN_MODE=1` only when an unexpired owner approval exists and stdin
is a terminal. Agent-mode commands unlock from the OS credential store. For
isolated CI only, provide the master password through
`VAULTLY_MASTER_PASSWORD`:

```bash
VAULTLY_MASTER_PASSWORD="$VAULTLY_MASTER_PASSWORD" \
  vaultly deploy gateandtech-web --json
```

Agent mode never prints raw secret values, never forwards the master password
to the child command, and never waits for an interactive password prompt. It
also ignores `VAULTLY_TRUSTED_PATH` and proxy variables (`HTTPS_PROXY`,
`HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`) for provider requests; put those in the
MCP client configuration instead.

One-time human bootstrap for local agents, in this order:

```bash
VAULTLY_HUMAN_MODE=1 vaultly init            # first run only
VAULTLY_HUMAN_MODE=1 vaultly human approve   # owner approval, expires after 15 min (--minutes N, max 1440)
VAULTLY_HUMAN_MODE=1 vaultly keychain store
```

`human approve` is refused in agent mode and asks for the master password
typed at the terminal (never the stored copy). So do `get`, `env`, plaintext
`export`, `run`, `backup`, `policy grant/revoke/seal` and `unlock`.

The built-in agent policy allows listing, key names, write-only credential
changes, and read-only Cloudflare API calls. Deploys, provider-side Cloudflare
changes (Worker secrets, DNS), maintenance execution, encrypted export, and
outbound sync are owner grants (deploy also covers target adoption and
preflight):

```bash
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-example
VAULTLY_HUMAN_MODE=1 vaultly policy grant cli-agent --op cf_write --vault cf-example
```

MCP tool calls run as `mcp-agent` (or as `<name>` for a server the owner
starts with `vaultly mcp --agent <name>`) and the agent-mode CLI runs as
`cli-agent`.
Grants are sealed into `agent-policy.json`; after a hand edit run
`VAULTLY_HUMAN_MODE=1 vaultly policy seal`, because an unsealed file can only
narrow the default. `VAULTLY_AGENT_POLICY` can only narrow the owner's grants.

After this, `vaultly mcp` and `vaultly deploy` can unlock through the OS
credential store without putting the master password in an agent
configuration. If a custom `VAULTLY_DIR` is required, also set
`VAULTLY_ALLOW_KEYCHAIN=1`.

Adoption pins `package.json`, `.npmrc` and the lockfile. When they change,
agent deploys stop until you re-adopt the target in human mode
(`VAULTLY_HUMAN_MODE=1 vaultly target adopt ...`).

## 📖 Command Cheat-Sheet

```
vaultly init                              Create master password
vaultly add <vault> <key>                 Add a secret from a hidden prompt (--value-stdin; --ttl/--expires)
vaultly get <vault> <key>                 Get a secret value (human only)
vaultly list [vault] [--json]             List vaults or key names
vaultly inspect <vault>                   Vault metadata + key names (no values)
vaultly stats                             Aggregated key counts (metadata only)
vaultly delete <vault> [key]              Delete a secret (to trash) or a vault (typed password)
vaultly env <vault> [--keys A,B]          Output shell export statements (human only; unsafe key names skipped)
vaultly export <vault> <file>             Export plaintext (human only; --encrypted for portable blob, --force to replace)
vaultly import <file> [--vault name]      Import .env/.json/.yaml/.csv (--encrypted for blob)
vaultly target adopt|list ...         Agent-safe target discovery and metadata
vaultly target add|remove ...         Legacy explicit administration (human only)
vaultly deploy <target> [--json]         Deploy a fixed target without exposing credentials
vaultly gen [-l LENGTH] [-s]              Print a random value (16-4096 chars; not stored)
vaultly rotate <vault> <key> [--expired]  Rotate an existing secret (or all expired); keeps its lifetime, never creates without --create
vaultly doctor [--json]                   Environment diagnostics + health checks
vaultly cf add|list|remove|zones|pages|secrets  Cloudflare credentials/discovery
vaultly mcp                               Start the MCP server (38 agent tools)
vaultly human approve|revoke|status       Manage the expiring OS-backed owner approval
vaultly policy list|grant|revoke|seal     Owner-sealed agent grants (agent-policy.json)
vaultly keychain store|remove|status      Manage OS credential-store auto-unlock
vaultly kill                              Emergency lock + clear the credential store (all processes)
vaultly unlock                            Re-open the vault after `kill` (owner, typed password)
vaultly status                            Session and vault info
vaultly version                           Print version
```

## 🤖 AI Agent Integration (MCP)

Add to your AI tool's MCP config:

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

> 💡 With the OS credential store (`vaultly keychain store`), no password is needed in config.

The MCP interface is intentionally small: encrypted credential operations,
Cloudflare discovery/write-only Worker secret management, and approved
deployment targets. Agents never choose an arbitrary account, project,
directory, branch, or command.

Deployment is target-bound: agents use `deploy_target_adopt` to derive and
verify a target from a local Wrangler config, then `deploy_target` with only a
`targetId`. The old arbitrary
`vault_run` and `cf_pages_deploy` paths are disabled for agents.

> 🚫 **Write-only for agents.** No MCP tool ever returns a raw secret value;
> agent-facing `vault_add`/`cf_secrets` store what you give them, and
> Deployment builds run without vault credentials; Vaultly performs the
> Cloudflare upload internally and returns only structured deployment status.

Write-only means Vaultly never lets an agent retrieve a value already stored.
If a human puts a raw value into an agent request, that value is necessarily
visible to the agent before Vaultly receives it. For agent-generated values,
use `vault_generate` or `vault_rotate` so the value is created inside Vaultly
and never returned.

## 🛡️ Security Model

| Feature | Details |
|---------|---------|
| Encryption | AES-256-GCM + PBKDF2-SHA256 (600,000 iterations) |
| Output scrubbing | Stored values redacted from agent-facing output: exact, URL, base64 and partial echoes in subprocess and agent-mode CLI output; long, high-entropy whole values in MCP responses (fails closed) |
| Session TTL | 60 minutes for CLI, 120 minutes for MCP |
| Policy engine | Sealed per-agent grants (deploy, exec, Cloudflare changes, sync are owner grants) + rate limiting (60 ops/min default) |
| Owner approval | Expiring (15 min default), master password typed at the terminal |
| Audit trail | Hash-chained, structured JSON log of every operation |
| Target-bound deployment | Agents cannot select an arbitrary account, project, branch, or command |

**The core invariant:** agents get approved *operations*, never raw secrets.
Arbitrary credential-injecting commands are disabled for agents; deployments
use a dynamically validated local Wrangler config or a legacy human-registered
target.

The boundary is the Vaultly process, not your OS user. A credential-bearing
Worker deployment runs the project's own tooling with Cloudflare credentials,
and an agent that can edit the workspace controls that tooling, so grant
`deploy` only for repositories you review. Vaultly never gives credentials to
Pages builds, arbitrary agent commands, or MCP responses. Code an agent runs
as your OS user, with your terminal or desktop session, is a trusted operator:
run untrusted agents as a separate user or in a sandbox. See the
[threat model](docs/threat-model.md).

Useful commands:

```bash
VAULTLY_HUMAN_MODE=1 vaultly keychain store  # auto-unlock via the OS credential store
VAULTLY_HUMAN_MODE=1 vaultly kill            # 🚨 emergency lock (needs a valid approval)
VAULTLY_HUMAN_MODE=1 vaultly status          # session info
```

To re-open after `kill`: `VAULTLY_HUMAN_MODE=1 vaultly human approve`, then
`VAULTLY_HUMAN_MODE=1 vaultly unlock` (typed password). Never run `init` to
recover; it deletes every vault.

## 📁 Storage

```
~/.vaultly/
├── config.json          # store format, salt, verifier, KDF (no secrets)
├── agent-policy.json    # owner grants (+ agent-policy.json.mac seal)
├── audit.log            # hash-chained JSON audit trail (+ rotations, audit.anchor)
├── vaults/              # one AES-256-GCM file per vault
├── history/ trash/      # encrypted previous and soft-deleted values
└── deployment-targets.json
```

See [docs/config.md](docs/config.md) for the full config reference (fields, env
vars, theme, validation) and [docs/example-config.json](docs/example-config.json)
for an annotated `config.json`.

## 🏗️ Documentation

- [docs/config.md](docs/config.md) — configuration, environment variables, theme, validation
- [docs/example-config.json](docs/example-config.json) — annotated `config.json` example
- [docs/cli-reference.md](docs/cli-reference.md) — CLI commands
- [docs/mcp-tools.md](docs/mcp-tools.md) — MCP tools and error codes
- [docs/threat-model.md](docs/threat-model.md) — trust model and residual risks
- [ARCHITECTURE.md](ARCHITECTURE.md) — module map and design notes
- [CONTRIBUTING.md](CONTRIBUTING.md) — developer setup and PR checklist
- [CHANGELOG.md](CHANGELOG.md) — release history and upgrade steps
- [PLAN.md](PLAN.md) — archived, completed plan (history only)

---

<div align="center">

**Built for the agent era.** 🔐

[Report Bug](https://github.com/Growth-Club/vaultly/issues) · [Report a Vulnerability](../../SECURITY.md) · [Request Feature](https://github.com/Growth-Club/vaultly/issues)

</div>
