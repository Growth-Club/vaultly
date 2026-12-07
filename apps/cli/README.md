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

On x86-64 Linux with glibc or macOS (Intel and Apple silicon), download the
versioned installer with curl. It verifies the release archive, installs into
`~/.local/bin`, and leaves your vault data in place.

```bash
curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.2.2/install-release.sh -o install-release.sh && bash install-release.sh v1.2.2
export PATH="$HOME/.local/bin:$PATH"
vaultly
```

The bare `vaultly` command opens the TUI. Type `/` to browse commands.
To build from source and initialize a vault, use the commands below.

```bash
# 1. Install (Rust)
git clone https://github.com/Growth-Club/vaultly.git
cd vaultly/apps/cli/rust && cargo build --release
cp target/release/vaultly target/release/vaultly-mcp ~/.local/bin/   # or anywhere on PATH

# 2. Initialize your master password (the rare human-only operation)
VAULTLY_HUMAN_MODE=1 vaultly init

# 3. Add a credential
VAULTLY_HUMAN_MODE=1 vaultly add github -k GITHUB_TOKEN -v "ghp_xxx"

# 4. Read it back (humans only — blocked in agent mode)
VAULTLY_HUMAN_MODE=1 vaultly get github GITHUB_TOKEN

# 5. Let an agent adopt a target from a local Wrangler config
vaultly target adopt --vault cf-gateandtech --config apps/api/wrangler.jsonc --json

# 6. Let an agent deploy by target ID only
vaultly deploy <ADOPTED_TARGET_ID> --json

# 7. Set up the MCP server for your AI tool
vaultly mcp                          # add to your tool's MCP config (see below)
```

For setup, use the CLI help and the one-time human bootstrap above.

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

Version 1.2.2 supports Linux Secret Service over encrypted D-Bus. Build with a current stable Rust toolchain (`cargo +stable build --release`, Rust 1.89 or newer for Linux dependencies). The owner stores the existing vault master password once with `VAULTLY_HUMAN_MODE=1 vaultly keychain store`. For a custom store, set `VAULTLY_DIR` and explicitly opt in with `VAULTLY_ALLOW_KEYCHAIN=1`. Agent CLI/MCP calls then auto-unlock from that store's saved key without receiving its value. See [Linux setup](docs/config.md#linux-desktop-auto-unlock). A locked desktop keyring requires owner interaction; no plaintext fallback is used.

### Human and agent unlock modes

Vaultly runs in agent mode by default. Human-only commands can be enabled for
one command with `VAULTLY_HUMAN_MODE=1`. Human commands use the OS credential-store
credential when available and otherwise prompt securely. For
isolated CI only, provide the master password through
`VAULTLY_MASTER_PASSWORD`:

```bash
VAULTLY_MASTER_PASSWORD="$VAULTLY_MASTER_PASSWORD" \
  vaultly deploy gateandtech-web --json
```

Agent mode never prints raw secret values, never forwards the master password
to the child command, and never waits for an interactive password prompt.

One-time human bootstrap for local agents:

```bash
VAULTLY_HUMAN_MODE=1 vaultly keychain store
VAULTLY_HUMAN_MODE=1 vaultly human approve   # mint short-lived owner approval
```

After this, `vaultly mcp` and `vaultly deploy` can unlock through the
Keychain without putting the master password in an agent configuration. If a
custom `VAULTLY_DIR` is required, also set `VAULTLY_ALLOW_KEYCHAIN=1`.

## 📖 Command Cheat-Sheet

```
vaultly init                              Create master password
vaultly add <vault> -k KEY -v VALUE       Add a secret (--ttl/--expires for expiry)
vaultly get <vault> <key>                 Get a secret value (human only)
vaultly list [vault] [--json]             List vaults or key names
vaultly inspect <vault>                   Vault metadata + key names (no values)
vaultly stats                             Aggregated key counts (metadata only)
vaultly delete <vault> [key]              Delete a secret or vault
vaultly env <vault>                       Output shell export statements (human only)
vaultly export <vault> <file>             Export plaintext (--encrypted for portable blob)
vaultly import <file> [--vault name]      Import .env/.json/.yaml/.csv (--encrypted for blob)
vaultly target adopt|list ...         Agent-safe target discovery and metadata
vaultly target add|remove ...         Legacy explicit administration (human only)
vaultly deploy <target> [--json]         Deploy a fixed target without exposing credentials
vaultly gen [-l LENGTH] [-s]              Generate a random secret
vaultly rotate <vault> <key> [--expired]  Rotate a secret (or all expired) to a new random value
vaultly doctor [--json]                   Environment diagnostics + health checks
vaultly cf add|list|remove|zones|pages|secrets  Cloudflare credentials/discovery
vaultly mcp                               Start the MCP server (38 agent tools)
vaultly human approve|revoke|status       Manage OS-backed owner approval
vaultly keychain store|remove             Manage Keychain auto-unlock
vaultly kill                              Emergency lock + clear Keychain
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
| Output scrubbing | Secrets redacted from ALL command output (exact, URL, base64, partial) |
| Session TTL | 60 minutes for CLI, 120 minutes for MCP |
| Policy engine | Per-agent allowed ops + rate limiting (60 ops/min default) |
| Audit trail | Hash-chained, structured JSON log of every operation |
| Target-bound deployment | Agents cannot select an arbitrary account, project, branch, or command |

**The core invariant:** agents get approved *operations*, never raw secrets.
Arbitrary credential-injecting commands are disabled for agents; deployments
use a dynamically validated local Wrangler config or a legacy human-registered
target.

The boundary is the Vaultly process. A credential-bearing Worker deployment
must run trusted project tooling because that tooling needs Cloudflare
authentication; a hostile project or compromised host can inspect its own
process environment. Vaultly therefore never gives credentials to Pages
builds, arbitrary agent commands, or MCP responses.

Useful commands:

```bash
VAULTLY_HUMAN_MODE=1 vaultly keychain store  # auto-unlock via the OS credential store
VAULTLY_HUMAN_MODE=1 vaultly kill            # 🚨 emergency lock
VAULTLY_HUMAN_MODE=1 vaultly status          # session info
```

## 📁 Storage

```
~/.vaultly/
├── config.json          # salt + verifier (no secrets)
├── audit.log            # structured JSON audit trail
└── vaults/              # one AES-256-GCM file per vault
```

See [docs/config.md](docs/config.md) for the full config reference (fields, env
vars, theme, validation) and [docs/example-config.json](docs/example-config.json)
for an annotated `config.json`.

## 🏗️ Documentation

- [docs/config.md](docs/config.md) — configuration, environment variables, theme, validation
- [docs/example-config.json](docs/example-config.json) — annotated `config.json` example
- [ARCHITECTURE.md](ARCHITECTURE.md) — system design and diagrams
- [CONTRIBUTING.md](CONTRIBUTING.md) — developer setup and PR checklist
- [CHANGELOG.md](CHANGELOG.md) — release history
- [PLAN.md](PLAN.md) — roadmap

---

<div align="center">

**Built for the agent era.** 🔐

[Report Bug](https://github.com/Growth-Club/vaultly/issues) · [Request Feature](https://github.com/Growth-Club/vaultly/issues)

</div>
