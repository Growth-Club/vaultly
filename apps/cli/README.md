# Vaultly CLI and MCP server

The [Blood workspace](../../workspace.blood) builds the Vaultly command
line, terminal interface and MCP server. For the published version and its
installer, start with the [main README](../../README.md).

## Find your way

| I want to | Read |
|---|---|
| Connect Claude Code, Codex, Cursor, VS Code, … | [docs/clients.md](docs/clients.md) |
| Look up a command | [docs/cli-reference.md](docs/cli-reference.md) |
| See every agent tool, its permission and its errors | [docs/mcp-tools.md](docs/mcp-tools.md) |
| Manage Cloudflare accounts, Workers and Pages | [docs/cloudflare.md](docs/cloudflare.md) |
| Deploy a static site to Netlify | [docs/netlify.md](docs/netlify.md) |
| Know the files, settings and policy format | [docs/config.md](docs/config.md) |
| Rotate, back up and recover | [docs/recovery.md](docs/recovery.md) |
| Know what Vaultly does and does not protect | [docs/threat-model.md](docs/threat-model.md) |
| Change the code | [CONTRIBUTING.md](CONTRIBUTING.md), [ARCHITECTURE.md](ARCHITECTURE.md) |
| See what changed, and upgrade steps | [CHANGELOG.md](CHANGELOG.md) |

These documents describe the source next to them. The changelog lists under
`[Unreleased]` what the latest release, 1.3.0, does not have.

## How it works

```
Agent ── "deploy acme-web" ──▶ Vaultly ── credential ──▶ Cloudflare
      ◀── receipt ──────────── policy, vault, audit log ◀── result
```

1. The agent calls an MCP tool, or the CLI without `VAULTLY_HUMAN_MODE=1`.
2. Vaultly checks the policy: this agent, this operation, this vault or target.
3. It decrypts the credential in its own process and makes the request.
4. The agent gets the outcome: names, ids, status and error codes.

Two operations hand a credential to other code. A Worker deploy and an approved
maintenance script run your repository's own npm script with that target's
Cloudflare credentials. A GitHub Actions copy goes through your `gh` login.

## Owner and agent

Every command runs as an agent unless you ask for owner mode at a terminal:

```bash
vaultly list                                  # what an agent sees
VAULTLY_HUMAN_MODE=1 vaultly get app API_KEY  # you, with your master password
```

Owner commands ask for the master password at the terminal.
`VAULTLY_MASTER_PASSWORD` and the copy in the operating system's credential
store never count as proof that you are the owner.

In an emergency, `VAULTLY_HUMAN_MODE=1 vaultly kill` stops every Vaultly
process. `VAULTLY_HUMAN_MODE=1 vaultly unlock` opens the vault again. Never use
`init` to recover: on an existing store it deletes every vault.

## Protection

| | |
|---|---|
| Vault files | AES-256-GCM; key from PBKDF2-SHA256 with 600,000 iterations. A file put back from an older copy is detected |
| Agent permissions | A policy file sealed with a key derived from the vault key. Agents can narrow it and never widen it |
| Output | Stored values are removed from subprocess and CLI output. MCP answers are checked before they leave, and withheld when they cannot be checked |
| Pages builds | Run without credentials. The output is scanned for stored values before Vaultly uploads it |
| Audit log | Hash-chained, names and outcomes only. `vaultly audit --verify` checks it |
| Sessions | 60 minutes in the CLI, 120 in the MCP server; 60 operations a minute for each agent |

Vaultly is not an isolation boundary between programs of the same OS user. Read
the [threat model](docs/threat-model.md) before you give an agent more than the
default permissions.

## Build from source

To test this checkout, use the [isolated build and demo](blood/README.md).
Keep the candidate in a separate directory and use disposable data. Opening a
store from an older release can migrate it to a format that release can no
longer read.

The [source installer](install.sh) builds the current checkout on Linux
x86-64, Linux ARM64 or Apple Silicon. It requires Python 3.12+, Git, curl,
LLVM and Clang, CMake, Make and Perl. Linux also needs dpkg-deb. The
[workspace guide](../../docs/engineering/15-blood-port.md#run-the-checks-locally)
lists the complete build and verification dependencies. From the repository
root, choose a private install directory for evaluation.

```bash
work=$(mktemp -d)
mkdir -m 700 "$work/home"
VAULTLY_BIN_DIR="$work/bin" bash apps/cli/install.sh
(
  cd "$work/home"
  env -i HOME="$PWD" TMPDIR="$PWD" VAULTLY_DIR="$PWD/unused" "$work/bin/vaultly" demo
)
```

The source build is unsigned. The installer checks the SDK, dependencies
and binary version before replacing an existing executable. Use the
[published installer](../../README.md#install) for the current release.

### Windows (experimental)

[Build the Windows test executable](../../docs/engineering/15-blood-port.md#release-evidence)
on Linux with the MinGW-w64 POSIX toolchain. The comparison workflow runs
it on Windows x64 against the reference executable. Windows has no release
archive. The broker and full-screen interface are Unix-only.
See [Windows differences](docs/threat-model.md#on-windows-experimental).
