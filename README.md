<div align="center">

# Vaultly

**Let AI agents use your credentials without handing them over.**

[![CI](https://github.com/Growth-Club/vaultly/actions/workflows/ci.yml/badge.svg)](https://github.com/Growth-Club/vaultly/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Growth-Club/vaultly)](https://github.com/Growth-Club/vaultly/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[Website](https://usevaultly.dev) · [MCP tools](apps/cli/docs/mcp-tools.md) · [CLI reference](apps/cli/docs/cli-reference.md) · [Threat model](apps/cli/docs/threat-model.md)

</div>

Vaultly is an encrypted credential store for your own machine, with an MCP
server for agents such as Claude Code, Codex and Cursor. An agent asks for an
operation: deploy this project, copy this secret to GitHub Actions. Vaultly
checks what you allow, uses the credential itself and returns the result. The
stored value is never part of the answer.

It is free and open source (MIT). There is no account, no paid tier and no
telemetry. Your vaults are encrypted files on your disk.

| An agent can | An agent cannot |
|---|---|
| See vault names, credential names and expiry dates | Read a stored value |
| Store, generate, rotate and delete credentials | Pick a command, URL or account to use a credential with |
| List your Cloudflare resources | Deploy, change Cloudflare, run a script or copy a credential before you allow it |
| Deploy a registered project, run an approved script, or copy one credential to GitHub Actions or Vercel, once you allow it | Change its own permissions |

## Install

macOS (Intel and Apple silicon), or Linux on x86-64 with glibc 2.34 or newer:

```bash
curl -fsSL https://usevaultly.dev/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
```

This runs the installer of the newest release. To choose the version and read the
installer before you run it:

```bash
curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.3.0/install-release.sh -o install-release.sh && bash install-release.sh v1.3.0
```

The installer checks the archive's SHA-256. With the GitHub CLI logged in, it
also verifies the signed build provenance, which proves that this repository's
release workflow built it. It installs into `~/.local/bin`. You can also [build from source](apps/cli/README.md#build-from-source).

## Set up

In your own terminal:

```bash
VAULTLY_HUMAN_MODE=1 vaultly init                   # choose a master password
VAULTLY_HUMAN_MODE=1 vaultly keychain store         # lets agents unlock without the password
VAULTLY_HUMAN_MODE=1 vaultly add my-app API_TOKEN   # asks for the value
```

Then connect your agent. For Claude Code:

```bash
claude mcp add vaultly -- vaultly mcp
```

[Other clients](apps/cli/docs/clients.md) work the same way: the command is
`vaultly` and its argument is `mcp`. Try it:

> Which vaults can you see in Vaultly, and what are you not allowed to do?

In a new store an agent can look at names, store and replace credentials, and
read Cloudflare resources. Allow more, one vault at a time:

```bash
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-example
```

## What it does not protect against

- **Code that runs as your OS user.** Vaultly controls what goes through
  Vaultly. An agent that can run any program as you can reach what you can
  reach, including the stored master password on Linux while your keyring is
  unlocked. Run an agent you do not trust as another user or in a container.
- **Your own deploy scripts.** A Worker's `npm run deploy` runs repository code
  with that target's Cloudflare credentials. Allow deployments only for
  repositories you review. Pages builds get no credentials.
- **Values you paste into a chat.** The agent has already read them. Type a
  credential into `vaultly add`, or let `vault_generate` create it.

The [threat model](apps/cli/docs/threat-model.md) has the details. Report
vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## New in 1.3.0

- `vaultly demo`: the whole workflow on a made-up project, in half a minute.
- Approvals: an agent asks for one exact operation, and you allow it once or for
  a few hours.
- Permissions for each agent: profiles, grants for one deployment target or for
  a limited time, deny rules, and `policy explain`.
- Receipts that say what an operation did, what the provider confirmed and
  whether it is safe to repeat.
- `vaultly.json`: which credentials each environment needs, and what is missing.
- `vaultly health`: what expires soon, and which copies are out of date.

The [changelog](apps/cli/CHANGELOG.md) has the full list, and
[what to know before you upgrade](apps/cli/CHANGELOG.md#upgrading-from-124).

## This repository

The source tree uses Blood for the CLI, MCP server, website, Platform and
shared database code. The published installer stays on the last release
until the exact source revision passes the [native parity checks](docs/engineering/15-blood-port.md#release-evidence).
Use [the isolated demo](apps/cli/blood/README.md) to try the source build
with made-up data.

| Path | Content |
|---|---|
| [`apps/cli`](apps/cli/README.md) | The CLI, interactive terminal and MCP server |
| [Blood workspace](docs/engineering/15-blood-port.md) | Build the monorepo port and compare it with the production implementations |
| [`apps/platform`](apps/platform/README.md) | An optional, self-hosted service for teams: shared activity and vault names, never values. Docker or Cloudflare Workers |
| [`apps/web`](apps/web/README.md) | The website |
| [`packages/db`](packages/db/README.md) | The Platform's D1 schema and migrations |
| [`AGENTS.md`](AGENTS.md) | The rules an agent follows, here and in your projects |

To run the Platform on your own machine:

```bash
git clone https://github.com/Growth-Club/vaultly.git
cd vaultly/apps/platform
./self-host.sh   # creates tokens, builds, and starts on 127.0.0.1:8080
```

Contributions are welcome: start with [CONTRIBUTING.md](apps/cli/CONTRIBUTING.md).

## License

[MIT](LICENSE), for every release.
