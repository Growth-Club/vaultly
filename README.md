<div align="center">

# 🔐 Vaultly

### Agent-first encrypted credential manager

**AI agents can _use_ your secrets. They can never _read_ them.**

[![Rust](https://img.shields.io/badge/Rust-1.89-000000?logo=rust&logoColor=white)](https://rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-38_tools-8A2BE2)](apps/cli/docs/mcp-tools.md)
[![Cloudflare](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com)
[![Security](https://img.shields.io/badge/encryption-AES--256--GCM-red)](#security)
[![Website](https://img.shields.io/badge/website-usevaultly.dev-blue?logo=cloudflarepages&logoColor=white)](https://usevaultly.dev)

</div>

---

This is the Vaultly monorepo. It contains the agent-first credential manager,
its documentation, its website, and the self-hostable team control plane.
Vaultly is completely free and open source (MIT) — free forever, with no
paid tiers: anyone can fork it and self-host the CLI and Platform on their
own machine and infrastructure. No account required, nothing to buy.

## Repository layout

```
vaultly/
├── apps/
│   ├── cli/          # Rust CLI, interactive TUI, and MCP server
│   ├── web/          # Public website (Next.js, deployed on Cloudflare Pages)
│   └── platform/     # Team control plane (Docker + Cloudflare Workers)
├── packages/
│   └── db/           # Drizzle schema + D1 migrations for Platform metadata
├── .github/          # CI, release, and deployment workflows
├── Formula/          # Homebrew formula
├── research_notes/   # Competitive and product research
├── AGENTS.md         # Agent contract for this repository
└── LICENSE           # MIT
```

## Quickstart

Install the released CLI:

```bash
curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.2.4/install-release.sh -o install-release.sh && bash install-release.sh v1.2.4
export PATH="$HOME/.local/bin:$PATH"
vaultly
```

Then, at your own terminal, set up the owner side in this order:

```bash
VAULTLY_HUMAN_MODE=1 vaultly init             # create the master password
VAULTLY_HUMAN_MODE=1 vaultly human approve    # typed password; valid for 15 minutes
VAULTLY_HUMAN_MODE=1 vaultly keychain store   # let agents unlock (Linux: explicit opt-in)
```

Agents can list key names and write credentials by default; deploys,
maintenance scripts, Cloudflare changes and outbound sync each need an owner
grant (`vaultly policy grant`). Releases v1.2.0 to v1.2.3 trust a distrusted
TLS root (RUSTSEC-2026-0381). Upgrading from one of them? Read the upgrade
checklist in [apps/cli/CHANGELOG.md](apps/cli/CHANGELOG.md) first.

Read the full CLI guide in [apps/cli/README.md](apps/cli/README.md).

### Self-host the Platform (one command)

With Docker installed, anyone can run the team control plane on their own
machine — free forever, no account:

```bash
git clone https://github.com/Growth-Club/vaultly.git
cd vaultly/apps/platform
./self-host.sh   # generates tokens, builds, starts on 127.0.0.1:8080, waits for health
```

See [apps/platform/README.md](apps/platform/README.md) for the manual Docker
and Cloudflare Workers options.

## The apps

| App | What it is | Docs |
| --- | --- | --- |
| **`apps/cli`** | Local encrypted vault, agent policy engine, Cloudflare deployment target, and the MCP server agents talk to. | [README](apps/cli/README.md) · [CLI reference](apps/cli/docs/cli-reference.md) · [MCP tools](apps/cli/docs/mcp-tools.md) |
| **`apps/web`** | Public website at [usevaultly.dev](https://usevaultly.dev): the product story, the 3D boundary diagram, and agent-native guides. Static Next.js export on Cloudflare Pages. | [README](apps/web/README.md) |
| **`apps/platform`** | Self-hostable team control plane for shared audit events and authenticated status. Runs on Docker Compose or Cloudflare Workers, with D1 metadata via Drizzle. | [README](apps/platform/README.md) |
| **`packages/db`** | Drizzle schema and D1 migrations for Platform metadata: teams, accounts, vault names, and an audit-event index. Never vault contents. | [README](packages/db/README.md) |

## Security

Vaultly holds credentials in AES-256-GCM encrypted vaults and gives agents
approved operations without ever exposing stored values. It is not an
isolation boundary between programs running as the same OS user; run
untrusted agents as a separate user or in a sandbox. See the
[threat model](apps/cli/docs/threat-model.md) and the [agent contract](AGENTS.md).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Contributing

See [apps/cli/CONTRIBUTING.md](apps/cli/CONTRIBUTING.md) for the developer
workflow, and [apps/platform/README.md](apps/platform/README.md) for the
Platform build and deployment instructions.

## License

MIT — free forever, for every release, with no paid tiers. See
[LICENSE](LICENSE).
