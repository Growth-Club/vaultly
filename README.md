<div align="center">

# 🔐 Vaultly

### Agent-first encrypted credential manager

**AI agents can _use_ your secrets. They can never _read_ them.**

[![Rust](https://img.shields.io/badge/Rust-1.89-000000?logo=rust&logoColor=white)](https://rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-38_tools-8A2BE2)](apps/cli/docs/mcp-tools.md)
[![Cloudflare](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com)
[![Security](https://img.shields.io/badge/encryption-AES--256--GCM-red)](#security)
[![Website](https://img.shields.io/badge/website-vaultly.gateandtech.in-blue?logo=cloudflarepages&logoColor=white)](https://vaultly.gateandtech.in)

</div>

---

This is the Vaultly monorepo. It contains the agent-first credential manager,
its documentation, its website, and the self-hostable team control plane.

## Repository layout

```
vaultly/
├── apps/
│   ├── cli/          # Rust CLI, interactive TUI, and MCP server
│   └── platform/     # Team control plane (Docker + Cloudflare Workers)
├── .github/          # CI, release, and deployment workflows
├── Formula/          # Homebrew formula
├── research_notes/   # Competitive and product research
├── AGENTS.md         # Agent contract for this repository
└── LICENSE           # MIT
```

## Quickstart

Install the released CLI:

```bash
curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/v1.2.3/install-release.sh -o install-release.sh && bash install-release.sh v1.2.3
export PATH="$HOME/.local/bin:$PATH"
vaultly
```

Read the full CLI guide in [apps/cli/README.md](apps/cli/README.md).

## The two apps

| App | What it is | Docs |
| --- | --- | --- |
| **`apps/cli`** | Local encrypted vault, agent policy engine, Cloudflare deployment target, and the MCP server agents talk to. | [README](apps/cli/README.md) · [CLI reference](apps/cli/docs/cli-reference.md) · [MCP tools](apps/cli/docs/mcp-tools.md) |
| **`apps/platform`** | Self-hostable team control plane for shared audit events and authenticated status. Runs on Docker Compose or Cloudflare Workers. | [README](apps/platform/README.md) |

## Security

Vaultly holds credentials in AES-256-GCM encrypted vaults and gives agents
approved operations without ever exposing stored values. See the
[threat model](apps/cli/docs/threat-model.md) and the [agent contract](AGENTS.md).

## Contributing

See [apps/cli/CONTRIBUTING.md](apps/cli/CONTRIBUTING.md) for the developer
workflow, and [apps/platform/README.md](apps/platform/README.md) for the
Platform build and deployment instructions.

## License

MIT — see [LICENSE](LICENSE).
