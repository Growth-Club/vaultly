# 01. Current architecture

> This snapshot documents the earlier Rust and TypeScript tree. See the
> [Blood package map](15-blood-port.md#what-runs-where) for the current layout.

State of the source tree on 23 December 2026: release 1.2.4 plus the unreleased
work in this checkout. The inside of the CLI (modules, call flow, tests) is
described in [ARCHITECTURE.md](../../apps/cli/ARCHITECTURE.md); this page shows how
the parts of the product fit together.

## The parts

| Part | Where | Runs | Needs |
|---|---|---|---|
| CLI, terminal interface and MCP server: one program, `vaultly` | `apps/cli/rust` (`vaultly-core`, `vaultly`, `vaultly-mcp`) | On the developer's machine | Nothing else |
| Platform: optional activity log for a team | `apps/platform` (Rust service, or Cloudflare Worker with D1) | On a server of the owner | Docker, or a Cloudflare account |
| Shared D1 schema | `packages/db` | Inside the Platform and the website's database | |
| Website | `apps/web` (static export) | Cloudflare Pages | |
| Benchmarks | `apps/cli/rust/crates/vaultly-bench` | By hand, never shipped | |

```mermaid
flowchart TB
    subgraph machine["Developer's machine (one OS user)"]
        client["Agent: Claude Code, Codex, ..."]
        owner["Owner at a terminal"]
        subgraph vaultly["vaultly"]
            front["MCP server, CLI, TUI"]
            engine["Engine: policy, approvals, receipts"]
        end
        files[("~/.vaultly<br/>encrypted files")]
        keyring[("OS credential store<br/>master password")]
        repo["Repository scripts<br/>npm run deploy, gh"]
    end
    cf["Cloudflare"]
    gh["GitHub"]
    vc["Vercel"]
    platform["Platform (optional)<br/>names and events only"]

    client -- "operation name and arguments" --> front
    owner -- "typed password" --> front
    front --> engine
    engine --> files
    engine --> keyring
    engine -- "credential" --> cf
    engine -- "credential" --> vc
    engine -- "scoped credential" --> repo
    repo --> cf
    repo --> gh
    front -- "sign-in, health" --> platform
    front -- "result, receipt" --> client
```

The important arrow is the one that is missing: no stored value goes from the
engine back to the agent. What this does and does not protect against is in
[05](05-trust-and-authorization-model.md).

## A deployment, step by step

```mermaid
sequenceDiagram
    participant A as Agent
    participant V as Vaultly
    participant O as Owner
    participant C as Cloudflare
    A->>V: deploy_target_preflight(target)
    V->>C: account, project, migrations (read-only)
    V-->>A: readiness, checks, next actions
    A->>V: deploy_target(target)
    V-->>A: policy_denied, an approval can help
    A->>V: approval_request(tool, arguments, reason)
    O->>V: vaultly approvals approve (typed password)
    A->>V: deploy_target(target)
    V->>V: audit intent, build, scan the output for stored values
    V->>C: upload
    V->>C: ask for the status until it is final
    V-->>A: state, verification, receipt id
```

## Where state lives

| State | File (in the store directory) | Protected by |
|---|---|---|
| Credentials, history, trash | `vaults/`, `history/`, `trash/` | AES-256-GCM under a key from the master password; a seal over the whole set detects older files |
| Permissions | `agent-policy.json` | A MAC under the vault key. An edited file can only narrow |
| Approvals | `approvals.json` | A MAC for each approval over agent, operation, target and expiry |
| Deployment targets | `deployment-targets.json` | Digests of the Wrangler config and package files |
| Pinned programs | `executable-pins.json` | A MAC under the vault key |
| Audit log and receipts | `audit.log` | A hash chain with a keyed head |

The Platform stores users, roles, vault names and event labels. It has no field
for a credential value.

## What changed since 1.2.4

New in the engine: one registry for all agent tools, one authorization and one
receipt for each operation, approvals, scoped and time-limited grants, a
readiness report, credential health, and project manifests. New around it: owner
commands that take the typed password directly, the demo, a real approval inbox
in the terminal interface, two generations of the MCP protocol, and an
experimental broker for agents that run as another OS user. The
[changelog](../../apps/cli/CHANGELOG.md) lists all of it.

## Weak spots

- `engine.rs` (13,000 lines) and `vault.rs` (7,000) are too large to review
  comfortably. New code went into modules under `engine/`; the rest should follow
  when it is touched, not in one rewrite.
- The CLI's `main.rs` (8,700 lines) mixes commands and printing. `access`,
  `reports`, `projects`, `clients` and `demo` are already separate.
- The Platform has no client. The CLI signs in and shows the status, but nothing
  sends events ([07](07-implementation-tracker.md), T12).
