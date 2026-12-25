# Architecture

The Rust workspace in `rust/`: one binary, `vaultly`, that is a CLI, a terminal
interface and an MCP server over the same engine.

```mermaid
flowchart LR
    agent["MCP client<br/>(agent)"] -- "JSON-RPC over stdio" --> mcp["vaultly-mcp"]
    owner["Owner at a terminal"] --> cli["vaultly: CLI and TUI"]
    cliagent["Agent in a shell"] --> cli
    mcp --> engine["vaultly-core: engine"]
    cli --> engine
    engine --> policy["Policy, approvals"]
    engine --> store["Encrypted store"]
    engine --> audit["Audit log, receipts"]
    engine -- "credential" --> provider["Cloudflare, Vercel"]
    engine -- "scoped credential" --> child["npm run deploy, gh"]
```

## Crates and modules

| Crate | Module | Job |
|---|---|---|
| `vaultly-core` | `engine` | Every operation: checks the caller, decrypts, acts, audits |
| | `engine/operations` | One id, one authorization and one receipt for each consequential operation; the approval workflow |
| | `engine/handover` | Deploys a build that another OS user made, for the broker |
| | `engine/preflight`, `engine/pages`, `engine/health`, `engine/project` | Preflight, Pages publishing, credential health, `vaultly.json` |
| | `capability` | The contract of every agent tool. `tools/list`, `vaultly capabilities` and the documentation tables come from it |
| | `policy`, `approval`, `review` | Grants and deny rules, one-time approvals, `policy validate` |
| | `vault`, `crypto` | Files, locks, history, trash, backup, rekey; AES-256-GCM and key derivation |
| | `deploy`, `exec_pins` | Deployment targets, Wrangler configs, maintenance scripts, pinned programs |
| | `receipt` | What an operation did, in metadata only |
| | `scrubber`, `output_guard` | Remove stored values from subprocess and CLI output |
| | `pattern_index` | Finds any of many stored values in one pass over a text |
| | `keychain`, `keychain_linux`, `keychain_windows`, `master_password` | macOS Keychain, Linux Secret Service, Windows Credential Manager, the unlock password |
| | `platform` | What differs between Unix and Windows: private files, locks, children, trusted programs, the terminal |
| | `sandbox`, `test_support` | A fictional project and a loopback provider for the demo, tests and benchmarks |
| `vaultly` | `main` | The commands |
| | `access`, `reports`, `projects`, `clients`, `demo` | Agents and approvals, read-only reports, manifests, client setup, `vaultly demo` |
| | `tui` | The interactive terminal, not on Windows |
| | `docs` (tests only) | Compares the documentation with the code |
| `vaultly-mcp` | `lib` | JSON-RPC, protocol versions, sessions |
| | `tools` | One function for each tool |
| | `redact` | The last check of every answer |
| | `broker`, `handover` | Experimental, not on Windows: serves agents that run as other OS users, and takes their finished builds |
| `vaultly-bench` | | Ten scenarios with made-up data. Never released |

There is no HTTP server. The optional team service is a separate program in
[`apps/platform`](../platform/README.md).

## What happens in a call

1. `vaultly-mcp` reads one JSON-RPC message, checks the arguments against the
   tool's schema and refuses unknown ones.
2. The tool function calls the engine with a `CallerContext`: the agent's
   identity, set by the owner when the server started.
3. The engine asks the policy: blocked, denied, granted, or approved for exactly
   this operation. Each call also counts against the agent's rate limit.
4. A consequential operation gets an id. Its audit entry is written first; when
   that fails, nothing runs.
5. The engine decrypts what it needs, uses it and drops it.
6. The outcome becomes a receipt in the audit log, and the structured result.
7. `redact` checks the finished answer for stored values. When it cannot read a
   vault to compare with, it withholds the answer.

The CLI without owner mode does the same as the identity `cli-agent`. In owner
mode the caller is the owner and the policy does not apply.

## Rules the code keeps

- **One registry.** A tool exists only if `capability.rs` describes it. Tests
  call every tool and compare permission, audit events and output with its
  entry.
- **Authorization in the engine.** Front ends never decide. A new front end gets
  the same answers.
- **Fail closed.** An unreadable policy, a bad seal, an audit log that cannot be
  written or a vault that cannot be checked means refusal.
- **Audit before change.** The intent is recorded before the change and the
  outcome after it.
- **Values stay in `Zeroizing` buffers** and are never part of an error, a log
  entry or a `Debug` output.
- **Approvals describe the operation.** The engine builds the scope again from
  the real request and the target's current state, and compares. Changing
  anything that matters makes it a different operation.

## Storage

Files and settings are described in [docs/config.md](docs/config.md). In short:
one encrypted file for each vault, written atomically under a file lock; store
format 4 binds each file's name, label and generation to its content; a seal
over the whole set detects files that were rolled back. The policy, approvals,
program pins and audit head are authenticated with keys derived from the vault
key, so only someone with the master password can write them.

## Deployment

A `DeploymentTarget` names one project in one account, with the digests of its
Wrangler config and package files. For **Pages**, Vaultly runs the build without
credentials, scans the output, uploads it and polls the deployment. For
**Workers** it runs the repository's `npm run deploy` with the target's scoped
credentials, then compares the live Worker with the config.
[docs/cloudflare.md](docs/cloudflare.md) has the details. A **Netlify** site is
handled like Pages, by `engine/netlify.rs` ([docs/netlify.md](docs/netlify.md)).

## Trust

Vaultly does not isolate programs of the same OS user from each other. The
[threat model](docs/threat-model.md) says what that means.

## Tests

```bash
cd rust
cargo +stable test --locked --workspace                       # what a release build does
cargo +stable test --locked -p vaultly --features test-hooks  # adds the command-line suites
```

| Suite | Covers |
|---|---|
| Unit tests in `vaultly-core` | Storage, crypto, policy, approvals, deployment, providers (simulated) |
| `vaultly-mcp/src/contract_tests.rs`, `tests/mcp_e2e.rs` | Every tool against its contract; the protocol through the real binary |
| `vaultly/tests/agent_gate.rs` | Owner commands stay closed to agents in a release build |
| `vaultly/tests/owner_terminal.rs` | Owner commands on a pseudo-terminal, with typed passwords |
| `vaultly/tests/cli.rs`, `access.rs` | The commands, approvals and deployments, against a loopback provider |
| `vaultly/tests/secret_boundary.rs` | Stored values stay out of every output |
| `vaultly/tests/broker.rs` | The experimental broker |
| `vaultly/src/docs.rs` | Tables, tool names, counts and commands in the documentation |

No default test touches a real credential store, account or network.

`vaultly-bench` compares the finished program with what it should do, in ten
scenarios from the first use to the Platform, and measures time and size. The
[results](../../docs/engineering/08-benchmark-results.md) say how to run it.

## Releases

`.github/workflows/release.yml` builds `x86_64-unknown-linux-gnu`,
`aarch64-apple-darwin` and `x86_64-apple-darwin`, each with a SHA-256 file and a
signed build-provenance attestation. There is no Windows or Linux ARM64 build.
`scripts/build-linux-release.sh` builds the Linux binary in a Debian 12 container
to keep the requirement at glibc 2.34; `package-release.sh` checks it.
`Formula/vaultly.rb` is maintained by hand.
