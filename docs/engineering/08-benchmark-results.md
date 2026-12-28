# 08. Benchmark results

> These measurements and reproduction commands predate the Blood port.
> Use the [Blood benchmark suite](15-blood-port.md#platform-database-website-and-benchmarks)
> for current measurements. Scenario B01 now excludes owner prompts and the OS keychain.

Ten scenarios compare what Vaultly does with what it should do, and measure time and size.
The numbers are in [benchmarks/results.md](benchmarks/results.md), and as data in
[results.json](benchmarks/results.json). This page says what they show, what they do not
show, and how to repeat them.

## What they show

| | Scenario | Answer |
|---|---|---|
| B01 | First use | One program, no account. Four commands of the owner, then the agent's first answer after 0.3 seconds. `vaultly demo` needs nothing and runs in about a second |
| B02 | Agent interface | Every tool keeps its contract, except `vault_unlock`, which cannot run here. No stored value in any answer, log or provider request |
| B03 | Permissions | 112 decisions match a table written by hand from the documentation |
| B04 | Approvals | An approval covers the approved call and nothing else, and ends when it should |
| B05 | Lifecycle | Expiry, rollback, trash, backup and restore work. A store written by the released 1.2.4 opens unchanged |
| B06 | Deployments | Refusal, failure, silence and success end in four different receipts. None claims more than the provider said |
| B07 | Copies | Only the approved destinations are written. An outdated copy is noticed |
| B08 | MCP | The configuration for eight clients starts the server as printed. Four protocol revisions behave the same |
| B09 | Scale | See [10](10-performance-report.md) |
| B10 | Platform | The service, the container image and the Worker answer the same requests the same way |

## What they do not show

- **Every provider is simulated**, by a server on the loopback interface that answers as the
  provider documents. That proves what Vaultly sends and how it reads an answer. It does not
  prove that Cloudflare, GitHub or Vercel still behave that way.
- **The owner is simulated** in B04: a function call instead of a person at a terminal. The
  typed password has its own tests, on a pseudo-terminal.
- **The operating system's credential store is never touched.** `keychain store` and a
  successful `vault_unlock` are therefore not measured.
- **Only Linux on x86-64.** macOS runs the unit and command-line tests in the project's CI.
- **Times come from a shared machine** that had four to five times more work than processors.
  In a run with less load, the first steps took half as long. Where it matters, processor
  time stands next to the time that passed.

<a id="real-clients"></a>

## Real clients

Done once by hand on 22 December 2026, in containers without a network, with an empty home
directory and a made-up store. This is separate from B08, which uses a client written for
the scenario.

| Client | Version | Seen |
|---|---|---|
| Claude Code | 2.1.356 | `claude mcp list` says connected; Vaultly sees the identity `claude-code` |
| Codex | 0.178.0 | Lists the tools; `vault_keys` works, `vault_export_encrypted` is refused; identity `codex` |
| OpenCode | 2.5.1 | Connected, from the second `mcp list` on |
| Gemini CLI | 0.74.1 | Connected |
| Cursor, VS Code, Zed, Claude Desktop | - | **Not started.** Their configuration follows their documentation |

No model took part: without a network, an agent cannot think. How well a model uses the
tools is therefore not measured.

<a id="compared-with-other-tools"></a>

## Compared with other tools

Done by hand on 23 December 2026 in containers without internet access. Each tool got the
same made-up value; a child process, or the MCP client, reported what it received.

| Tool | Run | What the agent's side receives |
|---|---|---|
| Vaultly, this tree | B02 | Names, dates, states. The value: no |
| Varlock 1.26.0, `varlock proxy run` | A program behind the proxy | A placeholder. Asking Varlock again from inside gives the placeholder too |
| Varlock 1.26.0, `varlock run` | A program | The value |
| dotenvx 2.38.2, `dotenvx run`, encrypted `.env` | A program | The value |
| HashiCorp Vault MCP server 0.2.0, `read_secret` | MCP, against a development server | The value |

In all of them a program of the same OS user can open the files that the owner can open.
With Varlock that was a `.env.local` in plain text, the simplest setup; its documentation
recommends a password manager as the source. With dotenvx it is the key next to the
encrypted file. With Vaultly the store is encrypted, and the way in is the master password
in the credential store, while that is unlocked.

**Setup until an agent can use one credential**, with commands and files counted:

| Tool | Steps | Account | What it can then do |
|---|---|---|---|
| dotenvx | Install, one file, `encrypt`, `run -- <agent>` | No | Everything, it has the value |
| Varlock proxy | Install, two files, `proxy run -- <agent>` | No | Any request to the allowed hosts |
| HashiCorp Vault and its MCP server | A server, a token, `kv put`, the client's configuration | No, if self-hosted | Read the value |
| Vaultly | Install, `init`, `add`, the client's configuration, register the target, one approval | No | Deploy that project |

Varlock's proxy is quicker to set up and reaches any API. Vaultly takes more steps, and what
the owner approves is one deployment instead of a host.

**Tool definitions**, which fill part of every conversation (names, descriptions and
arguments):

| Server | Tools | Size | For each tool |
|---|---|---|---|
| Vaultly, this tree | 43 | 17.8 kB | 0.41 kB |
| Vaultly 1.2.4 | 38 | 14.1 kB | 0.37 kB |
| HashiCorp Vault MCP server 0.2.0 | 16 | 14.1 kB | 0.88 kB |

Products that need an account (1Password, Doppler, Infisical, Bitwarden) were not run. What
[02](02-competitive-research.md) says about them comes from their documentation.

## Repeat it

```bash
cd apps/cli/rust
cargo +stable build --release --locked -p vaultly -p vaultly-bench
target/release/vaultly-bench --vaultly target/release/vaultly --out ../../../docs/engineering/benchmarks
```

It needs six to eight minutes, writes the result after every scenario, and exits with 1 when
an answer differs from the expected one. All stores are temporary, with made-up values. B05
opens a store that the released 1.2.4 wrote, from `vaultly-core/tests/fixtures`. B10 needs
more than Rust, and is left out with a note without it:

| Option | For |
|---|---|
| `--only B03,B04` | Some scenarios |
| `--platform binary=<PATH>`, `image=<TAG>`, `worker` | B10. Needs Node.js; `image` needs Docker, `worker` needs `npm ci` in `apps/platform` |
