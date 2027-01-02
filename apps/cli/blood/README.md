# Vaultly CLI and MCP in Blood

The Blood candidate includes the CLI, terminal interface, storage engine,
MCP server, approval service, providers and offline benchmarks. It runs
independently of the Rust executable. Published releases stay in place until
the [monorepo parity checks](../../../docs/engineering/15-blood-port.md)
pass on every release architecture.

**Use disposable test data only.** The candidate understands real Vaultly
files and can write them. Keep it out of your usual installation directory
and MCP client settings during evaluation.

## Build and try the offline demo

Run from the repository root on Linux x86-64. The development build uses
Clang 21, OpenSSL 3, libcurl, zlib, Brotli and libyaml with their development
headers. The SDK installer uses Python 3.12+, curl and Git. It checks the
download against [the pinned hashes](../../../scripts/blood/sdk.sha256).

```bash
work=$(mktemp -d)
python3 scripts/blood/sdk.py "$work/sdk"
export PATH="$work/sdk:$PATH"
export BLOOD_CC="$(command -v clang-21)"
blood pkg fetch
git diff --exit-code -- package.lock
blood check --frozen
blood lint --frozen
blood test --frozen --release
blood build vaultly.main --frozen --release -o "$work/vaultly"
mkdir -m 700 "$work/home"
(
  cd "$work/home"
  env -i HOME="$PWD" TMPDIR="$PWD" VAULTLY_DIR="$PWD/unused" "$work/vaultly" version
  env -i HOME="$PWD" TMPDIR="$PWD" VAULTLY_DIR="$PWD/unused" "$work/vaultly" capabilities
  env -i HOME="$PWD" TMPDIR="$PWD" VAULTLY_DIR="$PWD/unused" "$work/vaultly" demo
)
```

Run `vaultly demo --practice` from the private build in a terminal to
practice reviewing a fictional request. It needs no store or provider.

The eight-step demo builds a temporary repository and store, exercises
approval and deployment with simulated providers, and checks replies and
records for accidental disclosure. Add `--step` to pause between steps.
The separate `snapshot_demo.main` test program exercises the old read-only
four-tool synthetic snapshot. It is excluded from release archives.

## Implementation

| Area | Starting points |
|---|---|
| Arguments, dispatch and terminal | [main](src/main.blood), [argument data](src/cli_data.blood), [terminal](src/tui_session.blood) |
| MCP and capability fingerprints | [MCP server](src/server.blood), [tool dispatch](src/rpc_tools.blood), [registry](src/contract.blood), [contract checker](sync_contract.py) |
| On-disk state and integrity | [files](src/files.blood), [private permissions](src/private_files.blood), [storage](src/storage.blood), [audit](src/audit.blood), [session](src/session.blood) |
| Authorization and recovery | [policy loading](src/load_policy.blood), [approvals](src/approvals.blood), [snapshots](src/snapshots.blood), [keychain](src/keychain.blood) |
| Program selection and pinning | [programs](src/programs.blood), [program fingerprints](src/pins.blood) |
| Network clients | [shared request handling](src/request.blood), [Platform client](src/platform_http.blood) |
| Structured imports | [file formats](src/import_text.blood), [YAML traversal](src/import_yaml.blood) |
| Deployments and transfers | [adoption](src/adoption.blood), [preflight](src/preflight.blood), [target execution](src/target_exec.blood), [transfers](src/transfer.blood) |
| Local services | [phone API](src/phone_http.blood), [phone presentation](../phone), [Unix broker](src/broker_server.blood) |
| Measurements | [benchmark entry](src/bench_main.blood), [scenario checks](../../../scripts/blood/benchmarks.py) |

Blood implements the operations, authorization decisions, serialization,
redaction and output. The [FFI declarations](package.blood) identify the C
adapters. [crypto.blood](src/crypto.blood) calls OpenSSL directly for the existing
authenticated file format and passkey verification. The [build scanner](src/build_scan.blood)
uses Blood's gzip decoder and calls libbrotli directly with bounded output
buffers. Blood derives the OS store entry names and checks executable
ownership and permissions. The C adapters handle native calls such as
Windows access checks, process launch and OS store access. The portable build uses
[locked native sources](native.lock.json) and the target's system libraries.
Linux loads Secret Service only when needed.

The Platform and provider clients share one Blood request path. It prepares
the method, headers, body framing and timeout, limits responses to 64 MiB
and keeps the response bytes in a wipeable buffer. Libcurl handles the
transfer. Libyaml parses a document and emits nested fields. Blood requires
a single mapping and limits each nested field to 64 levels and 65,536
expanded nodes. Traversal uses node numbers, so repeated aliases do not
require copies of the scalar data.

The user-facing server runs as `vaultly mcp`. The parity suite tests both
that path and `mcp.main`. It also builds separate simulator executables
for loopback providers, a broker and a browser with virtual passkeys. These
programs belong only in a private test directory. The release verifier
checks the executable and installs the archive in a temporary home before
comparing behavior with Rust.

## Keeping the reference contracts in sync

The [pinned Git reference](../../../scripts/blood/reference.py) contains
the original Rust capability definitions. A [test adapter](../../../scripts/blood/reference/clap.rs)
exports its Clap command grammar. `sync_cli.py` reads the
command factory without invoking any of the commands. `sync_contract.py`
compares each MCP definition with its public fingerprint. Generated data
also covers help, completions, character tables, MIME types and phone assets.

From the repository root, build a separate comparison tree with Git history,
patch, Rust stable and the locked crates available. These commands verify
the generated sources and run the reference documentation tests.

```bash
work=$(mktemp -d)
bash scripts/blood/reference.sh "$work/ref"
export CARGO_TARGET_DIR="$work/ref/probe-target"
python3 scripts/blood/check_sources.py "$work/ref/standard/vaultly"
python3 apps/cli/blood/syntax_parity.py "$work/ref/harness"
```

`syntax_parity.py` compares the CLI parsers, including
options, help and the text of error messages. Checks require redaction of
unexpected positional values on commands with sensitive inputs. The test
feeds made-up arguments into the two parsers. It never invokes a command handler or
opens a vault. The [workspace guide](../../../docs/engineering/15-blood-port.md) covers the full
candidate build, cross-platform verification and release requirements.
