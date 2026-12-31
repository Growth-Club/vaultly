# Contributing to Vaultly

Start with the [agent contract](../../AGENTS.md). Use temporary directories,
synthetic credentials and simulated providers for development. Report
security issues privately as described in [SECURITY.md](../../SECURITY.md).

## Repository layout

| Component | Code |
|---|---|
| CLI, core, MCP server, terminal and offline benchmarks | [blood](blood), [architecture](ARCHITECTURE.md) |
| Phone approval interface | [phone](phone) |
| Website and interactive controls | [apps/web](../web/README.md) |
| Native Platform, Worker and Cloudflare adapter | [apps/platform](../platform/README.md) |
| D1 registry and migrations | [packages/db](../../packages/db/README.md) |
| Shared JSON and WebAssembly host code | [wire](../../packages/wire), [wasm](../../packages/wasm) |
| Reproducible builds and parity checks | [scripts/blood](../../scripts/blood), [release tools](blood/release) |

## Prerequisites

Run the examples from the repository root. Enable the hooks once per clone.

```bash
git config core.hooksPath .githooks
```

[workspace.blood](../../workspace.blood) pins the compiler. Follow the
[workspace guide](../../docs/engineering/15-blood-port.md#run-the-checks-locally)
to install it in a private directory and prepare native headers, LLVM,
the WASM tools and npm dependencies. The [CLI build guide](blood/README.md)
covers the smaller set of dependencies for a local demo.

## Build and test

Use a new output directory. The first fetch populates the SDK's dependency
cache. Check that it leaves the committed package lock untouched.

```bash
work=$(mktemp -d)
blood pkg fetch
git diff --exit-code -- package.lock
blood pkg fetch --frozen
blood check --frozen
blood lint --frozen
blood test --frozen
blood test --frozen --release
blood build vaultly.main --frozen --release -o "$work/vaultly"
```

For a clean test run, use `BLOOD_NO_VERDICT_CACHE=1`. Linux CI also runs
`blood test --frozen --asan` and `blood test --frozen --ubsan`. Keep the
compiler's sanitizer runtime installed alongside Clang. The [parity
suite](../../docs/engineering/15-blood-port.md#cli-mcp-and-storage) uses
a release archive, private install root and separate provider simulators.
It compares the CLI, both MCP entry points, encrypted stores, migration,
the terminal and the offline demo. The phone test uses virtual passkeys.

Use `npm run --prefix apps/web lint` and `bash scripts/blood/website.sh`
for site changes. See [Platform development](../platform/README.md#development)
for the native, Worker and Docker commands. Run the [registry and migration
checks](../../packages/db/README.md#commands) after a database change.

## Reference and documentation

The [reference exporter](../../scripts/blood/reference.py) needs the pinned
commit in local Git history. It restores the original sources to a private
directory. The unmodified release programs and instrumented test harness
have separate Cargo build directories. Use `cargo +stable` with rustup for
the reference and leave the global toolchain unchanged.

```bash
bash scripts/blood/reference.sh "$work/ref"
export CARGO_TARGET_DIR="$work/ref/probe-target"
python3 scripts/blood/check_sources.py "$work/ref/standard/vaultly"
python3 apps/cli/blood/syntax_parity.py "$work/ref/harness"
```

The source checks compare the generated command grammar, tool schemas,
MIME and Unicode data, phone assets and historical fixtures. They also
check the public documentation tables, workflow coverage and website.
To regenerate the reference tables, use the temporary harness and point
it at the checkout explicitly.

```bash
export VAULTLY_SOURCE_TREE="$PWD"
(
  cd "$work/ref/harness"
  UPDATE_DOCS=1 cargo +stable test -p vaultly docs::
)
git diff --check
```

## Changing a tool or command

- Keep the [tool registry](blood/src/contract.blood), [argument data](blood/src/cli_data.blood)
  and [dispatch](blood/src/rpc_tools.blood) in sync. The comparison tests
  deliberately fail on an unreviewed change to the public contract.
- Put authorization in the shared engine. Cover permitted and refused
  operations, audit entries, receipts and redacted output in tests.
- Never expose an arbitrary command, provider request or stored value
  through an agent tool. Check both success and failure paths.
- Preserve existing JSON field names, exit statuses and on-disk formats.
  Document intended compatibility changes in the changelog.

## Benchmarks and release checks

Run the [benchmark and Platform checks](../../docs/engineering/15-blood-port.md#platform-database-website-and-benchmarks)
after building a private candidate and its Worker. The suite requires all
ten scenarios, including concurrent writers and the largest store fixture.

The [version reader](../../scripts/blood/cli_version.py) reads the constant
in the CLI contract. Keep release notes, public commands, tool versions and
the website consistent. A passing pull request is followed by a separate
check on the exact main commit. See [release evidence](../../docs/engineering/15-blood-port.md#release-evidence)
before tagging. A published release is never replaced. A correction gets a
new version.

## Pull request checklist

- [ ] Frozen check, lint and workspace tests pass.
- [ ] Updated behavior has a regression test using disposable state.
- [ ] Output and logs remain free of sensitive values.
- [ ] The relevant Platform, database or website tests pass.
- [ ] Public documentation and changelog match the change.
- [ ] The hooks pass without bypasses or AI attribution.
