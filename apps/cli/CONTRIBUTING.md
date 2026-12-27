# Contributing to Vaultly

Thanks for helping out. This guide covers the developer workflow for the Rust
workspace: building, testing, linting, code style, and what a PR should look
like.

Found a vulnerability? Do not open a public issue; follow
[SECURITY.md](../../SECURITY.md) to report it privately.

---

## Repository layout

This app lives in the `vaultly` monorepo under `apps/cli/`. Paths below are
relative to that directory.

```
apps/cli/
├── rust/
│   ├── Cargo.toml              # workspace: version, shared deps, release profile
│   └── crates/
│       ├── vaultly-core/       # storage, crypto, policy, scrubber, providers
│       ├── vaultly/            # CLI + unix-only interactive terminal (TUI)
│       ├── vaultly-mcp/        # MCP server over stdio
│       └── vaultly-bench/      # ten scenarios with made-up data; never released
├── docs/                       # user-facing reference docs & examples
├── scripts/                    # release packaging, installer, isolation check
├── ARCHITECTURE.md             # module map and design notes
├── CHANGELOG.md                # release notes; add entries under [Unreleased]
└── PLAN.md, NEXT-PLAN.md       # archived, completed plans (history only)
apps/web/                       # the website (Next.js)
apps/platform/, packages/db/    # the optional team service and its schema
```

Open work is tracked in GitHub issues, not in the plan files.

The repository-level [AGENTS.md](../../AGENTS.md) carries the agent contract.

Version number lives in `rust/Cargo.toml` under `[workspace.package].version` and
is shared by all crates via `version.workspace = true`.

---

## Prerequisites

- Rust toolchain: stable, **MSRV 1.89** (the locked Linux dependencies need
  it). Every crate inherits the workspace `rust-version`, so an older
  toolchain fails with a clear "requires rustc 1.89" error. The workspace
  targets `edition = "2021"`. Use `cargo +stable` so a pinned older default
  toolchain does not get in the way, and leave your global default unchanged:

  ```bash
  rustup toolchain install stable
  ```

Then turn on the repository's Git hooks, once per clone:

```bash
git config core.hooksPath .githooks
```

| Hook | What it checks |
|---|---|
| `pre-commit` | Formatting, whitespace and lint of the files you commit; a few seconds |
| `commit-msg` | No AI attribution, such as a `Co-Authored-By` line for an assistant |
| `pre-push` | Clippy and the tests of every part you changed; a few minutes |

CI runs the same checks and more, so a skipped hook only delays the answer.

---

## Build

From the `rust/` directory:

```bash
cd rust
cargo +stable build --locked            # debug
cargo +stable build --locked --release  # optimized (LTO + strip, see workspace profile)
```

### Preparing a clean offline build

Use the same host platform, stable toolchain and Cargo cache for both steps.
From the repository root, while connected, populate Cargo's source cache for
the CLI, MCP server and optional self-hosted service. Each workspace has a
separate lockfile. Repeat this step when either lockfile changes.

```bash
host=$(rustc +stable --print host-tuple)
cargo +stable fetch --locked --target "$host" --manifest-path apps/cli/rust/Cargo.toml
cargo +stable fetch --locked --target "$host" --manifest-path apps/platform/Cargo.toml
```

Once offline, use `--frozen` to check for missing sources before compiling.
An empty target directory keeps this check separate from any previous build.
Cached binaries alone cannot supply missing crate sources. Building both
workspaces requires Rust 1.99 or newer for the self-hosted service.

```bash
(
  set -eu
  host=$(rustc +stable --print host-tuple)
  for manifest in apps/cli/rust/Cargo.toml apps/platform/Cargo.toml; do
    cargo +stable fetch --frozen --target "$host" --manifest-path "$manifest"
  done
  output=$(mktemp -d)
  echo "Native builds in $output"
  cargo +stable build --frozen --target-dir "$output/cli" \
    --manifest-path apps/cli/rust/Cargo.toml -p vaultly -p vaultly-mcp
  cargo +stable build --frozen --target-dir "$output/platform" \
    --manifest-path apps/platform/Cargo.toml
)
```

## Test

```bash
cd rust
cargo +stable test --locked --workspace                        # everything that needs no test feature
cargo +stable test --locked -p vaultly --features test-hooks   # adds the end-to-end CLI suites
```

To see the program work without a store of your own, run
`cargo +stable run --locked -p vaultly -- demo`.

Two Cargo features exist only for tests:

- **`test-hooks`** (crate `vaultly`): compiles in `VAULTLY_ALLOW_NON_TTY_HUMAN`,
  which lets the end-to-end suites (`cli.rs`, `access.rs`) drive owner commands
  without a terminal, and `VAULTLY_TEST_PROVIDER` / `VAULTLY_TEST_PROGRAMS`,
  which point providers and programs at a simulation on the loopback
  interface. Plain `cargo test` skips those suites. `agent_gate` and
  `owner_terminal` run in both configurations and check the gates of a release
  build. Never build a binary you will use with this feature.
- **`insecure-test-kdf`** (crate `vaultly-core`): lowers the PBKDF2 iteration
  count of new stores to 1,000 so the integration tests that spawn the real
  binaries stay fast. It is enabled only through the `[dev-dependencies]` of
  `vaultly` and `vaultly-mcp`, which Cargo never applies to `cargo build` or
  `cargo install`; the count is recorded in `config.json`, and a normal build
  refuses such a store. Never enable it for a shipped binary.

Test counts change with every commit and depend on the platform; list them
with `cargo +stable test --locked --workspace -- --list`. Tests must not touch
real credential stores: the Linux Secret Service round-trip test is
`#[ignore]`d and uses a synthetic key scoped to a temporary directory.

Unit tests are colocated in each module under `#[cfg(test)]` and cover crypto
round-trips, sanitization, audit-chain integrity, restore validation, fuzzing of
malformed vaults, and cross-crate behavior.

## Benchmarks

`vaultly-bench` runs whole scenarios against a release build and compares each
answer with the expected one. Run it before and after a change to storage, the
output check or the policy. All of it needs about ten minutes, one scenario a few
seconds to a minute:

```bash
cd rust
cargo +stable build --release --locked -p vaultly -p vaultly-bench
target/release/vaultly-bench --vaultly target/release/vaultly --only B03,B04
```

## Lint

```bash
cd rust
cargo +stable clippy --locked --workspace --all-targets -- -D warnings
cargo +stable clippy --locked --workspace --all-targets --all-features -- -D warnings
```

Treat clippy warnings as errors — the CI job fails on warnings. The lints beyond
clippy's defaults are in `[workspace.lints]` in `rust/Cargo.toml`: among them, no
`unwrap()` outside tests, a `SAFETY` comment on every `unsafe` block and a
`reason` on every `#[allow]`.

## Format

```bash
cd rust
cargo +stable fmt --all -- --check      # CI check
cargo +stable fmt --all                 # apply formatting
```

## Documentation

Tables between `<!-- generated: … -->` markers come from the code, and tests
compare tool names, tool counts, error codes and every `vaultly …` command in
the documents with the program. After changing a tool or a command:

```bash
cd rust
UPDATE_DOCS=1 cargo +stable test -p vaultly docs::
```

---

## Adding an agent tool

1. Describe it in `vaultly-core/src/capability.rs`: permission, effect, how it
   handles credentials, audit events, errors, input and output.
2. Add its function to `vaultly-mcp/src/tools.rs`. The authorization belongs in
   the engine, not there.
3. Give `contract_tests.rs` an example call. The suite then checks that it is
   refused without its permission, works with nothing else, writes its audit
   events and returns no stored value.
4. Write the documentation tables again, as above.

No tool may return a stored value, or take a command, URL, header or request
body.

---

## Code style

- **Rust idiom**: `Result` / custom `VaultError` from `vaultly-core`, not panics
  or `unwrap` in production paths (tests may opt out).
- **Security first**: never log, print, or return raw secret values. Secret
  material is wrapped in `zeroize::Zeroizing` and scrubbed from all command
  output. The `ReadValue`/admin operations are intentionally excluded from
  default agent policies.
- **Serde shape**: wire formats use `#[serde(rename_all = "camelCase")]`
  (e.g. `authTag`, `updatedAt`) — keep the JSON contract stable across crates.
- **Follow existing patterns**: reuse the established modules/helpers instead of
  adding a second convention alongside them.
- **Keep secrets out of docs**: docs (this directory, README, examples) never
  include real credentials and never imply an agent can read a raw secret value.

---

## Cutting a release

For maintainers. Everything up to the tag is an ordinary pull request.

1. Set `version` in `rust/Cargo.toml`, run `cargo +stable check` so that
   `Cargo.lock` follows, and give the `[Unreleased]` section of the changelog
   the version and date. Replace `UNRELEASED` in the tool list of
   `vaultly-core/src/capability.rs` with the version and write the
   documentation tables again.
2. After the merge, tag that commit of `main` as `vX.Y.Z` and push the tag. The
   [release workflow](../../.github/workflows/release.yml) runs both test
   suites on Linux and macOS, builds the archives with an explicit toolchain,
   signs their provenance and publishes the release.
3. When it is out: update the install command in the README and on the
   website, the website's changelog, and `Formula/vaultly.rb` (the workflow's
   summary shows the values). The website then also has to list the new tools.
   A test fails while these name different releases.

A published archive is never replaced. A mistake gets a new patch release.

---

## Pull request checklist

- [ ] `cd rust && cargo +stable test --locked --workspace` and
      `cargo +stable test --locked -p vaultly --features test-hooks` pass.
- [ ] `cd rust && cargo +stable clippy --locked --workspace --all-targets --all-features -- -D warnings` is clean.
- [ ] `cd rust && cargo +stable fmt --all -- --check` is clean.
- [ ] Website changes: `npm run lint` and `npm run build` pass in `apps/web/`.
- [ ] No raw-secret logging/printing added; agent-safe invariants preserved.
- [ ] Behavior/API changes covered by a test that fails on a plausible bug.
- [ ] User-facing changes reflected in the relevant docs (README, docs/) if applicable.
- [ ] `CHANGELOG.md` updated under `[Unreleased]`.
