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
│       ├── vaultly-core/       # storage, crypto, policy, scrubber, Cloudflare API
│       ├── vaultly/            # CLI + unix-only interactive terminal (TUI)
│       └── vaultly-mcp/        # MCP server (agent-safe tools over stdio)
├── docs/                       # user-facing reference docs & examples
├── website/                    # marketing site (Next.js)
├── ARCHITECTURE.md             # module map and design notes
├── CHANGELOG.md                # release notes; add entries under [Unreleased]
└── PLAN.md, NEXT-PLAN.md       # archived, completed plans (history only)
```

Open work is tracked in GitHub issues, not in the plan files.

The repository-level [AGENTS.md](../../AGENTS.md) carries the agent contract.

Version number lives in `rust/Cargo.toml` under `[workspace.package].version` and
is shared by all three crates via `version.workspace = true`.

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

---

## Build

From the `rust/` directory:

```bash
cd rust
cargo +stable build --locked            # debug
cargo +stable build --locked --release  # optimized (LTO + strip, see workspace profile)
```

## Test

```bash
cd rust
cargo +stable test --locked --workspace                   # unit tests, MCP e2e, agent_gate, secret_boundary
cargo +stable test --locked -p vaultly --features test-hooks   # adds the end-to-end CLI suite
```

Two Cargo features exist only for tests:

- **`test-hooks`** (crate `vaultly`): compiles in `VAULTLY_ALLOW_NON_TTY_HUMAN`,
  which lets the end-to-end CLI suite (`crates/vaultly/tests/cli.rs`) drive
  human-only commands without a terminal or an owner approval. `cli.rs` has
  `required-features = ["test-hooks"]`, so plain `cargo test` skips it. The
  `agent_gate` suite runs in both configurations and checks that release
  builds keep human-only commands blocked. Never build a binary you will run
  with this feature.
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

## Lint

```bash
cd rust
cargo +stable clippy --locked --workspace --all-targets -- -D warnings
cargo +stable clippy --locked --workspace --all-targets --all-features -- -D warnings
```

Treat clippy warnings as errors — the CI job fails on warnings.

## Format

```bash
cd rust
cargo +stable fmt --all -- --check      # CI check
cargo +stable fmt --all                 # apply formatting
```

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

## Pull request checklist

- [ ] `cd rust && cargo +stable test --locked --workspace` and
      `cargo +stable test --locked -p vaultly --features test-hooks` pass.
- [ ] `cd rust && cargo +stable clippy --locked --workspace --all-targets --all-features -- -D warnings` is clean.
- [ ] `cd rust && cargo +stable fmt --all -- --check` is clean.
- [ ] Website changes: `npm run lint` and `npm run build` pass in `website/`.
- [ ] No raw-secret logging/printing added; agent-safe invariants preserved.
- [ ] Behavior/API changes covered by a test that fails on a plausible bug.
- [ ] User-facing changes reflected in the relevant docs (README, docs/) if applicable.
- [ ] `CHANGELOG.md` updated under `[Unreleased]`.

---

## Running the gate

The maintainer (`Main`) owns running the full workspace gate. After making
changes, do **not** run `cargo test`/`clippy`/`fmt` if instructed otherwise —
follow the task instructions for who runs verification.
