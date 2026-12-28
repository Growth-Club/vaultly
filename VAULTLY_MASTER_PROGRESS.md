# Vaultly master progress

> This record predates the Blood port. For the current source layout, build
> commands and release checks, see the [Blood workspace guide](docs/engineering/15-blood-port.md).

Working record of the product, engineering and research pass of 20 to 23 December 2026. It
is written so that another engineer or agent can continue without the conversation. The
details are in [`docs/engineering/`](docs/engineering/); start with
[14, the founder summary](docs/engineering/14-founder-summary.md).

Status words: Pending, Investigating, Already implemented, Implementing, Implemented and
tested, Implemented but unverified, Blocked, Deferred with justification.

## Where things are

| Item | Value |
|---|---|
| Repository | `Growth-Club/vaultly`, branch `feature/approved-operations` |
| Starting commit | `a7ee793` (10 commits after `v1.2.4`) |
| State of the work | One local commit on that branch. Nothing pushed, published or deployed |
| Phase | 7, final verification: finished |
| Next exact action | For the owner: see [Next](#next) |

## Tasks

| Task | Status | Left |
|---|---|---|
| T01 Agent contract | Implemented and tested | |
| T02 Identities and permissions | Implemented and tested | |
| T03 Isolation | Documented and measured. The broker is experimental, Linux only | A third OS user for repository scripts |
| T04 Approvals | Implemented and tested | |
| T05 Projects and environments | Implemented and tested | |
| T06 Lifecycle and recovery | Implemented and tested | Rotation at a provider |
| T07 Deployments | Implemented but unverified against a live Cloudflare account | One real deployment with a test account |
| T08 Providers and copies | Implemented but unverified against live GitHub and Vercel. New providers: deferred, see [09](docs/engineering/09-provider-integrations.md) | |
| T09 MCP and agents | Implemented and tested. Four real clients connected | Cursor, VS Code, Zed, Claude Desktop |
| T10 CLI and terminal | Implemented and tested on Linux | macOS, through CI |
| T11 Audit and receipts | Implemented and tested | |
| T12 Platform | Contract test for binary, image and Worker: implemented and tested. Team features: deferred until teams ask | |
| T13 Release and repository | Checks and templates: implemented and tested. Release workflow: proposal only | The owner's review |
| T14 Website and documents | Implemented and tested | |

[07](docs/engineering/07-implementation-tracker.md) has, for each task, what was done, the
names of the tests, and what is missing.

## Baseline, before any change

A clean checkout of `a7ee793` on Linux x86-64, `cargo +stable` 1.99.1, Node 22.13.0, Docker
29.10.1. No real vault, credential store or provider account was used, then or later.

| Check | Result |
|---|---|
| `cargo +stable test --locked --workspace` | 465 passed, 0 failed, 1 ignored |
| `cargo +stable test --locked -p vaultly --features test-hooks` | 80 passed |
| `fmt`, `clippy`, `cargo +1.89 check` | clean |
| Platform `fmt`, `clippy`, `test`; Worker `test:worker`, `check:worker` | clean, 25 passed; passed |
| `packages/db` `test`, `check`; `apps/web` `lint`, `build` | passed |

There were no failing tests before this work. The ignored test talks to a real credential
store, so it stayed ignored.

## Final state

All on Linux x86-64, 23 December 2026, after the production review of the same day (its
fixes are in the changelog, what it left open in
[13](docs/engineering/13-release-readiness.md#known-and-not-fixed)). The last three rows and
`packages/db` `check` are from before that review and were not repeated.

| Check | Result |
|---|---|
| `cargo +stable test --locked --workspace` | 583 passed, 0 failed, 1 ignored (the same one) |
| `cargo +stable test --locked -p vaultly -p vaultly-mcp --features test-hooks` | 172 passed, 0 failed |
| `fmt`, `clippy` with warnings as errors, `cargo +1.89 check` | clean |
| Platform `fmt`, `clippy`, `test`; Worker `test:worker`, `check:worker` | clean, 25 passed; passed |
| Platform contract on the service, the image and the Worker | 799, 799 and 889 checks passed |
| `packages/db` `test`, `check`; `apps/web` `lint`, `build` | passed |
| `isolation-check.sh`: three OS users in a container | 12 of 12 as expected |
| Benchmarks B01 to B10 | 151 expectations, all met ([results](docs/engineering/benchmarks/results.md)) |
| Old and new output check on 240,000 random texts | identical |

Not run: macOS, a real provider, a real credential store, a release.

## Findings

Defects found by reading and by running the program. All are fixed, each with a test unless
it is a text.

**In code after 1.2.4, never released** (commit #49)

- A Pages deployment changed the project's bindings before the build was searched for stored
  values, wrote the production database into preview as well, and sent the project's
  variables back to Cloudflare.
- The script `wrangler:pages-deploy` published without that search, and with the `run`
  permission alone.
- `vaultly cf pages-bindings` printed whole answers of the API, values of variables included.

**In 1.2.4**

- `vercel_env_sync` without a target wrote to production without saying so.
- A deployment counted as successful as soon as Cloudflare had accepted the upload.
- Four Cloudflare lists opened a vault before checking the permission, so their answers
  showed whether it exists. Setting a label with `cf_account_label` checked `write` only.
- `rotate` could replace a Cloudflare or Vercel token with a random value that cannot work.
- A backup could not be restored on a new machine.
- Processes that waited for a busy store gave up, and an unlock during that time reported
  tampering. Long lists made the output check slow ([10](docs/engineering/10-performance-report.md)).
- On Linux without a credential store, `human approve` blocked every owner command.
- `vaultly init` refused to reset a store that had been in use: it took several of Vaultly's
  own files, such as the rate limit, for somebody else's.
- `install.sh` could never install completions, and `vaultly … | head` ended in a crash report.
- The website showed output that the program does not print, and overflowed on phones.

**In this change, found while reviewing it**

- An older copy of the approvals file brought back an approval that the owner had revoked.
- A deny rule for every agent stayed on a new agent after the owner had removed it.
- Vault deletion was offered for approval although no tool can request it.
- One failed connection ended the broker, and one agent could take all its connections.
- The first version of the new store lock let a process with a loop overtake a waiting one
  up to 12 times. Two storage tests failed because of that on a slow disk.
- The search index kept the endings of stored values in memory that was not wiped.

**In a test that was there before**

- `ttl_expiry_wipes_key_from_memory` failed when saving a credential took longer than its
  session of 50 milliseconds, which happens on a busy disk.

## Decisions

The reasons are in [06](docs/engineering/06-proposed-architecture.md).

- The registry in `capability.rs` is the only description of the agent tools. The server is
  generated from it, and tests compare every document with it.
- An approval never covers reading a value, administration or deleting a vault, and it is
  bound to everything that matters about the call.
- A deployment succeeded only when the provider confirmed it. "Submitted" and "not verified"
  are states of their own.
- The same OS user stays the default. Real separation needs a second user (the broker).
- No generic HTTP proxy, no library, no desktop app, no Windows version now.
- The Platform keeps its size until somebody uses it.

## Files

`git diff --stat a7ee793` shows everything. The largest parts:

| Where | What |
|---|---|
| `apps/cli/rust/crates/vaultly-core/src/` | `capability`, `approval`, `receipt`, `review`, `pattern_index`, `sandbox`, `engine/{operations,preflight,pages,health,project}` are new; `policy`, `engine`, `vault`, `scrubber`, `deploy` changed |
| `apps/cli/rust/crates/vaultly-mcp/src/` | `tools`, `broker`, `contract_tests` are new; `lib` changed |
| `apps/cli/rust/crates/vaultly/` | `access`, `reports`, `clients`, `projects`, `demo`, `docs` and three test files are new; `main`, `tui` changed |
| `apps/cli/rust/crates/vaultly-bench/` | The benchmarks |
| `apps/cli/docs/`, `docs/engineering/` | `clients.md`, `recovery.md`, 14 engineering documents, the benchmark results |
| `apps/platform/scripts/contract-test.mjs`, `apps/web/`, `.github/` | Contract test, pages, checks and templates |

## Repeat the checks

[13](docs/engineering/13-release-readiness.md#commands-that-repeat-the-ci-locally) has the
commands of the CI, [08](docs/engineering/08-benchmark-results.md#repeat-it) those of the
benchmarks.

## Blockers

None for local work. These need the owner: test accounts at Cloudflare, GitHub and Vercel, a
pull request for the macOS checks, a review of the proposed release workflow, a contact for
the code of conduct.

## Next

1. Read the commit. The macOS checks need a pull request; a pushed branch alone starts
   none. Pushing publishes the list of defects in 1.2.4 above, so plan the release first.
   Merging to `main` also puts the website online.
2. Deploy one Pages project and one Worker with a D1 migration to a test account, following
   [cloudflare.md](apps/cli/docs/cloudflare.md).
3. Decide about the release workflow and the version
   ([13](docs/engineering/13-release-readiness.md)).
