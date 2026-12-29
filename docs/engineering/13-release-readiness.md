# 13. Release readiness

> These verdicts apply to the December 23 snapshot. The Blood port requires
> [verification of the exact release commit](15-blood-port.md#release-evidence)
> on each supported platform.

What could be released from this tree, what is missing, and which decisions belong to the
owner. State: 23 December 2026. Nothing was published, tagged, pushed or deployed.

## By component

| Component | Verdict | Why |
|---|---|---|
| Store, history, backup, restore | Ready for release | Format unchanged. A store made by the real 1.2.4 opens with value, expiry, history, trash and audit chain intact |
| Permissions, approvals, receipts | Ready for release | Covered by unit, contract, terminal and release-build tests |
| MCP server | Ready for release | Every tool checked against its contract; four real clients connected |
| CLI and terminal interface | Ready for release | Twelve differences for existing users, listed in the changelog under *Upgrading from 1.2.4*; the most visible is exit code 3 |
| Cloudflare deployments | **Requires live integration verification** | Only ever run against a simulated Cloudflare |
| GitHub Actions and Vercel copies | **Requires live integration verification** | The same |
| `vaultly broker` | Ready for controlled beta | Linux only, started by hand. Deploys Pages and Netlify, tried only against a simulated provider. Labelled experimental |
| macOS build | Requires owner verification | Compiled and tested only by the project's CI; the changes in this tree have not been through it |
| Platform (Docker) | Ready for release | The shared contract test passes on the binary and the image |
| Platform (Cloudflare) | Requires live integration verification | The same contract passes on the Worker with a local D1. Not deployed |
| Website | Requires owner verification | Builds and passes its checks. It describes 1.2.4, so it can go live before the release. A merge to `main` puts it online by itself once the parity run for it has passed (`deploy-web.yml`) |

## Before the next release

1. **Owner, with test accounts:** one Pages project, one Worker with a D1 migration, one
   GitHub copy, one Vercel copy. Follow [cloudflare.md](../../apps/cli/docs/cloudflare.md)
   exactly; every step that is unclear is a bug in the guide.
2. **CI on macOS** for this tree: open a pull request. A pushed branch alone starts no
   checks. The push already makes public which defects 1.2.4 has. One concerns permissions:
   four Cloudflare lists show an agent whether a vault that it may not see exists. Decide
   first whether that needs an advisory ([SECURITY.md](../../SECURITY.md)).
3. **Decide the version.** New commands and changed exit codes argue for 1.3.0.
4. **Review the new Linux build** (below). It is in `release.yml`, but only a real release
   run exercises the whole workflow.

### Known and not fixed

Found by the review of 23 December 2026. None of them leaks a value.

| What | Why it was left |
|---|---|
| A deploy creates a missing Pages project even when the target was adopted without `--create`. The preflight says so, but the approval text and `cli-reference.md` do not | Targets registered by hand rely on it: the owner decides |
| Preflight does not check R2 buckets or the name behind a D1 id. Such a deploy is refused after a one-time approval is used up | Needs the lookups of the provisioning step in the preflight |
| `backup --check` does not notice a vault that somebody removed from the backup file | A strict check could refuse real backups made after an interrupted deletion |
| A damaged `rate-limit.json` resets the limit of agents | Refusing instead could lock agents out for good, and who can damage the file can delete it |
| `mcp install --write` sorts the keys of an existing JSON file | Keeping the order changes how all of Vaultly writes JSON |
| The Worker's D1 audit index can skip events after its Durable Object was recreated | Nothing reads the index yet |
| The broker stops after 120 minutes | A longer session keeps the key in memory longer: the owner decides |

## At the release

A test (`docs::one_released_version_is_stated_everywhere`) fails until all of these agree:

| Where | What |
|---|---|
| `apps/cli/rust/Cargo.toml` | The version; then `cargo +stable check` updates the lock file |
| `apps/cli/CHANGELOG.md` | `## [Unreleased]` becomes the version with a date |
| `capability.rs` | `UNRELEASED` becomes the version for the five new tools |
| Documentation tables | `UPDATE_DOCS=1 cargo +stable test -p vaultly docs::` |
| After publishing: `README.md`, `apps/web/src/app/page.tsx`, the website's changelog, `Formula/vaultly.rb`, the sentence at the top of `mcp-tools.md` | The new version, and for the formula the checksum that the release job prints |

After publishing, the "not released yet" section of the README moves up into the main text,
the setup loses `human approve`, and the website's tool list grows. The tests name each
place.

## The Linux build

**Finding.** The released 1.2.4 prints this at every start on Ubuntu 22.04, Debian 12 and
systems compatible with RHEL 9, and then works normally:

```text
vaultly: /lib/x86_64-linux-gnu/libc.so.6: weak version `GLIBC_2.39' not found (required by vaultly)
```

**Cause.** `release.yml` builds on `ubuntu-latest`. The compiler's signature in the released
file is that of Ubuntu 26.04 (GCC 15.2.0-16ubuntu1). The program needs glibc 2.34, plus two
functions from 2.39 that Rust uses when they exist (`pidfd_spawnp`, `pidfd_getpid`). The
loader complains about the missing optional ones.

**Why it matters more next time.** The label `ubuntu-latest` moves on its own. A future image
can add a *required* newer version, and then the program does not start at all on older
systems. No check would notice. Switching the label to `ubuntu-22.04` is not a way out:
GitHub retires that image on 17 April 2027
([announcement](https://github.com/actions/runner-images/issues/14254)).

**The fix.** `scripts/build-linux-release.sh` compiles the shipped binary in a Debian 12
container (glibc 2.36), pinned by digest, and `release.yml` uses it for Linux. The tests still
run on the runner itself. `package-release.sh` then refuses a Linux binary that names a glibc
newer than 2.34, optional functions included, so a newer requirement stops the release instead
of reaching users.

The container script went away with the Rust release path. The Blood build uses the
[locked sysroot](../../packages/release/sysroot.blood) and keeps the same 2.34 limit.

**Linux ARM64** (built after 1.3.0): an `ubuntu-24.04-arm` entry in the matrix uses the same script
and image, and `install-release.sh` knows `Linux/aarch64`. The CI runs the tests on the same
kind of machine. The first release with it is also the first run of that build.

## Supply chain

| Measure | State |
|---|---|
| Locked dependencies, `cargo deny` and `npm audit`, weekly update requests | There; `npm audit` and the update requests now also cover `packages/db` and the CI tools |
| Checksums | There, for every archive. They detect a damaged download, not a forged one |
| Signed build provenance | There since 1.2.4, checked by the installer when `gh` is signed in |
| Actions pinned by commit | There |
| Release built without a shared cache, without test features | There |
| SLSA | A hosted builder with signed provenance is what [Build Level 2](https://slsa.dev/spec/v1.1/levels) describes. Nobody has assessed it, so no level is claimed |
| Bill of materials | Missing. `cargo cyclonedx` or Syft in the build job, attested like the archive |
| Same bytes from two builds | Yes, from the same folder on one machine. Another machine was not tried |
| macOS signature and notarization | Missing. Needs a paid Apple account, so the owner decides |
| Homebrew | A formula that builds from source, updated by hand |

## The repository

There: licence, security policy with a private channel, contributing guide, architecture,
code owners, issue forms, pull request template. **Missing: a code of conduct.** It has to
name a person who receives reports; the owner has to choose that person before the file can
be written honestly.

## Commands that repeat the CI locally

```bash
cd apps/cli/rust
cargo +stable fmt --all -- --check
cargo +stable clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo +stable test --locked --workspace
cargo +stable test --locked -p vaultly --features test-hooks
cargo +1.89 check --locked --workspace --all-targets
cd ../../platform && cargo +1.99.1 test --locked && npm run test:worker
for kind in binary image worker; do npm run test:contract -- $kind; done
cd ../../packages/db && npm test && npm run check
cd ../../apps/web && npm run lint && npm run build
```
