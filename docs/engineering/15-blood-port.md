# 15. Blood workspace and release parity

The working tree builds the Blood applications. The last published release
remains in use while verification is pending. Compare the candidate with
the pinned pre-port sources using disposable stores and simulated providers.
**Switch releases only after the exact commit passes on the native runners.**

## What runs where

[workspace.blood](../../workspace.blood) pins the SDK and declares eleven
packages. [package.lock](../../package.lock) pins the upstream Blood packages
by Git commit and content digest. The build leaves the system toolchain alone.

| Package | Role | Host boundary |
|---|---|---|
| [vaultly](../../apps/cli/blood/README.md) | CLI, core, MCP, broker, terminal, phone service and benchmark runner | C adapters for operating-system APIs and native libraries |
| [phone_ui](../../apps/cli/phone) | Pairing and approval screens, allowed actions, refresh behavior, request fields and passkey options | JavaScript binds these to the DOM, WebAuthn and Fetch |
| [platform](../../apps/platform/blood) | Shared Platform model, validation and routing | Used by both service targets |
| [native](../../apps/platform/native) | Native HTTP service and durable event storage | Blood HTTP package and filesystem |
| [worker](../../apps/platform/cloudflare/blood) | Cloudflare API, and atomic receipt batches in WebAssembly | [Worker bindings](../../apps/platform/cloudflare/blood.mjs) handle Fetch, D1 and Durable Object storage |
| [registry](../../packages/db/blood) | D1 schema, baseline SQL and parameterized queries | [Existing migrations](../../packages/db/migrations) stay in place |
| [migration](../../packages/db/migration) | Emit baseline SQL or the registry's table, column and index definitions | [Drizzle adapter](../../packages/db/schema.cjs) maps the definitions to Drizzle objects |
| [website](../../apps/web/blood) | Static HTML, guides, release selection and site assets | Static templates, CSS and public assets |
| [controls](../../apps/web/controls) | Theme selection, demo playback and saved guide progress | Binaryen compiles WASM ahead of time for the existing Pages content security policy |
| [release](../../packages/release) | `vaultly-release`: builds, packages, checks and deploys everything above | Runs Clang, CMake, Docker, Wrangler, `gh` and curl as child processes |
| [wire](../../packages/wire) | Shared JSON handling | [WASM bridge](../../packages/wasm) connects the browser and Worker hosts to compiled exports |

The [reference exporter](../../scripts/blood/reference.py) reads the
pre-port Git commit `e0b3059f0d84661019805c1f89d274c2044fcc49` from local
history. A shallow clone needs that commit before the comparison can run.
The exporter places the original Rust programs, Next.js site and TypeScript
Worker outside the build inputs. The CLI and Platform builds use Blood
directly. See [CLI implementation notes](../../apps/cli/blood/README.md)
for the native libraries and generated tables.

## Run the checks locally

Use a clean checkout and run these examples in the same Bash shell from the
repository root. The following commands target Linux x86-64. The CI
[workflow](../../.github/workflows/blood-parity.yml) lists the native hosts
and package installation steps for each architecture.

Prepare Python 3.12+ with `cryptography` and `PyYAML`, Git, patch, curl, Clang and LLVM 21 with
LLD, CMake, Make, Perl, dpkg-deb, b3sum, shasum, Binaryen, Node 24 with npm,
Chrome, and the stable Rust toolchain through rustup. Development-mode CLI
tests also need headers for OpenSSL, libcurl, Brotli, zlib and libyaml.
The final image checks use a local Docker daemon. Downloads are limited to
build tools and dependencies. The tests create throwaway state and use
loopback services. Never point a test at an existing vault or account.

```bash
set -euo pipefail
work=$(mktemp -d)
python3 scripts/blood/sdk.py "$work/sdk"
export PATH="$work/sdk:/usr/lib/llvm-21/bin:$PATH"
export BLOOD_CC="$(command -v clang-21)"
export BLOOD_WASM_LD="$(command -v wasm-ld)"
blood pkg fetch
git diff --exit-code -- package.lock
blood pkg fetch --frozen
blood check --frozen
blood lint --frozen
blood test --frozen --release
for package in apps/web/scripts/browser apps/web packages/db apps/platform; do
  npm ci --prefix "$package" --ignore-scripts --no-audit --no-fund
done
```

The first fetch populates the SDK's local package store. Stop if resolution
changes the lock. The candidate builder also checks the lock independently.

[release-tool.sh](../../scripts/blood/release-tool.sh) builds `vaultly-release`
from [packages/release](../../packages/release). It runs every release and
deployment step below; `vaultly-release COMMAND --help` lists the options.

```bash
bash scripts/blood/release-tool.sh "$work/sdk" "$work/tool/vaultly-release"
export PATH="$work/tool:$PATH"
```

Two release helpers stay in Python because they run before a Blood compiler
exists: the [compiler installer](../../scripts/blood/sdk.py) and the
[version reader](../../scripts/blood/cli_version.py) used by the source
installer. The comparison suites also stay in Python and JavaScript, so that
the programs under test do not check themselves.
The compiler installer,
[native library builder](../../packages/release/native.blood) and
[Linux sysroot builder](../../packages/release/sysroot.blood)
verify their inputs against checked-in hashes, including cached downloads.

### CLI, MCP and storage

```bash
bash scripts/blood/reference.sh "$work/ref"
reference="$work/ref/standard"
CARGO_TARGET_DIR="$work/ref/probe-target" python3 scripts/blood/check_sources.py "$reference/vaultly"
CARGO_TARGET_DIR="$work/ref/probe-target" python3 apps/cli/blood/syntax_parity.py "$work/ref/harness"
vaultly-release candidate x86_64-unknown-linux-gnu \
  --sdk "$work/sdk" --cc clang-21 --workspace "$work/build" --cache "$work/downloads"
candidate="$work/build/candidate"
vaultly-release verify --reference "$reference" \
  --providers "$work/ref/probes" --source "$candidate" --dist "$work/checked" --phone
python3 apps/cli/blood/historical_parity.py "$work/ref" "$candidate/tests/vaultly-mcp"
vaultly-release reject-assets "$work/checked" "$candidate"
python3 scripts/blood/test_release.py
python3 scripts/blood/test_deploy.py
python3 scripts/blood/test_cli_version.py
python3 scripts/blood/test_install.py
```

`check_sources.py` compares the Blood sources under `apps/` and `packages/`
with the compiler's frozen workspace map. If a file is missing, check its
package's source directory and the member list in `workspace.blood`. The
check includes new files before they are staged.

The syntax checks exercise every command path through Clap and Blood without
dispatching any commands. They compare the selected command and explicit
option IDs, full help and version displays, error types and usage lines.
They compare SHA-256 digests of plain and ANSI-styled diagnostics, including
suggestions and line breaks. The terminal tests attach stdout and stderr
separately and exercise automatic, forced and disabled color. For commands
with sensitive fields the syntax test requires Blood to omit an unrecognized
positional value that Clap would echo. Public examples compare both output streams
and the exit code. The verifier uses the existing release installer in a
private directory.
It checks the installed executable, both MCP entry points, metadata and disk
interoperability, migrations, audit integrity, approvals, terminal interaction,
the broker, the offline demo and simulator-only provider flows. The historical
store check copies each of the two pre-port fixtures to a private directory.
It compares key names, history and trash metadata, writes a new synthetic entry
and reopens the result with the other implementation. For concurrent
storage checks, two Rust and two Blood MCP processes write to one disposable
store in four rounds. Both programs must reopen it and list all 16 key names.
The check also verifies the audit chain and one entry per write. Another
test starts eight MCP processes on one store, checks each reply and counts
the unlock, listing and lock events. Each server derives its own key outside
the exclusive transaction and rechecks the current store before accepting it.
The CLI shares its rate window across invocations. The MCP server and broker
keep a window for each agent in memory. Refusal pauses persist across processes.
The browser test uses virtual passkeys. The unmodified binaries live in
`ref/standard`. The separate `ref/harness` workspace supplies parser data
and builds simulator binaries in `ref/probes`. Keep their Cargo target
directories separate so the simulator always uses its private home.
The candidate's `tests` directory and benchmark runner stay outside the
two-file CLI archive.

### Optional ARM64 comparisons on a Linux x86-64 host

With `qemu-aarch64` on `PATH`, the offline tests can run the ARM64 Linux
programs against the x86-64 reference built above. The test runner passes
the candidate's sysroot to QEMU only for ARM64 ELF files. Provider tests
can still inspect the actual simulator executable before using it.

```bash
vaultly-release candidate aarch64-unknown-linux-gnu \
  --sdk "$work/sdk" --cc clang-21 --workspace "$work/arm64" --cache "$work/downloads"
(
  export VAULTLY_TEST_AARCH64_SYSROOT="$work/arm64/sysroot"
  arm="$work/arm64/candidate"
  cli=apps/cli/blood
  python3 "$cli/parity.py" "$reference/vaultly" "$arm/vaultly" "$arm/tests/snapshot-demo"
  python3 "$cli/desktop_parity.py" "$reference/vaultly" "$arm/vaultly"
  python3 "$cli/cli_parity.py" "$reference/vaultly" "$arm/vaultly"
  python3 "$cli/mcp_parity.py" "$reference/vaultly-mcp" "$arm/tests/vaultly-mcp"
  python3 "$cli/migration_parity.py" "$reference/vaultly-mcp" "$arm/tests/vaultly-mcp"
  python3 "$cli/historical_parity.py" "$work/ref" "$arm/tests/vaultly-mcp"
)
```

The terminal starts a second copy of the executable for `/version`. A
user-mode emulator can start the first process while the host kernel
cannot start its ARM64 child. Use an ARM64 machine or a full-system guest
for that comparison. Release verification runs directly on native hosts.

### Platform, database, website and benchmarks

```bash
bash scripts/blood/platform.sh "$reference" "$candidate"
node apps/platform/scripts/bundle-worker.mjs "$work/worker"
npm run --prefix apps/platform test:worker -- --bundle "$work/worker"
bash scripts/blood/website.sh "$work/ref/source/apps/web"
python3 scripts/blood/benchmarks.py "$candidate"
python3 scripts/blood/test_compose.py "$candidate/vaultly-platform" --sdk "$work/sdk"
vaultly-release image "$candidate/vaultly-platform" \
  --sdk "$work/sdk" --context "$work/image" --test --benchmark
```

Run the Platform suite first. It builds the WASM used by the Worker tests
and benchmark. It compares both native services on disposable data directories,
checks restarts and migration compatibility, and exercises the original and
compiled Worker against local D1 and Durable Object instances. It restarts
each Worker on its own storage, then checks an upgrade and a rollback in
separate fixtures. The second Worker must read the exact audit history and
vault registrations, recognize previously sent receipts and append the next
event. The bundle command is a local Wrangler dry run. The image check uses
a minimal build context with the Platform binary and notices. To check
the [source image](../../apps/platform/Dockerfile) as well, run the
following from the repository root. Its [context rules](../../.dockerignore)
include just the manifests, SDK installer, licenses and Platform build inputs.

```bash
docker build -f apps/platform/Dockerfile -t vaultly-platform:ci .
sh apps/platform/scripts/ci-image-smoke.sh vaultly-platform:ci
npm run --prefix apps/platform test:contract -- image vaultly-platform:ci
```

For a standalone Compose project, use the same target architecture as the
Docker host. This creates a new directory and leaves the service stopped.

```bash
vaultly-release image "$candidate/vaultly-platform" \
  --sdk "$work/sdk" --compose "$work/self-hosted"
```

The bundle contains `docker-compose.yml` and an isolated `image/` directory.
Its runtime settings match the [Platform project](../../apps/platform/docker-compose.yml).
No environment file or event log travels with the build. The owner supplies
the environment next to the Compose file using the
[self-hosting guide](../../apps/platform/README.md#self-hosted).

With the reference path, the site script builds the archived Next.js
site and a fresh Blood export with and without a release tag. It compares
desktop and mobile rendering, links, metadata, navigation, theme, copying
and guide progress. It checks the updated source-build instructions and
release text separately. Set `VAULTLY_EXTENDED_VIEWS=1` for the additional
viewport checks. Without the path, it tests both Blood variants on their
own. To build just the Blood site, run `bash apps/web/blood/build.sh`.
The validated result is in `apps/web/build/blood/site`.

The ten benchmark scenarios include the authorization, deployment, storage,
concurrency and Platform checks. B01 uses temporary stores and exercises
startup through the engine. Its measurements exclude owner prompts and real
keychain operations. Treat timing comparisons with previous reports accordingly.

## Release evidence

A candidate is eligible only for the exact source revision under test.
The read-only [Blood parity workflow](../../.github/workflows/blood-parity.yml)
builds Linux x86-64, Linux ARM64, Apple Silicon and Intel Mac artifacts.
The Intel build uses an Apple Silicon compiler and goes to an Intel runner
for verification. Each host compares the native Platform service with its
Rust reference, including recovery and storage interoperability. Linux
targets also check the container and the CLI's glibc ceiling of 2.34.

The Mac builds preserve the deployment targets of the v1.3.0 packages,
macOS 10.12 for Intel and 11.0 for Apple Silicon. The SDK emits address
waits for newer systems, so the [builder](../../packages/release/compile.blood)
redirects those imports to a [pthread implementation](../../apps/cli/blood/release/darwin_wait.c).
On Intel a [spawn adapter](../../apps/cli/blood/release/darwin_spawn.c) uses
the system directory action when present. On older systems a separate
thread changes its own directory before launching the child. Launch fails
if neither interface is available. The Mac tests check thread wake-ups,
timeouts and child directories, including the older Intel path. The
packager verifies the Mach-O deployment version. Running on a recent Mac
does not prove behavior on every historical version.

The final [archive check](../../packages/release/assets.blood) requires four archives,
four checksums, four CycloneDX inventories and one matching tool catalog.
Use a fresh directory containing just those files for an offline recheck.

```bash
vaultly-release assets "$work/four-targets"
```

The offline check cannot replace the native execution record. The
[selection check](../../packages/release/parity.blood) accepts only a successful
push run on `main` in this repository at the exact commit. A missing,
pending or failed evaluation blocks publication. There is no Rust build to
fall back to, so a tag from before the port cannot be released again.
A failed lookup or mismatched record stops the workflow. Pull request
artifacts never enter a release.

* The [release workflow](../../.github/workflows/release.yml) resolves the
  version tag and checks its ancestry. For a qualifying commit it calls
  the read-only parity workflow again, builds clean candidates, repeats
  the reference tests and checks each upload before merging the four.
  A failed recheck stops signing and publication. The verification job
  records one digest over the filenames and SHA-256 checksums of all 13
  assets and the installer. Signing and publication each download from
  the same run and check this digest independently before acting. The
  installer and asset names stay the same.
* The [Pages workflow](../../.github/workflows/deploy-web.yml) checks the
  commit it actually checks out, then validates the selected export before
  the production job gets it. The [Worker workflow](../../.github/workflows/deploy-worker.yml)
  remains manually triggered. For a verified commit it builds the WASM
  without production credentials, checks its digest, then exercises it
  with local D1 and Durable Objects before deployment. The Pages workflow
  also runs after a successful parity run of a push to `main`, because
  the site cannot go out before that. A manual run of either workflow
  fails when parity has not passed for the commit.
* Homebrew changes still require the existing review. The release summary
  for a verified build includes a proposed formula pinned to the four
  archive digests. To regenerate it locally, append `--formula FILE` to
  the offline check and give a new filename outside the release directory.

Test hooks, simulators and benchmark programs stay out of published assets.
The parity workflow has no release or deployment permissions.

Windows remains experimental. A Linux host with clang-21, LLD, the x86-64
MinGW-w64 POSIX compiler and binutils can build an x64 test executable
without changing the four release targets.

```bash
vaultly-release windows --sdk "$work/sdk" --workspace "$work/windows" \
  --cc clang-21 --cache "$work/downloads"
```

Windows has its own path rules and filesystem access lists. The Unix broker
and full-screen interface follow the reference platform restrictions.
Emulation is useful for checking the offline demo. Native host results are
required for platform claims. Automated parity uses no owner-mode commands,
live keychain, real provider account or production deployment.
