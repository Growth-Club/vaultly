# Architecture

The [Blood CLI package](blood/package.blood) builds the published program's
entry point, `vaultly.main`. It dispatches commands, the Unix terminal
interface and the MCP server. A private test build also exposes the server
as `mcp.main` so that the two entry points can be compared directly.

```text
CLI and terminal ──┐
                   ├── caller, session and authorization ── operation ── receipt
MCP over stdio ────┘                  │                        │
                            encrypted store and audit      providers
```

## Packages and modules

All paths in the following table start at [blood/src](blood/src).

| Area | Main files |
|---|---|
| Command grammar, parsing and dispatch | `cli_data.blood`, `cli_options.blood`, `main.blood` |
| Interactive terminal | `tui_session.blood`, `tui_input.blood`, `tui_terminal.blood` |
| JSON-RPC, sessions and tools | `server.blood`, `rpc_tools.blood`, `contract.blood` |
| Caller identity and permissions | `load_policy.blood`, `session.blood`, `gate.blood`, `policy.blood` |
| Approvals, audit entries and receipts | `approvals.blood`, `audit.blood`, `receipt.blood` |
| Encrypted files and recovery | `private_files.blood`, `storage.blood`, `restore.blood` |
| Scope of decrypted data and response checks | `material.blood`, `redactor.blood`, `scrubber.blood` |
| Deployment and scripts | `adoption.blood`, `preflight.blood`, `deploy.blood`, `target_exec.blood` |
| Program lookup and executable checks | `programs.blood`, `pins.blood` |
| OS store naming and HTTP requests | `keychain.blood`, `request.blood`, `platform_http.blood` |
| Import formats and nested YAML values | `import_text.blood`, `import_yaml.blood` |
| Approval web service and experimental Unix broker | `phone_http.blood`, `broker_server.blood` |
| Offline measurements | `bench_main.blood` |

The [phone UI](phone) defines the screens, available actions, request fields,
refresh behavior and passkey options in Blood. Its browser adapter handles
DOM events, Fetch and WebAuthn. The [wire package](../../packages/wire)
handles shared JSON.

Blood calls OpenSSL directly for authenticated file encryption and passkey
verification and libbrotli for compressed build artifacts. The
[C adapters](blood/package.blood) connect to operating-system services,
libcurl and libyaml. Blood selects the HTTP method, timeout and response
limit. For YAML, Blood checks the document shape and bounds alias expansion
before libyaml emits a nested value. The [Platform](../platform/README.md)
runs as a separate optional service.

## What happens in a call

1. The MCP server parses one JSON-RPC message and validates the arguments.
2. The server passes the configured identity to the shared engine. The
   command line uses `cli-agent` for agent operations.
3. The engine checks the rate limit, policy, target and any approval for
   the requested operation.
4. Before a consequential action it records the operation and intent.
   If the record cannot be written, the action stops.
5. The operation uses only the material it needs. The engine records the
   outcome and returns a structured result.
6. The redactor checks the response for stored values. If it cannot
   complete the check, the server withholds the answer.

## Rules the code keeps

- The [contract](blood/src/contract.blood) names each tool, its schema,
  permission and effects. Generated data is checked against the pinned
  reference before release.
- The shared engine enforces authorization for both front ends. It refuses
  an unreadable policy, an invalid seal or an unverifiable store.
- Approvals bind the operation to its arguments and current target state.
  The engine reconstructs the scope before accepting an approval.
- [Session keys](blood/src/session.blood) and [operation data](blood/src/material.blood)
  use `std.crypto.Secret`. Cleanup consumes the buffers and wipes them.
  Logs and responses must never contain credential values.

## Storage

Files and settings are described in [docs/config.md](docs/config.md). Each vault
has one encrypted file written atomically under a file lock. Store format 4
binds the file name, label and generation to its content. A seal
over the whole set detects files that were rolled back. The policy, approvals,
program pins and audit head are authenticated with keys derived from the vault
key, so only someone with the master password can write them.

## Deployment

A [target](blood/src/targets.blood) names one project in one account, with the digests of its
Wrangler config and package files. For **Pages**, Vaultly runs the build without
credentials, scans the output, uploads it and polls the deployment. For
**Workers** it runs the repository's `npm run deploy` with the target's scoped
credentials, then compares the live Worker with the config.
[docs/cloudflare.md](docs/cloudflare.md) has the details. A **Netlify** site is
handled like Pages, by [the Netlify publisher](blood/src/netlify_publish.blood) ([docs/netlify.md](docs/netlify.md)).

## Trust

Vaultly does not isolate programs of the same OS user from each other. The
[threat model](docs/threat-model.md) says what that means.

## Tests

From the repository root with the [build prerequisites](blood/README.md)
installed and the package cache populated, run the fast workspace checks.

```bash
blood check --frozen
blood lint --frozen
blood test --frozen --release
```

The [release verifier](../../packages/release/verify.blood) installs a private archive
and runs the same cases against the installed CLI and the unmodified reference.
Separate executables support provider, browser and broker simulations.
The test suite uses temporary stores and loopback providers. The ten
[benchmark scenarios](../../scripts/blood/benchmarks.py) exercise the finished
programs with synthetic data. Neither the benchmark nor the simulators ship
in the CLI archive.

## Releases

The [native verification matrix](../../.github/workflows/blood-parity.yml)
covers x86-64 and ARM64 Linux, Apple Silicon and Intel Mac. Published packages
stay in place until [the exact source commit passes](../../docs/engineering/15-blood-port.md#release-evidence).
The release job repeats the comparisons and checks the archive contents,
checksums, tool catalog and CycloneDX inventories before publication.
Windows has a separate experimental test build.
