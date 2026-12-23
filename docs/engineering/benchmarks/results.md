# Benchmark results

Vaultly 1.2.4 at `a7ee793` with local changes, Linux 7.0.0-44-generic x86_64, 13th Gen Intel(R) Core(TM) i7-13620H, rustc 1.99.1 (58cf8f9c3 2026-10-13), load 85.76 on 16 processors. 2026-12-23 08:32 UTC

Written by `vaultly-bench`; do not edit. [How to read this](../08-benchmark-results.md)

| Scenario | Expectations met | Seconds |
|---|---|---|
| [B01 Time to the first useful agent operation](#b01) | 9 of 9 | 2.3 |
| [B02 Agent interface contract](#b02) | 7 of 7 | 31.6 |
| [B03 Permissions and their lifetime](#b03) | 16 of 16 | 1.6 |
| [B04 Approvals from request to revocation](#b04) | 23 of 23 | 1.3 |
| [B05 Credential lifecycle and recovery](#b05) | 22 of 22 | 1.6 |
| [B06 Deployments and their receipts](#b06) | 29 of 29 | 10.4 |
| [B07 Copies to GitHub Actions and Vercel](#b07) | 19 of 19 | 1.5 |
| [B08 MCP clients and context size](#b08) | 12 of 12 | 4.2 |
| [B09 Speed, size and concurrent use](#b09) | 11 of 11 | 248.6 |
| [B10 Self-hosted Platform](#b10) | 3 of 3 | 42.4 |

<a id="b01"></a>

## B01 Time to the first useful agent operation

An empty home directory and a release build. A person creates the vault and stores one credential at a terminal; then an MCP client connects and lists the names in the vault.

| Check | Expected | Actual | |
|---|---|---|---|
| The demo runs in an empty home directory | true | true | ok |
| Files the demo leaves behind | 0 | 0 | ok |
| `vaultly init` | true | true | ok |
| Typed password or value on the screen | false | false | ok |
| `vaultly add app DATABASE_URL` | true | true | ok |
| Typed password or value on the screen | false | false | ok |
| `vaultly mcp install` names the program | true | true | ok |
| The agent sees the name | true | true | ok |
| The agent sees the value | false | false | ok |

| Measured | |
|---|---|
| `vaultly demo`, which needs no setup | 1.268 s |
| Commands of the owner (`init`, `keychain store`, `add`, one to connect the client) | 4  |
| Answers typed in the two that ran here | 4  |
| Accounts or services needed | 0  |
| Programs to install | 1  |
| Size of the program | 15 MB |
| Running time of `init` and `add`, typing not counted | 547.43 ms |
| From starting the server to the first answer | 327.437 ms |

Limits:

- `keychain store` was not run, because it writes to the credential store of the operating system. The server got the password from its environment instead.
- A person's reading and typing time is not measured.

<a id="b02"></a>

## B02 Agent interface contract

Every tool is called over the real MCP session code: with arguments that work, with an unknown argument, and by an agent that may only list vaults. The answers, the audit log and the requests to the simulated provider are searched for the stored values.

| Check | Expected | Actual | |
|---|---|---|---|
| Tools that work with their example arguments | 42 | 42 | ok |
| Successful answers with structured content | 42 | 42 | ok |
| Tools that refuse an unknown argument | 42 | 42 | ok |
| Calls that worked without the permission they need | 0 | 0 | ok |
| Stored values found in answers, logs and provider requests | 0 | 0 | ok |
| The CLI and MCP list the same names | CLOUDFLARE_ACCOUNT_ID CLOUDFLARE_API_TOKEN SENTRY_AUTH_TOKEN STRIPE_SECRET_KEY VERCEL_TOKEN | CLOUDFLARE_ACCOUNT_ID CLOUDFLARE_API_TOKEN SENTRY_AUTH_TOKEN STRIPE_SECRET_KEY VERCEL_TOKEN | ok |
| Stored values in the CLI's answer | 0 | 0 | ok |

| Measured | |
|---|---|
| Tool calls | 126  |
| Average size of an answer | 705.754 bytes |

Limits:

- `vault_unlock` is left out because it reads the operating system's credential store.
- The contract tests of `vaultly-mcp` also compare every answer with its schema.

<a id="b03"></a>

## B03 Permissions and their lifetime

The four profiles, each limited to the staging vault, against every operation on two vaults. The expected table is written by hand from the documentation. Then grants that are limited, expired, denied, revoked, blocked or stopped, with a fixed clock.

| Check | Expected | Actual | |
|---|---|---|---|
| Decisions for the profiles that match the table | 112 | 112 | ok |
| An agent without an entry: write | allowed (built_in_default) | allowed (built_in_default) | ok |
| An agent without an entry: deploy | denied (not_granted) | denied (not_granted) | ok |
| Grant for one target and 30 minutes: that target | allowed (scoped_grant) | allowed (scoped_grant) | ok |
| The same grant: another target | denied (target_not_covered) | denied (target_not_covered) | ok |
| The same grant after 30 minutes | denied (grant_expired) | denied (grant_expired) | ok |
| A grant for the vault | allowed (vault_grant) | allowed (vault_grant) | ok |
| A deny rule next to the grant | denied (deny_rule) | denied (deny_rule) | ok |
| A blocked agent: list | denied (blocked) | denied (blocked) | ok |
| Unblocked: the grant is back | allowed (vault_grant) | allowed (vault_grant) | ok |
| The grant revoked | denied (not_granted) | denied (not_granted) | ok |
| The next deploy | policy_denied | policy_denied | ok |
| Local override without a granted operation | denied | denied | ok |
| Local override that claims everything: a granted operation | allowed | allowed | ok |
| Local override that claims everything: one never granted | denied | denied | ok |
| After the emergency stop: list vaults | policy_denied | policy_denied | ok |

| Measured | |
|---|---|
| One decision | 1.101 µs |

<a id="b04"></a>

## B04 Approvals from request to revocation

An agent without any grant and an owner, with a fixed clock that the scenario moves forward. Deployments go to the simulated provider.

| Check | Expected | Actual | |
|---|---|---|---|
| Deploy without an approval | policy_denied | policy_denied | ok |
| Deploy while the request is open | policy_denied | policy_denied | ok |
| The same request again is the same record | apr_fae6f6b66a44f551 | apr_fae6f6b66a44f551 | ok |
| The agent approves its own request | policy_denied | policy_denied | ok |
| The owner approves it once | ok | ok | ok |
| Another target | policy_denied | policy_denied | ok |
| The approved target | ok | ok | ok |
| A second time | policy_denied | policy_denied | ok |
| Deployments at the provider | 1 | 1 | ok |
| A one-time approval 61 minutes later | policy_denied | policy_denied | ok |
| Approving after a new commit | invalid_request | invalid_request | ok |
| Deploying another commit than the approved one | policy_denied | policy_denied | ok |
| Two deployments inside a 30-minute approval | ok ok | ok ok | ok |
| The owner revokes it | ok | ok | ok |
| The next deployment | policy_denied | policy_denied | ok |
| The agent withdraws a request | ok | ok | ok |
| Approving a withdrawn request | invalid_request | invalid_request | ok |
| The owner denies a request | ok | ok | ok |
| Approving a request after 25 hours | invalid_request | invalid_request | ok |
| Open requests before one agent is stopped | 20 | 20 | ok |
| The next request | rate_limit | rate_limit | ok |
| Usable approvals after the emergency stop | 0 | 0 | ok |
| Stored values in requests and logs | 0 | 0 | ok |

Limits:

- The owner's decision is a function call here. The password at a terminal is covered by the `owner_terminal` tests.

<a id="b05"></a>

## B05 Credential lifecycle and recovery

Expiry with a fixed clock, replacement, rollback, trash, encrypted export, backup and restore into an empty store, and a store written by an earlier release.

| Check | Expected | Actual | |
|---|---|---|---|
| Nine days before its expiry | expiring_soon | expiring_soon | ok |
| Twenty days before | valid | valid | ok |
| A day after | expired | expired | ok |
| After a replacement | replaced | replaced | ok |
| After a rollback the first value is back | true | true | ok |
| Deleted: still listed | false | false | ok |
| Restored from the trash | true | true | ok |
| A deploy with an expired token | credential_expired | credential_expired | ok |
| A random value in place of a provider's token | invalid_request | invalid_request | ok |
| Stored values readable in the backup | 0 | 0 | ok |
| Restore with a wrong password | refused | refused | ok |
| Restore into an empty store | ok | ok | ok |
| The restored values are the same | true | true | ok |
| After an interrupted write the vault opens | true | true | ok |
| The audit chain is intact | 0 | 0 | ok |
| A store written by 1.2.4: unlock | ok | ok | ok |
| Its current value | old-value-2 | old-value-2 | ok |
| Its expired credential | SHORT_LIVED | SHORT_LIVED | ok |
| Its history | ok | ok | ok |
| The value before | old-value-1 | old-value-1 | ok |
| Its trash | old-value-4 | old-value-4 | ok |
| Its audit chain | 0 | 0 | ok |

Limits:

- Power loss is not simulated. Writes go to a new file, are synced, and replace the old one.

<a id="b06"></a>

## B06 Deployments and their receipts

A Pages site and a Worker with a D1 database, deployed by an agent to the simulated Cloudflare account, which answers as Cloudflare documents: success, refusal, silence, a failed build, a lost connection.

| Check | Expected | Actual | |
|---|---|---|---|
| Pages: a normal deploy | ok | ok | ok |
| Its receipt | succeeded, confirmed | succeeded, confirmed | ok |
| Worker with a pending migration: pending | 0002_order_status.sql | 0002_order_status.sql | ok |
| Its readiness | needs_attention | needs_attention | ok |
| Migrating without the confirm word | invalid_request | invalid_request | ok |
| Migrating with it | ok | ok | ok |
| Pending afterwards | 0 | 0 | ok |
| Worker: deploy | ok | ok | ok |
| Its receipt | succeeded, confirmed | succeeded, confirmed | ok |
| The same call twice with a one-time approval | ok policy_denied | ok policy_denied | ok |
| New deployments | 1 | 1 | ok |
| Cloudflare refuses the token | cloudflare_error | cloudflare_error | ok |
| Its receipt | failed, retry safe | failed, retry safe | ok |
| The upload is refused | cloudflare_error | cloudflare_error | ok |
| Its receipt | failed, retry check_first | failed, retry check_first | ok |
| The connection breaks during the upload | cloudflare_error | cloudflare_error | ok |
| Its receipt | failed, retry check_first | failed, retry check_first | ok |
| The build fails at Cloudflare | cloudflare_error | cloudflare_error | ok |
| Its receipt | failed, retry check_first | failed, retry check_first | ok |
| Cloudflare is still building when Vaultly stops asking | ok | ok | ok |
| Its receipt | submitted, pending, retry check_first | submitted, pending, retry check_first | ok |
| The status cannot be read after the upload | ok | ok | ok |
| Its receipt | submitted, pending, retry check_first | submitted, pending, retry check_first | ok |
| Worker: Cloudflare does not show the result | ok | ok | ok |
| Its receipt | unverified, partial, retry check_first | unverified, partial, retry check_first | ok |
| A deploy that is cut off after the upload | interrupted | interrupted | ok |
| What the log says about it | unknown | unknown | ok |
| The Wrangler config is gone | policy_denied | policy_denied | ok |
| Deployments | 0 | 0 | ok |

| Measured | |
|---|---|
| Pages deploy, without network and build time | 55.754 ms |

Limits:

- Vaultly asks for the status for one minute; the simulated account skips these waits. It follows Cloudflare's documentation and Wrangler's source. No live account was used.

<a id="b07"></a>

## B07 Copies to GitHub Actions and Vercel

One credential, copied by an agent to a stand-in for the `gh` program and to a simulated Vercel, with one rule for each destination.

| Check | Expected | Actual | |
|---|---|---|---|
| GitHub: the repository | ok | ok | ok |
| GitHub: its production environment | ok | ok | ok |
| GitHub: an environment without a rule | policy_denied | policy_denied | ok |
| GitHub: another repository | policy_denied | policy_denied | ok |
| GitHub: another credential | policy_denied | policy_denied | ok |
| Vercel: development and preview | ok ok | ok ok | ok |
| Vercel: production, without a rule | policy_denied | policy_denied | ok |
| What the receipt claims | succeeded, accepted | succeeded, accepted | ok |
| State of every copy | up_to_date | up_to_date | ok |
| After the credential changed | out_of_date | out_of_date | ok |
| Copied again to one destination | ok | ok | ok |
| Now | out_of_date up_to_date | out_of_date up_to_date | ok |
| Vercel answers with an error | refused | refused | ok |
| Its receipt | failed, retry safe | failed, retry safe | ok |
| Vercel does not answer | refused | refused | ok |
| Its receipt | failed, retry safe | failed, retry safe | ok |
| Rules without the grant | policy_denied | policy_denied | ok |
| Calls to gh after that | 0 | 0 | ok |
| Stored values in logs and other requests | 0 | 0 | ok |

Limits:

- GitHub and Vercel never return a stored secret, so a copy can be accepted but not read back.
- `gh` is a stand-in that records names. No live repository or project was used.

<a id="b08"></a>

## B08 MCP clients and context size

The configuration `vaultly mcp install` prints for each client starts the server exactly as written. Then the same conversation runs once with every protocol revision.

| Check | Expected | Actual | |
|---|---|---|---|
| Configuration for claude-code: identity, exit code | claude-code, 0 | claude-code, 0 | ok |
| Configuration for claude: identity, exit code | claude, 0 | claude, 0 | ok |
| Configuration for codex: identity, exit code | codex, 0 | codex, 0 | ok |
| Configuration for cursor: identity, exit code | cursor, 0 | cursor, 0 | ok |
| Configuration for gemini: identity, exit code | gemini, 0 | gemini, 0 | ok |
| Configuration for opencode: identity, exit code | opencode, 0 | opencode, 0 | ok |
| Configuration for vscode: identity, exit code | vscode, 0 | vscode, 0 | ok |
| Configuration for zed: identity, exit code | zed, 0 | zed, 0 | ok |
| Conversation with revision 2024-11-05 | 2024-11-05, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0 | 2024-11-05, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0 | ok |
| Conversation with revision 2025-06-18 | 2025-06-18, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0 | 2025-06-18, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0 | ok |
| Conversation with revision 2025-11-25 | 2025-11-25, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0 | 2025-11-25, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0 | ok |
| Conversation with revision 2026-07-28 | 2026-07-28, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0 | 2026-07-28, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0 | ok |

| Measured | |
|---|---|
| Calls from "may I?" to the receipt of a deploy | 4  |
| Their answers together | 7360 bytes |
| Tool definitions (`tools/list`) | 33955 bytes |
| Of these, names, descriptions and arguments, which a client passes to the model | 17765 bytes |
| That is about (4 bytes a token) | 4441 tokens |
| Largest single definition: "approval_request" | 1658 bytes |

Limits:

- In order: handshake, tools, resources, an allowed read and write, a refused export, a wrong argument, a retired tool, an unknown tool, lock, a call while locked, unlock, exit code. Unlocking fails on purpose: `vault_unlock` reads only the credential store of the operating system, which this store does not use.
- This is a client written for the scenario. Which real clients were connected is recorded separately.

<a id="b09"></a>

## B09 Speed, size and concurrent use

Real key derivation (600,000 rounds of PBKDF2) and a release build. One vault with 10 to 50,000 credentials, many vaults, many processes at once, and a server that is killed while it writes.

| Check | Expected | Actual | |
|---|---|---|---|
| Names listed of 10 | 10 | 10 | ok |
| Names listed of 100 | 100 | 100 | ok |
| Names listed of 1000 | 1000 | 1000 | ok |
| Names listed of 10000 | 10000 | 10000 | ok |
| Names listed of 50000 | 50000 | 50000 | ok |
| Writes kept of 200 at the same time | 201 | 201 | ok |
| Breaks in the audit chain | 0 | 0 | ok |
| Answers from eight MCP servers on one store | 40 | 40 | ok |
| Acknowledged writes missing after 25 kills | 0 | 0 | ok |
| Breaks in the audit chain | 0 | 0 | ok |
| The store takes a new write | true | true | ok |

| Measured | |
|---|---|
| Creating 200 vaults | 5656.774 ms |
| Expiry and use of every credential in 200 vaults, median | 56.022 ms |
| Unlocking with the password (key derivation) | 216.818 ms |
| Eight writers on one vault: one write, median | 297.486 ms |
| Eight writers on one vault: one write, 95th percentile | 474.812 ms |
| Eight writers on one vault: one write, 99th percentile | 547.965 ms |
| Those eight servers, from start to the last answer | 3055.606 ms |
| Memory of one server | 11.272 MB |
| Its highest use | 11.272 MB |
| Writes sent before the kills | 60  |
| Of these acknowledged | 35  |

Time of one call in ms (median / 95th / 99th percentile):

| Call | 10 credentials | 100 credentials | 1000 credentials | 10000 credentials | 50000 credentials |
|---|---|---|---|---|---|
| Engine: list names | 8 / 13 / 16 | 9 / 15 / 17 | 15 / 22 / 26 | 80 / 117 / 123 | 330 / 499 / 534 |
| Engine: replace one | 32 / 49 / 57 | 37 / 52 / 58 | 53 / 72 / 80 | 219 / 276 / 324 | 896 / 1201 / 1749 |
| `vaultly list`, a new process | 270 / 362 / 362 | 317 / 447 / 447 | 332 / 438 / 438 | 1114 / 1266 / 1266 | 5255 / 6516 / 6516 |
| MCP: `vault_keys` | 12 / 19 / 25 | 12 / 18 / 29 | 28 / 63 / 70 | 193 / 530 / 530 | 1065 / 2292 / 2292 |
| MCP: `vault_add` | 42 / 56 / 61 | 46 / 67 / 67 | 69 / 92 / 93 | 295 / 446 / 446 | 1444 / 1799 / 1799 |

Processor time of one call in ms (does not depend on what else runs):

| Call | 10 credentials | 100 credentials | 1000 credentials | 10000 credentials | 50000 credentials |
|---|---|---|---|---|---|
| Engine: list names | 0.7 | 1.0 | 5.4 | 54.0 | 288.8 |
| Engine: replace one | 2.8 | 4.0 | 14.1 | 136.2 | 668.8 |
| `vaultly list`, a new process | 104.0 | 110.0 | 156.0 | 704.0 | 4176.0 |
| MCP: `vault_keys` | 0.8 | 2.0 | 12.0 | 139.0 | 765.0 |
| MCP: `vault_add` | 4.4 | 5.6 | 21.2 | 198.0 | 1060.0 |

Size:

|  | 10 credentials | 100 credentials | 1000 credentials | 10000 credentials | 50000 credentials |
|---|---|---|---|---|---|
| Vault file, kB | 3 | 30 | 296 | 2960 | 14800 |
| Memory of the MCP server, MB | 11 | 11 | 16 | 63 | 258 |
| Import, ms | 18 | 23 | 31 | 85 | 291 |

Limits:

- One machine and one file system (see the first line). A killed process is simulated, a power failure is not.

<a id="b10"></a>

## B10 Self-hosted Platform

`apps/platform/scripts/contract-test.mjs` against new, empty instances: health, sign-in, roles, events, pages of results, 20 writes at once, bad input, security headers and a restart. Every field of every answer must be on the list of allowed metadata.

| Check | Expected | Actual | |
|---|---|---|---|
| The contract for `binary` | holds | holds | ok |
| The contract for `image` | holds | holds | ok |
| The contract for `worker` | holds | holds | ok |

| Measured | |
|---|---|
| binary: checks | 799  |
| binary: start until ready | 113 ms |
| binary: `GET /health`, median | 18.67 ms |
| binary: `GET /nope`, median | 10.33 ms |
| binary: `GET /v1/admin/events`, median | 5.13 ms |
| binary: `GET /v1/admin/record`, median | 6.73 ms |
| binary: `GET /v1/me`, median | 5.44 ms |
| binary: `GET /v1/status`, median | 5.54 ms |
| binary: `GET /v1/vaults`, median | 1.13 ms |
| binary: `HEAD /health`, median | 12.61 ms |
| binary: `POST /health`, median | 4.69 ms |
| binary: `POST /v1/admin/record`, median | 72.74 ms |
| binary: `PUT /v1/admin/vaults`, median | 2.23 ms |
| image: checks | 799  |
| image: start until ready | 937 ms |
| image: `GET /health`, median | 17.52 ms |
| image: `GET /nope`, median | 1.54 ms |
| image: `GET /v1/admin/events`, median | 1.39 ms |
| image: `GET /v1/admin/record`, median | 5.84 ms |
| image: `GET /v1/me`, median | 1.02 ms |
| image: `GET /v1/status`, median | 1.62 ms |
| image: `GET /v1/vaults`, median | 0.88 ms |
| image: `HEAD /health`, median | 10.54 ms |
| image: `POST /health`, median | 7.74 ms |
| image: `POST /v1/admin/record`, median | 53.22 ms |
| image: `PUT /v1/admin/vaults`, median | 1.24 ms |
| worker: checks | 889  |
| worker: start until ready | 4529 ms |
| worker: `GET /health`, median | 46.71 ms |
| worker: `GET /nope`, median | 25.45 ms |
| worker: `GET /v1/admin/events`, median | 20.51 ms |
| worker: `GET /v1/admin/record`, median | 29.26 ms |
| worker: `GET /v1/me`, median | 17.53 ms |
| worker: `GET /v1/status`, median | 18.93 ms |
| worker: `GET /v1/vaults`, median | 16.22 ms |
| worker: `HEAD /health`, median | 26.94 ms |
| worker: `POST /health`, median | 31.23 ms |
| worker: `POST /v1/admin/record`, median | 355.09 ms |
| worker: `PUT /v1/admin/vaults`, median | 19.39 ms |

Limits:

- The Worker ran in Wrangler's local mode with a local D1 database, not on Cloudflare.
