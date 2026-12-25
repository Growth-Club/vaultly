# 05. Trust and authorization model

How Vaultly decides whether a call may run, and how far that decision reaches.
What it protects against, in the user's terms, is in the
[threat model](../../apps/cli/docs/threat-model.md); this page is for people who
change or review the code. State: 23 December 2026, unreleased source tree.

## The boundary in one paragraph

Vaultly controls what goes **through Vaultly**. An agent names an operation; the
engine decides, uses the credential itself and returns a result that was checked
for stored values. A program that runs as the same OS user can go around
Vaultly, so the decision is only as strong as the separation between that
program and the store. The three ways to get that separation are compared in
[06](06-proposed-architecture.md#adr-1-isolation).

## Who is calling

| Caller | How Vaultly knows | Can be faked by |
|---|---|---|
| The owner | Owner mode, a terminal, and the master password typed for that command | A program that runs as the owner and has the password |
| `cli-agent` | Any CLI call without owner mode | Nobody gains anything: it is the weakest caller |
| `mcp-agent`, or a name the owner configured | Fixed when the MCP server starts (`vaultly mcp --agent <name>`). The name in the client's messages is ignored | A program that runs as the owner and starts its own server |
| An agent behind the broker (experimental) | The kernel reports the OS user at the other end of the socket | Another program of that OS user |

An unknown name does not start a server. A tool call cannot change its identity,
and no tool changes permissions.

## How one call is decided

`PolicyEngine::decide` gives the same answer to the MCP server, the CLI, the
preflight report and `vaultly policy explain`. It goes through these steps and
stops at the first refusal:

1. **Killswitch.** Set by any process, it stops all of them. Only the typed
   password lifts it.
2. **The policy file is sound.** A wrong seal, or a file that cannot be read,
   refuses every agent.
3. **Blocked** agents and **deny rules**, from every layer. They always win.
4. **A grant** covers the operation: for the agent, for one vault, or for one
   target until a date.
5. **The role** assigned to the vault contains the operation.
6. **Every narrowing layer** agrees too: an unsealed policy file, and the file in
   `VAULTLY_AGENT_POLICY`. Neither can add anything.
7. Outbound copies also need **a rule for that exact copy**: source, destination,
   name and environment.
8. If only a grant is missing, **an approval** for exactly this operation will do.
9. **The rate limit** has room (60 calls a minute by default).

Then the engine writes the intent to the audit log. If that fails, nothing runs.

A call that names one credential to use or change it also leaves a
`CREDENTIAL_CALL` entry, allowed or refused. The entry is the same for every
credential and is written without looking it up. Only the owner's view compares it with
the [traps](../../apps/cli/docs/cli-reference.md#traps), so nothing an agent can see says
which credential is one. For the same reason the policy does not refuse a call because it
names a trap.

A refusal carries its reason as data (`basis`), so an agent does not have to read
prose:

| `basis` | What helps |
|---|---|
| `not_granted`, `vault_not_allowed`, `grant_expired`, `target_not_covered`, `no_sync_rule` | A grant, or an approval where the operation allows one |
| `deny_rule`, `blocked`, `role` | Only the owner, by changing that rule. An approval does not override it |
| `environment_restriction` | The person who set `VAULTLY_AGENT_POLICY` |
| `unsealed_policy`, `agents_disabled` | The owner seals or repairs the policy |

A vault, target or agent that the caller may not see is reported exactly like one
that does not exist.

## What a new store allows

`vaultly init` writes and seals a policy file with one `*` entry: `list`,
`read_keys`, `write` and `cf_api`. The built-in default, for a store without a
policy file, still has `delete` as well.

- **Why a file and not a narrower built-in default.** Stores without a policy
  file would lose a permission with an upgrade, without anything their owner can
  see. A file is visible, `policy explain` and `policy grant` work on it as on
  any other, and the seal protects it.
- **Order.** The policy is written before `config.json`, in one transaction. A
  crash in between leaves no store, and never a store that allows more than its
  owner was told. A policy file that was there first is kept and never sealed, so
  a planted file does not become a grant.
- **Replacing is not separate from adding.** Both are `write`. Asking for `delete`
  before a replacement would need no new permission, but it would change what a
  sealed policy with `write` and without `delete` means today, and it would stop
  an agent from storing a rotated token. A new operation would be a new concept
  for something the history already undoes.
- **What it does not do.** Removing the policy file brings the built-in default
  back, `delete` included. Who can do that as the owner's OS user can also remove
  the vault files. `restore` into an empty directory writes the same policy as
  `init`, because a backup holds no permissions.

## Approvals

An approval is a sealed record of one operation, not a password prompt with a
description next to it.

- **What it is about** (`OperationScope`): the operation, vault, target, account,
  project, branch, build command, digests of the config and package files, commit,
  script, destination and name, as far as they apply. The engine builds this from
  the request and the target's present state, never from the agent's description.
- **When it is compared**: when the operation starts, and again right before the
  first change. A different value anywhere means a different operation. The one
  exception is an approval for a time window: it allows new commits, so that an agent
  can deploy again after a fix.
- **When it is used up**: right before the first change. A build that fails does not
  cost the owner another review.
- **When it ends**: a request after 24 hours; a one-time approval after an hour
  unless the owner says otherwise, 24 at most. Revoking it stops a running operation at its
  next step. Uses and revocations are in the audit log, so an older copy of the
  approvals file does not bring an approval back.
- **What is only claimed**: through the broker, the agent builds. The approval then
  describes finished files from the agent, the config digest is checked, and the commit
  appears as `claimedRevision`, the agent's statement. Such an approval does not cover an
  ordinary deploy, nor the other way round.
- **What it can cover**: `deploy`, `run`, `cf_write` for Worker secrets,
  `github_sync`, `secret_sync`, `provider_rotate` and `export_encrypted`. Never reading a value, deleting a
  vault or administration.

- **Who can give it**: the owner at a terminal, with the typed password, or on a paired
  phone. The phone signs the digest of the same record with its passkey, and the engine
  checks the signature against the sealed list of phones at each use
  ([ADR 5](06-proposed-architecture.md#adr-5-approving-from-another-device)).

Two decisions behind this:

- **The request in the agent's client does not count.** MCP lets a server ask the
  user a question through the client ("elicitation"). The client is the program
  being controlled, and some clients answer automatically, so Vaultly does not
  treat such an answer as authorization.
- **The agent's reason is shown as its claim**, apart from the facts Vaultly found
  itself.

## Compared with established principles

| Principle | Here |
|---|---|
| Complete mediation ([Saltzer and Schroeder, 1975](https://web.mit.edu/saltzer/www/publications/protection/)) | One function in the engine decides, and a contract test calls every tool without permission. It holds only for calls that go through Vaultly |
| Fail-safe defaults (same) | Unknown agents get the default policy. A damaged policy refuses everything |
| Least privilege (same) | Grants for one vault, one target, a limited time. A new store starts [without `delete`](#what-a-new-store-allows). **Weak spot:** agents may still store and replace credentials in every vault. The history undoes a replacement |
| Separation of privilege (same) | Agent proposes, owner approves; the owner needs the terminal and the password |
| Structured authorization ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html)) | Same idea as `authorization_details`: the approval describes a transaction, not a scope. Not the same format, since there is no authorization server |
| Approval on another device ([CIBA](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0-ID1.html)) | A paired phone signs the digest of the request with a passkey. No token is issued, and no server is trusted |
| No token passthrough ([MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)) | The client sends no token. Vaultly uses its own stored credential |
| Descriptions that change after they were approved ("rug pull": [ETDI](https://arxiv.org/abs/2506.01333), [Securing MCP](https://arxiv.org/abs/2512.06556)) | [Fingerprints](../../apps/cli/docs/mcp-tools.md#check-the-tool-list) of every tool, and an attested list with each release. **Only for whoever compares:** clients do not, and a malicious server can state any fingerprint |
| Tool misuse, identity and privilege abuse (ASI02 and ASI03 of the [OWASP list for agentic applications](https://genai.owasp.org/2025-12-09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)) | No tool for a command, URL or body of the agent's choice; no tool that returns a credential |
| Tool arguments are not recorded by default ([OpenTelemetry](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md)) | The audit log has names and outcomes, never arguments that may hold a value |
| Key derivation ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)) | PBKDF2-SHA256 with 600,000 iterations, the recommended count. OWASP prefers Argon2id for new designs; a change would need a new store format and brings no urgent benefit |

## Where the model ends

- **Repository code in a Worker deploy or an approved script** receives the target's
  credentials. Approving the operation means trusting that code. The commit id,
  config and package files are bound; uncommitted changes, the scripts they call and
  `node_modules` are not. The review says so. Vaultly does not ask Git for the state of
  the working tree, because running `git` in a repository that an agent can edit runs
  what its configuration names.
- **The MCP identity is selected, not proven**, except behind the broker.
- **What a build was made from**, when it comes through the broker. The agent can send
  any files. `deploy` then means that it may publish what it likes on that one site,
  except stored values that the search finds.
- **The preflight and the deploy are two moments.** What the provider changes in
  between is caught only as far as the deploy checks it again.
- **The provider decides in the end.** A token that can do more than the target needs
  is a wider permission than anything Vaultly can narrow.

## Where it is tested

`approval.rs`, `policy.rs` and `engine/operations.rs` hold the unit tests.
`vaultly-mcp/src/contract_tests.rs` calls every tool with and without permission.
`tests/agent_gate.rs` and `tests/owner_terminal.rs` check the owner's side of a
release build. Scenarios B03 and B04 of the [benchmarks](08-benchmark-results.md)
repeat the grants and approvals with a fixed clock.
