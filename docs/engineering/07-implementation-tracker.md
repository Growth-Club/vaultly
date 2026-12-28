# 07. Implementation tracker

> Test names and paths below describe the original implementation. The
> [Blood verification guide](15-blood-port.md#run-the-checks-locally) explains
> how to compare the current tree with its archived reference.

What was done for each of the fourteen tasks, how it is tested, and what is left. State:
23 December 2026, branch `feature/approved-operations` on top of `a7ee793`.

**Status words.** *Implemented and tested*: the acceptance criteria are met by code with
regression tests that pass. *Partly verified*: the same, but something can only be shown
with a real provider or machine that was not available here. *Experimental*: works in tests,
not meant for daily use. Every provider in these tests is simulated.

| Task | Priority | Status |
|---|---|---|
| [T01 Agent contract](#t01) | P0 | Implemented and tested |
| [T02 Identities and permissions](#t02) | P0 | Implemented and tested |
| [T03 Isolation](#t03) | P0 | Documented and measured; the broker is experimental, Linux only |
| [T04 Approvals](#t04) | P0 | Implemented and tested |
| [T05 Projects and environments](#t05) | P1 | Implemented and tested |
| [T06 Lifecycle and recovery](#t06) | P0 | Implemented and tested |
| [T07 Deployments](#t07) | P0 | Partly verified: no live Cloudflare |
| [T08 Providers and copies](#t08) | P1 | Partly verified: no live GitHub or Vercel; no new provider |
| [T09 MCP and agents](#t09) | P1 | Implemented and tested; four of eight clients connected for real |
| [T10 CLI and terminal](#t10) | P1 | Implemented and tested on Linux |
| [T11 Audit and receipts](#t11) | P0 | Implemented and tested |
| [T12 Platform](#t12) | P1 | Contract tested; the CLI sends receipts when asked |
| [T13 Release and repository](#t13) | P0 | Checked and proposed; the release workflow is unchanged |
| [T14 Website and documents](#t14) | P1 | Implemented and tested; not deployed |

Test names below can be run with `cargo +stable test -p <crate> <name>`.

<a id="t01"></a>

## T01 Agent contract

**Found.** The list of tools was kept by hand in four places: code, reference, agent contract
and website. The website had 29 of the 38. Many mistakes of the caller, such as a malformed
name, were reported as a missing permission.

**Done.** `vaultly-core/src/capability.rs` holds every operation: permission, what it
changes, whether an approval can help, how it uses a credential, audit event, error codes,
first release. The MCP server, `vaultly capabilities`, the tables in the documents and
[04](04-agent-capability-matrix.md) are written from it.

**Tested.** `every_tool_is_refused_without_the_permission_it_declares`,
`every_tool_keeps_its_contract_with_only_the_declared_permission`,
`no_tool_accepts_a_command_or_returns_a_value`, and twelve tests in `vaultly/src/docs.rs`
that compare documents and website with the program. B02.

**Left.** Nothing for this task.

<a id="t02"></a>

## T02 Identities and permissions

**Done.** Profiles, grants for one target or a limited time, deny rules, blocking an agent,
`agent inspect`, `policy explain`, `policy validate`, `--dry-run`. Every decision names its
`basis`. [05](05-trust-and-authorization-model.md) describes the order of the checks.

**Tested.** 39 tests in `policy.rs`, among them `expected_decision_table`,
`narrowing_layers_cannot_be_lifted_by_grants_or_approvals`,
`time_limited_grant_ends_exactly_at_its_expiry` and
`wildcard_vault_name_is_not_a_bypass`. B03.

**Left.** No limit on how often a grant may be used, only a rate for each minute. A project
is not something a grant can name; a target or vault is.

<a id="t03"></a>

## T03 Isolation

**Done.** Five designs compared in [ADR 1](06-proposed-architecture.md#adr-1-isolation).
The same-user limit is stated in the README, on the website, in the agent contract and in
the threat model. `vaultly doctor` says which mode is active. `vaultly broker` serves agents
that run as another OS user, whose store files they cannot open. Pages projects and static
Netlify sites deploy through it: the agent's user builds, and the broker publishes a
private copy of the files.

**Tested.** `tests/broker.rs`, `engine/handover.rs`; `apps/cli/scripts/isolation-check.sh`
runs owner and agent as two users in a container, tries to read the store and deploys to a
simulated provider.

**Left.** Workers through the broker, a packaged service, macOS. Until then the default
protects against mistakes and against an agent that stays inside Vaultly, not against
hostile code with the owner's rights.

<a id="t04"></a>

## T04 Approvals

**Done.** An agent files a request for one exact call. The owner reads what it would do and
approves once, approves for up to 24 hours, or denies. Password, not a button: the owner
types it for each decision. Requests can be withdrawn, approvals revoked, and `vaultly kill`
ends them all.

**Tested.** `an_approval_lets_an_agent_deploy_exactly_once`,
`approvals_cover_exactly_the_approved_call`,
`concurrent_use_spends_a_one_time_approval_exactly_once`,
`an_older_copy_of_the_approvals_file_cannot_replay_an_approval`,
`revoking_or_changing_things_during_a_build_stops_the_deploy`, `agents_cannot_decide_requests`,
and terminal tests that drive the real program. B04.

**Left.** An approval names the commit, but files that are not committed are deployed too.
The request says so; Vaultly does not detect it. A phone can approve
([ADR 5](06-proposed-architecture.md#adr-5-approving-from-another-device)), but gets no
notification. No fingerprint or face unlock on the computer.

<a id="t05"></a>

## T05 Projects and environments

**Done.** `vaultly.json` names the vault, the credentials and the targets of each
environment. `project init`, `check` and `diff`, and `project_check` for agents. It grants
nothing, and it has no default environment, so nothing falls back to production.

**Tested.** `status_shows_gaps_and_respects_the_policy`,
`a_manifest_holds_names_only_and_is_checked`,
`a_project_manifest_names_what_each_environment_lacks`. B07.

**Left.** No inheritance between environments, and no templates beyond reading the names
out of an existing `.env.example`.

<a id="t06"></a>

## T06 Lifecycle and recovery

**Done.** `health` (what expires, how old it is, what uses it), `sync status`,
`backup --check`, `trash restore <VAULT>`, restore on a new machine. `rotate` says that only
Vaultly's copy changed, and refuses the credentials a provider has to issue.

**Tested.** `a_backup_opens_on_a_new_machine_with_its_password_alone`,
`a_credential_its_provider_issued_is_never_replaced_with_a_random_value`,
`rotation_leaves_provider_credentials_to_their_provider`,
`restore_rejects_tampered_checksum`, and `a_store_of_1_2_4_opens_with_everything_in_it`, with
a store that the released program wrote. B05.

**Left.** Rotation at the provider. Reminders are something a person looks at or runs from a
timer (`schedule print`), not a notification.

<a id="t07"></a>

## T07 Deployments

**Found.** The Pages change merged last (#49) wrote the bindings of one environment into
both, and before the build had been scanned. An accepted upload counted as a success.

**Done.** Preflight answers whether a deploy can start now, and lists the next actions. A
deploy is `succeeded` only when Cloudflare reports it live; otherwise `submitted`
(exit code 3) or `unverified`. Bindings change only for the environment that is deployed,
only when they differ, and only right before the upload.

**Tested.** Nine tests in `engine/pages.rs`, six in `engine/preflight.rs`,
`a_deployment_still_running_at_the_provider_exits_with_3`. B06.

**Left.** One real Pages project and one real Worker. No rollback of a deployment.

<a id="t08"></a>

## T08 Providers and copies

**Done.** One rule for each copy (this credential to that place), an approval for one copy,
a preview environment that is never production by default, `sync status` for copies that are
older than the vault. [09](09-provider-integrations.md) evaluates the next providers.

**Tested.** `copies_and_worker_secrets_can_be_approved_one_at_a_time`,
`sync_rules_match_the_full_tuple`. B07.

**Left.** No new provider was added. The order would be Netlify, GitLab, Neon, Vercel
deployments, Supabase; each needs a test account. Vaultly notices an outdated copy by its
own records and does not ask the provider.

<a id="t09"></a>

## T09 MCP and agents

**Done.** Protocol revisions 2024-11-05 to 2026-07-28, results that match a declared
schema, five new tools (`approval_request`, `approval_list`, `approval_cancel`,
`receipt_list`, `project_check`), an answer to "may I?" before the call, configuration for
eight clients.

**Tested.** `contract_tests.rs`, 22 tests over standard input and output, B08.
Claude Code, Codex, OpenCode and Gemini CLI were connected for real in containers without a
network ([record](08-benchmark-results.md#real-clients)).

**Left.** Cursor, VS Code, Zed and Claude Desktop follow their documentation and were not
started. No library for other programs
([ADR 7](06-proposed-architecture.md#adr-7-no-sdk-for-now)).

<a id="t10"></a>

## T10 CLI and terminal

**Done.** `vaultly demo`, exit codes with a meaning, `--json` for the read commands,
requests, activity, health and targets in the terminal browser, owner commands that work
without a desktop keyring, a reset that also works for a store in use. The review is in
[11](11-developer-experience-review.md).

**Tested.** 54 tests in `tests/cli.rs`, 12 in `tests/owner_terminal.rs` that type into a
pseudo-terminal. B01.

**Left.** macOS runs only in the project's CI, which has not seen this tree. Nobody outside
the project has tried the terminal browser.

<a id="t11"></a>

## T11 Audit and receipts

**Done.** Every operation with consequences ends in a receipt with what allowed it, its
state, what the provider confirmed, and whether repeating it is safe. Refused, failed and
unfinished are three different answers. The final output check became about twenty times
cheaper. Processes line up for the store, so one that writes in a loop no longer starves
the others ([10](10-performance-report.md)).

**Tested.** `receipts_tell_denied_failed_and_done_apart_without_values`,
`no_request_log_or_result_holds_a_stored_value`, `call_tool_sweep_never_returns_a_stored_value`,
`the_next_writer_keeps_its_place_and_lets_nested_reads_pass`. The synthetic values are
searched for in the output of every benchmark scenario.

**Left.** Receipts stay on the machine unless the owner sends them to a Platform
([T12](#t12)).

<a id="t12"></a>

## T12 Platform

**Done.** One list of HTTP cases for the Rust service, the container image and the Worker.
It checks roles, limits, headers, and that no answer holds a field outside an allowed list.
`vaultly platform send` sends the receipts since the last time, `--preview` shows them
first, and `vaultly platform activity` reads them back
([ADR 6](06-proposed-architecture.md#adr-6-the-platform-stays-optional-and-blind)).

**Tested.** 1154 checks on the service and the image, 1246 on the Worker with a local
database, as a step of the Platform CI. For the CLI:
`an_event_holds_the_listed_fields_and_nothing_else`,
`a_stored_value_in_a_name_stops_everything`, `an_event_does_not_show_that_a_trap_was_used`,
`the_owner_sends_each_receipt_once_and_sees_it_first`,
`what_the_platform_did_not_confirm_is_sent_again`.

**Left.** Not tried with a team or a deployed Worker. Whether viewers may read the activity,
and whether an event should name the computer, is for the owner to decide.

<a id="t13"></a>

## T13 Release and repository

**Done.** One test keeps the released version equal in every place. Issue forms, a pull
request template, owners for the sensitive files, audits for all lock files. The Linux build
problem was found, explained and tried out. [13](13-release-readiness.md) has the checklist.

**Tested.** `one_released_version_is_stated_everywhere`,
`repository_automation_covers_what_exists`.

**Left, for the owner.** A review of the new Linux build in `release.yml`, ARM64 for Linux, macOS
signatures, a code of conduct with a contact.

<a id="t14"></a>

## T14 Website and documents

**Done.** Pages rewritten around what a visitor asks first. Real output instead of invented
output. The comparison has dates and primary sources, and says where others are better.
Documents were shortened, and moved to one place for each question.

**Tested.** `the_website_lists_every_released_tool_with_its_permission`, `links_lead_somewhere`,
`documented_commands_exist`; nine pages checked from 375 to 1920 pixels.

**Left.** The site describes 1.2.4 until the next release. No screen reader was used.
