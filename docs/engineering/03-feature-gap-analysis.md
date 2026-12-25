# 03. Feature gap analysis

What Vaultly has, what it lacks compared with the products in
[02](02-competitive-research.md), and what to do about each gap. State: 23 December
2026, unreleased source tree.

## How sure is each statement

| Word | Means |
|---|---|
| **Run** | Seen working in a controlled run: a test or a [benchmark](08-benchmark-results.md), always with made-up credentials |
| **Simulated** | The same, but the provider was a local server that imitates it |
| **Source** | Read in the code, not exercised here |
| **Documented** | The maker says so |
| **Experimental** | Works in a limited setup and is not supported yet |
| **Left out** | A decision, with its reason |

## What Vaultly has

| Area | Features | Evidence |
|---|---|---|
| Store | Encrypted vaults, history, rollback, trash, undo of a deleted vault, encrypted backup and check, restore on a new machine, password change, detection of older or returned files | Run. A store made by the real 1.2.4 opens unchanged |
| Lifetime | Expiry dates, 14-day outlook, what uses a credential, which copies are older, random replacement, rotation of a password at Neon | Run. Random replacement is local; no provider is told. Neon: Simulated |
| Agent permissions | Named agents, four profiles, grants for a vault, a target or a time, deny rules, blocking, an explanation for every refusal | Run |
| Approvals | One exact operation, once or for up to 24 hours, preview, revocation, history, inbox in the CLI and the terminal interface | Run |
| Agent interface | 45 tools with contracts, two generations of MCP, structured results, resources, setup for eight clients | Run with four real clients, documentation only for the others ([08](08-benchmark-results.md)) |
| Deployments | Pages, Workers, static sites on Netlify, D1 migrations, preflight with next steps, output scan, verification, receipts | Simulated |
| Copies | GitHub Actions, Vercel, GitLab, Render, Supabase, status of each copy | Simulated |
| Projects | Manifest with environments, missing keys, comparison | Run |
| Audit | Hash chain with a keyed head, receipts, filters | Run |
| Traps | Made-up credentials that warn the owner when an agent uses, changes or deletes one. Agents cannot tell them apart. Uses of the value outside Vaultly are not noticed | Run |
| Isolation | Container advice; broker for another OS user | Experimental, Linux |
| Platform | Users, roles, vault names, events; Docker or Cloudflare | Run locally in three builds; no client sends events yet |
| Platforms | Linux x86-64, macOS on both processors | Linux run; macOS only in the project's CI |

## What is missing

Ordered by what it would bring to somebody who uses agents today.

| Gap | Who has it | Value | Effort | Priority | Decision |
|---|---|---|---|---|---|
| Deployments when agent and store belong to different OS users | Nobody; KeyValet and 1Password isolate the store only | High for untrusted agents | High | P1 | Prepare: [ADR 1](06-proposed-architecture.md#adr-1-isolation), Pages first |
| A provider tried with a real account | Everybody else | High: trust | Low, needs the owner | P0 | Before the next release: one Pages and one Worker deployment |
| More providers | Doppler and Infisical lead | High | Medium each | P1 | Build five, in the order of [09](09-provider-integrations.md). Netlify, GitLab and Supabase are built, not tried with a real account |
| Linux ARM64 | gh, uv, age and others | High: cloud machines, Raspberry Pi, ARM laptops | Low | P1 | Built; the first release with it is the real test. It changed the release workflow, so it needs the owner's review |
| Real rotation at a provider | Infisical (paid), Vault, OpenBao | High | Medium | P1 | Neon built, simulated only. Next: one rotation with a real account, then the Cloudflare token roll of [09](09-provider-integrations.md) |
| Stopping an agent that keeps trying | Nobody we found | Medium: a refusal is an answer too ([paper](https://arxiv.org/abs/2604.04035)) | Low | P1 | Built: 20 refusals within 10 minutes pause the agent for 30 minutes. The numbers are a guess and are fixed until people ask |
| Narrower default permissions for a new store | Varlock and Agent Vault start with nothing allowed | Medium | Low | P1 | Built for stores made by `vaultly init`: a sealed policy without `delete`. Existing stores are unchanged. Agents may still write in every vault ([05](05-trust-and-authorization-model.md#what-a-new-store-allows)) |
| Tool descriptions that a client can check | Not compared. Proposed in research, for example [ETDI](https://arxiv.org/abs/2506.01333) | Low until clients compare by themselves | Low | P2 | Built: `vaultly capabilities --verify <FILE>`, and an attested list with each release ([what it proves](../../apps/cli/docs/mcp-tools.md#check-the-tool-list)) |
| A signed and notarized macOS program | 1Password, gh | Medium: no Gatekeeper warning, and a requirement for Touch ID | Low, costs money | P1 | Owner decides |
| Approval on a phone or another computer | Planned by Varlock | Medium | High | P2 | Built: `vaultly phone`, a page that the owner's computer serves ([ADR 5](06-proposed-architecture.md#adr-5-approving-from-another-device)). No notifications |
| Touch ID or polkit when a stored password is used | 1Password, KeyValet | Medium | Medium | P2 | After signing |
| Team activity in the Platform | Infisical, Doppler | Medium for teams | Medium | P2 | Validate: [ADR 6](06-proposed-architecture.md#adr-6-the-platform-stays-optional-and-blind) |
| Moving in from Doppler, Infisical or Bitwarden | Infisical, Doppler | Medium at the start | None | - | Done by documentation: all three write `.env`, which `vaultly import --dry-run` reads ([commands](../../apps/cli/docs/cli-reference.md#moving-from-another-tool)) |
| A software bill of materials for releases | gh, uv | Low to medium | Low | P2 | Built: a CycloneDX file for each platform, made from the lock file. The next release is its first real run |
| Windows | Almost everybody | Medium | High: locks, file permissions, the credential store and process handling differ | P3 | Experimental: builds from source and is tested in CI, without the broker and the terminal interface ([what differs](../../apps/cli/docs/threat-model.md#on-windows-experimental)). No release |
| Any HTTP API through a proxy | Agent Vault, Varlock, KeyValet | High for them | High | P3 | Left out: [ADR 3](06-proposed-architecture.md#adr-3-operations-not-a-proxy) |
| Libraries for programs | All companies | Low for this product | High | P3 | Left out: [ADR 7](06-proposed-architecture.md#adr-7-no-sdk-for-now) |
| Extensions for VS Code or Cursor | 1Password | Low: both speak MCP | Medium | P3 | Defer |
| A desktop app | 1Password, Bitwarden | Low for this audience | High | - | Left out: the terminal interface does it |
| Dynamic database credentials, Kubernetes, SSO, SCIM | Vault, OpenBao, Infisical | High for operations teams | High | - | Left out: another product for other people. Recommend OpenBao or Infisical |
| Autofill, sharing links, password health | Password managers | None here | - | - | Left out |
| Finding leaked credentials in Git | GitGuardian, gitleaks | Medium | High | - | `vaultly scan` finds stored values in the files of a project. For credentials that Vaultly does not hold, and for the Git history, use gitleaks |

## Features that existed and were hard to find

These are in 1.2.4. They now have a place in the documentation:

- `vaultly diff` compares two vaults by name; `vaultly import --dry-run` shows what a file
  holds; `vaultly schedule print` writes a cron or systemd entry for the expiry check. The
  README and the command reference of 1.2.4 mention none of them.
- The output of a Pages build is searched for stored values, also inside compressed files.
  Only the command reference said so.
- `VAULTLY_AGENT_POLICY` narrows the permissions of one process without the owner. There was
  one sentence about it.
- Vaultly works with no Platform, no account and no network, apart from the providers.

## Backlog

**P0, before the next release.** Try one Pages project, one Worker with D1 and both copies
against real test accounts (owner). Review the change to exit code 3 with anyone who
scripts `vaultly deploy`.

**P1, next.** An older C library for the build machine; deployments in the broker for
Pages; signing for macOS.

**P2, after talking to users.** Activity in the Platform, Touch ID.

**P3, only on request.** A Windows release, libraries, editor extensions, named HTTP requests.
