# 02. Competitive research

Read on 22 and 23 December 2026 from the makers' own documentation, repositories
and price pages. Marketing statements are reported as statements; nothing here
was measured unless it says so. The older notes in
[`research_notes/`](../../research_notes) are from 30 October 2026; what has
changed since is listed at the end.

## The four that matter most

**Infisical Agent Vault** is the closest direct competitor. It is a proxy that
opens the agent's TLS connections and adds credentials to matching requests, with
sessions, rules for host, method and path, and logs
([product page](https://infisical.com/platform/agent-vault)). It is in preview and
needs an Infisical project. Infisical itself says it "is not a sandbox" and that
agents on a developer's laptop "are not the focus". Its earlier standalone
repository (MIT) is no longer maintained. That laptop is exactly where Vaultly
works.

**1Password** has the strongest local experience: a signed desktop app, biometric
prompts, and an MCP server for Environments that "never returns the actual secret
values" ([documentation](https://www.1password.dev/environments/mcp-server)). Its
agents still get a mounted `.env`: "The agent can still read the secrets in that
file" ([security notes](https://www.1password.dev/security-for-ai)). A Credential
Broker is in public preview for GitHub Actions, with agents announced for later.
It is closed source and paid.

**Varlock** (MIT) is the nearest open-source project in spirit. Its credential
proxy gives the agent placeholders and puts real values into requests to allowed
hosts ([guide](https://varlock.dev/guides/proxy/)). It is an early preview, "not a
sandbox", and plans "a real out-of-band approver". Programs that ignore the proxy
bypass it.

**KeyValet** (Apache-2.0) has the strongest isolation on paper: a separate service
user, a root daemon on macOS, TPM on Linux, and prompts through Touch ID, polkit or
Windows Hello. It is new (0.3.0, one star) and also works as an HTTP proxy.

## How each product handles a credential

One yes or no would hide the difference, so this table says who sees the value.

| Product | The agent or its process sees the value | Permission is about | A person confirms |
|---|---|---|---|
| Vaultly (this tree) | No, through Vaultly. Repository scripts that a deploy runs do | One operation on one target | Yes: once, for a time, or by a grant |
| Infisical Agent Vault | No; the proxy adds it | Host, method, path | Not stated |
| Infisical MCP server | Yes by default (`INFISICAL_MASK_SECRET_VALUES=false`) | Infisical project roles | No |
| 1Password Environments MCP | No through MCP; yes in the mounted file | One Environment | Yes, until 1Password locks |
| 1Password `op run`, SDKs | Yes | Vaults of a service account | At sign-in |
| Varlock proxy | No, for programs that use the proxy | Domain, path, method | Planned |
| KeyValet | No; the daemon adds it | Request template | Yes |
| BlindVault | No; `{{secret:NAME}}` is filled in by a broker | Secret name | No |
| Doppler MCP server | Yes, it reads values ([docs](https://docs.doppler.com/docs/mcp)) | Doppler token | No |
| HashiCorp Vault MCP server | "may expose certain Vault data, including Vault secrets" | Vault policy | No |
| Bitwarden Agent Access | Yes: `aac run` puts real values into a child process | One credential | Yes |
| Bitwarden MCP server | Yes, it returns vault contents | The signed-in account | No |
| SecretSpec, dotenvx, direnv | Yes, in the child process | None | No |
| SOPS, age, pass, gopass | Yes | None for agents | No |

## The wider field

| Product | Licence and cost | Self-hosted | Worth knowing |
|---|---|---|---|
| [Doppler](https://docs.doppler.com/docs/mcp) | Closed; free for 3 users, then $21 a user | Enterprise only | The best synchronization catalogue; change requests on the Team plan |
| [HashiCorp Vault](https://github.com/hashicorp/vault/blob/main/LICENSE) | BSL 1.1 since 1.15, MPL-2.0 after four years | Yes | Dynamic database credentials (1 hour by default). Enterprise adds "Agentic IAM" |
| OpenBao 2.7.4 | MPL-2.0 | Yes | The open continuation of Vault. No MCP server found |
| [Infisical](https://github.com/Infisical/infisical) | MIT except `ee/`; paid plans | Yes | Dynamic secrets need a paid plan or licence |
| Bitwarden Secrets Manager | Free for 2 users and 3 machine accounts | Yes | [Agent Access SDK](https://github.com/bitwarden/agent-access) is an early preview |
| SOPS, age | MPL-2.0; BSD-3-Clause | Files | 24,000 and 25,000 stars: the largest audience of all, and no agent story |
| pass, gopass | GPL-2.0+; MIT | Files | The usual personal store on Linux |
| dotenvx, direnv | BSD-3-Clause; MIT | Files | Encrypted `.env`; environment loading |
| SecretSpec | Apache-2.0 | Files or other stores | Asks a detected agent for a reason, then hands over the value |

Hosted services that call other APIs for an agent (Composio, Arcade, Auth0 Token
Vault, AWS AgentCore Identity, Aembit, Teleport) solve a different problem: they
hold OAuth connections of end users for agents that run in the cloud. Composio and
Aembit say that the credential does not leave their side. None documents a human
approval for each operation.

Docker's MCP Gateway repository was archived on 17 December 2026, so an integration
would be wasted work.

## What this means for Vaultly

1. **Not handing over the value is no longer unique.** Agent Vault, Varlock's
   proxy, KeyValet, BlindVault and 1Password's MCP server all do it.
2. **Knowing the operation is.** Every competitor above decides about a request or
   a credential: this host, this path, this secret. Vaultly decides about
   "deploy commit X of this project to this account", shows the owner what will
   change, and reports afterwards what the provider confirmed. A proxy cannot tell a
   pending migration from a finished one.
3. **Local, free and without an account** is shared with Varlock, KeyValet,
   BlindVault and the file-based tools, not with the companies.
4. **Vaultly is behind** in isolation (1Password, KeyValet), integrations (Doppler,
   Infisical), generic HTTP access (every proxy), platforms (no Windows, no Linux
   ARM64) and known users.

## What the October notes got wrong or left open

| Note of 30 October 2026 | Now |
|---|---|
| Not returning values "is the strongest differentiator available in this category and the hardest for competitors to retrofit" | Five products do it (above). The operation, its preview, its approval and its verified result are what others lack |
| Infisical Agent Vault is the closest analogue | Still true, but it is a preview that needs an Infisical project, and it does not focus on agents on a laptop. The older standalone repository (MIT) is unmaintained |
| Unclear whether 1Password's promise covers mounted `.env` files | It does not: 1Password says that the agent can read them |
| Bitwarden's MCP support not verified | Its MCP server returns vault contents; the Agent Access SDK hands one approved credential to a child process |
| HashiCorp Vault's licence not verified (page unavailable) | BSL 1.1 from version 1.15, MPL-2.0 four years after each release |
| Varlock's proxy, KeyValet, BlindVault, SecretSpec, hosted agent services | Not covered in October; added here |

## Not verified

Prices and limits change. No competitor was run with an account. Where a page did
not state something, the table says so or leaves it out. Varlock, dotenvx and
HashiCorp's MCP server were run locally with a made-up value to see what an agent
receives: [08](08-benchmark-results.md#compared-with-other-tools).
