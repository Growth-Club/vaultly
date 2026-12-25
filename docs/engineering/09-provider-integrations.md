# 09. Provider integrations

What Vaultly can do at each provider today, which providers fit its model, and in
which order to add them. Provider facts were read on 23 December 2026 from the linked
documentation. Nothing here was tried against a live account.

## Today

| Provider | Operations | Where the credential goes | How success is known |
|---|---|---|---|
| Cloudflare | Read accounts, zones, DNS, Pages, Workers, D1, R2, KV; set and delete Worker secrets; create resources a target declares | HTTPS request from Vaultly | The API's answer |
| Cloudflare Pages | Deploy | HTTPS request from Vaultly. The build runs without credentials | Vaultly polls the deployment until it is live, failed or a minute has passed |
| Netlify | Deploy a static site to production | HTTPS request from Vaultly. The build runs without credentials | Vaultly polls until the deploy is ready, then checks that the site serves it |
| Cloudflare Workers | Deploy | Environment of the repository's `npm run deploy` | Vaultly compares the live Worker, routes and domains with the config |
| Cloudflare D1 | Migrations, backups and checks, through named scripts | Environment of the script | Exit code, then the list of pending migrations |
| GitHub Actions | Copy one credential to a repository or environment secret | Standard input of the pinned `gh`, signed in as the owner | `gh` reports success. GitHub does not show a secret again, so the receipt says `accepted` |
| GitLab, Render, Supabase | Copy one credential to a CI/CD variable, an environment variable or an Edge Function secret | HTTPS request from Vaultly | The API's answer; the receipt says `accepted` |
| Neon | Reset a role's password, store the new one | HTTPS request from Vaultly | Vaultly polls Neon's operations until they are finished, one has failed or a minute has passed |
| Vercel | Copy one credential to one environment of a project | HTTPS request from Vaultly | The API's answer; the receipt says `accepted` |

All of it is tested against a server on the loopback interface that answers in the
provider's documented format. That proves what Vaultly sends and how it handles
answers. It does not prove that the provider still behaves that way.

**Limits of the copies.** They go one way and one at a time. Vaultly knows which copies
are older than the vault (`vaultly sync status`) from its own receipts; it does not ask
the provider. A copy somebody made by hand is unknown to it.

## What makes a provider fit

1. The owner can name the destination: a project and an environment, not "the API".
2. Vaultly can say beforehand what will change.
3. The credential stays in Vaultly's own request, or goes to a pinned program through
   standard input. It does not go to repository code.
4. The result can be read back.
5. The provider has a token that can do only this.

## Candidates

| Provider | What Vaultly would do | Fit | Decision |
|---|---|---|---|
| **Netlify** (built) | Build without credentials, scan, upload, wait for `ready` | Good. The API takes a list of files with digests, asks for the missing ones and reports the state ([docs](https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/)). This is how Pages works today. Functions, plugins and rules in `netlify.toml` need Netlify's own build ([docs](https://docs.netlify.com/build/configure-builds/file-based-configuration/)), so Vaultly refuses them | **Next** |
| **GitLab CI/CD** (built) | Copy to a project variable | Good. One request, with `environment_scope`, `protected` and `masked_and_hidden` ([docs](https://docs.gitlab.com/api/project_level_variables/)) | **Next** |
| **Neon** (built) | Reset a role's password, store the new one, name the copies that are now old | Good, and the first rotation that is real at the provider: the old password works until the reset is complete ([docs](https://neon.com/docs/reference/api/branches/reset-project-branch-role-password)) | **Next** |
| **Vercel** deployments | Build without credentials, scan, deploy the finished output, wait for `PROMOTED` | Good. `READY` is not enough: it does not mean that production serves the deployment ([docs](https://vercel.com/docs/rest-api/deployments/create-a-new-deployment)). Uploading a finished build is documented only for their CLI, which would have to be pinned like `gh` | **Next** |
| **Supabase** (built) | Set Edge Function secrets | Good. A token can be limited to `edge_functions_secrets_write` ([docs](https://supabase.com/docs/reference/api/v1-bulk-create-secrets)) | **Next** |
| Cloudflare token roll | Replace a token at Cloudflare and in the vault in one step | Possible: `PUT …/tokens/{id}/value` returns the new value ([docs](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/subresources/value/)). It needs a token that may change tokens, which is worth more than the one it protects | Owner only, after Neon |
| Railway | Set variables of one environment | Good: a project token belongs to one environment ([docs](https://docs.railway.com/integrations/api)) | After the five |
| Render (variables built) | Set a variable, deploy, read the deploy's state | Good, but updating the whole list removes what is left out, so only the single-variable call is safe ([docs](https://api-docs.render.com/reference/update-env-vars-for-service)) | After the five |
| Fly.io | Set secrets | Possible: `fly secrets import` reads standard input ([docs](https://fly.io/docs/flyctl/secrets-import/)). It restarts the app | After the five |
| AWS, Google Cloud, Azure | - | Poor. Anything useful is a wide API, and the providers advise against stored keys: AWS recommends Identity Center ([docs](https://docs.aws.amazon.com/cli/latest/userguide/cli-chap-authentication.html)), Google recommends federation ([docs](https://docs.cloud.google.com/iam/docs/best-practices-service-accounts)) | No. Say so in the documentation |
| Terraform, Pulumi | Run `apply` | Poor. It is a program that can do anything. Terraform can keep values out of its state since 1.11 ([docs](https://developer.hashicorp.com/terraform/language/manage-sensitive-data/write-only)), which helps people who use a cloud secret manager | No |
| Kubernetes, External Secrets Operator | Serve values to a cluster | Poor. It needs a server that hands out values, the opposite of a local vault | No. OpenBao or Infisical do this |
| GitHub OIDC | - | Not a job for a vault: it removes the need to store a key. Cloudflare has no native support yet ([request](https://github.com/cloudflare/workers-sdk/discussions/11434)) | Recommend it where the provider supports it |
| Dev containers | Reach Vaultly from inside | An isolation question, not an integration ([06](06-proposed-architecture.md#adr-1-isolation)) | Document the mount rules |
| Docker MCP Gateway | - | The project was archived on 17 December 2026 | No |

## The order, and why

1. **Netlify** reuses the Pages path almost completely: credential-free build, output
   scan, upload, polling. It also shows whether that path is really independent of
   Cloudflare. Built in `engine/netlify.rs`: the build, the scan, the approval and the
   receipt are shared, and the requests, the config and the preflight are its own.
2. **GitLab** is one request, and the third kind of outbound copy.
3. **Neon** closes the most honest gap in the product: `vaultly rotate` changes only
   Vaultly's copy, and says so. With Neon, "rotated" would mean rotated.
4. **Vercel deployments** complete a provider whose users already have Vaultly rules.
5. **Supabase** has the narrowest token of all candidates.

## How the Neon rotation works

Read on 25 December 2026 in Neon's documentation; nothing was tried with a real account.

- `POST /api/v2/projects/{project}/branches/{branch}/roles/{role}/reset_password` answers
  with `role.password` and a list of `operations`. The old password is valid until the
  last operation has finished
  ([docs](https://neon.com/docs/reference/api/branches/reset-project-branch-role-password)).
  Statuses are `scheduling`, `running`, `finished`, `failed`, `cancelling`, `cancelled` and
  `skipped` ([docs](https://neon.com/docs/reference/api/key-concepts)), read with
  `GET …/operations/{id}`
  ([docs](https://neon.com/docs/reference/api/operations/get-project-operation)).
- `423` and `503` are safe to send again. After any other failure of a POST the change may
  have happened, so Vaultly sends it once.
- `GET …/reveal_password` returns the present password, or `412` when the project does not
  store passwords
  ([docs](https://neon.com/docs/reference/api/branches/get-project-branch-role-password)).
- A project-scoped key reaches one project, and only an organization's administrator can
  create one ([docs](https://neon.com/docs/manage/api-keys)).

**Losing access is the risk.** For a moment Vaultly has the only copy of the new password.

| When | What Vaultly does |
|---|---|
| Before the reset | Reads the branch's endpoints with the key, compares every stored address with the role and the branch, writes the vault and its history once, and only then uses up the approval |
| Right after the answer | Stores the password, in all named credentials with one write and up to four attempts, before it asks Neon for anything else |
| The answer is lost | Reads the password back. A new one is stored and reported as `unverified`. Otherwise the receipt says `unknown` and `check_first` |
| The vault fails after the reset | Reports an error, a receipt with `failed` and `check_first`, and an audit entry `changed_at_provider_not_stored` |

In the last two cases the way back is the same call again: the API key is still in the
vault, and a new reset needs neither the old nor the lost password. The database refuses
connections until then. If the process is killed between the answer and the write, the log
shows a start without an outcome (`unknown`), and the same applies.

**A permission of its own.** No existing operation fits. `cf_write` is about Cloudflare,
and policies already grant it for that. `secret_sync` sends a value out under a rule for one
copy, and nothing at the other end is changed by it except the copy. `write` is a default
for agents and changes only the vault. `provider_rotate` is therefore new, and a grant
counts only when it names the role, because one `NEON_API_KEY` often reaches every
database of a company. So `*` in an old policy does not include it either.

## A shared interface

There is no `Provider` trait, on purpose. What every provider needs is already shared: the
operation with its id, the approval and its scope, the exact-copy rule, the audit
entries, the receipt, the output check and the simulated server for tests. What
differs is a request or a program call of about eighty lines. Two outbound copies do not show
what a trait should look like. The third one showed that a trait is not needed:
GitLab, Render and Supabase share `engine/copies.rs`, where a service is an entry with its
token, its form of destination and one request. All of them use one agent tool, so a new
service costs an agent no further tool description.

Each new integration needs, before it is offered to agents:

- a contract in `capability.rs` with its permission and audit events;
- a scope that names every part of the destination, so that an approval for one place
  never fits another;
- tests against the simulated provider for success, refusal, timeout, an answer that
  is not finished, and an answer that repeats the credential;
- a line in the documentation that says "simulated" until somebody has tried it with a
  real account.
