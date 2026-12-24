# Deploy to Cloudflare with an agent

From a new Cloudflare token to an agent that deploys your project, without the
agent ever holding the token.

## 1. Create a token

In the Cloudflare dashboard, create an API token for one account, with only the
permissions your project needs:

| For | Permission |
|---|---|
| Pages projects | Cloudflare Pages: Edit |
| Workers | Workers Scripts: Edit |
| D1 databases and migrations | D1: Edit |
| R2 buckets | Workers R2 Storage: Edit |
| KV namespaces | Workers KV Storage: Edit |
| Worker routes and custom domains | Zone: Read, Workers Routes: Edit |
| DNS records | DNS: Edit |

Choose *Read* where you only want to look. Give the token an expiry date, and
tell Vaultly the same date. These names follow Cloudflare's documentation of
December 2026. Vaultly's own tests use a simulated Cloudflare, so check a new
token with step 2.

## 2. Store it

```bash
VAULTLY_HUMAN_MODE=1 vaultly cf add staging --account-id <ACCOUNT_ID>
vaultly cf zones staging                                 # does the token work?
```

`cf add` asks for the token and stores it in the vault `cf-staging`. The second
command is the first one that talks to Cloudflare. Use one vault for each account
and environment: permissions are granted for each vault, so production stays
separate.

Vaultly also accepts `CLOUDFLARE_EMAIL` with the global `CLOUDFLARE_API_KEY`.
That key can do everything in every account of its user. A policy with
`forbid_global_key` refuses to use it for agents.

## 3. Allow deployments

```bash
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault cf-staging
```

Listing resources needs no grant. For a single deployment, skip the grant: the
agent files a request, and you approve it with `vaultly approvals`.

## 4. Register the project

In the repository root:

```bash
vaultly target adopt --vault cf-staging --config wrangler.jsonc --json
```

The agent can do this too (`deploy_target_adopt`). Vaultly takes the account
from the vault and the project name from the config, and checks that the project
exists in that account. Add `--create` when it does not exist yet: the first
deploy then creates it, with the D1 databases and R2 buckets the config names.

The target remembers `package.json`, `.npmrc` and the lockfile. After you change
one of them, look at the change and adopt the target again in owner mode.
Otherwise agents are refused.

## 5. Check, then deploy

```bash
vaultly preflight <TARGET_ID>
vaultly deploy <TARGET_ID>
```

| | Pages | Workers |
|---|---|---|
| **Build** | Runs without credentials | Your `npm run deploy` runs with this target's credentials |
| **Before publishing** | The output is scanned for stored values. One hit stops the deploy | - |
| **Upload** | Vaultly itself | Wrangler, from your script |
| **D1 bindings** | Set from the Wrangler config, right before the deployment | Set by Wrangler |
| **Other bindings, `functions/`** | Not set and not built. Set bindings in the Pages project, and publish a project with `functions/` with the script `wrangler:pages-deploy` | Handled by Wrangler |
| **Confirmation** | Vaultly asks Cloudflare for about a minute whether the deployment is live | Vaultly compares the Worker, its routes and its domains with the config |

`status: submitted` means Cloudflare had not finished. It is not a failure, and
not yet a success: look at the deployment before you start another one.

Migrations run through the repository's own script, after the preflight has
judged each pending file:

```bash
vaultly exec <TARGET_ID> migrate:apply --confirm APPLY
```

## Worker secrets and DNS

```bash
vaultly cf secrets cf-staging my-worker --list
VAULTLY_HUMAN_MODE=1 vaultly cf secrets cf-staging my-worker --set SESSION_KEY --value-stdin
```

Cloudflare never shows a Worker secret again, so keep the value in a vault.
Changing one, or a DNS record, needs `cf_write`.

## When it does not work

| Message | Reason |
|---|---|
| `cf_missing_account_id` | The vault has no `CLOUDFLARE_ACCOUNT_ID` |
| `cloudflare_error` with *authentication* or *permission* | The token lacks a permission from step 1, or is for another account |
| `package.json … changed since adoption` | Review the change, then `VAULTLY_HUMAN_MODE=1 vaultly target adopt` again |
| `Wrangler config … changed since adoption` | Adopt the target again; the agent can do it |
| A program *does not match* its pin | npm or Node was updated. Review, then `VAULTLY_HUMAN_MODE=1 vaultly target pin` |
| The build is refused because it *contains a stored value* | A credential ended up in your build. Remove it there. Only the owner can publish anyway |
| `workspace … is not a repository root` | Start the client or the command in the folder with `.git` or `package.json` |

A Worker's deploy script receives a real token. Read
[what that means](threat-model.md#what-remains) before you allow it.
