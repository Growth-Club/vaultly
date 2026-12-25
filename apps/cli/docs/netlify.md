# Deploy a static site to Netlify

Vaultly builds the site on your machine without any credential, searches the
result for stored values, uploads it itself and waits until Netlify serves it.
The agent supplies only the id of a registered target.

This was tested against a simulated Netlify, not yet with a real account.

## 1. Store a token

Create a personal access token in your Netlify user settings, with an expiry
date, and store it under this name:

```bash
VAULTLY_HUMAN_MODE=1 vaultly add acme-site NETLIFY_AUTH_TOKEN --ttl 7776000   # 90 days
```

A Netlify token is not limited to one site, so use a vault that holds nothing
else. `vaultly rotate` refuses this credential: create a new one at
Netlify and store it under the same name.

## 2. Prepare the project

`netlify.toml` must name the build and the directory it writes:

```toml
[build]
  command = "npm run build"
  publish = "dist"
```

The project must also be linked to its site, so that nobody has to guess which
one is meant. `netlify link` does that. Without Netlify's program, create the
file `.netlify/state.json` next to `netlify.toml`, with the Project ID from the
project's settings at Netlify:

```json
{"siteId": "<Project ID>"}
```

Vaultly does not create sites, and does not install packages: run `npm ci`
before you deploy.

## 3. Register the site

```bash
VAULTLY_HUMAN_MODE=1 vaultly target adopt --vault acme-site --config netlify.toml
VAULTLY_HUMAN_MODE=1 vaultly policy grant mcp-agent --op deploy --vault acme-site
```

An agent with `deploy` can register it too, with `deploy_target_adopt`. Vaultly
checks that the site exists and belongs to a team of the token. It records the
site's id, the digest of `netlify.toml`, and those of `package.json`, `.npmrc`
and the lockfile. When `netlify.toml` changes, adopt the target again. When a
package file changes, an agent is refused until the owner has adopted it again.

## 4. Deploy

```bash
vaultly preflight auto-<team>-netlify-<site>
vaultly deploy auto-<team>-netlify-<site>
```

Every deploy goes to production. There are no previews.

| Receipt | Meaning |
|---|---|
| `succeeded` | Netlify reports the deploy as ready, and the site serves it |
| `submitted` | Not finished after about a minute; or it is ready, but publishing is locked at Netlify and the site keeps its current version |
| `unverified` | The deploy is ready. Which one the site serves could not be read |
| `failed` | Netlify refused it, or processing ended with an error. The site keeps its current version |
| `unknown` | Netlify's answer was lost. Look at the project's deploys before you try again |

## What is refused

Vaultly publishes files. What only Netlify's own build would carry out is
refused by name, so that nothing goes missing without a word:

| In the project | Do this instead |
|---|---|
| `[[redirects]]`, `[[headers]]` in `netlify.toml` | Let the build write `_redirects` and `_headers` into the publish directory |
| Functions, edge functions, a server, blobs, build plugins | Let Netlify build the site |
| A build command other than `npm run <script>` | Put the command into a script of `package.json` |
| `[context.<branch>]` for the production branch | Use `[context.production]` |
| A site that accepts production deploys from Git only | The owner changes that at Netlify |
| A stored value in the output, also inside a compressed file | Remove it from the build. Only the owner can publish anyway |

Limits are 25 MiB for a file, 20,000 files and 2 GiB in all. Symbolic links are
refused. `.git`, `node_modules`, `.env*`, `.dev.vars*` and `.npmrc*` are never
published, and source maps only with `--source-maps publish`.

## Differences from a build at Netlify

- Variables from `[build.environment]` reach the build. Variables that you set
  on Netlify's website, and Netlify's own such as `CONTEXT` and `URL`, do not.
- `NODE_VERSION` does not choose a version. The build uses your installed one.
- Plugins that were installed on Netlify's website do not run.
- When Netlify also builds the site from Git, the next push replaces the deploy.
- The maintenance scripts of `vaultly exec` are for Cloudflare and are refused.

A store with a Netlify target cannot be used for deployments by an older
version of Vaultly. Remove the target before you go back.
