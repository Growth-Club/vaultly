# @vaultly/db

Drizzle schema and Cloudflare D1 migrations for the Vaultly Platform metadata
plane.

This package deliberately stores **metadata only**:

- teams and their members,
- vault names registered with the Platform,
- an index of audit events (`event_id`, timestamp, label).

It never stores vault contents, secret values, master passwords, or provider
tokens. The encrypted vault stays on the owner's machine; the Durable Object
remains the serialized source of truth for audit events, and D1 mirrors the
index for querying and future team features.

## Commands

```sh
npm ci
npm test          # applies the generated migration to in-memory SQLite
npm run generate  # regenerate migrations after editing src/schema.ts
npm run check     # verify migration metadata
```

The migrations directory is consumed directly by Wrangler through the
`d1_databases` binding in `apps/platform/wrangler.jsonc`:

```sh
cd ../../apps/platform
npx wrangler d1 migrations apply vaultly-platform --local
npx wrangler d1 migrations apply vaultly-platform --remote
```

`wrangler deploy` provisions the `vaultly-platform` database from the binding
name on first deploy. The release script applies migrations before verifying
the Worker.
