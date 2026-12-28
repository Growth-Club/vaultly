# @vaultly/db

The [Blood registry](blood) defines the metadata tables, roles and queries
for Vaultly Platform. Cloudflare D1 reads the SQL migrations in this package.

This package deliberately stores **metadata only**:

- teams and their members,
- vault names registered with the Platform,
- an index of audit events (`event_id`, timestamp, label).

It never stores vault contents, secret values, master passwords, or provider
tokens. The encrypted vault stays on the owner's machine; the Durable Object
remains the serialized source of truth for audit events, and D1 mirrors the
index for querying and future team features.

The [migration exporter](migration) writes the registry SQL to standard output.
The local [Drizzle adapter](schema.cjs) loads that SQL into an in-memory SQLite
database and reads its tables, constraints and indexes. This keeps the existing
migration history and generator usable without a second schema definition.
The Worker uses the pure registry without the exporter or the adapter.
Keep applied migrations immutable. See the [parity guide](../../docs/engineering/15-blood-port.md)
for local checks.

## Commands

```sh
npm ci
npm test          # applies the generated migration to in-memory SQLite
npm run check     # verify migration metadata
# With the repository's pinned Blood compiler and frozen dependencies
npm run check:registry   # compare the Blood tables with the latest snapshot
npm run generate         # preview and write migrations after schema changes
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
