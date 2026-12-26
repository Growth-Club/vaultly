#!/bin/sh
set -eu
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
# Compile the same TypeScript modules Wrangler bundles. Keep test storage
# separate, with the same API compatibility date as production.
tsc --outDir "$test_dir"
cp scripts/worker-test/test.mjs package.json "$test_dir/"
# Miniflare ships the D1 service and its shared modules with Wrangler.
workers=node_modules/miniflare/dist/src/workers
cp "$workers/d1/entry.worker.js" "$workers/d1/database.worker.js" \
  "$workers/shared/index.worker.js" "$workers/shared/zod.worker.js" "$test_dir/"
for migration in ../../packages/db/migrations/*.sql; do
  cat "$migration"
  printf '\n%s\n' '--> statement-breakpoint'
done > "$test_dir/migrations.sql"
compat_date=$(node -p 'JSON.parse(require("node:fs").readFileSync("wrangler.jsonc", "utf8")).compatibility_date')
sed "s/COMPAT_DATE/$compat_date/" scripts/worker-test/config.capnp > "$test_dir/config.capnp"
mkdir "$test_dir/data"
workerd test --experimental -d "test-data=$test_dir/data" "$test_dir/config.capnp"
