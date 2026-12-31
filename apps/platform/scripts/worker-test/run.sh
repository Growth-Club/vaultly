#!/bin/sh
set -eu
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
# Load a local Wrangler output byte for byte when supplied. Only the
# unbundled TypeScript build needs the registry and package modules.
# Local development builds from source. CI passes --blood to exercise the
# exact prebuilt module whose digest was recorded by the build job.
if [ "$#" -eq 0 ]; then
  npm run build:worker
  set -- --blood
fi
filter='/# blood/d'
if [ "$#" -eq 1 ] && [ "$1" = "--typescript" ]; then
  tsc --outDir "$test_dir"
elif { [ "$#" -eq 1 ] && [ "$1" = "--blood" ]; } ||
     { [ "$#" -eq 2 ] && [ "$1" = "--bundle" ] && [ -d "$2" ]; }; then
  mkdir "$test_dir/cloudflare"
  if [ "$1" = "--blood" ]; then
    bundle="$test_dir/bundle"
    node scripts/bundle-worker.mjs "$bundle"
  else
    bundle=$2
  fi
  cp -- "$bundle/blood.js" "$test_dir/cloudflare/worker.js"
  cp -- "$bundle/"*-worker.wasm "$test_dir/worker.wasm"
  node scripts/worker-test/checks.mjs "$test_dir/worker.wasm"
  name=$(basename -- "$bundle/"*-worker.wasm)
  filter="/# unbundled/d; s|target/blood/worker.wasm|cloudflare/$name|"
elif [ "$#" -eq 2 ] && [ "$1" = "--bundle" ] && [ -s "$2" ] && [ -f "$2" ]; then
  mkdir "$test_dir/cloudflare"
  cp -- "$2" "$test_dir/cloudflare/worker.js"
  filter='/# unbundled/d; /# blood/d'
else
  echo 'Usage: npm run test:worker -- [--bundle path/to/bundle | --blood | --typescript]' >&2
  exit 2
fi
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
sed -e "s/COMPAT_DATE/$compat_date/" -e "$filter" scripts/worker-test/config.capnp > "$test_dir/config.capnp"
mkdir "$test_dir/data"
workerd test --experimental -d "test-data=$test_dir/data" "$test_dir/config.capnp"
