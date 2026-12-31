#!/usr/bin/env bash
# Compare both native binaries, both Workers and the shared database on
# throwaway local instances. No real data directory, bindings or login state.
set -euo pipefail
cd "$(dirname "$0")/../.."
ref=${1:?Supply a reference binary directory}
candidate=${2:?Supply the Blood candidate directory}
reference=$(cd "$ref/../source/apps/platform" && pwd)
python3 apps/platform/scripts/native-parity.py "$ref/vaultly-platform" "$candidate/vaultly-platform"
# The pinned Rust reference predates the event-log lock, so only the
# Blood candidate is checked for it.
VAULTLY_CHECK_EVENT_LOCK=0 python3 apps/platform/scripts/ci-smoke.py "$ref/vaultly-platform"
python3 apps/platform/scripts/ci-smoke.py "$candidate/vaultly-platform"
for binary in "$ref/vaultly-platform" "$candidate/vaultly-platform"; do
  node --experimental-sqlite apps/platform/scripts/contract-test.mjs binary "$binary"
done
(
  cd packages/db
  npm run check
  npm run check:registry
  npm test
)
npm run --prefix apps/platform typecheck
npm run --prefix apps/platform build:worker

# Run the two Worker builds in their own checkout. Never stage .env,
# .dev.vars, .wrangler or user credentials. Each contract gets a new D1 file.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/apps/platform"
mkdir -p "$app/target/blood" "$work/packages/db" "$work/home"
cp -R packages/db/migrations "$work/packages/db/"
cp -R packages/wasm "$work/packages/"
cd apps/platform
cp -R cloudflare scripts package.json wrangler.jsonc "$app/"
cp "$reference/tsconfig.json" "$app/"
cp "$reference/cloudflare/"{worker,registry}.ts "$app/cloudflare/"
cp target/blood/worker.wasm "$app/target/blood/"
ln -s "$PWD/node_modules" "$app/node_modules"
cd "$app"
export PATH="$app/node_modules/.bin:$PATH"
printf '{}\n' > "$work/cf.json"
env -i PATH="$PATH" HOME="$work/home" XDG_CONFIG_HOME="$work/home" CI=true \
  WRANGLER_SEND_METRICS=false WRANGLER_SEND_ERROR_REPORTS=false \
  CLOUDFLARE_CF_FETCH_PATH="$work/cf.json" npm run types
tsc --noEmit
sh scripts/worker-test/run.sh --typescript
sh scripts/worker-test/run.sh --blood
for variant in typescript blood typescript-to-blood blood-to-typescript; do
  echo "Testing local Worker storage with $variant"
  node --experimental-sqlite scripts/contract-test.mjs worker "$variant"
done
