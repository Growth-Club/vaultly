#!/usr/bin/env bash
# Build and browser-test the Blood website in its untagged and released forms.
set -euo pipefail
cd "$(dirname "$0")/../.."
test -d apps/web/scripts/browser/node_modules/playwright-core || {
  echo 'Install browser test dependencies: npm ci --prefix apps/web/scripts/browser' >&2
  exit 1
}
tag="v$(python3 scripts/blood/cli_version.py)"
reference=${1:-}
if [[ -n "$reference" ]]; then
  reference=$(cd "$reference" && pwd)
  test -f "$reference/next.config.ts"
  export NEXT_TELEMETRY_DISABLED=1
  npm ci --prefix "$reference" --ignore-scripts --no-audit --no-fund
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for mode in source release; do
  export VAULTLY_RELEASE_TAG=""
  if [[ "$mode" == release ]]; then export VAULTLY_RELEASE_TAG="$tag"; fi
  bash apps/web/blood/build.sh
  cp -R apps/web/build/blood/site "$work/$mode"
  if [[ -n "$reference" ]]; then
    npm run build --prefix "$reference"
    node apps/web/scripts/browser/site.mjs "$work/$mode" "$reference/out"
  else
    node apps/web/scripts/browser/site.mjs "$work/$mode"
  fi
done
