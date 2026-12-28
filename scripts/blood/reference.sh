#!/usr/bin/env bash
# Build both reference sets into private directories. Test hooks are never
# enabled on the reference used for archive and store comparisons.
set -euo pipefail
cd "$(dirname "$0")/../.."
output=${1:?Specify a new directory for the Rust reference binaries}
mkdir -p "$(dirname "$output")"
mkdir -m 700 "$output"
output=$(cd "$output" && pwd)
export CARGO_TARGET_DIR="$output/target"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
# The harness patches vaultly-core without changing its package ID. A shared
# target can silently reuse the unpatched library and its real home lookup.
mkdir "$output/standard" "$output/probes"
python3 scripts/blood/reference.py "$output/source" --harness "$output/harness"
(
  cd "$output/source/apps/cli/rust"
  cargo +stable build --release --locked -p vaultly -p vaultly-mcp
  cp "$CARGO_TARGET_DIR/release/"{vaultly,vaultly-mcp} "$output/standard/"
  cd "$output/harness"
  cargo +stable build --release --locked -p vaultly -p vaultly-mcp \
    --target-dir "$output/probe-target" --features vaultly/test-hooks
  cp "$output/probe-target/release/"{vaultly,vaultly-mcp} "$output/probes/"
)
(
  cd "$output/source/apps/platform"
  cargo +stable build --locked --release
  cp "$CARGO_TARGET_DIR/release/vaultly-platform" "$output/standard/"
)
