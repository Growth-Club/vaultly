#!/bin/sh
# Run from any directory in the checkout with the Blood SDK on PATH.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build/blood
# Binaryen cannot lower SIMD memory operations to JavaScript.
BLOOD_CPU=-mno-simd128 blood build controls --frozen --target wasm32-unknown-unknown --emit cdylib --opt z -o build/blood/controls.wasm
# Compile the browser state machine ahead of time. The Pages CSP does not
# allow runtime WebAssembly compilation.
wasm2js build/blood/controls.wasm --all-features -Oz -o build/blood/controls.mjs
blood build website.main --frozen --release -o build/blood/site-builder

# Validate a clean tree before replacing any existing export. Keep the previous
# one recoverable if publishing the staged directory fails.
stage=$(mktemp -d build/blood/.export.XXXXXX)
trap 'if [ -d "$stage/previous" ] && [ ! -e build/blood/site ]; then mv "$stage/previous" build/blood/site || exit 1; fi; rm -rf "$stage"' EXIT
export VAULTLY_SITE_STAGE="$stage/site"
build/blood/site-builder
node scripts/check-export.mjs
if [ -e build/blood/site ]; then mv build/blood/site "$stage/previous"; fi
mv "$VAULTLY_SITE_STAGE" build/blood/site
