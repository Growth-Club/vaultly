#!/usr/bin/env bash
# Usage: build-linux-release.sh RUST_TARGET OUTPUT_BINARY
#
# Builds the Linux release binary in a Debian 12 container (glibc 2.36), so the
# runner's own, newer C library never becomes a requirement for users.
# package-release.sh checks the result. Dependencies and build output stay in
# the container: nothing from a cache reaches the binary.
set -euo pipefail
target=${1:?RUST_TARGET is missing}
output=${2:?OUTPUT_BINARY is missing}

# Keep the version equal to the toolchain in .github/workflows/release.yml.
image='rust:1.100.1-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a'

source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../rust" && pwd)"
mkdir -p "$(dirname -- "$output")"
partial=$(mktemp "$output.XXXXXXXX")
trap 'rm -f "$partial"' EXIT

# The source is read-only and the binary leaves through stdout, so the
# container cannot change the checkout. VAULTLY_BUILD_CPUS limits a local run.
docker run --rm --cap-drop ALL --security-opt no-new-privileges \
  ${VAULTLY_BUILD_CPUS:+--cpus "$VAULTLY_BUILD_CPUS"} \
  --user "$(id -u):$(id -g)" \
  --env CARGO_TARGET_DIR=/tmp/target --env TARGET="$target" \
  --volume "$source_dir:/source:ro" --workdir /source \
  "$image" sh -euc '
    cargo build --locked --release --package vaultly --target "$TARGET" >&2
    cat "/tmp/target/$TARGET/release/vaultly"
  ' > "$partial"
chmod 755 "$partial"
mv -f "$partial" "$output"
