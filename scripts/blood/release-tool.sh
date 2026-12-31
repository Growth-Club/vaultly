#!/usr/bin/env bash
# Build vaultly-release, the release and deployment tool in packages/release.
# Usage: release-tool.sh SDK_DIRECTORY OUTPUT_FILE
set -euo pipefail
sdk=$(cd "${1:?Supply the Blood SDK directory}" && pwd)
mkdir -p "$(dirname "${2:?Supply the output file}")"
output=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
cd "$(dirname "$0")/../.."
export GIT_TERMINAL_PROMPT=0 BLOOD_CPU=generic
lock=$(mktemp)
trap 'rm -f "$lock"' EXIT
cp package.lock "$lock"
"$sdk/blood" pkg fetch >&2
cmp package.lock "$lock" || { echo 'The Blood lock changed during fetch.' >&2; exit 1; }
"$sdk/blood" pkg fetch --frozen >&2
"$sdk/blood" build release.main --release --frozen -o "$output" >&2
