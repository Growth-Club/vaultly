#!/usr/bin/env bash
# Usage: package-release.sh BINARY RUST_TARGET TAG OUTPUT_DIRECTORY
set -euo pipefail
binary=$1
target=$2
tag=$3
out=$4
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ || "$("$binary" version)" != "${tag#v}" ]]; then
  echo 'Tag must match the packaged binary version.' >&2
  exit 1
fi
name="vaultly-$target-$tag"
mkdir -p "$out"
work=$(mktemp -d "$out/.package.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/$name"
install -m 755 "$binary" "$work/$name/vaultly"
tar -czf "$work/$name.tar.gz" -C "$work" "$name"
(cd "$work" && shasum -a 256 "$name.tar.gz" > "$name.sha256")
mv "$work/$name.tar.gz" "$work/$name.sha256" "$out/"
