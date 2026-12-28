#!/usr/bin/env bash
# Usage: package-release.sh BINARY TARGET TAG OUTPUT_DIRECTORY [NOTICES]
set -euo pipefail
binary=$1
target=$2
tag=$3
out=$4
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ || "$("$binary" version)" != "${tag#v}" ]]; then
  echo 'Tag must match the packaged binary version.' >&2
  exit 1
fi
if [[ "$target" == *-linux-gnu ]]; then
  # The documented minimum. A newer requirement, optional ones included, stops
  # the release here instead of failing on users' machines.
  max_glibc=2.34
  newest=$(objdump -T "$binary" | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -n 1)
  newest=${newest#GLIBC_}
  if [[ -z "$newest" || "$(printf '%s\n%s\n' "$newest" "$max_glibc" | sort -V | tail -n 1)" != "$max_glibc" ]]; then
    echo "The binary needs glibc ${newest:-(unknown)}, but the documented minimum is $max_glibc." >&2
    exit 1
  fi
fi
name="vaultly-$target-$tag"
mkdir -p "$out"
work=$(mktemp -d "$out/.package.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/$name"
install -m 755 "$binary" "$work/$name/vaultly"
if [[ -n "${5:-}" ]]; then
  install -m 644 "$5" "$work/$name/THIRD-PARTY-NOTICES.txt"
  python3 "$(dirname "$0")/../blood/release/archive.py" "$work/$name"
else
  tar -czf "$work/$name.tar.gz" -C "$work" "$name"
fi
(cd "$work" && shasum -a 256 "$name.tar.gz" > "$name.sha256")
mv "$work/$name.tar.gz" "$work/$name.sha256" "$out/"
