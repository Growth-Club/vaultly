#!/usr/bin/env bash
# Install a tagged Vaultly release from GitHub or a downloaded release directory.
set -euo pipefail
tag=${1:-}
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'Usage: bash install-release.sh vMAJOR.MINOR.PATCH' >&2
  exit 2
fi
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) target=x86_64-unknown-linux-gnu ;;
  Darwin/arm64) target=aarch64-apple-darwin ;;
  Darwin/x86_64) target=x86_64-apple-darwin ;;
  *) echo 'No prebuilt binary for this system. Use the source installer.' >&2; exit 1 ;;
esac

name="vaultly-$target-$tag"
bin_dir=${VAULTLY_BIN_DIR:-"$HOME/.local/bin"}
mkdir -p "$bin_dir"
work=$(mktemp -d "$bin_dir/.vaultly-install.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
for file in "$name.tar.gz" "$name.sha256"; do
  if [[ -n "${VAULTLY_RELEASE_DIR:-}" ]]; then
    cp "$VAULTLY_RELEASE_DIR/$file" "$work/$file"
  else
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
      "https://github.com/Growth-Club/vaultly/releases/download/$tag/$file" -o "$work/$file"
  fi
done
(
  cd "$work"
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum "$name.tar.gz")
  else
    actual=$(shasum -a 256 "$name.tar.gz")
  fi
  if [[ "$actual" != "$(cat "$name.sha256")" ]]; then
    echo 'Vaultly archive checksum mismatch.' >&2
    exit 1
  fi
  tar -xzOf "$name.tar.gz" "$name/vaultly" > vaultly
  chmod 755 vaultly
  [[ "$(./vaultly version)" == "${tag#v}" ]] || { echo 'Vaultly version mismatch.' >&2; exit 1; }
)
[[ ! -d "$bin_dir/vaultly" ]] || { echo 'Install destination is a directory.' >&2; exit 1; }
mv -f "$work/vaultly" "$bin_dir/vaultly"
printf 'Installed Vaultly %s. Open the terminal with "%s/vaultly".\n' "${tag#v}" "$bin_dir"
if [[ "$(command -v vaultly || true)" != "$bin_dir/vaultly" ]]; then
  printf 'To use this build as vaultly, put "%s" first on PATH.\n' "$bin_dir"
fi
