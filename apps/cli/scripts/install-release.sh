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
  Linux/aarch64) target=aarch64-unknown-linux-gnu ;;
  Darwin/arm64) target=aarch64-apple-darwin ;;
  Darwin/x86_64) target=x86_64-apple-darwin ;;
  *) echo 'No prebuilt binary for this system. Use the source installer.' >&2; exit 1 ;;
esac

name="vaultly-$target-$tag"
repo=Growth-Club/vaultly
signer_workflow="$repo/.github/workflows/release.yml"

warn() { printf 'WARNING: %s\n' "$*" >&2; }

# True when dotted version $1 >= $2.
version_ge() {
  local -a a b
  local i
  IFS=. read -ra a <<< "$1"
  IFS=. read -ra b <<< "$2"
  for i in 0 1 2; do
    (( ${a[i]:-0} > ${b[i]:-0} )) && return 0
    (( ${a[i]:-0} < ${b[i]:-0} )) && return 1
  done
  return 0
}

# The .sha256 file comes from the same release as the archive, so it only
# detects corruption. Authenticity comes from the build-provenance attestation
# that the release workflow signs with its own OIDC identity (v1.2.4+).
verify_provenance() {
  local file=$1
  if [[ -n "${VAULTLY_RELEASE_DIR:-}" && -z "${VAULTLY_REQUIRE_ATTESTATION:-}" ]]; then
    warn "Release provenance not verified: installing from a local release directory."
    return 0
  fi
  if ! version_ge "${tag#v}" 1.2.4; then
    if [[ -n "${VAULTLY_REQUIRE_ATTESTATION:-}" ]]; then
      echo "VAULTLY_REQUIRE_ATTESTATION is set but $tag predates signed release attestations (v1.2.4+)." >&2
      exit 1
    fi
    warn "Release provenance not verified: $tag predates signed release attestations (v1.2.4+)."
    return 0
  fi
  # An old gh, such as the one in Ubuntu 24.04, has no `attestation` command.
  if gh attestation --help >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    if ! gh attestation verify "$file" --repo "$repo" --signer-workflow "$signer_workflow" >/dev/null; then
      echo "Vaultly release provenance check failed for $file. Do not install this archive." >&2
      exit 1
    fi
    echo "Verified build provenance: $file was built by $signer_workflow."
    return 0
  fi
  if [[ -n "${VAULTLY_REQUIRE_ATTESTATION:-}" ]]; then
    echo 'VAULTLY_REQUIRE_ATTESTATION is set but the GitHub CLI (gh) is missing, too old or not logged in.' >&2
    exit 1
  fi
  warn '*****************************************************************'
  warn 'Release provenance NOT verified: the GitHub CLI (gh) is missing, too'
  warn 'old or not logged in. The checksum only proves the download is intact,'
  warn 'not that the release workflow built it. To verify, install a current'
  warn 'gh, run "gh auth login", and re-run with VAULTLY_REQUIRE_ATTESTATION=1.'
  warn '*****************************************************************'
}

bin_dir=${VAULTLY_BIN_DIR:-"$HOME/.local/bin"}
mkdir -p "$bin_dir"
work=$(mktemp -d "$bin_dir/.vaultly-install.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
echo "Downloading Vaultly ${tag#v} for $target ..."
for file in "$name.tar.gz" "$name.sha256"; do
  if [[ -n "${VAULTLY_RELEASE_DIR:-}" ]]; then
    cp "$VAULTLY_RELEASE_DIR/$file" "$work/$file"
  else
    # A connection that sends nothing for 15 seconds is given up and tried again.
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
      --connect-timeout 15 --speed-limit 1 --speed-time 15 --retry 3 --retry-all-errors \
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
  verify_provenance "$name.tar.gz"
  tar -xzOf "$name.tar.gz" "$name/vaultly" > vaultly
  chmod 755 vaultly
  if ! reported=$(./vaultly version); then
    echo "The Vaultly $tag binary for $target cannot run on this system." >&2
    if [[ "$target" == *-linux-gnu ]]; then
      echo 'Linux release binaries need glibc 2.34 or newer (RHEL 9, Debian 12, Ubuntu 22.04 or later).' >&2
    fi
    echo 'Build from source instead: https://github.com/Growth-Club/vaultly#quickstart' >&2
    exit 1
  fi
  [[ "$reported" == "${tag#v}" ]] || { echo 'Vaultly version mismatch.' >&2; exit 1; }
)
[[ ! -d "$bin_dir/vaultly" ]] || { echo 'Install destination is a directory.' >&2; exit 1; }
mv -f "$work/vaultly" "$bin_dir/vaultly"
printf 'Installed Vaultly %s. Open the terminal with "%s/vaultly".\n' "${tag#v}" "$bin_dir"
if [[ "$(command -v vaultly || true)" != "$bin_dir/vaultly" ]]; then
  printf 'To use this build as vaultly, put "%s" first on PATH.\n' "$bin_dir"
fi
