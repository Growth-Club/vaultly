#!/usr/bin/env bash
# Installs the newest Vaultly release into ~/.local/bin:
#
#   curl -fsSL https://usevaultly.dev/install.sh | bash
#
# For one version: curl -fsSL https://usevaultly.dev/install.sh | bash -s -- v1.3.0
# It runs that release's own install-release.sh from GitHub, which checks the
# archive. Before executing it, this script verifies its build-provenance
# attestation with gh when gh is available (v1.2.4+ releases attest it).
# VAULTLY_BIN_DIR changes the place, VAULTLY_REQUIRE_ATTESTATION=1
# refuses a release whose signed build provenance cannot be verified.
set -euo pipefail

# Nothing runs before the last line has arrived.
main() {
  local releases=https://github.com/Growth-Club/vaultly/releases
  local tag=${1:-} work
  if [[ -z "$tag" ]]; then
    tag=$(fetch "$releases/latest" -o /dev/null -w '%{url_effective}')
    tag=${tag##*/}
  fi
  if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Could not find a Vaultly release (got '$tag'). See $releases" >&2
    exit 1
  fi
  work=$(mktemp -d)
  # shellcheck disable=SC2064 # $work is local, so it is filled in now.
  trap "rm -rf '$work'" EXIT
  fetch "$releases/download/$tag/install-release.sh" -o "$work/install-release.sh"
  verify_installer "$tag" "$work/install-release.sh"
  echo "Installing Vaultly ${tag#v}. On a slow connection this takes a few minutes."
  # The installer of 1.3.0 calls the archive untrusted when gh cannot check it.
  if [[ "$tag" == v1.3.0 ]] && command -v gh >/dev/null && ! gh attestation --help >/dev/null 2>&1; then
    echo "Your GitHub CLI (gh) is too old to check signatures. If the check fails, update gh and try again." >&2
  fi
  bash "$work/install-release.sh" "$tag" </dev/null
}

# Releases from v1.2.4 on attest install-release.sh itself. Verify that
# attestation before executing it when gh can, mirroring install-release.sh's
# own provenance handling; with VAULTLY_REQUIRE_ATTESTATION set, an
# unverifiable installer is refused instead of run.
verify_installer() {
  local tag=$1 file=$2
  if [[ -n "${VAULTLY_REQUIRE_ATTESTATION:-}" ]] && ! version_ge "${tag#v}" 1.2.4; then
    echo "VAULTLY_REQUIRE_ATTESTATION is set but $tag predates signed release attestations (v1.2.4+)." >&2
    exit 1
  fi
  if [[ "$(printf '%s\n' v1.2.4 "$tag" | sort -V | head -n1)" != v1.2.4 ]]; then
    return 0
  fi
  if command -v gh >/dev/null && gh attestation --help >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    if ! gh attestation verify "$file" --repo Growth-Club/vaultly \
        --signer-workflow Growth-Club/vaultly/.github/workflows/release.yml >/dev/null; then
      echo "Installer provenance check failed for $file. Do not run it." >&2
      exit 1
    fi
    echo "Verified installer provenance for $tag."
    return 0
  fi
  if [[ -n "${VAULTLY_REQUIRE_ATTESTATION:-}" ]]; then
    echo 'VAULTLY_REQUIRE_ATTESTATION is set but the GitHub CLI (gh) is missing, too old or not logged in.' >&2
    exit 1
  fi
  echo "WARNING: installer provenance not verified: gh is missing, too old or not logged in. The script below is fetched over HTTPS only; install a current gh, run \"gh auth login\", and re-run with VAULTLY_REQUIRE_ATTESTATION=1 to verify it." >&2
}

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

# A connection that sends nothing for 15 seconds is given up and tried again.
fetch() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --speed-limit 1 --speed-time 15 --retry 3 --retry-all-errors "$@"
}

main "$@"
