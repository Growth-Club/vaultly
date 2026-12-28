#!/usr/bin/env bash
# Installs the newest Vaultly release into ~/.local/bin:
#
#   curl -fsSL https://usevaultly.dev/install.sh | bash
#
# For one version: curl -fsSL https://usevaultly.dev/install.sh | bash -s -- v1.3.0
# It runs that release's own install-release.sh from GitHub, which checks the
# archive. VAULTLY_BIN_DIR changes the place, VAULTLY_REQUIRE_ATTESTATION=1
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
  echo "Installing Vaultly ${tag#v}. On a slow connection this takes a few minutes."
  # The installer of 1.3.0 calls the archive untrusted when gh cannot check it.
  if [[ "$tag" == v1.3.0 ]] && command -v gh >/dev/null && ! gh attestation --help >/dev/null 2>&1; then
    echo "Your GitHub CLI (gh) is too old to check signatures. If the check fails, update gh and try again." >&2
  fi
  bash "$work/install-release.sh" "$tag" </dev/null
}

# A connection that sends nothing for 15 seconds is given up and tried again.
fetch() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --speed-limit 1 --speed-time 15 --retry 3 --retry-all-errors "$@"
}

main "$@"
