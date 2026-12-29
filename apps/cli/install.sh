#!/usr/bin/env bash
# Build the checked-out CLI with the pinned Blood compiler and native libraries.
# The signed release installer is separate in scripts/install-release.sh.
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
[[ -f "$root/workspace.blood" && -f "$root/apps/cli/blood/src/contract.blood" ]] ||
  die 'Run this source installer from a complete Vaultly checkout.'
command -v python3 >/dev/null || die 'Building Vaultly from source requires Python 3.12 or later.'
python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' ||
  die 'Building Vaultly from source requires Python 3.12 or later.'
version=$(python3 "$root/scripts/blood/cli_version.py")
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux-aarch64) target=aarch64-unknown-linux-gnu ;;
  Darwin-arm64) target=aarch64-apple-darwin ;;
  Darwin-x86_64) die 'The pinned compiler runs on Apple Silicon. Install the Intel Mac release with scripts/install-release.sh.' ;;
  *) die 'The source installer supports x86-64 Linux, ARM64 Linux and Apple Silicon.' ;;
esac

# Keep the explicit destination supported by earlier source installations.
bin_dir=${VAULTLY_BIN_DIR:-"${CARGO_INSTALL_ROOT:-$HOME/.local}/bin"}
mkdir -p "$bin_dir"
bin_dir=$(cd "$bin_dir" && pwd -P)
destination="$bin_dir/vaultly"
[[ ! -d "$destination" && ! -L "$destination" ]] || die "Refusing to replace a directory or symlink at $destination."
work=$(mktemp -d "${TMPDIR:-/tmp}/vaultly-build.XXXXXXXX")
stage=""
cleanup() {
  rm -rf "$work"
  if [[ -n "$stage" ]]; then rm -rf "$stage"; fi
}
trap cleanup EXIT
mkdir -m 700 "$work/home"

# A version check never needs access to a personal store or keychain.
read_version() {
  (cd "$work/home" && env -i HOME="$PWD" VAULTLY_DIR="$PWD/unused" "$1" version)
}
if [[ -e "$destination" && -z "${VAULTLY_FORCE_REINSTALL:-}" ]]; then
  existing=$(read_version "$destination" 2>/dev/null || true)
  [[ "$existing" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    die "Cannot determine the existing version. Set VAULTLY_FORCE_REINSTALL=1 to replace it."
  if [[ "$existing" == "$version" ]]; then
    echo "Vaultly $version is already installed. Set VAULTLY_FORCE_REINSTALL=1 to rebuild it."
    exit 0
  fi
  python3 -c 'import sys; old, new = (tuple(map(int, v.split("."))) for v in sys.argv[1:]); sys.exit(old > new)' "$existing" "$version" ||
    die "Refusing to downgrade Vaultly $existing to $version. Set VAULTLY_FORCE_REINSTALL=1 to replace it."
fi

if [[ -d /usr/lib/llvm-21/bin ]]; then
  export PATH="/usr/lib/llvm-21/bin:$PATH"
elif [[ "$target" == *-darwin ]] && command -v brew >/dev/null; then
  llvm=$(brew --prefix llvm@21)
  export PATH="$llvm/bin:$PATH"
fi
cc=${BLOOD_CC:-clang}
for tool in "$cc" cmake make perl git curl; do
  command -v "$tool" >/dev/null || die "Missing $tool. See docs/engineering/15-blood-port.md for the build requirements."
done
cache=${VAULTLY_BUILD_CACHE:-"$work/downloads"}
mkdir -p "$cache"
cache=$(cd "$cache" && pwd)
printf 'Building Vaultly %s from local Blood sources for %s.\n' "$version" "$target"
python3 "$root/scripts/blood/sdk.py" "$work/sdk" --cache "$cache"
export BLOOD_CC="$cc"
bash "$root/scripts/blood/release-tool.sh" "$work/sdk" "$work/vaultly-release"
cd "$root"
"$work/vaultly-release" candidate "$target" --cli-only --cc "$cc" \
  --jobs "${VAULTLY_BUILD_JOBS:-4}" --sdk "$work/sdk" --workspace "$work/build" --cache "$cache"
payload="$work/build/candidate"
[[ $(read_version "$payload/vaultly") == "$version" ]] || die 'The built CLI version differs from the source contract.'

# Stage on the destination filesystem so an interrupted build leaves the old CLI usable.
stage=$(mktemp -d "$bin_dir/.vaultly-source.XXXXXXXX")
install -m 755 "$payload/vaultly" "$stage/vaultly"
[[ ! -d "$destination" && ! -L "$destination" ]] || die 'The install destination changed during the build.'
mv -f "$stage/vaultly" "$destination"
printf 'Installed Vaultly %s at %s. This is an unsigned source build.\n' "$version" "$destination"
if [[ "$(command -v vaultly || true)" != "$destination" ]]; then
  printf 'To use this build, put "%s" first on PATH.\n' "$bin_dir"
fi
printf 'Try the offline demo with "%s" demo.\n' "$destination"
