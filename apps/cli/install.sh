#!/usr/bin/env bash
# ─── Vaultly Installer ──────────────────────────────────────────
# Builds Vaultly from source (Rust) and installs shell completions.
# Usage: bash install.sh
set -euo pipefail

# ── Colors (safe when not a TTY) ────────────────────────────────
if [ -t 1 ]; then
  GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RED=$'\033[31m'; RESET=$'\033[0m'
else
  GREEN=""; YELLOW=""; RED=""; RESET=""
fi

say()  { printf '%s\n' "$*"; }
log()  { printf '%s%s%s\n' "$GREEN" "$*" "$RESET"; }
warn() { printf '%s%s%s\n' "$YELLOW" "$*" "$RESET"; }
die()  { printf '%s%s%s\n' "$RED" "$*" "$RESET" >&2; exit 1; }

# ── Locate this script's repo root ──────────────────────────────
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PKG_PATH="$SCRIPT_DIR/rust/crates/vaultly"

# ── Platform detection ──────────────────────────────────────────
OS="$(uname -s)"
case "$OS" in
  Darwin)  PLATFORM="macOS" ;;
  Linux)   PLATFORM="Linux" ;;
  *)       warn "Unsupported platform: $OS. Vaultly may not build here." ;;
esac

say ""
log "🔐 Vaultly Installer (${PLATFORM:-$OS})"
log "================"
say ""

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

# ── Local source (never fall back to crates.io) ─────────────────
# The project does not publish to crates.io, so a fallback `cargo install
# vaultly` would run whatever code a third party registered under that name.
if [ ! -d "$PKG_PATH" ]; then
  die "Local source not found at '$PKG_PATH'.
Run this script from a Vaultly checkout, install a prebuilt release with
install-release.sh, or build a pinned tag:
  cargo +stable install --locked --git https://github.com/Growth-Club/vaultly --tag vX.Y.Z vaultly"
fi
SOURCE_VERSION="$(sed -n 's/^version = "\([0-9][0-9.]*\)"$/\1/p' "$SCRIPT_DIR/rust/Cargo.toml" | head -n 1)"
[ -n "$SOURCE_VERSION" ] || die "Could not read the workspace version from $SCRIPT_DIR/rust/Cargo.toml."
MSRV="$(sed -n 's/^rust-version = "\([0-9][0-9.]*\)"$/\1/p' "$SCRIPT_DIR/rust/Cargo.toml" | head -n 1)"
MSRV="${MSRV:-1.89}"

# ── Existing installation ───────────────────────────────────────
CARGO_BIN_DIR="${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}/bin"
if command -v vaultly >/dev/null 2>&1; then
  EXISTING="$(command -v vaultly)"
  EXISTING_VERSION="$(vaultly version 2>/dev/null || true)"
  warn "A 'vaultly' binary is already on your PATH: $EXISTING (version ${EXISTING_VERSION:-unknown})"
  if [ "$(dirname -- "$EXISTING")" != "$CARGO_BIN_DIR" ]; then
    warn "It is outside cargo's bin directory ($CARGO_BIN_DIR), so it will keep"
    warn "shadowing the build installed here unless $CARGO_BIN_DIR comes first on PATH."
  fi
  if [ -n "${VAULTLY_FORCE_REINSTALL:-}" ]; then
    warn "VAULTLY_FORCE_REINSTALL is set — reinstalling $SOURCE_VERSION anyway."
  elif [ -z "$EXISTING_VERSION" ]; then
    die "Could not read its version. Re-run with VAULTLY_FORCE_REINSTALL=1 to replace it."
  elif [ "$EXISTING_VERSION" = "$SOURCE_VERSION" ]; then
    log "Vaultly $SOURCE_VERSION is already installed. Re-run with VAULTLY_FORCE_REINSTALL=1 to rebuild it."
    exit 0
  elif version_ge "$EXISTING_VERSION" "$SOURCE_VERSION"; then
    die "Refusing to downgrade Vaultly $EXISTING_VERSION to this checkout's $SOURCE_VERSION.
Re-run with VAULTLY_FORCE_REINSTALL=1 to downgrade anyway."
  else
    say "Upgrading Vaultly $EXISTING_VERSION to $SOURCE_VERSION."
  fi
fi

# ── Ensure a Rust toolchain ($MSRV or newer) ────────────────────
CARGO=(cargo)
RUSTC=(rustc)
if command -v rustup >/dev/null 2>&1; then
  # Build with the stable toolchain whatever the default is (an older pinned
  # default would fail with a cryptic dependency MSRV error).
  rustup run stable rustc --version >/dev/null 2>&1 \
    || die "rustup has no stable toolchain. Run 'rustup toolchain install stable' and re-run this script."
  CARGO=(cargo +stable)
  RUSTC=(rustup run stable rustc)
  log "Using rustup's stable toolchain."
else
  if ! command -v cargo >/dev/null 2>&1; then
    die "No Rust toolchain found. Install via https://rustup.rs then re-run this script."
  fi
  warn "rustup not found; using standalone 'cargo' ($(command -v cargo))."
fi
command -v cargo >/dev/null 2>&1 || die "cargo not found on PATH."
RUSTC_VERSION="$("${RUSTC[@]}" --version 2>/dev/null | awk '{print $2}' | sed 's/-.*//')"
if [ -z "$RUSTC_VERSION" ] || ! version_ge "$RUSTC_VERSION" "$MSRV"; then
  die "Vaultly needs Rust $MSRV or newer; found ${RUSTC_VERSION:-no working rustc}.
Update with 'rustup update stable' (or your package manager) and re-run this script."
fi

# ── Build & install from source ─────────────────────────────────
log "Building Vaultly $SOURCE_VERSION with Rust $RUSTC_VERSION (this may take a few minutes)..."
INSTALL_ARGS=(--locked)
if [ -n "${VAULTLY_FORCE_REINSTALL:-}" ]; then
  INSTALL_ARGS+=(--force)
fi
"${CARGO[@]}" install --path "$PKG_PATH" "${INSTALL_ARGS[@]}"

command -v vaultly >/dev/null 2>&1 || die "Install succeeded but 'vaultly' is not on PATH. Check your cargo bin dir (usually ~/.cargo/bin)."

log "Installed: $(command -v vaultly)"

# ── Install shell completions ───────────────────────────────────
SHELL_NAME="$(basename -- "${SHELL:-}")"
case "$SHELL_NAME" in
  bash)   COMP_SHELL="bash" ;;
  zsh)    COMP_SHELL="zsh" ;;
  fish)   COMP_SHELL="fish" ;;
  *)      COMP_SHELL="" ;;
esac
if [ -n "$COMP_SHELL" ]; then
  log "Installing ${COMP_SHELL} completions..."
  # Owner-only: blocked until `vaultly human approve` has run on this machine,
  # which a fresh machine has not done yet; never let completions abort the
  # install (stdin is closed so the owner prompt cannot hang it).
  if ! VAULTLY_HUMAN_MODE=1 vaultly completions "$COMP_SHELL" --install </dev/null; then
    warn "Completions were not installed (owner approval needed). After step 2 below, run:"
    warn "  VAULTLY_HUMAN_MODE=1 vaultly completions $COMP_SHELL --install"
    COMP_SHELL=""
  fi
else
  warn "Could not detect your shell. Install completions manually, e.g.:"
  warn "  VAULTLY_HUMAN_MODE=1 vaultly completions bash --install   (after human approve)"
fi

# ── Next steps ──────────────────────────────────────────────────
say ""
log "✅ Vaultly installed successfully!"
say ""
say "Next steps:"
say "  1. Initialize:  VAULTLY_HUMAN_MODE=1 vaultly init"
say "  2. Approve owner commands (interactive terminal, 15 min):  VAULTLY_HUMAN_MODE=1 vaultly human approve"
say "  3. Store in OS credential store:  VAULTLY_HUMAN_MODE=1 vaultly keychain store"
say "  4. Add Cloudflare accounts:  VAULTLY_HUMAN_MODE=1 vaultly cf add <name>"
say "  5. Connect your AI tool (MCP config):"
say '     { "vaultly": { "command": "vaultly", "args": ["mcp"] } }'
say ""
if [ -n "$COMP_SHELL" ]; then
  say "  Restart your shell (or open a new terminal) to enable completions."
fi
say ""
