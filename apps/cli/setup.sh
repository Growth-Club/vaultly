#!/usr/bin/env bash
# ─── Vaultly Setup ──────────────────────────────────────────
# Run: bash apps/cli/setup.sh   (from the monorepo root, in your own terminal)
set -euo pipefail

if ! command -v vaultly >/dev/null 2>&1; then
  echo "vaultly is not on PATH. Install it first (bash apps/cli/install.sh)," >&2
  echo "or put the directory that holds it first on PATH." >&2
  exit 1
fi
if [ ! -t 0 ]; then
  echo "Run this script in your own interactive terminal; owner setup needs a TTY." >&2
  exit 1
fi

echo "🔐 Vaultly Setup"
echo "================"
echo ""

# Step 1: Initialize. An empty store can be created at a terminal without an
# owner approval (none can exist before the store does); every later owner
# command needs one.
echo "Step 1: Create your master password"
echo "  (min 8 chars, encrypts everything locally)"
if [ ! -f "${VAULTLY_DIR:-$HOME/.vaultly}/config.json" ]; then
  VAULTLY_HUMAN_MODE=1 vaultly init
else
  echo "  Already initialized."
fi
echo ""

# Step 2: Owner approval (master password typed; expires after 15 minutes).
# Until it exists, VAULTLY_HUMAN_MODE=1 is still treated as agent mode and
# every owner command below is blocked.
echo "Step 2: Approve this terminal user as the Vaultly owner"
VAULTLY_HUMAN_MODE=1 vaultly human approve
echo ""

# Step 3: Keychain
echo "Step 3: Store in the OS credential store for auto-unlock"
VAULTLY_HUMAN_MODE=1 vaultly keychain store
echo ""

# Step 4: Cloudflare accounts (the token is prompted for, never echoed)
echo "Step 4: Add Cloudflare accounts"
echo "  Get tokens from: https://dash.cloudflare.com/profile/api-tokens"
echo "  Add as many as you want. Press Enter with no name to stop."
echo ""

while true; do
  read -r -p "  Account name (e.g. personal, work, client-x): " name
  [ -z "$name" ] && break
  VAULTLY_HUMAN_MODE=1 vaultly cf add "$name"
  echo ""
done

# Step 5: Other credentials. `vaultly add -v <value>` puts the value on the
# process command line, where other processes of the same user can read it,
# so this script does not store any; import them from a file instead.
echo "Step 5: Add other credentials (optional, later)"
echo "  Put KEY=value lines in a private file and import it (the file is removed):"
echo "    VAULTLY_HUMAN_MODE=1 vaultly import ./secrets.env --vault github --delete-after"
echo "  Or let your coding agent store them with the write-only MCP tool vault_add."
echo ""

# Step 6: Verify
echo "Step 6: Verify"
VAULTLY_HUMAN_MODE=1 vaultly status
echo ""

echo "✅ Setup complete!"
echo ""
echo "Usage:"
echo "  vaultly cf list                          # your CF accounts"
echo "  vaultly target adopt --vault cf-personal --config apps/api/wrangler.jsonc"
echo "  vaultly deploy <TARGET_ID> --json         # agent-safe brokered deploy"
echo "  VAULTLY_HUMAN_MODE=1 vaultly run github -- git push"
echo ""
echo "Connect your AI tool (MCP config):"
echo '  { "vaultly": { "command": "vaultly", "args": ["mcp"] } }'
echo ""
echo "Then tell your agent: 'deploy my project to Cloudflare'"
