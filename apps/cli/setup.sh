#!/bin/bash
# ─── Vaultly Setup ──────────────────────────────────────────
# Run: bash apps/cli/setup.sh   (from the monorepo root)
set -e

echo "🔐 Vaultly Setup"
echo "================"
echo ""

# Step 1: Initialize
echo "Step 1: Create your master password"
echo "  (min 8 chars, encrypts everything locally)"
VAULTLY_HUMAN_MODE=1 vaultly init
echo ""

# Step 2: Keychain
echo "Step 2: Store in the OS credential store for auto-unlock"
VAULTLY_HUMAN_MODE=1 vaultly keychain store
echo ""

# Step 3: Cloudflare accounts
echo "Step 3: Add Cloudflare accounts"
echo "  Get tokens from: https://dash.cloudflare.com/profile/api-tokens"
echo "  Add as many as you want. Press Enter with no name to stop."
echo ""

while true; do
  read -p "  Account name (e.g. personal, work, client-x): " name
  [ -z "$name" ] && break
  VAULTLY_HUMAN_MODE=1 vaultly cf add "$name"
  echo ""
done

# Step 4: Other credentials
echo "Step 4: Add other credentials (optional)"
echo "  Examples:"
echo "    VAULTLY_HUMAN_MODE=1 vaultly add github -k GITHUB_TOKEN -v 'ghp_xxx'"
echo "    VAULTLY_HUMAN_MODE=1 vaultly add stripe -k STRIPE_SECRET_KEY -v 'sk_live_xxx'"
echo "  Or use the MCP tool vault_add from your coding agent."
echo ""
read -p "  Add a GitHub token now? (y/n) " yn
if [ "$yn" = "y" ]; then
  VAULTLY_HUMAN_MODE=1 vaultly add github -k GITHUB_TOKEN -v 'ghp_xxx'
fi
echo ""

# Step 5: Verify
echo "Step 5: Verify"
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
