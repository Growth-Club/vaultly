# Connect an MCP client

`vaultly mcp install --client <CLIENT>` prints what to run or paste for your
client. Run it in your own terminal:

```bash
vaultly mcp install --client claude-code --agent claude-code
```

`--agent <NAME>` gives the client its own identity: its own permissions, rate
limit and audit entries. Without it, the server runs as `mcp-agent`. Give a
new identity its permissions in one step:

```bash
VAULTLY_HUMAN_MODE=1 vaultly agent add claude-code --profile developer --vault my-app
```

| `--client` | Client | Where the entry goes |
|---|---|---|
| `claude-code` | Claude Code | `claude mcp add …`, or `.mcp.json` in the project |
| `claude` | Claude Desktop | its `claude_desktop_config.json` |
| `codex` | Codex | `codex mcp add …`, or `~/.codex/config.toml` |
| `cursor` | Cursor | `~/.cursor/mcp.json` or `.cursor/mcp.json` |
| `gemini` | Gemini CLI | `~/.gemini/settings.json` |
| `opencode` | OpenCode | `opencode mcp add …`, or `opencode.json` |
| `vscode` | VS Code (Copilot) | `~/.copilot/mcp-config.json` |
| `zed` | Zed | `context_servers` in its settings |

`--write` merges the entry into the client's file after a confirmation
(`VAULTLY_HUMAN_MODE=1` and a terminal). It edits plain JSON files only: it
leaves files with comments and Codex's TOML alone and prints the entry
instead. `--path` names another file.

Release 1.2.4 knows only `claude`, `cursor` and `vscode`. For any other client,
add a local (stdio) server by hand: command `vaultly`, argument `mcp`.

Claude Code 2.1.356, Codex 0.178.0, OpenCode 2.5.1 and Gemini CLI 0.74.1 were
started with these entries and connected (23 December 2026). The entries for
Claude Desktop, Cursor, VS Code and Zed follow their documentation and were not
tried.

## Three rules for every client

1. **Start the client in the repository root.** Vaultly takes deployment
   targets and `vaultly.json` from the server's working directory.
2. **Never put the master password in a client's file.** The server unlocks
   through the operating system's credential store
   (`VAULTLY_HUMAN_MODE=1 vaultly keychain store`).
3. **Settings go in the entry's environment.** Clients start servers without
   your shell profile. When `VAULTLY_DIR` or `VAULTLY_ALLOW_KEYCHAIN` is set,
   `mcp install` writes them into the entry for you. Set `VAULTLY_TRUSTED_PATH`
   there too when `npm` lives under nvm, volta or fnm.

## Check the connection

Ask the agent:

> Call vaultly's policy_info. Which vaults may you use, and what may you not do?

It answers with its identity and its permissions. If the server does not
start, run `vaultly mcp` in a terminal and read its first lines, or run
`vaultly doctor`.

| The server says | Do this |
|---|---|
| `Vaultly not initialized` | `VAULTLY_HUMAN_MODE=1 vaultly init` |
| `Non-interactive unlock unavailable` | `VAULTLY_HUMAN_MODE=1 vaultly keychain store` |
| `Killswitch active` | `VAULTLY_HUMAN_MODE=1 vaultly unlock` |
| Nothing, and OpenCode lists no servers | Its background service is still starting. Run `opencode mcp list` again |
| `No agent-policy entry for '<name>'` | The identity has the default permissions. Add it: `vaultly agent add` |

## Permissions in the client

Clients can also ask before a tool runs. That is a second check on top of
Vaultly's own policy, and it does not replace the policy: an owner grant in
Vaultly holds for every client, and nothing in a client's settings can widen
it.
