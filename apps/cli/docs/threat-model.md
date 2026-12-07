# Vaultly threat model

Vaultly protects personal credentials and Cloudflare credentials on a local
machine while allowing agents to perform approved actions.

## Boundary

```text
Agent ── MCP / agent-mode CLI ──> Vaultly ──> Cloudflare API
                                  │
                                  └── build process (no credentials)
```

The agent can see names, metadata, safe operation results, and scrubbed API
responses. The Vaultly process alone holds the derived encryption key and
constructs authenticated Cloudflare requests.

## Protections

- Vault files use AES-256-GCM and are written atomically with restrictive file
  permissions.
- The master password is never stored in a vault file, audit record, child
  process, or MCP response.
- macOS Keychain provides the human-to-agent unlock bridge; the agent does not
  handle the password.
- Credential values are write-only on the MCP surface. Key listing returns
  names and expiry metadata only.
- Write-only protects stored values from later agent reads; it cannot hide a
  raw value that a human or another system first places in an agent request.
  `vault_generate` and `vault_rotate` create values inside Vaultly without
  returning them.
- Cloudflare responses are scrubbed for credential echoes.
- The audit log is hash-chained and records operation metadata, not values.
- Cloudflare requests use bounded retries for transient failures.
- Deployment is target-bound. Dynamic adoption derives the provider, project,
  local path, and build command from a Wrangler config; the account comes from
  the selected vault and the live resource is verified before registration.
  The agent supplies only a target ID after adoption.
- Pages builds run with an empty environment. Arbitrary credential-injected
  commands and generic Cloudflare API tools are not available to agents.
- Input names, paths, account IDs, target IDs, and output directories are
  validated before use; symlinked deployment assets are rejected.

## Residual risks

- A compromised host can inspect the Vaultly process memory; host compromise is
  outside the local encryption boundary.
- A human can intentionally register an unsafe deployment target. Registration
  is therefore restricted to validated target adoption or explicit human
  registration, and target metadata is validated before persistence.
- Worker deployment necessarily gives trusted deployment tooling the approved
  Cloudflare credential scope. Agents cannot read the value through Vaultly,
  but a hostile project or compromised host could inspect its own subprocess
  environment; that is outside the Vaultly process boundary.
- A weak master password reduces the protection of encrypted files.
- `VAULTLY_HUMAN_MODE=1` requires an owner approval credential stored in the OS
  credential store by the interactive `vaultly human approve` command, plus a
  real terminal and a live confirmation prompt. `vaultly human revoke` and the
  killswitch revoke it immediately. An agent that can only set environment
  variables and launch a non-interactive CLI cannot claim human mode. A process
  that already controls the owner's terminal and credential store remains a
  trusted operator; use OS/sandbox isolation and the MCP surface for untrusted
  agents.
- Subprocess executables are resolved from a fixed trusted PATH (or the owner's
  explicit `VAULTLY_TRUSTED_PATH`), and GitHub sync writes the credential to
  `gh` stdin rather than its environment. Repository scripts themselves remain
  trusted code and are not sandboxed.
- Provisioning is serialized both in-process (Tokio mutex) and across processes
  (kernel `flock` on `.provision.lock`), so two Vaultly processes cannot race
  to create the same D1/R2 resource.
- Read paths take a shared `flock`; rekey holds the exclusive lock for the whole
  generation swap, so readers cannot observe a half-committed vault set.
- macOS Keychain is exercised by a synthetic scoped round-trip test on the
  macOS CI runner; Linux Secret Service has an opt-in round-trip test. Real
  keychain runtime behavior cannot be exercised on the Linux host.

## Verification

Run the workspace checks from `apps/cli/rust/`:

```bash
cargo check --workspace
cargo test --workspace
```

The MCP integration suite verifies that values never appear in agent output,
retired tools are rejected, locks work, and the audit chain remains intact.
