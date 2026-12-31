# Agent capability matrix

Every operation an agent can reach over MCP, with what authorizes it and what
it leaves behind. The table is generated from
the tool registry. The server runs from the same definitions in
`apps/cli/blood/src/contract.blood`, and `scripts/blood/check_sources.py` fails
when either one is out of date.

Columns: **Default** is whether an agent may use the tool in a store as
`vaultly init` makes it. "In older stores" means only in a store without a policy
file. **One approval** is whether the owner can allow a single call instead
of granting the operation. **Broker** is whether the experimental broker, which
runs as another OS user, offers the tool. `deploy_target` and
`deploy_target_preflight` work there for Pages and Netlify targets, not for Workers.

<!-- generated: matrix -->

| Tool | Category | Operations | Default | One approval | Credentials | Audit events | Own error codes | Broker |
|---|---|---|---|---|---|---|---|---|
| `vault_list` | Metadata | `list` | yes | no | names only | `LIST_VAULTS` | - | yes |
| `vault_keys` | Metadata | `read_keys` | yes | no | names only | `LIST_KEYS_META` | - | yes |
| `vault_meta` | Metadata | `read_keys` | yes | no | names only | `LIST_KEYS` | - | yes |
| `vault_status` | Metadata | - | yes | no | names only | `LIST_VAULTS` | - | yes |
| `vault_audit` | Metadata | `list` | yes | no | names only | `LIST_VAULTS` | - | yes |
| `policy_info` | Metadata | - | yes | no | names only | - | - | yes |
| `project_check` | Metadata | `list`, `read_keys` | yes | no | names only | `LIST_VAULTS`, `PROJECT_CHECK` | - | no |
| `receipt_list` | Metadata | `list` | yes | no | names only | `LIST_VAULTS` | - | yes |
| `vault_add` | Credential writes | `write` | yes | no | accepts, never returns | `CREDENTIAL_CALL`, `ADD` | `invalid_key_name`, `value_too_large`, `required_field` | yes |
| `vault_generate` | Credential writes | `write` | yes | no | generates, never returns | `CREDENTIAL_CALL`, `ADD` | `invalid_key_name` | yes |
| `vault_rotate` | Credential writes | `write`, `read_keys` | yes | no | generates, never returns | `CREDENTIAL_CALL`, `ROTATE` | `secret_not_found`, `vault_not_found` | yes |
| `vault_import` | Credential writes | `write` | yes | no | accepts, never returns | `IMPORT` | `invalid_key_name`, `value_too_large` | no |
| `vault_delete` | Credential writes | `delete` | in older stores | no | names only | `CREDENTIAL_CALL`, `DELETE` | - | yes |
| `vault_history` | Recovery | `read_keys` | yes | no | names only | `HISTORY` | - | yes |
| `vault_rollback` | Recovery | `write` | yes | no | names only | `CREDENTIAL_CALL`, `ROLLBACK` | - | yes |
| `vault_trash_list` | Recovery | `read_keys` | yes | no | names only | `LIST_TRASH` | - | yes |
| `vault_trash_restore` | Recovery | `write` | yes | no | names only | `CREDENTIAL_CALL`, `RESTORE_TRASH` | - | yes |
| `vault_export_encrypted` | Recovery | `export_encrypted` | no | yes | uses internally | `EXPORT`, `RECEIPT` | `vault_not_found` | no |
| `vault_import_encrypted` | Recovery | `write` | yes | no | uses internally | `IMPORT_ENCRYPTED` | `decrypt`, `wrong_password` | no |
| `vault_lock` | Session, approvals and labels | - | yes | no | names only | `LOCK` | - | no |
| `vault_unlock` | Session, approvals and labels | - | yes | no | names only | `UNLOCK` | `wrong_password` | no |
| `approval_request` | Session, approvals and labels | `list` | yes | no | names only | `APPROVAL_REQUEST` | - | yes |
| `approval_list` | Session, approvals and labels | - | yes | no | names only | - | - | yes |
| `approval_cancel` | Session, approvals and labels | - | yes | no | names only | `APPROVAL_CANCEL` | - | yes |
| `cf_account_label` | Session, approvals and labels | `read_keys`, `write` | yes | no | names only | `CF_ACCOUNT_LABEL` | - | yes |
| `cf_accounts` | Cloudflare discovery | `list`, `cf_api` | yes | no | uses internally | `CF_ACCOUNTS` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_health` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_zones` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_dns_list` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_pages_projects` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_workers_list` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_WORKERS`, `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_worker_versions` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_WORKERS`, `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_d1_list` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_D1`, `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_r2_list` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_R2`, `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_kv_list` | Cloudflare discovery | `cf_api` | yes | no | uses internally | `CF_KV`, `CF_API` | `cloudflare_error`, `cf_credentials`, `cf_missing_account_id`, `credential_expired` | yes |
| `cf_secrets` | Provider changes | `cf_api`, `cf_write` | without `cf_write` | yes | accepts, never returns | `CF_SECRETS`, `CF_API` | `cloudflare_error`, `cf_credentials`, `credential_expired`, `required_field`, `unknown_secret_action` | yes |
| `deploy_targets` | Deployment | - | yes | no | names only | `MCP_TARGETS` | - | yes |
| `deploy_target_adopt` | Deployment | `deploy`, `cf_api` | no | no | uses internally | `TARGET_ADOPT_REQUEST`, `TARGET_ADOPT` | `command_failed`, `command_spawn`, `cloudflare_error`, `cf_credentials`, `provider_error`, `secret_not_found`, `credential_expired` | no |
| `deploy_target_preflight` | Deployment | `deploy`, `cf_api` | no | no | uses internally | `TARGET_PREFLIGHT` | `preflight_incomplete`, `cloudflare_error`, `cf_credentials`, `provider_error`, `credential_expired` | yes |
| `deploy_target` | Deployment | `deploy`, `cf_api` | no | yes | uses internally | `BUILD`, `DEPLOY`, `RECEIPT` | `command_failed`, `command_spawn`, `cloudflare_error`, `cf_credentials`, `provider_error`, `secret_not_found`, `credential_expired` | yes |
| `deploy_target_exec` | Maintenance | `run`, `deploy`, `cf_api` | no | yes | uses internally | `EXEC_SCRIPTS`, `EXEC_RUN`, `EXEC`, `RECEIPT` | `command_failed`, `command_spawn`, `cloudflare_error`, `cf_credentials`, `provider_error`, `secret_not_found`, `credential_expired` | no |
| `github_secret_sync` | Outbound sync | `github_sync` | no | yes | uses internally | `CREDENTIAL_CALL`, `GITHUB_SYNC`, `GITHUB_SYNC_RESULT`, `RECEIPT` | `command_failed`, `command_spawn`, `secret_not_found`, `credential_expired` | yes |
| `vercel_env_sync` | Outbound sync | `secret_sync` | no | yes | uses internally | `CREDENTIAL_CALL`, `VERCEL_SYNC`, `VERCEL_SYNC_RESULT`, `RECEIPT` | `provider_error`, `secret_not_found`, `credential_expired` | yes |
| `secret_copy` | Outbound sync | `secret_sync` | no | yes | uses internally | `CREDENTIAL_CALL`, `SECRET_COPY`, `SECRET_COPY_RESULT`, `RECEIPT` | `provider_error`, `secret_not_found`, `credential_expired` | yes |
| `secret_rotate_provider` | Provider changes | `provider_rotate`, `write` | no | yes | generates, never returns | `CREDENTIAL_CALL`, `PROVIDER_ROTATE`, `PROVIDER_ROTATE_RESULT`, `RECEIPT` | `provider_error`, `secret_not_found`, `credential_expired`, `io` | yes |

Every tool can also return: `policy_denied`, `rate_limit`, `locked`, `session_expired`, `stale_key`, `invalid_request`, `invalid_vault_name`, `store_busy`, `integrity_violation`, `audit`, `redaction_unavailable`.

<!-- end: matrix -->

## What keeps the matrix true

The Rust files below belong to the pinned reference in Git history.
The parity suites in `apps/cli/blood` compare the Blood program's answers with
the reference's.

| Claim | Checked by |
|---|---|
| The server lists exactly these tools, and refuses unknown arguments | `vaultly-mcp/src/contract_tests.rs`, `tests/mcp_e2e.rs` |
| Each tool needs the operations listed, and nothing works without them | `contract_tests.rs` calls every tool without its operation and expects `policy_denied` |
| Each answer matches the tool's output schema | `contract_tests.rs` |
| A successful call writes the listed audit events | `contract_tests.rs` |
| No answer, log or file contains a stored value | `contract_tests.rs`, `vaultly/tests/access.rs` and `secret_boundary.rs` search for the values used |
| No tool takes a command, URL, header or request body | `capability.rs` |
| Documents name only existing tools and state the right count | `vaultly/src/docs.rs` |

## Not available to agents

There is no tool that reads a stored value, runs a command of the agent's
choice with credentials, or sends an arbitrary request to a provider. Retired
names that once did (`vault_run`, `cf_deploy`, `cf_pages_deploy`) return an
error that names the replacement.
