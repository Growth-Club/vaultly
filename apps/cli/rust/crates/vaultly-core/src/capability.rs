//! The agent contract: every tool an agent can call, what it needs and what
//! it can change.
//!
//! This table is the single source for `tools/list`, `vaultly capabilities`,
//! the generated documentation tables and the website's tool list. The MCP
//! test suite calls every tool and checks that the declared permission is the
//! one enforced, that the declared audit actions are written, and that the
//! result matches the output schema.

use serde_json::{json, Map, Value};

use crate::deploy::APPROVED_TARGET_SCRIPTS;
use crate::policy::{default_agent_operations, new_store_operations, Operation};

/// `since` of a tool that no release contains yet. A release replaces it with
/// its own version, so that the shipped program does not call it unreleased.
pub const UNRELEASED: &str = "unreleased";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Metadata,
    CredentialWrite,
    Recovery,
    Administrative,
    ProviderRead,
    ProviderWrite,
    Deployment,
    Maintenance,
    OutboundSync,
}

impl Category {
    pub const ALL: [Category; 9] = [
        Category::Metadata,
        Category::CredentialWrite,
        Category::Recovery,
        Category::Administrative,
        Category::ProviderRead,
        Category::ProviderWrite,
        Category::Deployment,
        Category::Maintenance,
        Category::OutboundSync,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Category::Metadata => "metadata",
            Category::CredentialWrite => "credential_write",
            Category::Recovery => "recovery",
            Category::Administrative => "administrative",
            Category::ProviderRead => "provider_read",
            Category::ProviderWrite => "provider_write",
            Category::Deployment => "deployment",
            Category::Maintenance => "maintenance",
            Category::OutboundSync => "outbound_sync",
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            Category::Metadata => "Metadata",
            Category::CredentialWrite => "Credential writes",
            Category::Recovery => "Recovery",
            Category::Administrative => "Session, approvals and labels",
            Category::ProviderRead => "Cloudflare discovery",
            Category::ProviderWrite => "Provider changes",
            Category::Deployment => "Deployment",
            Category::Maintenance => "Maintenance",
            Category::OutboundSync => "Outbound sync",
        }
    }
}

/// What a call can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    None,
    /// The local store or this process only.
    Local,
    /// Something outside this machine.
    Provider,
}

/// How a call handles credential values. No variant returns one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialHandling {
    /// Names, ids and dates only.
    NamesOnly,
    /// Accepts a value from the caller and never returns it.
    WriteOnly,
    /// Vaultly makes the value and never returns it.
    Generated,
    /// Vaultly uses a stored value itself and returns only the outcome.
    UsedInternally,
}

impl CredentialHandling {
    pub fn as_str(&self) -> &'static str {
        match self {
            CredentialHandling::NamesOnly => "names_only",
            CredentialHandling::WriteOnly => "write_only",
            CredentialHandling::Generated => "generated",
            CredentialHandling::UsedInternally => "used_internally",
        }
    }
}

type Schema = fn() -> Value;

/// The contract of one agent tool.
#[derive(Debug)]
pub struct Capability {
    pub tool: &'static str,
    pub title: &'static str,
    /// Shown to agents and in the documentation.
    pub description: &'static str,
    pub category: Category,
    /// Policy operation every call needs. `None`: any agent may call it, and
    /// it returns only what that agent may list.
    pub operation: Option<Operation>,
    /// Further operations, and the part of the work or the calls that need
    /// them.
    pub also: &'static [(&'static str, Operation)],
    pub effect: Effect,
    /// Can remove or replace something that a repeated call cannot restore.
    pub destructive: bool,
    /// Repeating the same call has no further effect.
    pub idempotent: bool,
    /// Sends requests to a provider.
    pub contacts_provider: bool,
    /// The owner can approve a single call (see `approval_request`).
    pub approvable: bool,
    pub credentials: CredentialHandling,
    /// Audit actions of a successful call.
    pub audit: &'static [&'static str],
    /// Error codes beyond [`COMMON_ERRORS`].
    pub errors: &'static [&'static str],
    /// First release that has the tool.
    pub since: &'static str,
    pub input: Schema,
    pub output: Schema,
}

impl Capability {
    /// Every operation a call can need, the main one first.
    pub fn operations(&self) -> Vec<Operation> {
        let also = self.also.iter().map(|(_, op)| *op);
        self.operation.into_iter().chain(also).collect()
    }

    /// Allowed by the built-in default policy, which applies to a store
    /// without a policy file.
    pub fn allowed_by_default(&self) -> bool {
        self.operation
            .is_none_or(|op| default_agent_operations().contains(&op))
    }

    /// Allowed by the policy that `vaultly init` writes.
    pub fn allowed_in_new_store(&self) -> bool {
        self.operation
            .is_none_or(|op| new_store_operations().contains(&op))
    }

    pub fn read_only(&self) -> bool {
        self.effect == Effect::None
    }

    /// The description with the permission the tool needs, as agents see it.
    pub fn agent_description(&self) -> String {
        let default = default_agent_operations();
        let missing = |op: &Operation| !default.contains(op);
        let rule = match (self.category, self.operation) {
            (Category::OutboundSync, _) => " and a rule for this exact copy",
            (_, Some(op)) if op.needs_named_target() => " for this exact role",
            _ => "",
        };
        let mut needs = Vec::new();
        if let Some(op) = self.operation.filter(missing) {
            needs.push(format!("the owner's {} grant{rule}", op.as_str()));
        }
        for (when, op) in self.also.iter().filter(|(_, op)| missing(op)) {
            needs.push(format!("the {} grant for {when}", op.as_str()));
        }
        if needs.is_empty() {
            return self.description.to_string();
        }
        format!(
            "{} Needs {}{}.",
            self.description,
            needs.join(", plus "),
            if self.approvable {
                ", or an approval (approval_request)"
            } else {
                ""
            }
        )
    }

    /// The tool as `tools/list` describes it.
    pub fn definition(&self) -> Value {
        let mut input = (self.input)();
        // Unknown arguments are refused, so the schema says so.
        input["additionalProperties"] = json!(false);
        json!({
            "name": self.tool,
            "title": self.title,
            "description": self.agent_description(),
            "inputSchema": input,
            "outputSchema": self.output_schema(),
            "annotations": {
                "readOnlyHint": self.read_only(),
                "destructiveHint": self.destructive,
                "idempotentHint": self.idempotent,
                "openWorldHint": self.contacts_provider,
            },
        })
    }

    /// The output schema. Tools that leave a receipt return it too.
    pub fn output_schema(&self) -> Value {
        let mut schema = (self.output)();
        if self.audit.contains(&"RECEIPT") {
            schema["properties"]["receipt"] = json!({ "type": "object" });
        }
        schema
    }

    /// The contract as JSON, without the schemas.
    pub fn summary(&self) -> Value {
        json!({
            "tool": self.tool,
            "title": self.title,
            "description": self.description,
            "category": self.category.as_str(),
            "operation": self.operation.map(|op| op.as_str()),
            "alsoNeeds": self
                .also
                .iter()
                .map(|(when, op)| json!({"for": when, "operation": op.as_str()}))
                .collect::<Vec<_>>(),
            "allowedByDefault": self.allowed_by_default(),
            "allowedInNewStore": self.allowed_in_new_store(),
            "ownerCanApproveOnce": self.approvable,
            "effect": match self.effect {
                Effect::None => "none",
                Effect::Local => "local",
                Effect::Provider => "provider",
            },
            "destructive": self.destructive,
            "idempotent": self.idempotent,
            "credentials": self.credentials.as_str(),
            "auditActions": self.audit,
            "errorCodes": self.errors,
            "since": self.since,
        })
    }
}

pub fn find(tool: &str) -> Option<&'static Capability> {
    CAPABILITIES.iter().find(|c| c.tool == tool)
}

/// Tool names agents may still know, and what replaced them. Calls are
/// refused with this text; the names are never advertised.
pub const RETIRED_TOOLS: &[(&str, &str)] = &[
    (
        "vault_run",
        "Agents cannot run commands with credentials. Use deploy_target_exec for an approved repository script.",
    ),
    (
        "cf_deploy",
        "Use deploy_target_adopt once, then deploy_target.",
    ),
    (
        "cf_pages_deploy",
        "Use deploy_target_adopt once, then deploy_target.",
    ),
];

/// Codes any call can return.
pub const COMMON_ERRORS: &[&str] = &[
    "policy_denied",
    "rate_limit",
    "locked",
    "session_expired",
    "stale_key",
    "invalid_request",
    "invalid_vault_name",
    "store_busy",
    "integrity_violation",
    "audit",
    "redaction_unavailable",
];

/// Every error code with its meaning, grouped as the documentation shows
/// them. A test keeps this in step with [`VaultError::code`](crate::VaultError::code).
pub const ERROR_CODES: &[(&[&str], &str)] = &[
    (
        &["policy_denied"],
        "The agent policy does not allow the operation (the message names the grant or the approval to ask for), the killswitch is set, or a target or workspace check refused the request",
    ),
    (
        &["rate_limit"],
        "The per-agent limit (60 calls a minute unless the owner changed it) is used up, or too many approval requests are open",
    ),
    (
        &["locked", "session_expired", "not_initialized", "already_initialized", "wrong_password"],
        "Unlock and session state",
    ),
    (
        &["stale_key"],
        "The master password changed after this process unlocked; restart it",
    ),
    (
        &["vault_not_found", "vault_empty", "secret_not_found", "invalid_vault_name", "invalid_key_name", "value_too_large", "required_field", "invalid_request"],
        "Invalid or missing input: a wrong argument, a missing confirm word, a build that is missing or too large. Correct it and call again",
    ),
    (
        &["credential_expired"],
        "A credential the operation needs is past its expiry date. The owner must store a new one from the provider",
    ),
    (
        &["vault_corrupt", "config_corrupt", "crypto", "decrypt", "key_derivation", "io", "json", "audit"],
        "Storage, crypto or audit failure (audit writes fail closed)",
    ),
    (
        &["store_busy", "backup_conflict", "recovery_pending", "invalid_store_dir"],
        "Store lock, restore and directory state",
    ),
    (
        &["integrity_violation"],
        "A vault, history or trash file is older than the store's seal records, or a removed file reappeared. Stop and report it; only the owner can inspect it (`vaultly integrity`)",
    ),
    (
        &["cloudflare_error", "cf_credentials", "cf_missing_account_id", "unknown_secret_action"],
        "Cloudflare request or credential problems",
    ),
    (
        &["provider_error"],
        "Vercel, GitLab, Render, Supabase, Neon or another provider failed",
    ),
    (
        &["command_spawn", "command_failed"],
        "A deploy or maintenance program could not start or exited non-zero (its output is scrubbed)",
    ),
    (
        &["preflight_incomplete"],
        "Preflight could not check everything. Do not read it as \"nothing pending\"",
    ),
    (
        &["redaction_unavailable"],
        "The response was withheld because a vault could not be read to check it for credentials",
    ),
];

// ─── Schema helpers ───────────────────────────────────────

fn object(required: &[(&str, Value)], optional: &[(&str, Value)]) -> Value {
    let properties: Map<String, Value> = required
        .iter()
        .chain(optional)
        .map(|(name, schema)| (name.to_string(), schema.clone()))
        .collect();
    let mut out = json!({ "type": "object", "properties": properties });
    if !required.is_empty() {
        out["required"] = required.iter().map(|(name, _)| *name).collect();
    }
    out
}

fn text(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

fn string() -> Value {
    json!({ "type": "string" })
}

fn flag() -> Value {
    json!({ "type": "boolean" })
}

fn count() -> Value {
    json!({ "type": "integer", "minimum": 0 })
}

fn list(items: Value) -> Value {
    json!({ "type": "array", "items": items })
}

fn one_of(values: &[&str]) -> Value {
    json!({ "type": "string", "enum": values })
}

fn any_object() -> Value {
    json!({ "type": "object" })
}

fn vault() -> (&'static str, Value) {
    ("vaultName", text("Vault name"))
}

fn key() -> (&'static str, Value) {
    ("key", text("Credential name"))
}

fn ttl() -> (&'static str, Value) {
    (
        "ttlSeconds",
        json!({ "type": "integer", "minimum": 0, "description": "Expire this many seconds from now" }),
    )
}

fn expires() -> (&'static str, Value) {
    (
        "expiresAt",
        text("RFC 3339 expiry; not together with ttlSeconds"),
    )
}

fn length() -> (&'static str, Value) {
    (
        "length",
        json!({ "type": "integer", "minimum": 16, "maximum": 1024, "description": "Default 32" }),
    )
}

fn symbols() -> (&'static str, Value) {
    ("symbols", flag())
}

fn export_file() -> (&'static str, Value) {
    (
        "file",
        text("Plain file name (no path) inside VAULTLY_DIR/exports, e.g. backup.vaultly"),
    )
}

fn target_id() -> (&'static str, Value) {
    ("targetId", text("Registered deployment target id"))
}

fn vault_only() -> Value {
    object(&[vault()], &[])
}

fn credential_only() -> Value {
    object(&[vault(), key()], &[])
}

fn nothing() -> Value {
    object(&[], &[])
}

/// `{vault, key}` plus further fields.
fn about_key(more: &[(&str, Value)], optional: &[(&str, Value)]) -> Value {
    let mut required = vec![("vault", string()), ("key", string())];
    required.extend_from_slice(more);
    object(&required, optional)
}

fn storage_list() -> Value {
    object(
        &[(
            "items",
            list(object(&[("name", string())], &[("id", string())])),
        )],
        &[],
    )
}

fn approval() -> Value {
    object(
        &[
            ("id", string()),
            ("agent", string()),
            ("status", string()),
            ("operation", string()),
            ("vault", string()),
            ("requestedAt", string()),
            ("expiresAt", string()),
        ],
        &[
            ("target", string()),
            ("details", any_object()),
            ("sideEffects", list(string())),
            ("mode", one_of(&["once", "until"])),
            ("reason", string()),
            ("decidedAt", string()),
            ("ownerNote", string()),
            ("usedBy", string()),
        ],
    )
}

// ─── The table ────────────────────────────────────────────

/// Defaults for a local, read-only, names-only tool. Entries override what
/// differs, so each line below states only what is special about its tool.
const READS_NAMES: Capability = Capability {
    tool: "",
    title: "",
    description: "",
    category: Category::Metadata,
    operation: Some(Operation::ReadKeys),
    also: &[],
    effect: Effect::None,
    destructive: false,
    idempotent: true,
    contacts_provider: false,
    approvable: false,
    credentials: CredentialHandling::NamesOnly,
    audit: &[],
    errors: &[],
    since: "1.2.0",
    input: vault_only,
    output: any_object,
};

const WRITES_VAULT: Capability = Capability {
    category: Category::CredentialWrite,
    operation: Some(Operation::Write),
    effect: Effect::Local,
    idempotent: false,
    credentials: CredentialHandling::WriteOnly,
    ..READS_NAMES
};

const READS_CLOUDFLARE: Capability = Capability {
    category: Category::ProviderRead,
    operation: Some(Operation::CfApi),
    contacts_provider: true,
    credentials: CredentialHandling::UsedInternally,
    audit: &["CF_API"],
    errors: &[
        "cloudflare_error",
        "cf_credentials",
        "cf_missing_account_id",
        "credential_expired",
    ],
    ..READS_NAMES
};

const DEPLOYS: Capability = Capability {
    category: Category::Deployment,
    operation: Some(Operation::Deploy),
    effect: Effect::Provider,
    destructive: true,
    idempotent: false,
    contacts_provider: true,
    credentials: CredentialHandling::UsedInternally,
    errors: &[
        "command_failed",
        "command_spawn",
        "cloudflare_error",
        "cf_credentials",
        "provider_error",
        "secret_not_found",
        "credential_expired",
    ],
    ..READS_NAMES
};

const COPIES_OUT: Capability = Capability {
    category: Category::OutboundSync,
    effect: Effect::Provider,
    destructive: true,
    idempotent: true,
    contacts_provider: true,
    approvable: true,
    credentials: CredentialHandling::UsedInternally,
    ..READS_NAMES
};

/// Every tool, in the order `tools/list` returns them.
pub static CAPABILITIES: &[Capability] = &[
    // ─── Metadata ─────────────────────────────────────────
    Capability {
        tool: "vault_list",
        title: "List vaults",
        description: "List the vaults you may see. Names only.",
        operation: Some(Operation::List),
        audit: &["LIST_VAULTS"],
        input: nothing,
        output: || object(&[("vaults", list(string()))], &[]),
        ..READS_NAMES
    },
    Capability {
        tool: "vault_keys",
        title: "List credential names",
        description: "List credential names and expiry dates in one vault. Never values.",
        audit: &["LIST_KEYS_META"],
        output: || {
            object(
                &[
                    ("vault", string()),
                    (
                        "keys",
                        list(object(
                            &[
                                ("key", string()),
                                ("createdAt", string()),
                                ("updatedAt", string()),
                                ("expired", flag()),
                            ],
                            &[("expiresAt", string())],
                        )),
                    ),
                ],
                &[],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "vault_meta",
        title: "Inspect a vault",
        description: "Show whether a vault exists, its size and its credential names. Never values.",
        audit: &["LIST_KEYS"],
        output: || {
            object(
                &[
                    ("vault", string()),
                    ("exists", flag()),
                    ("sizeBytes", count()),
                    ("keys", list(string())),
                ],
                &[],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "vault_status",
        title: "Show status",
        description: "Show lock and session state, the vaults you may see, and how many of their credentials are expired or expire within 14 days.",
        operation: None,
        audit: &["LIST_VAULTS"],
        input: nothing,
        output: || {
            object(
                &[
                    ("unlocked", flag()),
                    ("killswitch", flag()),
                    ("sessionExpiresInMinutes", count()),
                    ("vaults", list(string())),
                    ("expired", count()),
                    ("expiringSoon", count()),
                    ("version", string()),
                ],
                &[],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "vault_audit",
        title: "Read the audit trail",
        description: "Read recent audit entries for vaults you may see. verify=true only checks the hash chain. For the outcome of one operation use receipt_list.",
        operation: Some(Operation::List),
        audit: &["LIST_VAULTS"],
        input: || {
            object(
                &[],
                &[
                    (
                        "lines",
                        json!({ "type": "integer", "minimum": 0, "description": "Newest entries to return (default 20)" }),
                    ),
                    ("vault", text("Exact vault name")),
                    ("caller", one_of(&["human", "agent"])),
                    ("after", text("RFC 3339 time; only entries at or after it")),
                    ("verify", flag()),
                ],
            )
        },
        output: || {
            object(
                &[("chainIntact", flag())],
                &[("entries", list(any_object()))],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "policy_info",
        title: "Explain your permissions",
        description: "Show who you are and what you may do in each vault. Pass tool (and vaultName or targetId) to learn whether one call is allowed, why, and what the owner would have to do.",
        operation: None,
        input: || {
            object(
                &[],
                &[
                    ("tool", text("Tool to explain, e.g. deploy_target")),
                    vault(),
                    target_id(),
                ],
            )
        },
        output: || {
            object(
                &[
                    ("identity", string()),
                    ("ownerPolicy", string()),
                ],
                &[
                    ("vaults", list(any_object())),
                    ("decision", any_object()),
                    ("nextStep", string()),
                    ("limitPerMinute", count()),
                ],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "project_check",
        title: "Check the project's required credentials",
        description: "Compare this repository's vaultly.json with the vaults: for each environment, which required credentials are missing or expired and which deployment targets it has. Names only.",
        operation: Some(Operation::List),
        also: &[("the credential names of an environment", Operation::ReadKeys)],
        audit: &["LIST_VAULTS", "PROJECT_CHECK"],
        since: "1.3.0",
        input: || {
            object(
                &[],
                &[("environment", text("Only this environment; default all"))],
            )
        },
        output: || {
            object(
                &[
                    ("project", string()),
                    ("complete", flag()),
                    (
                        "environments",
                        list(object(
                            &[
                                ("environment", string()),
                                ("vault", string()),
                                ("access", one_of(&["ok", "no_access", "no_vault"])),
                                ("complete", flag()),
                                ("required", count()),
                                ("missing", list(string())),
                                ("expired", list(string())),
                                ("expiringSoon", list(string())),
                                ("targets", list(string())),
                                ("unknownTargets", list(string())),
                            ],
                            &[],
                        )),
                    ),
                ],
                &[("notes", list(string()))],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "receipt_list",
        title: "Show operation outcomes",
        description: "Show what deploys, scripts, copies, Worker secret changes and exports did: state, what was verified, and whether a retry is safe. Newest first.",
        operation: Some(Operation::List),
        audit: &["LIST_VAULTS"],
        since: "1.3.0",
        input: || {
            object(
                &[],
                &[
                    ("operationId", string()),
                    ("agent", text("Exact agent identity, or owner")),
                    ("operation", text("Exact operation name, e.g. deploy or github_sync")),
                    ("retry", one_of(&crate::receipt::RetryFilter::ALL.map(crate::receipt::RetryFilter::as_str))),
                    ("from", text("RFC 3339 start time, inclusive")),
                    ("before", text("RFC 3339 end time, exclusive")),
                    ("summaryOnly", json!({
                        "type": "boolean",
                        "description": "Return outcome and retry counts for all matches without identifiers. Omit limit and offset."
                    })),
                    ("offset", count()),
                    ("vault", text("Exact vault name")),
                    target_id(),
                    (
                        "state",
                        one_of(&[
                            "succeeded",
                            "submitted",
                            "unverified",
                            "failed",
                            "denied",
                            "unknown",
                        ]),
                    ),
                    (
                        "limit",
                        json!({ "type": "integer", "minimum": 1, "maximum": 100, "description": "Default 10" }),
                    ),
                ],
            )
        },
        output: || {
            object(
                &[
                    (
                        "entries",
                        list(object(
                            &[
                                ("at", string()),
                                ("caller", string()),
                                ("state", string()),
                                ("summary", string()),
                            ],
                            &[("operationId", string()), ("receipt", any_object())],
                        )),
                    ),
                    ("chainIntact", flag()),
                    ("totalMatches", count()),
                ],
                &[
                    ("historyStartsAt", string()),
                    ("nextOffset", count()),
                    ("byState", object(
                        &crate::receipt::OperationState::ALL.map(|state| (state.as_str(), count())),
                        &[],
                    )),
                    ("retry", object(
                        &[("safe", count()), ("checkFirst", count()), ("noAdvice", count())],
                        &[],
                    )),
                ],
            )
        },
        ..READS_NAMES
    },
    // ─── Credential writes ────────────────────────────────
    Capability {
        tool: "vault_add",
        title: "Store a credential",
        description: "Store a credential you already hold. It replaces an existing one of that name (the old version stays in history) and is never returned. If you do not need to know the value, use vault_generate.",
        destructive: true,
        idempotent: true,
        audit: &["CREDENTIAL_CALL", "ADD"],
        errors: &["invalid_key_name", "value_too_large", "required_field"],
        input: || {
            object(
                &[vault(), key(), ("value", text("Credential value"))],
                &[ttl(), expires()],
            )
        },
        output: || about_key(&[("stored", flag())], &[("expiresAt", string())]),
        ..WRITES_VAULT
    },
    Capability {
        tool: "vault_generate",
        title: "Generate a credential",
        description: "Generate a random credential and store it. The value is never returned.",
        destructive: true,
        audit: &["CREDENTIAL_CALL", "ADD"],
        errors: &["invalid_key_name"],
        credentials: CredentialHandling::Generated,
        input: || object(&[vault(), key()], &[length(), symbols(), ttl(), expires()]),
        output: || about_key(&[("length", count())], &[("expiresAt", string())]),
        ..WRITES_VAULT
    },
    Capability {
        tool: "vault_rotate",
        title: "Replace the stored copy",
        description: "Replace one stored credential, or all expired ones (expired=true), with new random values. This changes only Vaultly's copy, so use it for values your own software reads from Vaultly, never for a credential that a provider issued. The old version stays in history. Keeps the credential's lifetime unless you pass an expiry.",
        also: &[("expired=true", Operation::ReadKeys)],
        destructive: true,
        audit: &["CREDENTIAL_CALL", "ROTATE"],
        errors: &["secret_not_found", "vault_not_found"],
        credentials: CredentialHandling::Generated,
        input: || {
            object(
                &[vault()],
                &[key(), ("expired", flag()), length(), symbols(), ttl(), expires()],
            )
        },
        output: || {
            object(
                &[
                    ("vault", string()),
                    ("replaced", list(string())),
                    ("changedAtProvider", flag()),
                ],
                &[
                    ("expiresAt", string()),
                    ("usedBy", list(any_object())),
                    ("renewAtProvider", list(string())),
                ],
            )
        },
        ..WRITES_VAULT
    },
    Capability {
        tool: "vault_import",
        title: "Import credentials",
        description: "Store several credentials from one JSON object of strings. Values are never returned.",
        destructive: true,
        idempotent: true,
        audit: &["IMPORT"],
        errors: &["invalid_key_name", "value_too_large"],
        input: || {
            object(
                &[vault(), ("entriesJson", text("JSON object: name to value"))],
                &[],
            )
        },
        output: || object(&[("vault", string()), ("imported", count())], &[]),
        ..WRITES_VAULT
    },
    Capability {
        tool: "vault_delete",
        title: "Delete a credential",
        description: "Move one credential to the trash. vault_trash_restore brings it back. May need the owner's delete grant.",
        operation: Some(Operation::Delete),
        destructive: true,
        idempotent: true,
        credentials: CredentialHandling::NamesOnly,
        audit: &["CREDENTIAL_CALL", "DELETE"],
        input: credential_only,
        output: || about_key(&[("deleted", flag())], &[]),
        ..WRITES_VAULT
    },
    // ─── Recovery ─────────────────────────────────────────
    Capability {
        tool: "vault_history",
        title: "List versions",
        description: "List the earlier versions of one credential: dates only, never values.",
        category: Category::Recovery,
        audit: &["HISTORY"],
        since: "1.2.2",
        input: credential_only,
        output: || {
            about_key(
                &[(
                    "versions",
                    list(object(
                        &[
                            ("version", count()),
                            ("createdAt", string()),
                            ("updatedAt", string()),
                            ("expired", flag()),
                        ],
                        &[],
                    )),
                )],
                &[],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "vault_rollback",
        title: "Restore a version",
        description: "Make an earlier version of a credential the current one again. Changes only Vaultly's copy.",
        category: Category::Recovery,
        destructive: true,
        credentials: CredentialHandling::NamesOnly,
        audit: &["CREDENTIAL_CALL", "ROLLBACK"],
        since: "1.2.2",
        input: || {
            object(
                &[
                    vault(),
                    key(),
                    (
                        "version",
                        json!({ "type": "integer", "minimum": 0, "description": "Index from vault_history" }),
                    ),
                ],
                &[],
            )
        },
        output: || {
            about_key(
                &[("version", count()), ("changedAtProvider", flag())],
                &[],
            )
        },
        ..WRITES_VAULT
    },
    Capability {
        tool: "vault_trash_list",
        title: "List deleted credentials",
        description: "List deleted credentials that can be restored: names and dates only.",
        category: Category::Recovery,
        audit: &["LIST_TRASH"],
        since: "1.2.2",
        output: || {
            object(
                &[
                    ("vault", string()),
                    (
                        "items",
                        list(object(&[("key", string()), ("deletedAt", string())], &[])),
                    ),
                ],
                &[],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "vault_trash_restore",
        title: "Restore a deleted credential",
        description: "Bring one deleted credential back from the trash.",
        category: Category::Recovery,
        credentials: CredentialHandling::NamesOnly,
        audit: &["CREDENTIAL_CALL", "RESTORE_TRASH"],
        since: "1.2.2",
        input: credential_only,
        output: || about_key(&[("restored", flag())], &[]),
        ..WRITES_VAULT
    },
    Capability {
        tool: "vault_export_encrypted",
        title: "Export an encrypted copy",
        description: "Write a whole vault to an encrypted file in Vaultly's exports directory. Agents can import it only back into the same vault.",
        category: Category::Recovery,
        operation: Some(Operation::ExportEncrypted),
        idempotent: true,
        approvable: true,
        credentials: CredentialHandling::UsedInternally,
        audit: &["EXPORT", "RECEIPT"],
        errors: &["vault_not_found"],
        input: || object(&[vault(), export_file()], &[]),
        output: || object(&[("vault", string()), ("file", string())], &[]),
        ..WRITES_VAULT
    },
    Capability {
        tool: "vault_import_encrypted",
        title: "Import an encrypted copy",
        description: "Restore credentials from a file made by vault_export_encrypted, into the vault it came from. Expiry dates are kept.",
        category: Category::Recovery,
        destructive: true,
        idempotent: true,
        credentials: CredentialHandling::UsedInternally,
        audit: &["IMPORT_ENCRYPTED"],
        errors: &["decrypt", "wrong_password"],
        input: || {
            object(
                &[export_file()],
                &[("vaultName", text("Destination vault (default: imported)"))],
            )
        },
        output: || object(&[("vault", string()), ("imported", count())], &[]),
        ..WRITES_VAULT
    },
    // ─── Session, approvals and labels ────────────────────
    Capability {
        tool: "vault_lock",
        title: "Lock",
        description: "Lock Vaultly now and wipe the key from memory.",
        category: Category::Administrative,
        operation: None,
        effect: Effect::Local,
        audit: &["LOCK"],
        input: nothing,
        output: || object(&[("unlocked", flag())], &[]),
        ..READS_NAMES
    },
    Capability {
        tool: "vault_unlock",
        title: "Unlock",
        description: "Unlock through the operating system's credential store, if the owner set that up. You never handle the password. Refused while the killswitch is set.",
        category: Category::Administrative,
        operation: None,
        effect: Effect::Local,
        audit: &["UNLOCK"],
        errors: &["wrong_password"],
        input: nothing,
        output: || object(&[("unlocked", flag())], &[]),
        ..READS_NAMES
    },
    Capability {
        tool: "approval_request",
        title: "Ask the owner to approve a call",
        description: "Ask the owner to approve one call you may not make yourself. Pass the tool and the arguments you would use, without any credential value. Nothing runs: the owner decides at their terminal (`vaultly approvals`). Then make the same call; approval_list shows the decision.",
        category: Category::Administrative,
        operation: Some(Operation::List),
        effect: Effect::Local,
        audit: &["APPROVAL_REQUEST"],
        since: "1.3.0",
        input: || {
            object(
                &[
                    (
                        "tool",
                        one_of(
                            &CAPABILITIES
                                .iter()
                                .filter(|c| c.approvable)
                                .map(|c| c.tool)
                                .collect::<Vec<_>>(),
                        ),
                    ),
                    (
                        "arguments",
                        json!({ "type": "object", "description": "Arguments of the call, without value" }),
                    ),
                ],
                &[("reason", text("Why, for the owner (300 characters)"))],
            )
        },
        output: || {
            object(
                &[("status", one_of(&["pending", "not_needed"]))],
                &[
                    ("request", approval()),
                    ("ownerCommand", string()),
                    ("note", string()),
                ],
            )
        },
        ..READS_NAMES
    },
    Capability {
        tool: "approval_list",
        title: "List your approval requests",
        description: "Show your own approval requests and the owner's decisions.",
        category: Category::Administrative,
        operation: None,
        since: "1.3.0",
        input: nothing,
        output: || object(&[("requests", list(approval()))], &[]),
        ..READS_NAMES
    },
    Capability {
        tool: "approval_cancel",
        title: "Withdraw an approval request",
        description: "Withdraw one of your open requests, or give up an approval you no longer need.",
        category: Category::Administrative,
        operation: None,
        effect: Effect::Local,
        audit: &["APPROVAL_CANCEL"],
        since: "1.3.0",
        input: || object(&[("id", text("Request id"))], &[]),
        output: || object(&[("id", string()), ("status", string())], &[]),
        ..READS_NAMES
    },
    Capability {
        tool: "cf_account_label",
        title: "Label a Cloudflare vault",
        description: "Read or set a note such as \"client A\" on a Cloudflare vault. Not secret.",
        category: Category::Administrative,
        also: &[("setting a label", Operation::Write)],
        effect: Effect::Local,
        audit: &["CF_ACCOUNT_LABEL"],
        input: || {
            object(
                &[vault()],
                &[("label", text("Omit to read, empty to clear"))],
            )
        },
        output: || object(&[("vault", string())], &[("label", string())]),
        ..READS_NAMES
    },
    // ─── Cloudflare discovery ─────────────────────────────
    Capability {
        tool: "cf_accounts",
        title: "List Cloudflare vaults",
        description: "List vaults that hold Cloudflare credentials and what you may do with each. health=true also asks Cloudflare whether they work.",
        operation: Some(Operation::List),
        also: &[("health=true", Operation::CfApi)],
        audit: &["CF_ACCOUNTS"],
        input: || object(&[], &[("health", flag())]),
        output: || object(&[("accounts", list(any_object()))], &[]),
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_health",
        title: "Check Cloudflare credentials",
        description: "Ask Cloudflare whether one vault's credentials work.",
        output: || {
            object(
                &[("vault", string()), ("ok", flag()), ("message", string())],
                &[],
            )
        },
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_zones",
        title: "List domains",
        description: "List the account's domains with their zone ids.",
        output: || {
            object(
                &[
                    (
                        "zones",
                        list(object(
                            &[("id", string()), ("name", string()), ("status", string())],
                            &[],
                        )),
                    ),
                    ("truncated", flag()),
                ],
                &[],
            )
        },
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_dns_list",
        title: "List DNS records",
        description: "List the DNS records of one zone.",
        since: "1.2.2",
        input: || {
            object(
                &[vault(), ("zoneId", text("Zone id from cf_zones"))],
                &[],
            )
        },
        output: || {
            object(
                &[("records", list(any_object())), ("truncated", flag())],
                &[],
            )
        },
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_pages_projects",
        title: "List Pages projects",
        description: "List Pages projects by name.",
        output: || {
            object(
                &[("projects", list(string())), ("truncated", flag())],
                &[],
            )
        },
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_workers_list",
        title: "List Workers",
        description: "List Workers by name.",
        audit: &["CF_WORKERS", "CF_API"],
        output: || object(&[("workers", list(string()))], &[]),
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_worker_versions",
        title: "List Worker versions",
        description: "List the versions of one Worker: ids, dates and authors.",
        audit: &["CF_WORKERS", "CF_API"],
        since: "1.2.2",
        input: || object(&[vault(), ("scriptName", text("Worker name"))], &[]),
        output: || {
            object(
                &[("worker", string()), ("versions", list(any_object()))],
                &[],
            )
        },
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_d1_list",
        title: "List D1 databases",
        description: "List D1 databases: names and ids.",
        audit: &["CF_D1", "CF_API"],
        output: storage_list,
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_r2_list",
        title: "List R2 buckets",
        description: "List R2 buckets by name.",
        audit: &["CF_R2", "CF_API"],
        output: storage_list,
        ..READS_CLOUDFLARE
    },
    Capability {
        tool: "cf_kv_list",
        title: "List KV namespaces",
        description: "List Workers KV namespaces: titles and ids.",
        audit: &["CF_KV", "CF_API"],
        output: storage_list,
        ..READS_CLOUDFLARE
    },
    // ─── Cloudflare changes ───────────────────────────────
    Capability {
        tool: "cf_secrets",
        title: "Manage Worker secrets",
        description: "List the secret names of one Worker, or set or delete one. A value you set is never returned, and Cloudflare cannot give the old one back.",
        category: Category::ProviderWrite,
        also: &[("set and delete", Operation::CfWrite)],
        effect: Effect::Provider,
        destructive: true,
        approvable: true,
        credentials: CredentialHandling::WriteOnly,
        audit: &["CF_SECRETS", "CF_API"],
        errors: &["cloudflare_error", "cf_credentials", "credential_expired", "required_field", "unknown_secret_action"],
        input: || {
            object(
                &[
                    vault(),
                    ("scriptName", text("Worker name")),
                    ("action", one_of(&["list", "set", "delete"])),
                ],
                &[
                    ("name", text("Secret name (set, delete)")),
                    ("value", text("Secret value (set)")),
                ],
            )
        },
        output: || {
            object(
                &[("worker", string()), ("action", string())],
                &[
                    ("secrets", list(string())),
                    ("name", string()),
                    ("receipt", any_object()),
                ],
            )
        },
        ..READS_CLOUDFLARE
    },
    // ─── Deployment ───────────────────────────────────────
    Capability {
        tool: "deploy_targets",
        title: "List deployment targets",
        description: "List the registered deployment targets and whether you may deploy each one now.",
        category: Category::Deployment,
        operation: None,
        audit: &["MCP_TARGETS"],
        input: nothing,
        output: || object(&[("targets", list(any_object()))], &[]),
        ..READS_NAMES
    },
    Capability {
        tool: "deploy_target_adopt",
        title: "Register a deployment target",
        description: "Register the Pages project or Worker of a Wrangler config, or the Netlify site of a netlify.toml, in this workspace as a deployment target. Account and project come from the vault and the config, never from you. Registration pins package.json, .npmrc and the lockfile. allowCreate=true registers a Cloudflare resource that does not exist yet; its first deploy creates it.",
        also: &[("the live check of a Cloudflare account", Operation::CfApi)],
        effect: Effect::Local,
        destructive: false,
        idempotent: true,
        audit: &["TARGET_ADOPT_REQUEST", "TARGET_ADOPT"],
        input: || {
            object(
                &[
                    vault(),
                    (
                        "configPath",
                        text("The directory's default Wrangler config or netlify.toml, inside this workspace"),
                    ),
                ],
                &[("allowCreate", flag())],
            )
        },
        output: || object(&[("status", string()), ("target", any_object())], &[]),
        ..DEPLOYS
    },
    Capability {
        tool: "deploy_target_preflight",
        title: "Check a target before deploying",
        description: "Check one target without changing anything: whether it is ready, what is missing, which migrations are pending and whether they are safe, and what to do next.",
        also: &[("the live check of a Cloudflare account", Operation::CfApi)],
        effect: Effect::None,
        destructive: false,
        idempotent: true,
        audit: &["TARGET_PREFLIGHT"],
        errors: &["preflight_incomplete", "cloudflare_error", "cf_credentials", "provider_error", "credential_expired"],
        input: || object(&[target_id()], &[]),
        output: || object(&[("preflight", any_object())], &[]),
        ..DEPLOYS
    },
    Capability {
        tool: "deploy_target",
        title: "Deploy a target",
        description: "Build and deploy one registered target. You cannot choose its account, project, branch or command. status \"submitted\" means the provider has not finished: it is not a success yet. The receipt says what was verified.",
        also: &[("the Cloudflare account lookup and upload", Operation::CfApi)],
        approvable: true,
        audit: &["BUILD", "DEPLOY", "RECEIPT"],
        input: || object(&[target_id()], &[]),
        output: || {
            object(
                &[("deployment", any_object())],
                &[("receipt", any_object())],
            )
        },
        ..DEPLOYS
    },
    // ─── Maintenance ──────────────────────────────────────
    Capability {
        tool: "deploy_target_exec",
        title: "Run an approved script",
        description: "Run one approved script from the target's package.json. You choose only the script; scripts that change something also need their confirm word (APPLY for migrate:apply, BACKUP for backup:d1, PURGE for purge:test-accounts, DEPLOY for wrangler:pages-deploy).",
        category: Category::Maintenance,
        operation: Some(Operation::Run),
        also: &[
            ("wrangler:pages-deploy", Operation::Deploy),
            ("the migration check of scripts that change something", Operation::CfApi),
        ],
        approvable: true,
        audit: &["EXEC_SCRIPTS", "EXEC_RUN", "EXEC", "RECEIPT"],
        input: || {
            let scripts: Vec<&str> = APPROVED_TARGET_SCRIPTS.iter().map(|s| s.name).collect();
            object(
                &[target_id(), ("script", one_of(&scripts))],
                &[("confirm", text("Confirm word of the script"))],
            )
        },
        output: || {
            object(
                &[("execution", any_object())],
                &[("receipt", any_object())],
            )
        },
        ..DEPLOYS
    },
    // ─── Outbound sync ────────────────────────────────────
    Capability {
        tool: "github_secret_sync",
        title: "Copy a credential to GitHub Actions",
        description: "Copy one credential into a GitHub Actions secret through the owner's gh login. The value goes from the vault to gh and is never returned.",
        operation: Some(Operation::GithubSync),
        audit: &["CREDENTIAL_CALL", "GITHUB_SYNC", "GITHUB_SYNC_RESULT", "RECEIPT"],
        errors: &["command_failed", "command_spawn", "secret_not_found", "credential_expired"],
        input: || {
            object(
                &[
                    ("sourceVault", text("Vault that holds the credential")),
                    ("sourceKey", text("Credential name")),
                    ("repo", text("owner/name")),
                    ("secretName", text("Name of the GitHub secret")),
                ],
                &[(
                    "environment",
                    text("GitHub environment; omit for a repository secret"),
                )],
            )
        },
        output: || {
            object(
                &[("destination", string()), ("name", string())],
                &[("environment", string()), ("receipt", any_object())],
            )
        },
        ..COPIES_OUT
    },
    Capability {
        tool: "vercel_env_sync",
        title: "Copy a credential to Vercel",
        description: "Copy one credential into a Vercel environment variable, using the VERCEL_TOKEN of the same vault. The value is never returned.",
        operation: Some(Operation::SecretSync),
        audit: &["CREDENTIAL_CALL", "VERCEL_SYNC", "VERCEL_SYNC_RESULT", "RECEIPT"],
        errors: &["provider_error", "secret_not_found", "credential_expired"],
        since: "1.2.2",
        input: || {
            object(
                &[
                    ("sourceVault", text("Vault that holds the credential")),
                    ("sourceKey", text("Credential name")),
                    ("project", text("Vercel project name or id")),
                    ("target", one_of(&["production", "preview", "development"])),
                ],
                &[
                    ("env", text("Variable name (default: the credential name)")),
                    ("teamId", text("Vercel team id")),
                ],
            )
        },
        output: || {
            object(
                &[("destination", string()), ("name", string())],
                &[("environment", string()), ("receipt", any_object())],
            )
        },
        ..COPIES_OUT
    },
    Capability {
        tool: "secret_copy",
        title: "Copy a credential to GitLab, Render or Supabase",
        description: "Copy one credential into a GitLab CI/CD variable, a Render environment variable or a Supabase Edge Function secret, using that service's token from the same vault (GITLAB_TOKEN, RENDER_API_KEY, SUPABASE_ACCESS_TOKEN). The value is never returned.",
        operation: Some(Operation::SecretSync),
        audit: &["CREDENTIAL_CALL", "SECRET_COPY", "SECRET_COPY_RESULT", "RECEIPT"],
        errors: &["provider_error", "secret_not_found", "credential_expired"],
        since: UNRELEASED,
        input: || {
            object(
                &[
                    ("sourceVault", text("Vault that holds the credential")),
                    ("sourceKey", text("Credential name")),
                    ("destination", text("gitlab:<group>/<project>, render:srv-<id> or supabase:<project ref>")),
                ],
                &[
                    ("name", text("Variable name (default: the credential name)")),
                    ("environment", text("Required for GitLab: environment name, or * for all. Omit for the others")),
                ],
            )
        },
        output: || {
            object(
                &[("destination", string()), ("name", string())],
                &[("environment", string()), ("receipt", any_object())],
            )
        },
        ..COPIES_OUT
    },
    // ─── Rotation at a provider ───────────────────────────
    Capability {
        tool: "secret_rotate_provider",
        title: "Rotate a database password at Neon",
        description: "Reset the password of a Neon role and store the new one, with the NEON_API_KEY of the same vault. Name every credential that holds this password: a Postgres address keeps the rest, any other value is the password itself. The old password stops working and open connections drop. The value is never returned.",
        category: Category::ProviderWrite,
        operation: Some(Operation::ProviderRotate),
        also: &[("storing the new password", Operation::Write)],
        effect: Effect::Provider,
        destructive: true,
        idempotent: false,
        contacts_provider: true,
        approvable: true,
        credentials: CredentialHandling::Generated,
        audit: &["CREDENTIAL_CALL", "PROVIDER_ROTATE", "PROVIDER_ROTATE_RESULT", "RECEIPT"],
        errors: &["provider_error", "secret_not_found", "credential_expired", "io"],
        since: UNRELEASED,
        input: || {
            object(
                &[
                    vault(),
                    ("role", text("neon:<project id>/<branch id>/<role name>")),
                    ("keys", list(text("Name of a stored credential with this password"))),
                ],
                &[],
            )
        },
        output: || {
            object(
                &[
                    ("vault", string()),
                    ("role", string()),
                    ("replaced", list(string())),
                    ("changedAtProvider", flag()),
                    ("outdatedCopies", list(any_object())),
                ],
                &[("receipt", any_object())],
            )
        },
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_entry_is_complete_and_consistent() {
        let mut names = BTreeSet::new();
        for c in CAPABILITIES {
            assert!(names.insert(c.tool), "{} is listed twice", c.tool);
            assert!(
                !c.title.is_empty() && !c.description.is_empty(),
                "{}",
                c.tool
            );
            // Read-only and destructive exclude each other.
            assert!(!(c.read_only() && c.destructive), "{}", c.tool);
            // Only an operation the policy engine accepts approvals for can
            // be advertised as approvable, and never one an agent has anyway.
            if c.approvable {
                assert!(
                    c.operations().iter().any(|op| op.is_approvable()),
                    "{}",
                    c.tool
                );
            }
            for op in c.operations() {
                assert!(
                    !matches!(op, Operation::ReadValue | Operation::Admin),
                    "{} would need an operation no agent may have",
                    c.tool
                );
            }
            for schema in [(c.input)(), (c.output)()] {
                assert_eq!(schema["type"], "object", "{}", c.tool);
            }
        }
        for (name, _) in RETIRED_TOOLS {
            assert!(!names.contains(name), "{name} is retired but advertised");
        }
    }

    /// No tool advertises reading a value or running an arbitrary command.
    #[test]
    fn no_tool_accepts_a_command_or_returns_a_value() {
        for c in CAPABILITIES {
            let input = (c.input)();
            for field in input["properties"].as_object().unwrap().keys() {
                assert!(
                    !["command", "cmd", "args", "shell", "url", "method", "body", "headers"]
                        .contains(&field.as_str()),
                    "{} accepts '{field}'",
                    c.tool
                );
            }
            let output = (c.output)();
            assert!(
                output["properties"].get("value").is_none(),
                "{} returns a value",
                c.tool
            );
        }
    }

    #[test]
    fn error_codes_are_the_ones_the_engine_returns() {
        let listed: BTreeSet<&str> = ERROR_CODES
            .iter()
            .flat_map(|(codes, _)| codes.iter().copied())
            .collect();
        let source = include_str!("error.rs");
        let start = source.find("pub fn code(&self)").unwrap();
        let body = &source[start..start + source[start..].find("\n    }\n").unwrap()];
        let returned: BTreeSet<&str> = body
            .lines()
            .filter_map(|line| line.split("=> \"").nth(1)?.split('"').next())
            .collect();
        assert!(returned.len() > 30, "{returned:?}");
        let missing: Vec<_> = returned.difference(&listed).collect();
        assert!(missing.is_empty(), "undocumented codes: {missing:?}");
        // Codes the MCP layer adds itself.
        let extra: Vec<&str> = listed.difference(&returned).copied().collect();
        assert_eq!(extra, ["preflight_incomplete", "redaction_unavailable"]);
        for code in CAPABILITIES
            .iter()
            .flat_map(|c| c.errors)
            .chain(COMMON_ERRORS)
        {
            assert!(listed.contains(code), "{code} is not documented");
        }
    }

    #[test]
    fn the_confirm_words_in_the_description_are_the_enforced_ones() {
        let exec = find("deploy_target_exec").unwrap();
        for script in APPROVED_TARGET_SCRIPTS {
            if let Some(word) = script.confirm_word {
                assert!(
                    exec.description
                        .contains(&format!("{word} for {}", script.name)),
                    "{} for {}",
                    word,
                    script.name
                );
            }
        }
    }
}
