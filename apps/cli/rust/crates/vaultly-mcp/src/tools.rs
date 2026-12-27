//! The tool handlers.
//!
//! A handler returns a [`Reply`] (text for a model and the same facts as
//! JSON) or a [`Failure`] (a message and a stable code). [`call_tool`] turns
//! either into an MCP result. The contract of each tool — permission,
//! schemas, audit actions — is its entry in `vaultly_core::capability`.

use serde_json::{json, Map, Value};
use vaultly_core::capability::{self, Capability, Category};
use vaultly_core::engine::handover::Handover;
use vaultly_core::engine::{
    printable_ident, Access, ApprovalRequested, OwnerPolicyStatus, StorageResource,
};
use vaultly_core::policy::Operation;
use vaultly_core::receipt::{OperationState, Receipt, ReceiptFilter, RetryAdvice, RetryFilter};
use vaultly_core::vault::RotationExpiry;
use vaultly_core::{generate, keychain, CallerContext, DeploymentTarget, VaultEngine, VaultError};
use zeroize::Zeroizing;

use crate::{
    master_password_on_demand, read_export_file, safe_export_path_in, write_export_file,
    NOT_OFFERED_BY_BROKER, SERVER_VERSION, SESSION_TTL_MINUTES,
};

/// Largest `entriesJson` accepted by `vault_import`, and its entry cap.
const MAX_IMPORT_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_IMPORT_ENTRIES: usize = 1000;

pub(crate) struct Reply {
    text: String,
    data: Value,
    /// Fields results carried next to `content` before `structuredContent`
    /// existed. Kept for clients that read them there.
    legacy: Vec<(&'static str, Value)>,
}

impl Reply {
    fn new(text: impl Into<String>, data: Value) -> Self {
        Reply {
            text: text.into(),
            data,
            legacy: Vec::new(),
        }
    }

    fn legacy(mut self, name: &'static str, value: Value) -> Self {
        self.legacy.push((name, value));
        self
    }
}

pub(crate) struct Failure {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    fields: Vec<(&'static str, Value)>,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Failure {
            code,
            message: message.into(),
            fields: Vec::new(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }
}

impl From<VaultError> for Failure {
    fn from(e: VaultError) -> Self {
        Self::new(e.code(), e.to_string())
    }
}

type ToolResult = Result<Reply, Failure>;

/// Arguments of one call. A present argument of the wrong type is an error,
/// never treated as absent: the default could be wider than what was asked.
pub(crate) struct Args<'a>(pub(crate) &'a Value);

impl<'a> Args<'a> {
    fn required(&self, name: &str) -> Result<&'a str, Failure> {
        self.text(name)?
            .ok_or_else(|| Failure::invalid(format!("Missing required argument '{name}'.")))
    }

    /// `None` when absent, null or empty.
    fn text(&self, name: &str) -> Result<Option<&'a str>, Failure> {
        Ok(self.raw_text(name)?.filter(|text| !text.is_empty()))
    }

    /// Like [`text`](Self::text), but an empty string stays distinguishable.
    fn raw_text(&self, name: &str) -> Result<Option<&'a str>, Failure> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => Err(Failure::invalid(format!(
                "Argument '{name}' must be a string."
            ))),
        }
    }

    fn flag(&self, name: &str) -> Result<bool, Failure> {
        match self.0.get(name) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(Failure::invalid(format!(
                "Argument '{name}' must be a boolean."
            ))),
        }
    }

    /// A list of strings.
    fn texts(&self, name: &str) -> Result<Vec<String>, Failure> {
        let invalid = || Failure::invalid(format!("Argument '{name}' must be a list of strings."));
        self.0
            .get(name)
            .and_then(Value::as_array)
            .ok_or_else(invalid)?
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or_else(invalid))
            .collect()
    }

    /// A whole number; integral floats such as `3600.0` are accepted.
    fn number(&self, name: &str) -> Result<Option<u64>, Failure> {
        let Some(value) = self.0.get(name).filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let integral = |f: &f64| f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f < 1.8e19;
        value
            .as_u64()
            .or_else(|| value.as_f64().filter(integral).map(|f| f as u64))
            .map(Some)
            .ok_or_else(|| {
                Failure::invalid(format!(
                    "Argument '{name}' must be a non-negative whole number."
                ))
            })
    }

    fn time(&self, name: &str) -> Result<Option<chrono::DateTime<chrono::Utc>>, Failure> {
        let Some(text) = self.text(name)? else {
            return Ok(None);
        };
        chrono::DateTime::parse_from_rfc3339(text)
            .map(|t| Some(t.with_timezone(&chrono::Utc)))
            .map_err(|_| {
                Failure::invalid(format!(
                    "{name} must be an RFC 3339 timestamp such as 2026-12-31T00:00:00Z."
                ))
            })
    }

    /// The expiry asked for with `ttlSeconds` or `expiresAt`, in UTC.
    pub(crate) fn expiry(&self) -> Result<Option<String>, Failure> {
        let at = self.time("expiresAt")?;
        let ttl = self.number("ttlSeconds")?;
        if ttl.is_some() && at.is_some() {
            return Err(Failure::invalid(
                "ttlSeconds and expiresAt are mutually exclusive — pass only one.",
            ));
        }
        let at = match ttl {
            None => at,
            Some(seconds) => Some(
                i64::try_from(seconds)
                    .ok()
                    .and_then(chrono::Duration::try_seconds)
                    .and_then(|ttl| chrono::Utc::now().checked_add_signed(ttl))
                    .ok_or_else(|| Failure::invalid("ttlSeconds is out of range."))?,
            ),
        };
        Ok(at.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
    }

    /// `length` (default 32) and `symbols` for generated values.
    fn generated(&self) -> Result<(usize, bool), Failure> {
        let length = self.number("length")?.unwrap_or(32);
        if !(generate::MIN_LENGTH as u64..=1024).contains(&length) {
            return Err(Failure::invalid(format!(
                "length must be between {} and 1024.",
                generate::MIN_LENGTH
            )));
        }
        Ok((length as usize, self.flag("symbols")?))
    }
}

/// Where the files are that a call is about.
pub(crate) enum Repository {
    /// Within reach of this process, which runs as the caller's user.
    Here,
    /// With the agent, behind a broker. Nothing is read from there; this is
    /// what the agent's side sent along.
    Elsewhere(Handover),
}

/// A failed call without anything but its message and code.
#[cfg(unix)]
pub(crate) fn failure(error: &VaultError) -> Value {
    let (code, text) = (error.code(), format!("✗ {error} (code: {})", error.code()));
    json!({ "content": [text_item(&text)], "isError": true, "code": code })
}

/// Run one tool and build its MCP result (before the redaction boundary).
pub(crate) async fn call_tool(
    engine: &mut VaultEngine,
    ctx: &CallerContext,
    name: &str,
    args: &Value,
    repository: &Repository,
) -> Value {
    // Leftovers of an earlier call must not explain this one.
    let _ = (engine.take_last_denial(), engine.take_last_receipt());
    let result = run(engine, ctx, name, args, repository).await;
    let receipt = engine.take_last_receipt();
    match result {
        Ok(mut reply) => {
            let mut content = vec![text_item(&reply.text)];
            if let Some(receipt) = &receipt {
                content.push(text_item(&receipt_line(receipt)));
                reply.data["receipt"] = json!(receipt);
            }
            let mut out = json!({ "content": content, "structuredContent": reply.data });
            for (field, value) in reply.legacy {
                out[field] = value;
            }
            out
        }
        Err(failure) => {
            // The code is part of the text: many clients show a model only
            // that.
            let mut content = vec![text_item(&format!(
                "✗ {} (code: {})",
                failure.message, failure.code
            ))];
            if let Some(receipt) = &receipt {
                content.push(text_item(&receipt_line(receipt)));
            }
            let mut out = json!({ "content": content, "isError": true, "code": failure.code });
            for (field, value) in failure.fields {
                out[field] = value;
            }
            if let Some(denial) = engine.take_last_denial() {
                out["denial"] = json!(denial);
            }
            if let Some(receipt) = receipt {
                out["receipt"] = json!(receipt);
            }
            out
        }
    }
}

fn text_item(text: &str) -> Value {
    json!({ "type": "text", "text": text })
}

/// What a model needs to know about an outcome, in one line.
fn receipt_line(receipt: &Receipt) -> String {
    let mut line = format!("Receipt {}: {}.", receipt.operation_id, receipt.summary());
    if !receipt.unverified.is_empty() {
        line.push_str(&format!(
            " Not verified: {}.",
            receipt.unverified.join("; ")
        ));
    }
    if receipt.state == OperationState::Denied {
        line.push_str(" Vaultly refused it; nothing changed at the provider.");
    }
    match receipt.retry {
        Some(RetryAdvice::Safe) => line.push_str(" Safe to retry."),
        Some(RetryAdvice::CheckFirst) => line.push_str(
            " The provider may already have acted: check its current state before you retry.",
        ),
        None => {}
    }
    line
}

async fn run(
    engine: &mut VaultEngine,
    ctx: &CallerContext,
    name: &str,
    raw: &Value,
    repository: &Repository,
) -> ToolResult {
    let Some(tool) = capability::find(name) else {
        return Err(
            match capability::RETIRED_TOOLS.iter().find(|(n, _)| *n == name) {
                Some((_, instead)) => Failure::new(
                    "policy_denied",
                    format!("This operation is disabled for agents. {instead}"),
                ),
                None => Failure::invalid("Unknown tool. tools/list shows the supported ones."),
            },
        );
    };
    refuse_unknown_arguments(tool, raw)?;
    let args = &Args(raw);
    match name {
        "vault_list" => vault_list(engine, ctx),
        "vault_keys" => vault_keys(engine, args, ctx),
        "vault_meta" => vault_meta(engine, args, ctx),
        "vault_status" => vault_status(engine, ctx),
        "vault_audit" => vault_audit(engine, args, ctx),
        "policy_info" => policy_info(engine, args, ctx),
        "project_check" => project_check(engine, args, ctx),
        "receipt_list" => receipt_list(engine, args, ctx),
        "vault_add" => vault_add(engine, args, ctx),
        "vault_generate" => vault_generate(engine, args, ctx),
        "vault_rotate" => vault_rotate(engine, args, ctx),
        "vault_import" => vault_import(engine, args, ctx),
        "vault_delete" => vault_delete(engine, args, ctx),
        "vault_history" => vault_history(engine, args, ctx),
        "vault_rollback" => vault_rollback(engine, args, ctx),
        "vault_trash_list" => vault_trash_list(engine, args, ctx),
        "vault_trash_restore" => vault_trash_restore(engine, args, ctx),
        "vault_export_encrypted" => vault_export_encrypted(engine, args, ctx),
        "vault_import_encrypted" => vault_import_encrypted(engine, args, ctx),
        "vault_lock" => {
            engine.lock(ctx);
            Ok(Reply::new(
                "✓ Vault locked. Decryption key wiped from memory.",
                json!({ "unlocked": false }),
            ))
        }
        "vault_unlock" => vault_unlock(engine, ctx),
        "approval_request" => approval_request(engine, args, ctx, repository),
        "approval_list" => approval_list(engine, ctx),
        "approval_cancel" => {
            let record = engine.cancel_approval(ctx, args.required("id")?)?;
            Ok(Reply::new(
                format!("✓ {} is {}.", record.id, record.status.as_str()),
                json!({ "id": record.id, "status": record.status.as_str() }),
            ))
        }
        "cf_account_label" => cf_account_label(engine, args, ctx),
        "cf_accounts" => cf_accounts(engine, args, ctx).await,
        "cf_health" => cf_health(engine, args, ctx).await,
        "cf_zones" => cf_zones(engine, args, ctx).await,
        "cf_dns_list" => cf_dns_list(engine, args, ctx).await,
        "cf_pages_projects" => cf_pages_projects(engine, args, ctx).await,
        "cf_workers_list" => {
            let (_, workers) = engine
                .list_workers(args.required("vaultName")?, ctx)
                .await?;
            Ok(Reply::new(
                listing("Workers", false, &workers),
                json!({ "workers": workers }),
            ))
        }
        "cf_worker_versions" => cf_worker_versions(engine, args, ctx).await,
        "cf_d1_list" => {
            let items = engine
                .list_d1_databases(args.required("vaultName")?, ctx)
                .await?;
            Ok(storage("D1 databases", items))
        }
        "cf_r2_list" => {
            let items = engine
                .list_r2_buckets(args.required("vaultName")?, ctx)
                .await?;
            Ok(storage("R2 buckets", items))
        }
        "cf_kv_list" => {
            let items = engine
                .list_kv_namespaces(args.required("vaultName")?, ctx)
                .await?;
            Ok(storage("KV namespaces", items))
        }
        "cf_secrets" => cf_secrets(engine, args, ctx).await,
        "deploy_targets" => deploy_targets(engine, ctx),
        "deploy_target_adopt" => deploy_target_adopt(engine, args, ctx).await,
        "deploy_target_preflight" => deploy_target_preflight(engine, args, ctx, repository).await,
        "deploy_target" => {
            let target = target(engine, args, ctx)?;
            let result = json!(match repository {
                Repository::Here => engine.deploy_target(&target, ctx).await?,
                Repository::Elsewhere(handover) =>
                    engine.deploy_handed_over(&target, handover, ctx).await?,
            });
            Ok(
                Reply::new(result.to_string(), json!({ "deployment": result }))
                    .legacy("deployment", result),
            )
        }
        "deploy_target_exec" => {
            let script = args.required("script")?;
            let confirm = args.text("confirm")?;
            let target = target(engine, args, ctx)?;
            let result = json!(
                engine
                    .exec_target_script(&target, script, confirm, ctx)
                    .await?
            );
            Ok(
                Reply::new(result.to_string(), json!({ "execution": result }))
                    .legacy("execution", result),
            )
        }
        "github_secret_sync" => github_secret_sync(engine, args, ctx).await,
        "vercel_env_sync" => vercel_env_sync(engine, args, ctx).await,
        "secret_copy" => secret_copy(engine, args, ctx).await,
        "secret_rotate_provider" => secret_rotate_provider(engine, args, ctx).await,
        _ => Err(Failure::invalid("This tool has no handler.")),
    }
}

/// An argument the tool does not have is an error: an agent that sends
/// `dryRun` to a tool without a dry run must not get the real thing.
fn refuse_unknown_arguments(tool: &Capability, args: &Value) -> Result<(), Failure> {
    let schema = (tool.input)();
    let known = schema["properties"].as_object();
    let is_known = |name: &String| known.is_some_and(|known| known.contains_key(name));
    let Some(unknown) = args
        .as_object()
        .and_then(|args| args.keys().find(|name| !is_known(name)))
    else {
        return Ok(());
    };
    let accepted: Vec<&str> = known
        .into_iter()
        .flat_map(|known| known.keys().map(String::as_str))
        .collect();
    Err(Failure::invalid(format!(
        "{} has no argument {}. It accepts: {}.",
        tool.tool,
        printable_ident(unknown),
        if accepted.is_empty() {
            "none".to_string()
        } else {
            accepted.join(", ")
        }
    )))
}

fn bullets<T: std::fmt::Display>(items: impl IntoIterator<Item = T>) -> String {
    items
        .into_iter()
        .map(|item| format!("  - {item}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `title (count):` and one line per item.
fn listing<T: std::fmt::Display>(title: &str, truncated: bool, items: &[T]) -> String {
    format!(
        "{title} ({}){}:\n{}",
        items.len(),
        if truncated {
            " [TRUNCATED: more results exist than Vaultly reads]"
        } else {
            ""
        },
        bullets(items)
    )
}

fn field<'a>(item: &'a Value, name: &str) -> &'a str {
    item.get(name).and_then(Value::as_str).unwrap_or("?")
}

// ─── Metadata ─────────────────────────────────────────────

fn vault_list(engine: &mut VaultEngine, ctx: &CallerContext) -> ToolResult {
    let vaults = engine.list_vaults(ctx)?;
    let text = if vaults.is_empty() {
        "No vaults. Use vault_add to create one.".to_string()
    } else {
        format!("Vaults:\n{}", bullets(&vaults))
    };
    Ok(Reply::new(text, json!({ "vaults": vaults })))
}

fn vault_keys(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let vault = args.required("vaultName")?;
    let metadata = engine.list_keys_meta(vault, ctx)?;
    let mut keys = Vec::new();
    let mut lines = Vec::new();
    for item in &metadata {
        lines.push(format!(
            "  {}: createdAt={} updatedAt={} expiresAt={} expired={}",
            item.key,
            item.created_at,
            item.updated_at,
            item.expires_at.as_deref().unwrap_or("null"),
            item.expired
        ));
        let mut entry = json!({
            "key": item.key,
            "createdAt": item.created_at,
            "updatedAt": item.updated_at,
            "expired": item.expired,
        });
        if let Some(at) = &item.expires_at {
            entry["expiresAt"] = json!(at);
        }
        keys.push(entry);
    }
    let text = if keys.is_empty() {
        format!("Vault '{vault}' is empty or doesn't exist.")
    } else {
        format!("Keys in '{vault}':\n{}", lines.join("\n"))
    };
    Ok(Reply::new(text, json!({ "vault": vault, "keys": keys })))
}

fn vault_meta(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let vault = args.required("vaultName")?;
    let keys = engine.list_keys(vault, ctx)?;
    let exists = engine.store().list_vaults().iter().any(|v| v == vault);
    let size = engine
        .store()
        .get_vault_file_path(vault)
        .ok()
        .and_then(|path| std::fs::metadata(path).ok())
        .map_or(0, |meta| meta.len());
    Ok(Reply::new(
        format!(
            "Vault '{vault}':\n  Exists: {exists}\n  Size: {size} bytes\n  Secrets: {}\n  Keys:\n{}",
            keys.len(),
            if keys.is_empty() {
                "  (none)".to_string()
            } else {
                bullets(&keys)
            }
        ),
        json!({ "vault": vault, "exists": exists, "sizeBytes": size, "keys": keys }),
    ))
}

fn vault_status(engine: &mut VaultEngine, ctx: &CallerContext) -> ToolResult {
    let vaults = engine.list_vaults(ctx).unwrap_or_default();
    let (expired, soon) = engine.expiry_counts(ctx, &vaults).unwrap_or_default();
    let unlocked = engine.is_unlocked();
    let killed = engine.store().is_killed();
    let minutes = engine.session_expires_in() / 60;
    Ok(Reply::new(
        format!(
            "Vaultly {SERVER_VERSION}\n  Unlocked: {} (expires in {minutes} min)\n  Killswitch: {}\n  Vaults: {} ({})\n  Credentials: {expired} expired, {soon} expiring within {} days",
            if unlocked { "yes" } else { "no" },
            if killed { "ACTIVE: only the owner can re-open Vaultly" } else { "off" },
            vaults.len(),
            if vaults.is_empty() { "none".to_string() } else { vaults.join(", ") },
            vaultly_core::engine::health::EXPIRING_SOON_DAYS,
        ),
        json!({
            "unlocked": unlocked,
            "killswitch": killed,
            "sessionExpiresInMinutes": minutes,
            "vaults": vaults,
            "expired": expired,
            "expiringSoon": soon,
            "version": SERVER_VERSION,
        }),
    ))
}

fn vault_audit(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let lines = args.number("lines")?.unwrap_or(20).min(10_000) as usize;
    let (vault, caller) = (args.text("vault")?, args.text("caller")?);
    let after = args.time("after")?;
    let verify_only = args.flag("verify")?;

    // Agents only see entries whose structured `vault` field names a vault
    // they may list (exact match; store-wide lines only when unscoped).
    let mut entries: Vec<Value> = engine
        .audit_lines_for(ctx, lines, vault, caller, after, false)?
        .iter()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| json!({ "unreadable": true })))
        .collect();
    // Without an unlocked session there is no redaction set, so audit
    // details (which can quote provider or command text) are withheld.
    if !engine.is_unlocked() {
        for entry in &mut entries {
            entry["detail"] = json!("(withheld while locked)");
        }
    }
    // Integrity evidence comes with every answer. The unlocked server also
    // authenticates the keyed head anchor.
    let problems = engine.verify_audit_chain()?;
    let chain = if problems.is_empty() {
        "✓ audit chain intact".to_string()
    } else {
        format!(
            "⚠ audit chain tampered at {} line(s):\n{}",
            problems.len(),
            bullets(problems.iter().map(|(i, why)| format!("line {i}: {why}")))
        )
    };
    let intact = problems.is_empty();
    if verify_only {
        return if intact {
            Ok(Reply::new(chain, json!({ "chainIntact": true })))
        } else {
            Err(Failure::new("audit", chain))
        };
    }
    let filtered = vault.is_some() || caller.is_some() || after.is_some();
    let text = match (entries.is_empty(), filtered) {
        (true, true) => format!("No audit entries match the given filters.\n{chain}"),
        (true, false) => format!("No audit entries yet.\n{chain}"),
        _ => format!(
            "Audit log:\n{}\n\n{chain}",
            entries
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        ),
    };
    Ok(Reply::new(
        text,
        json!({ "entries": entries, "chainIntact": intact }),
    ))
}

fn owner_policy_state(engine: &VaultEngine) -> String {
    match engine.owner_policy_status() {
        OwnerPolicyStatus::Absent => "absent (built-in default)".into(),
        OwnerPolicyStatus::Pending => "sealed, not yet verified".into(),
        OwnerPolicyStatus::Sealed => "sealed and verified".into(),
        OwnerPolicyStatus::Unsealed => {
            "NOT sealed: it only narrows the default; the owner must run `VAULTLY_HUMAN_MODE=1 vaultly policy seal`".into()
        }
        OwnerPolicyStatus::Invalid(reason) => format!("INVALID: {reason}"),
    }
}

fn policy_info(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let identity = ctx.agent_name.as_deref().unwrap_or_default();
    let owner_policy = owner_policy_state(engine);
    if let Some(name) = args.text("tool")? {
        return explain_tool(engine, name, args, ctx, &owner_policy);
    }
    let limit = engine.policy_entry(ctx).max_ops_per_minute;
    let mut vaults = engine.list_vaults(ctx)?;
    if let Some(only) = args.text("vaultName")? {
        vaults.retain(|vault| vault == only);
    }
    let report = engine.permissions(ctx, &vaults)?;
    let mut lines = Vec::new();
    for vault in &report {
        let mut line = format!("  {}: {}", vault.vault, vault.allowed.join(", "));
        for (op, until) in &vault.allowed_until {
            line.push_str(&format!(" ({op} until {until})"));
        }
        if !vault.owner_can_approve.is_empty() {
            line.push_str(&format!(
                "\n    owner can approve single calls: {}",
                vault.owner_can_approve.join(", ")
            ));
        }
        for target in &vault.targets {
            line.push_str(&format!(
                "\n    target {}: deploy: {}; scripts: {}",
                target.target,
                words(target.deploy),
                words(target.run)
            ));
        }
        lines.push(line);
    }
    let text = format!(
        "Your identity: {identity}\nOwner policy file: {owner_policy}\nLimit: {limit} calls a minute. Session TTL: {SESSION_TTL_MINUTES} min.\nRaw reads and arbitrary credential-injected commands are disabled for every agent.\n\nAllowed per vault:\n{}\n\nFor one call you may not make, use approval_request, or pass its name here as tool. The owner can grant an operation permanently:\n  VAULTLY_HUMAN_MODE=1 vaultly policy grant {identity} --op <operation> --vault <vault>",
        if lines.is_empty() {
            "  (no vault you may see)".to_string()
        } else {
            lines.join("\n")
        }
    );
    Ok(Reply::new(
        text,
        json!({
            "identity": identity,
            "ownerPolicy": owner_policy,
            "limitPerMinute": limit,
            "vaults": report,
        }),
    ))
}

fn words(access: Access) -> &'static str {
    match access {
        Access::Allowed => "allowed",
        Access::OwnerApproval => "needs the owner",
        Access::Refused => "refused",
    }
}

/// `policy_info` for one tool: is the call allowed, why, and what next.
fn explain_tool(
    engine: &mut VaultEngine,
    name: &str,
    args: &Args<'_>,
    ctx: &CallerContext,
    owner_policy: &str,
) -> ToolResult {
    let tool = capability::find(name)
        .ok_or_else(|| Failure::invalid("There is no tool with that name; see tools/list."))?;
    let answer = |decision: Value, reason: &str, next: String| {
        Ok(Reply::new(
            format!("{name}: {reason}\n{next}"),
            json!({
                "identity": ctx.agent_name,
                "ownerPolicy": owner_policy,
                "decision": decision,
                "nextStep": next,
            }),
        ))
    };
    let operations = tool.operations();
    if operations.is_empty() {
        let reason = "Every agent may call it.";
        return answer(
            json!({ "allowed": true, "reason": reason }),
            reason,
            format!("Call {name}."),
        );
    }
    let (vault, target) = match args.text("targetId")? {
        Some(_) => {
            let target = target(engine, args, ctx)?;
            (target.vault, Some(target.id))
        }
        None => match args.text("vaultName")? {
            Some(vault) => (vault.to_string(), None),
            None => {
                return Err(Failure::invalid(
                    "Say which vault (vaultName) or target (targetId) the call is about.",
                ))
            }
        },
    };
    // The first operation that is refused decides; `also` only matters for
    // what it names, so a refusal there says so.
    let mut result = engine.explain_policy(ctx, operations[0], &vault, target.as_deref())?;
    let mut operation = operations[0];
    for (what, also) in tool.also {
        if !result.allowed {
            break;
        }
        let second = engine.explain_policy(ctx, *also, &vault, target.as_deref())?;
        if !second.allowed {
            result = second;
            result.reason = format!("Allowed, except {what}: {}", result.reason);
            operation = *also;
        }
    }
    let ask = format!(
        "Call approval_request with tool \"{name}\" and the arguments you would use; the owner decides."
    );
    let next = match (&result.owner_command, result.allowed) {
        (_, true) if tool.category == Category::OutboundSync => {
            format!("The exact copy also needs an owner rule. Call {name}; if it is refused: {ask}")
        }
        (_, true) => format!("Call {name}."),
        (command, false) if tool.approvable && result.approval_can_help => match command {
            Some(command) => format!("{ask} Or the owner can grant it: {command}"),
            None => ask,
        },
        (Some(command), false) => format!("Report this to the owner, who can run: {command}"),
        (None, false) => "No grant or approval can allow this. Report it to the owner.".into(),
    };
    let mut decision = json!(result);
    decision["operation"] = json!(operation.as_str());
    decision["vault"] = json!(vault);
    answer(decision, &result.reason, next)
}

fn project_check(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let status = engine.project_status(ctx, args.text("environment")?)?;
    Ok(Reply::new(status.to_string(), json!(status)))
}

fn receipt_list(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    // A malformed filter must not silently turn into an unrestricted list.
    for (name, value) in args.0.as_object().into_iter().flatten() {
        if value.is_null() || value.as_str() == Some("") {
            return Err(Failure::invalid(format!(
                "Argument '{name}' cannot be empty."
            )));
        }
    }
    let owned = |text: Option<&str>| text.map(str::to_string);
    let state = args
        .text("state")?
        .map(|name| {
            OperationState::parse(name).ok_or_else(|| {
                let names: Vec<&str> = OperationState::ALL.iter().map(|s| s.as_str()).collect();
                Failure::invalid(format!("state must be one of {}.", names.join(", ")))
            })
        })
        .transpose()?;
    let filter = ReceiptFilter {
        operation_id: owned(args.text("operationId")?),
        vault: owned(args.text("vault")?),
        target: owned(args.text("targetId")?),
        caller: owned(args.text("agent")?),
        operation: owned(args.text("operation")?),
        retry: args
            .text("retry")?
            .map(str::parse::<RetryFilter>)
            .transpose()
            .map_err(Failure::invalid)?,
        since: args.time("from")?,
        before: args.time("before")?,
        offset: usize::try_from(args.number("offset")?.unwrap_or(0))
            .map_err(|_| Failure::invalid("offset is too large."))?,
        state,
    };
    if args.flag("summaryOnly")? {
        if args.0.get("limit").is_some() || args.0.get("offset").is_some() {
            return Err(Failure::invalid(
                "Omit limit and offset when summaryOnly is true.",
            ));
        }
        let summary = engine.receipt_summary(ctx, &filter)?;
        let mut data = json!(summary);
        // Preserve the existing array contract for clients of receipt_list.
        data["entries"] = json!([]);
        return Ok(Reply::new(summary.to_string(), data));
    }
    let limit = args.number("limit")?.unwrap_or(10);
    if !(1..=100).contains(&limit) {
        return Err(Failure::invalid("limit must be between 1 and 100."));
    }
    let log = engine.receipts(ctx, &filter, limit as usize)?;
    let mut text = if log.total_matches == 0 {
        "No matching operation in the audit log.".to_string()
    } else if log.entries.is_empty() {
        format!("No more operations. {} matched.", log.total_matches)
    } else {
        log.entries
            .iter()
            .map(|entry| {
                format!(
                    "{} {} {}{}",
                    entry.at,
                    entry.caller,
                    entry.summary,
                    entry
                        .operation_id
                        .as_ref()
                        .map(|id| format!(" ({id})"))
                        .unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    if let Some(next) = log.next_offset {
        text.push_str(&format!(
            "\nShowing {}–{next} of {}. Repeat the same filters with offset={next} for the next page.",
            filter.offset + 1, log.total_matches
        ));
    }
    if !log.chain_intact {
        text.push_str("\n⚠ The audit log failed its integrity check; report this to the owner.");
    }
    Ok(Reply::new(text, json!(log)))
}

// ─── Credential writes ────────────────────────────────────

fn expires_note(expiry: Option<&str>) -> String {
    expiry
        .map(|at| format!(", expires {at}"))
        .unwrap_or_default()
}

fn with_expiry(mut data: Value, expiry: Option<&str>) -> Value {
    if let Some(at) = expiry {
        data["expiresAt"] = json!(at);
    }
    data
}

fn vault_add(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let (vault, key) = (args.required("vaultName")?, args.required("key")?);
    let value = args.required("value")?;
    let expiry = args.expiry()?;
    engine.add_secret_with_expiry(vault, key, value, expiry.as_deref(), ctx)?;
    Ok(Reply::new(
        format!(
            "✓ Stored '{key}' in '{vault}'{}. Encrypted. Cannot be read back.",
            expires_note(expiry.as_deref())
        ),
        with_expiry(
            json!({ "vault": vault, "key": key, "stored": true }),
            expiry.as_deref(),
        ),
    ))
}

fn vault_generate(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let (vault, key) = (args.required("vaultName")?, args.required("key")?);
    let (length, symbols) = args.generated()?;
    let expiry = args.expiry()?;
    let secret = Zeroizing::new(
        generate::try_generate_secret(length, symbols)
            .map_err(|e| Failure::invalid(e.to_string()))?,
    );
    engine.add_secret_with_expiry(vault, key, &secret, expiry.as_deref(), ctx)?;
    Ok(Reply::new(
        format!(
            "✓ Generated '{key}' in '{vault}' ({} chars){}. Stored encrypted — value not shown.",
            secret.len(),
            expires_note(expiry.as_deref())
        ),
        with_expiry(
            json!({ "vault": vault, "key": key, "length": secret.len() }),
            expiry.as_deref(),
        ),
    ))
}

fn vault_rotate(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let vault = args.required("vaultName")?;
    let (length, symbols) = args.generated()?;
    // Rotation replaces an existing credential only: it never creates a key
    // or vault, and without an explicit expiry it keeps the credential's
    // lifetime.
    let expiry = match args.expiry()? {
        Some(at) => RotationExpiry::At(at),
        None => RotationExpiry::CarryForward,
    };
    let (keys, issued) = match (args.text("key")?, args.flag("expired")?) {
        (Some(_), true) => {
            return Err(Failure::invalid(
                "pass either key or expired=true, not both",
            ))
        }
        (Some(key), false) => (vec![key.to_string()], Vec::new()),
        (None, true) => engine.expired_by_remedy(vault, ctx)?,
        (None, false) => return Err(Failure::invalid("key is required unless expired=true")),
    };
    let left_alone = if issued.is_empty() {
        String::new()
    } else {
        format!(
            "\nExpired and left as they are: {}. Their provider has to issue new ones, which the owner then stores.",
            issued.join(", ")
        )
    };
    if keys.is_empty() {
        let mut data = json!({ "vault": vault, "replaced": [], "changedAtProvider": false });
        if !issued.is_empty() {
            data["renewAtProvider"] = json!(issued);
        }
        return Ok(Reply::new(
            format!("✓ No expired credentials to replace in '{vault}'.{left_alone}"),
            data,
        ));
    }
    let mut replaced = Vec::new();
    let mut new_expiry = None;
    let mut failed: Vec<(String, VaultError)> = Vec::new();
    for key in &keys {
        let secret = Zeroizing::new(generate::generate_secret(length, symbols));
        match engine.rotate_secret(vault, key, &secret, &expiry, ctx) {
            Ok(at) => {
                new_expiry = at;
                replaced.push(key.clone());
            }
            Err(e) => failed.push((key.clone(), e)),
        }
    }
    if let Some((_, first)) = failed.first() {
        let code = first.code();
        if keys.len() == 1 {
            return Err(Failure::new(code, first.to_string()));
        }
        return Err(Failure::new(
            code,
            format!(
                "Rotated {} of {} expired credential(s) in '{vault}'; {} failed: {}",
                replaced.len(),
                keys.len(),
                failed.len(),
                failed
                    .iter()
                    .map(|(key, e)| format!("{key}: {e}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        ));
    }
    let mut used_by = Vec::new();
    for key in &replaced {
        for dependent in engine.dependents(ctx, vault, key) {
            if !used_by.contains(&dependent) {
                used_by.push(dependent);
            }
        }
    }
    // Several credentials can have several expiries; one is worth showing.
    let new_expiry = new_expiry.filter(|_| replaced.len() == 1);
    let mut text = format!(
        "✓ Rotated {} in '{vault}': new random value stored, previous version kept in history{}. New value not shown.\nOnly Vaultly's copy changed. If a provider issued this credential, the new value does not work there: undo it with vault_rollback, and the owner creates a new one at the provider.",
        replaced
            .iter()
            .map(|key| format!("'{key}'"))
            .collect::<Vec<_>>()
            .join(", "),
        expires_note(new_expiry.as_deref())
    );
    if !used_by.is_empty() {
        text.push_str(&format!(
            "\nStill using the old value, or affected by the change:\n{}",
            bullets(&used_by)
        ));
    }
    text.push_str(&left_alone);
    let mut data = json!({ "vault": vault, "replaced": replaced, "changedAtProvider": false });
    if !issued.is_empty() {
        data["renewAtProvider"] = json!(issued);
    }
    if !used_by.is_empty() {
        data["usedBy"] = json!(used_by);
    }
    Ok(Reply::new(text, with_expiry(data, new_expiry.as_deref())))
}

fn vault_import(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let vault = args.required("vaultName")?;
    let entries = args.required("entriesJson")?;
    if entries.len() > MAX_IMPORT_JSON_BYTES {
        return Err(Failure::new(
            "value_too_large",
            "entriesJson exceeds the 8 MiB import limit.",
        ));
    }
    // Never echo parser messages: they can quote the agent's input, which
    // would then pass through the redaction boundary.
    let entries: Map<String, Value> = serde_json::from_str(entries).map_err(|e| {
        Failure::invalid(format!(
            "entriesJson must be a JSON object of string values (parse error at line {} column {}).",
            e.line(),
            e.column()
        ))
    })?;
    if entries.is_empty() {
        return Err(Failure::invalid(
            "entriesJson must contain at least one key.",
        ));
    }
    if entries.len() > MAX_IMPORT_ENTRIES {
        return Err(Failure::invalid(
            "entriesJson has more than 1000 entries; import in smaller batches.",
        ));
    }
    if entries.values().any(|v| !v.is_string()) {
        return Err(Failure::invalid("Every entriesJson value must be a string (numbers, objects, arrays and null are rejected)."));
    }
    let imported = engine.import_secrets(vault, &entries, ctx)?;
    Ok(Reply::new(
        format!(
            "✓ Imported {imported} secrets into '{vault}'. Stored encrypted — values not shown."
        ),
        json!({ "vault": vault, "imported": imported }),
    ))
}

fn vault_delete(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let (vault, key) = (args.required("vaultName")?, args.required("key")?);
    if !engine.delete_secret(vault, key, ctx)? {
        return Err(Failure::new(
            "secret_not_found",
            format!("'{key}' not found in '{vault}'."),
        ));
    }
    Ok(Reply::new(
        format!("✓ Deleted '{key}' from '{vault}'. vault_trash_restore brings it back."),
        json!({ "vault": vault, "key": key, "deleted": true }),
    ))
}

// ─── Recovery ─────────────────────────────────────────────

fn vault_history(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let (vault, key) = (args.required("vaultName")?, args.required("key")?);
    let versions = engine.secret_history(vault, key, ctx)?;
    let text = if versions.is_empty() {
        format!("No version history for {vault}/{key}.")
    } else {
        format!(
            "{} versions for {vault}/{key}:\n{}",
            versions.len(),
            versions
                .iter()
                .enumerate()
                .map(|(i, m)| format!(
                    "  [{i}] created={} updated={} expired={}",
                    m.created_at, m.updated_at, m.expired
                ))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    let versions: Vec<Value> = versions
        .iter()
        .enumerate()
        .map(|(i, m)| {
            json!({
                "version": i,
                "createdAt": m.created_at,
                "updatedAt": m.updated_at,
                "expired": m.expired,
            })
        })
        .collect();
    Ok(Reply::new(
        text,
        json!({ "vault": vault, "key": key, "versions": versions }),
    ))
}

fn vault_rollback(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let (vault, key) = (args.required("vaultName")?, args.required("key")?);
    let version = args
        .number("version")?
        .ok_or_else(|| Failure::invalid("Missing required argument 'version'."))?;
    if !engine.rollback_secret(vault, key, version as usize, ctx)? {
        return Err(Failure::new(
            "secret_not_found",
            format!("Version {version} not found for {vault}/{key}."),
        ));
    }
    Ok(Reply::new(
        format!(
            "Restored {vault}/{key} to version {version}. Only Vaultly's copy changed; a provider may no longer accept this value."
        ),
        json!({ "vault": vault, "key": key, "version": version, "changedAtProvider": false }),
    ))
}

fn vault_trash_list(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let vault = args.required("vaultName")?;
    let items = engine.list_trash(vault, ctx)?;
    let text = if items.is_empty() {
        format!("Trash for '{vault}' is empty.")
    } else {
        format!(
            "{} trashed items for '{vault}':\n{}",
            items.len(),
            items
                .iter()
                .map(|t| format!("  {}  deleted={}", t.key, t.deleted_at))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    let items: Vec<Value> = items
        .iter()
        .map(|t| json!({ "key": t.key, "deletedAt": t.deleted_at }))
        .collect();
    Ok(Reply::new(text, json!({ "vault": vault, "items": items })))
}

fn vault_trash_restore(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let (vault, key) = (args.required("vaultName")?, args.required("key")?);
    if !engine.restore_trash(vault, key, ctx)? {
        return Err(Failure::new(
            "secret_not_found",
            format!("No trashed secret {vault}/{key}."),
        ));
    }
    Ok(Reply::new(
        format!("Restored {vault}/{key} from trash."),
        json!({ "vault": vault, "key": key, "restored": true }),
    ))
}

/// The blob is encrypted under the store key and carries its own salt, so
/// it can be imported wherever the same master password is known.
fn vault_export_encrypted(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let (vault, file) = (args.required("vaultName")?, args.required("file")?);
    let path = safe_export_path_in(engine.store().dir(), file).map_err(Failure::invalid)?;
    let blob = engine.export_encrypted(vault, ctx)?;
    let io = |e: String| Failure::new("io", e);
    let contents = serde_json::to_string_pretty(&blob)
        .map_err(|e| io(format!("Serialization failed: {e}")))?;
    write_export_file(&path, &contents).map_err(|e| io(format!("Write failed: {}", e.kind())))?;
    Ok(Reply::new(
        format!(
            "✓ Encrypted export of '{vault}' → {} (AES-256-GCM, portable). No plaintext values exposed.",
            path.display()
        ),
        json!({ "vault": vault, "file": file }),
    ))
}

fn vault_import_encrypted(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let path = safe_export_path_in(engine.store().dir(), args.required("file")?)
        .map_err(Failure::invalid)?;
    let vault = args.text("vaultName")?.unwrap_or("imported");
    let raw = read_export_file(&path, 10 * 1024 * 1024).map_err(|e| Failure::new("io", e))?;
    let blob: vaultly_core::crypto::EncryptedExport = serde_json::from_str(&raw).map_err(|e| {
        Failure::invalid(format!(
            "Not a valid encrypted export (parse error at line {} column {}).",
            e.line(),
            e.column()
        ))
    })?;
    // Exports from this store decrypt with the in-memory key. Only a foreign
    // or older export needs the password, fetched on demand; the engine still
    // checks policy, the killswitch and the lock state before decrypting.
    let password = engine
        .export_needs_password(&blob)
        .then(master_password_on_demand)
        .flatten();
    let imported =
        engine.import_encrypted(&blob, password.as_deref().map(String::as_str), vault, ctx)?;
    Ok(Reply::new(
        format!("✓ Imported {imported} secrets into '{vault}' from encrypted export."),
        json!({ "vault": vault, "imported": imported }),
    ))
}

// ─── Session, approvals and labels ────────────────────────

fn vault_unlock(engine: &mut VaultEngine, ctx: &CallerContext) -> ToolResult {
    if engine.store().is_killed() {
        return Err(Failure::new("policy_denied", "🚨 Killswitch active — agents cannot unlock. The owner must re-open the vault with: VAULTLY_HUMAN_MODE=1 vaultly unlock"));
    }
    if !keychain::auto_unlock_enabled() {
        return Err(Failure::new("locked", keychain::unlock_setup_hint()));
    }
    let password = keychain::get_from_keychain().map(Zeroizing::new).ok_or_else(|| {
        Failure::new("locked", "No unique unlocked credential-store entry is available. The owner must check the desktop keyring and run `vaultly keychain store` if needed.")
    })?;
    // Audited as this agent; never lifts the killswitch and never extends
    // the session the server opened at startup.
    match engine.unlock_as(&password, ctx) {
        Ok(()) => Ok(Reply::new("✓ Vault unlocked.", json!({ "unlocked": true }))),
        Err(VaultError::WrongPassword) => Err(Failure::new(
            "wrong_password",
            "The saved OS credential-store password was rejected for this vault.",
        )),
        Err(e) => Err(e.into()),
    }
}

fn approval_request(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
    repository: &Repository,
) -> ToolResult {
    let tool = args.required("tool")?;
    let call = match args.0.get("arguments") {
        Some(call @ Value::Object(_)) => call,
        _ => {
            return Err(Failure::invalid(
                "arguments must be an object: the arguments you would pass to the tool.",
            ))
        }
    };
    if let Some(tool) = capability::find(tool) {
        refuse_unknown_arguments(tool, call)?;
    }
    let scope = match repository {
        Repository::Elsewhere(_) if NOT_OFFERED_BY_BROKER.contains(&tool) => {
            return Err(Failure::invalid(format!(
                "A broker does not offer {tool}, so an approval would not help. Ask the owner to do it."
            )))
        }
        Repository::Elsewhere(handover) if tool == "deploy_target" => {
            let target = target(engine, &Args(call), ctx)?;
            engine.handed_over_scope(&target, handover.revision.as_deref(), ctx)?
        }
        _ => engine.call_scope(ctx, tool, call)?,
    };
    match engine.request_approval(ctx, scope, args.text("reason")?)? {
        ApprovalRequested::NotNeeded(decision) => Ok(Reply::new(
            format!("No approval needed: {} Call {tool} now.", decision.reason),
            json!({ "status": "not_needed", "note": decision.reason }),
        )),
        ApprovalRequested::Pending { record, new } => {
            let command = format!(
                "VAULTLY_HUMAN_MODE=1 vaultly approvals approve {}",
                record.id
            );
            let view = record.view(engine.now());
            let effects = record.scope.side_effects();
            Ok(Reply::new(
                format!(
                    "{} {} waits for the owner until {}.\nIt would:\n{}\nTell the owner to run: {command}\nThen call {tool} with the same arguments. approval_list shows the decision.",
                    if new { "✓ Request" } else { "This was already requested:" },
                    record.id,
                    record.expires_at,
                    bullets(&effects)
                ),
                json!({
                    "status": "pending",
                    "request": view,
                    "ownerCommand": command,
                }),
            ))
        }
    }
}

fn approval_list(engine: &mut VaultEngine, ctx: &CallerContext) -> ToolResult {
    let records = engine.list_approvals(ctx)?;
    let now = engine.now();
    let lines: Vec<String> = records
        .iter()
        .map(|r| {
            format!(
                "{}: {} {} {} (until {}){}",
                r.id,
                r.status_at(now).as_str(),
                r.scope.operation.as_str(),
                r.scope.target.as_deref().unwrap_or(&r.scope.vault),
                r.expires_at,
                r.note
                    .as_ref()
                    .map(|note| format!(" — owner: {note}"))
                    .unwrap_or_default()
            )
        })
        .collect();
    Ok(Reply::new(
        if lines.is_empty() {
            "You have made no approval requests.".to_string()
        } else {
            lines.join("\n")
        },
        json!({ "requests": records.iter().map(|r| r.view(now)).collect::<Vec<_>>() }),
    ))
}

fn cf_account_label(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let vault = args.required("vaultName")?;
    let (text, label) = match args.raw_text("label")? {
        None => match engine.get_account_label(vault, ctx)? {
            Some(label) => (format!("Label for '{vault}': {label}"), Some(label)),
            None => (format!("No label set for '{vault}'."), None),
        },
        Some("") => {
            engine.set_account_label(vault, None, ctx)?;
            (format!("✓ Cleared label for '{vault}'."), None)
        }
        Some(label) => {
            engine.set_account_label(vault, Some(label), ctx)?;
            (
                format!("✓ Set label for '{vault}' to: {label}"),
                Some(label.to_string()),
            )
        }
    };
    let mut data = json!({ "vault": vault });
    if let Some(label) = label {
        data["label"] = json!(label);
    }
    Ok(Reply::new(text, data))
}

// ─── Cloudflare ───────────────────────────────────────────

async fn cf_accounts(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    const NONE: &str = "No Cloudflare accounts found. Store CLOUDFLARE_API_TOKEN (or CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY) in a vault to register it.";
    if args.flag("health")? {
        let accounts = engine.cf_accounts_health(ctx).await?;
        let lines: Vec<String> = accounts
            .iter()
            .map(|a| {
                format!(
                    "{} {}: {}",
                    a.vault,
                    if a.ok { "✓" } else { "✗" },
                    a.message
                )
            })
            .collect();
        return Ok(Reply::new(
            if lines.is_empty() {
                NONE.to_string()
            } else {
                listing("Cloudflare accounts health", false, &lines)
            },
            json!({ "accounts": accounts }),
        ));
    }
    let accounts = engine.list_cf_accounts(ctx)?;
    let lines: Vec<String> = accounts
        .iter()
        .map(|a| {
            let scope = match (a.cf_api, a.cf_write, a.deploy) {
                (true, false, false) => "cf-api (read-only)".to_string(),
                (false, false, false) => "no access".to_string(),
                (api, write, deploy) => [("cf-api", api), ("cf-write", write), ("deploy", deploy)]
                    .iter()
                    .filter(|(_, allowed)| *allowed)
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>()
                    .join("+"),
            };
            format!(
                "{}{} (auth: {}, {}, scope: {scope})",
                a.vault,
                a.label
                    .as_ref()
                    .map(|label| format!(" [{label}]"))
                    .unwrap_or_default(),
                a.auth,
                if a.has_account_id {
                    "account-id ✓"
                } else {
                    "no account-id"
                },
            )
        })
        .collect();
    Ok(Reply::new(
        if lines.is_empty() {
            NONE.to_string()
        } else {
            listing("Cloudflare accounts", false, &lines)
        },
        json!({ "accounts": accounts }),
    ))
}

async fn cf_health(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let vault = args.required("vaultName")?;
    match engine.health_check(vault, ctx).await? {
        (true, message) => Ok(Reply::new(
            format!("✓ {message}"),
            json!({ "vault": vault, "ok": true, "message": message }),
        )),
        (false, message) => Err(Failure::new("cf_credentials", message)),
    }
}

async fn cf_zones(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let vault = args.required("vaultName")?;
    let listed = engine.cloudflare_list_all(vault, "/zones", 50, ctx).await?;
    let zones: Vec<Value> = listed
        .items
        .iter()
        .map(|z| json!({ "id": field(z, "id"), "name": field(z, "name"), "status": field(z, "status") }))
        .collect();
    let lines: Vec<String> = zones
        .iter()
        .map(|z| {
            format!(
                "{} (id: {}, status: {})",
                field(z, "name"),
                field(z, "id"),
                field(z, "status")
            )
        })
        .collect();
    Ok(Reply::new(
        listing("Zones", listed.truncated, &lines),
        json!({ "zones": zones, "truncated": listed.truncated }),
    ))
}

async fn cf_dns_list(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let (vault, zone) = (args.required("vaultName")?, args.required("zoneId")?);
    let listed = engine.dns_list_all(vault, zone, ctx).await?;
    let records: Vec<Value> = listed
        .items
        .iter()
        .map(|r| {
            json!({
                "id": field(r, "id"),
                "type": field(r, "type"),
                "name": field(r, "name"),
                "content": r.get("content").and_then(Value::as_str).unwrap_or(""),
                "proxied": r.get("proxied").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect();
    let lines: Vec<String> = records
        .iter()
        .map(|r| {
            format!(
                "{} {:<6} {} -> {}{}",
                field(r, "id"),
                field(r, "type"),
                field(r, "name"),
                field(r, "content"),
                if r["proxied"] == true {
                    " [proxied]"
                } else {
                    ""
                }
            )
        })
        .collect();
    Ok(Reply::new(
        if lines.is_empty() {
            "No DNS records in that zone.".to_string()
        } else {
            listing("DNS records", listed.truncated, &lines)
        },
        json!({ "records": records, "truncated": listed.truncated }),
    ))
}

async fn cf_pages_projects(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let vault = args.required("vaultName")?;
    let listed = engine.list_pages_projects(vault, ctx).await?;
    let names: Vec<&str> = listed.items.iter().map(|p| field(p, "name")).collect();
    Ok(Reply::new(
        listing("Pages projects", listed.truncated, &names),
        json!({ "projects": names, "truncated": listed.truncated }),
    ))
}

async fn cf_worker_versions(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let (vault, worker) = (args.required("vaultName")?, args.required("scriptName")?);
    let either = |v: &Value, names: [&str; 2]| {
        names
            .iter()
            .find_map(|name| v.get(name).and_then(Value::as_str))
            .unwrap_or("-")
            .to_string()
    };
    let versions: Vec<Value> = engine
        .list_worker_versions(vault, worker, ctx)
        .await?
        .iter()
        .map(|v| {
            json!({
                "id": field(v, "id"),
                "createdAt": either(v, ["created_on", "createdOn"]),
                "author": either(v, ["author_email", "authorEmail"]),
            })
        })
        .collect();
    let lines: Vec<String> = versions
        .iter()
        .map(|v| {
            format!(
                "{}  {}  {}",
                field(v, "id"),
                field(v, "createdAt"),
                field(v, "author")
            )
        })
        .collect();
    Ok(Reply::new(
        if lines.is_empty() {
            "No versions returned for that Worker.".to_string()
        } else {
            listing(&format!("Worker '{worker}' versions"), false, &lines)
        },
        json!({ "worker": worker, "versions": versions }),
    ))
}

fn storage(title: &str, items: Vec<StorageResource>) -> Reply {
    let lines: Vec<String> = items
        .iter()
        .map(|item| match item.id.as_str() {
            "" => item.name.clone(),
            id => format!("{} (id: {id})", item.name),
        })
        .collect();
    let items: Vec<Value> = items
        .iter()
        .map(|item| match item.id.as_str() {
            "" => json!({ "name": item.name }),
            id => json!({ "name": item.name, "id": id }),
        })
        .collect();
    Reply::new(listing(title, false, &lines), json!({ "items": items }))
}

async fn cf_secrets(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let (vault, worker) = (args.required("vaultName")?, args.required("scriptName")?);
    let action = args.required("action")?;
    let (name, value) = (args.text("name")?, args.text("value")?);
    if !matches!(action, "list" | "set" | "delete") {
        return Err(Failure::invalid("action must be one of list, set, delete."));
    }
    if action != "list" && name.is_none() {
        return Err(Failure::new(
            "required_field",
            format!("'name' is required for worker secret {action}."),
        ));
    }
    if action == "set" && value.is_none() {
        return Err(Failure::new(
            "required_field",
            "'value' is required for worker secret set.",
        ));
    }
    let answer = engine
        .worker_secrets(vault, worker, action, name, value, ctx)
        .await?;
    let name = name.unwrap_or_default();
    let subject = match action {
        "list" => format!("list the secrets of '{worker}'"),
        _ => format!("{action} secret '{name}' on '{worker}'"),
    };
    if !(200..300).contains(&answer.status) {
        return Err(Failure::new(
            "cloudflare_error",
            format!(
                "Cloudflare refused to {subject} (HTTP {}): {}",
                answer.status, answer.data
            ),
        ));
    }
    if action != "list" {
        return Ok(Reply::new(
            format!("✓ Cloudflare accepted the request to {subject}."),
            json!({ "worker": worker, "action": action, "name": name }),
        ));
    }
    let names: Vec<&str> = answer.data["result"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s.get("name")?.as_str())
        .collect();
    Ok(Reply::new(
        format!(
            "{}\n\n(names only — values are never returned)",
            listing(&format!("Secrets in '{worker}'"), false, &names)
        ),
        json!({ "worker": worker, "action": action, "secrets": names }),
    ))
}

// ─── Deployment ───────────────────────────────────────────

fn target(
    engine: &VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> Result<DeploymentTarget, Failure> {
    let id = args.required("targetId")?;
    engine.deployment_target(ctx, id).map_err(|e| match e {
        VaultError::InvalidRequest(_) => Failure::invalid(format!(
            "Deployment target {} was not found. deploy_targets lists the ones you can use.",
            printable_ident(id)
        )),
        e => e.into(),
    })
}

fn deploy_targets(engine: &mut VaultEngine, ctx: &CallerContext) -> ToolResult {
    let targets = engine.visible_targets(ctx)?;
    engine.audit("MCP_TARGETS", &format!("visible={}", targets.len()), ctx);
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    for target in &targets {
        let mut access = |op| -> Result<Access, Failure> {
            let decision = engine.explain_policy(ctx, op, &target.vault, Some(&target.id))?;
            Ok(Access::from(&decision))
        };
        let (deploy, run) = (access(Operation::Deploy)?, access(Operation::Run)?);
        let mut row = json!({
            "id": target.id,
            "provider": target.provider,
            "vault": target.vault,
            "project": target.project,
            "directory": target.project_dir,
            "deploy": deploy,
            "scripts": run,
        });
        if let Some(branch) = &target.branch {
            row["branch"] = json!(branch);
        }
        lines.push(format!(
            "{}: {} project {}{}, vault {}; deploy: {}; scripts: {}",
            target.id,
            field(&row, "provider"),
            target.project,
            target
                .branch
                .as_ref()
                .map(|b| format!(" (branch {b})"))
                .unwrap_or_default(),
            target.vault,
            words(deploy),
            words(run),
        ));
        rows.push(row);
    }
    Ok(Reply::new(
        if lines.is_empty() {
            "No deployment targets. deploy_target_adopt registers one from a Wrangler config or netlify.toml."
                .to_string()
        } else {
            listing("Deployment targets", false, &lines)
        },
        json!({ "targets": rows }),
    )
    .legacy("targets", json!(targets)))
}

async fn deploy_target_adopt(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let (vault, config) = (args.required("vaultName")?, args.required("configPath")?);
    let allow_create = args.flag("allowCreate")?;
    let target = json!(
        engine
            .adopt_deployment_target(vault, std::path::Path::new(config), ctx, allow_create)
            .await?
    );
    Ok(Reply::new(
        target.to_string(),
        json!({ "status": "adopted", "target": target }),
    )
    .legacy("status", json!("adopted"))
    .legacy("target", target))
}

async fn deploy_target_preflight(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
    repository: &Repository,
) -> ToolResult {
    let target = target(engine, args, ctx)?;
    let result = match repository {
        Repository::Here => engine.preflight_target(&target, ctx).await?,
        Repository::Elsewhere(handover) => {
            engine.preflight_handed_over(&target, handover, ctx).await?
        }
    };
    let data = json!(result);
    // An inconclusive preflight is an error, never "nothing pending".
    if !result.complete {
        let mut failure = Failure::new(
            "preflight_incomplete",
            format!(
                "Preflight inconclusive ({}): {}\n{data}",
                result.readiness.as_str(),
                result.errors.join("; ")
            ),
        );
        failure.fields.push(("preflight", data));
        return Err(failure);
    }
    Ok(Reply::new(data.to_string(), json!({ "preflight": data })).legacy("preflight", data))
}

// ─── Outbound sync ────────────────────────────────────────

fn copied(status: String, destination: String, name: &str, environment: Option<&str>) -> Reply {
    let mut data = json!({ "destination": destination, "name": name });
    if let Some(environment) = environment {
        data["environment"] = json!(environment);
    }
    Reply::new(status, data)
}

async fn github_secret_sync(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let (vault, key) = (args.required("sourceVault")?, args.required("sourceKey")?);
    let (repo, name) = (args.required("repo")?, args.required("secretName")?);
    let environment = args.text("environment")?;
    let status = engine
        .sync_github_secret(vault, key, repo, name, environment, ctx)
        .await?;
    Ok(copied(status, format!("github:{repo}"), name, environment))
}

async fn secret_copy(engine: &mut VaultEngine, args: &Args<'_>, ctx: &CallerContext) -> ToolResult {
    let (vault, key) = (args.required("sourceVault")?, args.required("sourceKey")?);
    let destination = args.required("destination")?;
    let (name, environment) = (args.text("name")?, args.text("environment")?);
    let status = engine
        .copy_secret(vault, key, destination, name, environment, ctx)
        .await?;
    Ok(copied(
        status,
        destination.to_string(),
        name.unwrap_or(key),
        environment,
    ))
}

async fn secret_rotate_provider(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let (vault, role) = (args.required("vaultName")?, args.required("role")?);
    let done = engine
        .rotate_at_provider(vault, role, &args.texts("keys")?, ctx)
        .await?;
    Ok(Reply::new(
        done.to_string(),
        json!({
            "vault": done.vault,
            "role": done.role,
            "replaced": done.replaced,
            "changedAtProvider": true,
            "outdatedCopies": done.outdated_copies,
        }),
    ))
}

async fn vercel_env_sync(
    engine: &mut VaultEngine,
    args: &Args<'_>,
    ctx: &CallerContext,
) -> ToolResult {
    let (vault, key) = (args.required("sourceVault")?, args.required("sourceKey")?);
    let project = args.required("project")?;
    // No default: an omitted environment must not mean production.
    let environment = args.required("target")?;
    let (name, team) = (args.text("env")?, args.text("teamId")?);
    if !matches!(environment, "production" | "preview" | "development") {
        return Err(Failure::invalid(
            "target must be one of production, preview, development.",
        ));
    }
    let status = engine
        .sync_vercel_env(vault, key, project, name, environment, team, ctx)
        .await?;
    Ok(copied(
        status,
        format!("vercel:{project}"),
        name.unwrap_or(key),
        Some(environment),
    ))
}
