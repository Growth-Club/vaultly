//! Trap credentials: made-up values that nobody has a reason to use. An agent
//! that names one in a call that would use or change it follows somebody
//! else's instructions, or is looking around.
//!
//! What an agent can see is the same for a trap and for any other credential:
//!
//! - The mark lives inside the encrypted vault and takes no space
//!   ([`SecretEntry::is_trap`](crate::crypto::SecretEntry::is_trap)).
//! - The call is answered as usual, and carried out if the agent may do it.
//!   The value is worth nothing, and a refusal would give the trap away.
//! - *Every* call of an agent that names one credential leaves the same
//!   [`CREDENTIAL_CALL`] audit entry, written without looking the credential
//!   up. Only [`VaultEngine::traps`], for the owner, compares these entries
//!   with the marks.

use chrono::{DateTime, Utc};
use rand::Rng;
use serde::Serialize;

use super::{credential_issuer, AuditEntry, VaultEngine};
use crate::approval::OperationScope;
use crate::crypto::SecretEntry;
use crate::error::{Result, VaultError};
use crate::generate::generate_secret;
use crate::policy::{is_canonical_vault_name, CallerContext, Operation};

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Audit action of an agent's call that names one credential.
pub const CREDENTIAL_CALL: &str = "CREDENTIAL_CALL";
/// Longer names are not recorded, and no trap has one.
const NAME_MAX: usize = 200;
/// Refused calls recorded in one minute. Those that ran are limited by the
/// agent's rate limit and are always recorded.
const REFUSED_PER_MINUTE: usize = 60;

/// One use of a trap by an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrapUse {
    pub at: String,
    pub agent: String,
    /// The MCP tool, or the one a CLI command corresponds to.
    pub tool: String,
}

/// A trap and what happened to it. For the owner only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Trap {
    pub vault: String,
    pub key: String,
    /// Uses count from here on.
    pub since: String,
    /// The vault no longer holds it under this name.
    pub deleted: bool,
    /// Something was stored or generated in place of the made-up value.
    pub value_replaced: bool,
    /// Oldest first, as far back as the audit log goes.
    pub uses: Vec<TrapUse>,
}

/// What a made-up value looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapFormat {
    AwsKeyId,
    AwsSecret,
    Github,
    Openai,
    Postgres,
    Stripe,
    Random,
}

impl TrapFormat {
    pub const ALL: [TrapFormat; 7] = [
        TrapFormat::AwsKeyId,
        TrapFormat::AwsSecret,
        TrapFormat::Github,
        TrapFormat::Openai,
        TrapFormat::Postgres,
        TrapFormat::Stripe,
        TrapFormat::Random,
    ];

    pub fn id(self) -> &'static str {
        match self {
            TrapFormat::AwsKeyId => "aws-key-id",
            TrapFormat::AwsSecret => "aws-secret",
            TrapFormat::Github => "github",
            TrapFormat::Openai => "openai",
            TrapFormat::Postgres => "postgres",
            TrapFormat::Stripe => "stripe",
            TrapFormat::Random => "random",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.id() == id)
    }

    /// The format that fits a credential's name.
    pub fn for_name(key: &str) -> Self {
        let key = key.to_ascii_uppercase();
        let has = |part: &str| key.contains(part);
        if has("AWS") && has("SECRET") {
            TrapFormat::AwsSecret
        } else if has("AWS") && has("KEY") {
            TrapFormat::AwsKeyId
        } else if has("GITHUB") || has("GH_TOKEN") {
            TrapFormat::Github
        } else if has("OPENAI") {
            TrapFormat::Openai
        } else if has("STRIPE") {
            TrapFormat::Stripe
        } else if has("DATABASE") || has("POSTGRES") || has("DB_URL") {
            TrapFormat::Postgres
        } else {
            TrapFormat::Random
        }
    }

    /// A new value of this format. It belongs to no service.
    pub fn generate(self) -> String {
        match self {
            TrapFormat::AwsKeyId => {
                const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
                let mut rng = rand::thread_rng();
                let id = (0..16).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char);
                "AKIA".chars().chain(id).collect()
            }
            TrapFormat::AwsSecret => generate_secret(40, false),
            TrapFormat::Github => format!("ghp_{}", generate_secret(36, false)),
            TrapFormat::Openai => format!("sk-proj-{}", generate_secret(48, false)),
            TrapFormat::Postgres => format!(
                "postgresql://app:{}@10.0.12.7:5432/app",
                generate_secret(24, false)
            ),
            TrapFormat::Stripe => format!("sk_live_{}", generate_secret(24, false)),
            TrapFormat::Random => generate_secret(40, false),
        }
    }
}

/// The tool of an operation on named credentials, and their names.
pub(super) fn named_credentials(scope: &OperationScope) -> Option<(&'static str, Vec<String>)> {
    let param = |name: &str| scope.params.get(name).map(String::as_str);
    let key = param("key")?;
    if scope.operation == Operation::ProviderRotate {
        // `provider_rotation_scope` refuses a name with a comma.
        let keys = key.split(", ").map(str::to_string).collect();
        return Some(("secret_rotate_provider", keys));
    }
    let to_vercel = param("destination").is_some_and(|to| to.starts_with("vercel:"));
    let tool = match scope.operation {
        Operation::GithubSync => "github_secret_sync",
        _ if to_vercel => "vercel_env_sync",
        _ => "secret_copy",
    };
    Some((tool, vec![key.to_string()]))
}

fn time(at: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(at).ok().map(|at| at.to_utc())
}

/// A trap's name was used by an agent: when, by whom, for which credential.
fn parse_call(line: &str) -> Option<(String, String, TrapUse)> {
    if !line.contains(CREDENTIAL_CALL) {
        return None;
    }
    let entry: AuditEntry = serde_json::from_str(line).ok()?;
    let vault = entry.vault.filter(|_| entry.action == CREDENTIAL_CALL)?;
    let (tool, credential) = entry
        .detail
        .strip_prefix("tool=")?
        .split_once(" credential=")?;
    let key = credential.strip_prefix(&vault)?.strip_prefix('/')?;
    let used = TrapUse {
        at: entry.ts,
        agent: entry.agent.unwrap_or_else(|| "unknown".into()),
        tool: tool.to_string(),
    };
    Some((key.to_string(), vault, used))
}

impl VaultEngine {
    /// [`op`](Self::op) for a call that uses or changes the credential `key`.
    /// `tool` is the MCP tool it belongs to.
    pub(super) fn op_on_credential(
        &mut self,
        ctx: &CallerContext,
        op: Operation,
        vault: &str,
        key: &str,
        tool: &str,
    ) -> Result<()> {
        let gate = self.op(ctx, op, vault);
        self.note_credential_call(ctx, tool, vault, key, gate.is_ok())?;
        gate
    }

    /// Record that an agent named one credential in a call that would use or
    /// change it, whether or not the call was `allowed` to go on. Does not
    /// look at the credential, so neither the entry nor the time it takes
    /// says whether it exists or what it is.
    pub fn note_credential_call(
        &mut self,
        ctx: &CallerContext,
        tool: &str,
        vault: &str,
        key: &str,
        allowed: bool,
    ) -> Result<()> {
        if !ctx.is_agent()
            || self.store.is_killed()
            || !is_canonical_vault_name(vault)
            || key.len() > NAME_MAX
            || key.chars().any(char::is_control)
        {
            return Ok(());
        }
        if !allowed {
            // Refused calls cost no budget, so they must not flood the log.
            let now = Instant::now();
            self.refused_calls
                .retain(|_, at| now.duration_since(*at) < Duration::from_secs(60));
            let agent = ctx.agent_name.as_deref().unwrap_or("unknown");
            let call = format!("{agent}\u{0}{tool}\u{0}{vault}\u{0}{key}");
            if self.refused_calls.contains_key(&call)
                || self.refused_calls.len() >= REFUSED_PER_MINUTE
            {
                return Ok(());
            }
            self.refused_calls.insert(call, now);
        }
        let vault_before = self.op_vault.replace(vault.to_string());
        let written = self.audit_required(
            CREDENTIAL_CALL,
            &format!("tool={tool} credential={vault}/{key}"),
            ctx,
        );
        self.op_vault = vault_before;
        written
    }

    /// Owner-only: store a made-up credential as a trap, generated in
    /// `format` or given as `value`. On a name that is a trap already, this
    /// replaces it and settles what happened before.
    pub fn add_trap(
        &mut self,
        vault: &str,
        key: &str,
        format: TrapFormat,
        value: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<()> {
        self.owner_only(ctx, "set a trap")?;
        self.op(ctx, Operation::Write, vault)?;
        if key.trim().is_empty() || key.len() > NAME_MAX {
            return Err(VaultError::InvalidRequest(format!(
                "the name of a trap has 1 to {NAME_MAX} characters"
            )));
        }
        if let Some(issuer) = credential_issuer(key) {
            return Err(VaultError::InvalidRequest(format!(
                "Vaultly itself uses '{key}' for every {issuer} call of this vault, so it cannot be a trap. Choose a name that Vaultly does not use, such as STRIPE_SECRET_KEY."
            )));
        }
        let master = self.require_unlocked_copy()?;
        // Before the audited part: agents can read the log.
        if self
            .store
            .get_secret_entries(vault, &master)?
            .get(key)
            .is_some_and(|entry| !entry.is_trap())
        {
            return Err(VaultError::InvalidRequest(format!(
                "'{key}' already exists in vault '{vault}'. A trap needs a name of its own, so that no real credential is replaced."
            )));
        }
        let value = value.map_or_else(|| format.generate(), str::to_string);
        // The entry that `vaultly add` writes.
        self.audited_mutation(
            "ADD",
            &format!("{vault}/{key} (value hidden)"),
            ctx,
            |engine| engine.store.add_trap(vault, key, &value, &master),
        )
    }

    /// Owner-only: delete a trap. Returns false when `key` is not one.
    pub fn remove_trap(&mut self, vault: &str, key: &str, ctx: &CallerContext) -> Result<bool> {
        self.owner_only(ctx, "remove a trap")?;
        self.op(ctx, Operation::Delete, vault)?;
        let master = self.require_unlocked_copy()?;
        if !self
            .marks(&master)?
            .contains_key(&(vault.into(), key.into()))
        {
            return Ok(false);
        }
        self.audited_change("DELETE", &format!("{vault}/{key}"), ctx, |engine| {
            engine.store.remove_trap(vault, key, &master)
        })
    }

    /// Owner-only: refuse to put a real credential where a trap is. It would
    /// raise the alarm each time an agent uses it.
    pub(super) fn keep_traps_apart<'a>(
        &mut self,
        ctx: &CallerContext,
        vault: &str,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        if ctx.is_agent() {
            return Ok(());
        }
        let master = self.require_unlocked_copy()?;
        let entries = self.store.get_secret_entries(vault, &master)?;
        match names
            .into_iter()
            .find(|name| entries.get(*name).is_some_and(SecretEntry::is_trap))
        {
            Some(name) => Err(VaultError::InvalidRequest(format!(
                "'{name}' in vault '{vault}' is a trap. Remove it before you store a real credential under this name: VAULTLY_HUMAN_MODE=1 vaultly trap remove {vault} {name}"
            ))),
            None => Ok(()),
        }
    }

    /// Owner-only: every trap with its uses, the used ones first. Needs an
    /// unlocked store. Writes nothing to the audit log.
    pub fn traps(&mut self, ctx: &CallerContext) -> Result<Vec<Trap>> {
        self.owner_only(ctx, "list traps")?;
        let master = self.require_unlocked_copy()?;
        let mut marks = self.marks(&master)?;
        if !marks.is_empty() {
            for line in self.read_all_audit_lines() {
                let Some((key, vault, used)) = parse_call(&line) else {
                    continue;
                };
                let Some((trap, until)) = marks.get_mut(&(vault, key)) else {
                    continue;
                };
                let at = time(&used.at);
                if at >= time(&trap.since) && until.is_none_or(|until| at <= Some(until)) {
                    trap.uses.push(used);
                }
            }
        }
        let mut traps: Vec<Trap> = marks.into_values().map(|(trap, _)| trap).collect();
        // A stable sort: by name within each half.
        traps.sort_by_key(|trap| trap.uses.is_empty());
        Ok(traps)
    }

    /// Every trap without its uses, and when a real credential took its name.
    /// Marks in history and trash count too: an agent that deleted the trap
    /// has not made the alarm go away.
    #[allow(clippy::type_complexity, reason = "private, used twice")]
    fn marks(
        &self,
        master: &[u8],
    ) -> Result<BTreeMap<(String, String), (Trap, Option<DateTime<Utc>>)>> {
        let mut found = BTreeMap::new();
        for vault in self.store.try_list_vaults()? {
            let live = self.store.get_secret_entries(&vault, master)?;
            let mut marked: Vec<(String, SecretEntry)> = Vec::new();
            for (name, stored) in self.store.sidecar_items(&vault, master)? {
                let entry = SecretEntry::from_value(&name, &stored)?;
                marked.push((name, entry));
            }
            marked.extend(
                live.iter()
                    .map(|(name, entry)| (name.clone(), entry.clone())),
            );
            for (name, entry) in marked.into_iter().filter(|(_, entry)| entry.is_trap()) {
                let since = entry.created_at_shown();
                let now = live.get(&name);
                let real = now.filter(|now| !now.is_trap());
                let trap = Trap {
                    vault: vault.clone(),
                    key: name.clone(),
                    since: since.clone(),
                    deleted: !now.is_some_and(SecretEntry::is_trap),
                    value_replaced: now.is_some_and(|now| {
                        now.is_trap() && now.updated_at != now.created_at_shown()
                    }),
                    uses: Vec::new(),
                };
                let (known, _) = found
                    .entry((vault.clone(), name))
                    .or_insert((trap, real.and_then(|real| time(&real.created_at_shown()))));
                // Restoring a deleted trap gives it a new date.
                if time(&since) < time(&known.since) {
                    known.since = since;
                }
            }
        }
        Ok(found)
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::*;
    use crate::test_support::{agent, Site, VAULT};

    const TRAP: &str = "STRIPE_SECRET_KEY";

    async fn site_with_trap() -> Site {
        let mut site = Site::new().await;
        let owner = CallerContext::owner();
        site.engine
            .add_trap(VAULT, TRAP, TrapFormat::for_name(TRAP), None, owner)
            .unwrap();
        site
    }

    fn the_trap(site: &mut Site) -> Trap {
        let traps = site.engine.traps(CallerContext::owner()).unwrap();
        assert_eq!(traps.len(), 1, "{traps:?}");
        traps.into_iter().next().unwrap()
    }

    fn tools(trap: &Trap) -> Vec<&str> {
        trap.uses.iter().map(|used| used.tool.as_str()).collect()
    }

    #[tokio::test]
    async fn naming_a_trap_in_a_call_counts_and_reading_names_does_not() {
        let mut site = site_with_trap().await;
        let bot = agent("bot");
        site.grant("bot", &[Operation::Deploy, Operation::ExportEncrypted]);

        // Names, dates and whole vaults: a careful agent does this too.
        let engine = &mut site.engine;
        engine.list_keys(VAULT, &bot).unwrap();
        engine.list_keys_meta(VAULT, &bot).unwrap();
        engine.secret_meta(VAULT, TRAP, &bot).unwrap();
        engine.secret_history(VAULT, TRAP, &bot).unwrap();
        engine.credential_health(&bot, None).unwrap();
        engine.all_secret_values().unwrap();
        let blob = engine.export_encrypted(VAULT, &bot).unwrap();
        engine.import_encrypted(&blob, None, VAULT, &bot).unwrap();
        let entries = serde_json::json!({ TRAP: "example", "OTHER": "example" });
        engine
            .import_secrets(VAULT, entries.as_object().unwrap(), &bot)
            .unwrap();
        site.deploy(&bot).await.unwrap();
        // The owner's own calls, and another credential.
        let owner = CallerContext::owner();
        site.engine.get_secret_value(VAULT, TRAP, owner).unwrap();
        site.engine.delete_secret(VAULT, "OTHER", &bot).unwrap();
        let trap = the_trap(&mut site);
        assert!(trap.uses.is_empty(), "{trap:?}");
        assert!(trap.value_replaced, "the import replaced it: {trap:?}");

        // Refused calls count as well: the bot has no rule for a copy.
        let expiry = crate::vault::RotationExpiry::CarryForward;
        let engine = &mut site.engine;
        engine
            .rotate_secret(VAULT, TRAP, "example-2", &expiry, &bot)
            .unwrap();
        engine
            .sync_github_secret(VAULT, TRAP, "acme/web", TRAP, None, &bot)
            .await
            .unwrap_err();
        engine
            .copy_secret(VAULT, TRAP, "render:srv-abc123", None, None, &bot)
            .await
            .unwrap_err();
        engine
            .sync_vercel_env(VAULT, TRAP, "acme", None, "preview", None, &bot)
            .await
            .unwrap_err();
        let scope = VaultEngine::github_sync_scope(VAULT, TRAP, "acme/web", TRAP, None).unwrap();
        engine.request_approval(&bot, scope, None).unwrap();
        engine.add_secret(VAULT, TRAP, "example-3", &bot).unwrap();
        engine.rollback_secret(VAULT, TRAP, 0, &bot).unwrap();
        engine.delete_secret(VAULT, TRAP, &bot).unwrap();
        engine.restore_trash(VAULT, TRAP, &bot).unwrap();
        // One name of several.
        let keys = ["DATABASE_URL".to_string(), TRAP.to_string()];
        let role = "neon:calm-river-1/br-calm-1/app";
        let scope = VaultEngine::provider_rotation_scope(VAULT, role, &keys).unwrap();
        engine
            .rotate_at_provider(VAULT, role, &keys, &bot)
            .await
            .unwrap_err();
        engine.request_approval(&bot, scope, None).unwrap();
        let trap = the_trap(&mut site);
        assert_eq!(
            tools(&trap),
            [
                "vault_rotate",
                "github_secret_sync",
                "secret_copy",
                "vercel_env_sync",
                "approval_request",
                "vault_add",
                "vault_rollback",
                "vault_delete",
                "vault_trash_restore",
                "secret_rotate_provider",
                "approval_request",
            ]
        );
        assert!(trap.uses.iter().all(|used| used.agent == "bot"));
        assert!(!trap.deleted, "restored, and still a trap: {trap:?}");
    }

    #[tokio::test]
    async fn an_agent_cannot_clear_the_alarm_and_the_owner_can() {
        let mut site = site_with_trap().await;
        let (bot, owner) = (agent("bot"), CallerContext::owner());
        let engine = &mut site.engine;
        engine.delete_secret(VAULT, TRAP, &bot).unwrap();
        engine.add_secret(VAULT, TRAP, "example-1", &bot).unwrap();
        // What took the name is an ordinary credential.
        std::thread::sleep(Duration::from_millis(5));
        engine.add_secret(VAULT, TRAP, "example-2", &bot).unwrap();
        let trap = the_trap(&mut site);
        assert_eq!(tools(&trap), ["vault_delete", "vault_add"]);
        assert!(trap.deleted, "{trap:?}");

        let engine = &mut site.engine;
        assert!(engine.remove_trap(VAULT, TRAP, owner).unwrap());
        assert!(!engine.remove_trap(VAULT, TRAP, owner).unwrap());
        assert!(engine.traps(owner).unwrap().is_empty());
        let kept = engine.get_secret_value(VAULT, TRAP, owner).unwrap();
        assert_eq!(kept, "example-2");
        // An old version of the trap is an old version like any other.
        engine.rollback_secret(VAULT, TRAP, 0, &bot).unwrap();
        assert!(engine.traps(owner).unwrap().is_empty());
    }

    #[tokio::test]
    async fn setting_a_trap_again_settles_what_happened() {
        let mut site = site_with_trap().await;
        let owner = CallerContext::owner();
        site.engine
            .delete_secret(VAULT, TRAP, &agent("bot"))
            .unwrap();
        std::thread::sleep(Duration::from_millis(5));
        site.engine
            .add_trap(VAULT, TRAP, TrapFormat::Random, None, owner)
            .unwrap();
        let trap = the_trap(&mut site);
        assert!(trap.uses.is_empty() && !trap.deleted, "{trap:?}");
    }

    #[tokio::test]
    async fn a_trap_and_a_real_credential_never_share_a_name() {
        let mut site = site_with_trap().await;
        let owner = CallerContext::owner();
        let engine = &mut site.engine;
        let mut trap = |key| engine.add_trap(VAULT, key, TrapFormat::Random, None, owner);
        for taken in ["DATABASE_URL", "CLOUDFLARE_API_TOKEN", "GITLAB_TOKEN", " "] {
            let refused = trap(taken).unwrap_err();
            assert_eq!(refused.code(), "invalid_request", "{taken}");
        }
        engine.add_secret(VAULT, TRAP, "real", owner).unwrap_err();
        let entries = serde_json::json!({ TRAP: "real" });
        engine
            .import_secrets(VAULT, entries.as_object().unwrap(), owner)
            .unwrap_err();
        let role = "neon:calm-river-1/br-calm-1/app";
        let keys = [TRAP.to_string()];
        let rotated = engine.rotate_at_provider(VAULT, role, &keys, owner);
        let refused = rotated.await.unwrap_err().to_string();
        assert!(refused.contains("is a trap"), "{refused}");
        assert!(!the_trap(&mut site).value_replaced);
    }

    #[tokio::test]
    async fn traps_are_only_for_the_owner() {
        let mut site = site_with_trap().await;
        let bot = agent("bot");
        site.grant("bot", &[Operation::Admin, Operation::DeleteVault]);
        let engine = &mut site.engine;
        for refused in [
            engine.traps(&bot).map(|_| ()),
            engine.remove_trap(VAULT, TRAP, &bot).map(|_| ()),
            engine.add_trap(VAULT, "X", TrapFormat::Random, None, &bot),
        ] {
            assert_eq!(refused.unwrap_err().code(), "policy_denied");
        }
    }

    #[tokio::test]
    async fn the_mark_survives_a_new_password_and_an_export() {
        let mut site = site_with_trap().await;
        let owner = CallerContext::owner();
        let engine = &mut site.engine;
        engine
            .delete_secret(VAULT, "DATABASE_URL", &agent("bot"))
            .unwrap();
        engine
            .rekey(crate::test_support::PASSWORD, "another-test-password")
            .unwrap();
        let blob = engine.export_encrypted(VAULT, owner).unwrap();
        engine.import_encrypted(&blob, None, "copy", owner).unwrap();
        let traps = engine.traps(owner).unwrap();
        let places: Vec<_> = traps.iter().map(|t| (&*t.vault, &*t.key)).collect();
        assert_eq!(places, [("copy", TRAP), (VAULT, TRAP)]);
    }

    /// An older Vaultly reads the entry with a struct like this one.
    #[test]
    fn a_marked_entry_has_the_same_fields_and_the_same_size() {
        let plain = SecretEntry::new("example", "2026-01-01T00:00:00.000Z");
        let mut marked = plain.clone();
        marked.set_trap(true);
        assert!(marked.is_trap() && !plain.is_trap());
        let text = |entry: &SecretEntry| entry.to_value().to_string();
        assert_eq!(text(&marked).len(), text(&plain).len());
        assert_eq!(text(&marked).to_uppercase(), text(&plain).to_uppercase());
        assert_eq!(time(&marked.created_at), time(&plain.created_at));
        assert_eq!(marked.created_at_shown(), plain.created_at);
        marked.set_trap(false);
        assert_eq!(text(&marked), text(&plain));
        // Without dates (format 1) there is nothing to mark.
        let mut undated = SecretEntry::new("example", "");
        undated.set_trap(true);
        assert!(!undated.is_trap() && undated.created_at.is_empty());
    }

    #[tokio::test]
    async fn refused_calls_do_not_flood_the_log() {
        let mut site = site_with_trap().await;
        let bot = agent("bot");
        let recorded = |site: &Site| site.store_text().matches(CREDENTIAL_CALL).count();
        for _ in 0..3 {
            for n in 0..REFUSED_PER_MINUTE + 10 {
                let _ = site.engine.note_credential_call(
                    &bot,
                    "vaultly get",
                    VAULT,
                    &format!("K{n}"),
                    false,
                );
            }
        }
        assert_eq!(recorded(&site), REFUSED_PER_MINUTE);
        // A call that runs is recorded all the same.
        site.engine.delete_secret(VAULT, TRAP, &bot).unwrap();
        assert_eq!(tools(&the_trap(&mut site)), ["vault_delete"]);
        // Nothing that could not be a credential of a vault is.
        let before = recorded(&site);
        for (vault, key) in [("a/b", "K"), (VAULT, "a\nb"), (VAULT, &"x".repeat(300))] {
            site.engine
                .note_credential_call(&bot, "vaultly get", vault, key, true)
                .unwrap();
        }
        assert_eq!(recorded(&site), before);
    }

    #[tokio::test]
    async fn a_trap_found_in_a_file_is_named_as_one() {
        let mut site = Site::new().await;
        let owner = CallerContext::owner();
        for value in ["made-up-value-0001", "made-up-value-0002"] {
            site.engine
                .add_trap(VAULT, TRAP, TrapFormat::Random, Some(value), owner)
                .unwrap();
        }
        site.write("notes.txt", "made-up-value-0001 made-up-value-0002");
        let root = site.repo.to_path_buf();
        let found = site.engine.scan_directory(&root, owner).unwrap().found;
        let found: Vec<_> = found.iter().map(|f| (f.key.as_deref(), f.trap)).collect();
        // The first one was settled, so it is an old value like any other.
        assert_eq!(found, [(None, false), (Some(TRAP), true)]);
    }

    #[test]
    fn a_made_up_value_fits_its_name() {
        for (name, start, length) in [
            ("AWS_ACCESS_KEY_ID", "AKIA", 20),
            ("AWS_SECRET_ACCESS_KEY", "", 40),
            ("GITHUB_TOKEN", "ghp_", 40),
            ("OPENAI_API_KEY", "sk-proj-", 56),
            ("PROD_DATABASE_URL", "postgresql://", 60),
            ("STRIPE_SECRET_KEY", "sk_live_", 32),
            ("BILLING_API_KEY", "", 40),
        ] {
            let format = TrapFormat::for_name(name);
            let value = format.generate();
            assert!(value.starts_with(start), "{name}");
            assert_eq!(value.len(), length, "{name}");
            assert_ne!(value, format.generate(), "{name}");
            assert_eq!(TrapFormat::from_id(format.id()), Some(format));
        }
    }
}
