//! Consequential operations: one id, one authorization and one receipt each,
//! plus the owner-approval workflow behind them.
//!
//! A deploy, maintenance script, outbound copy, Worker secret change,
//! encrypted export or vault deletion starts with
//! [`VaultEngine::begin_operation`] and ends with
//! [`VaultEngine::finish_operation`]. In between, every audit entry carries
//! the operation's id, and the authorization checks inside it know which
//! target it is about and which approval (if any) it runs under.

use std::sync::{Arc, Weak};

use super::*;
use crate::approval::{
    new_id, ApprovalMatch, ApprovalMode, ApprovalRecord, ApprovalStatus, ApprovalStore,
    OperationScope, UnsignedApproval,
};
use crate::phone::{Assertion, Phone, PhoneStore, MAX_PHONE_MINUTES};
use crate::policy::{DecisionBasis, PolicyDecision};
use crate::receipt::{
    OperationState, Receipt, ReceiptEntry, ReceiptFilter, ReceiptLog, ReceiptSummary, RetryAdvice,
    Verification,
};

/// Audit action of a receipt entry.
const RECEIPT_ACTION: &str = "RECEIPT";
/// Audit action recording that an approval authorized an operation.
const APPROVAL_USED_ACTION: &str = "APPROVAL_USED";
/// Its detail is the id of the phone.
const PHONE_REMOVED: &str = "PHONE_REMOVE";

/// Scope parameters copied into receipts: identifiers a reader needs, never
/// the build command, local paths or the account id.
const RECEIPT_DETAILS: &[&str] = &[
    "provider",
    "project",
    "site",
    "branch",
    "revision",
    "builtBy",
    "claimedRevision",
    "script",
    "destination",
    "name",
    "key",
    "environment",
    "action",
    "mayCreateResources",
];

/// What an operation is started for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Purpose {
    /// Perform it: uses up a one-time approval and ends with a receipt.
    Perform,
    /// Look at what it would do (preflight): never uses up an approval.
    Preview,
}

/// The operation in progress.
#[derive(Debug)]
pub(super) struct ActiveOperation {
    id: String,
    scope: OperationScope,
    purpose: Purpose,
    allowed_by: DecisionBasis,
    approval: Option<String>,
    /// The approval's use has been recorded (see `spend_approval`).
    spent: bool,
    started_at: chrono::DateTime<chrono::Utc>,
    started: Instant,
    provider_change: bool,
    /// The provider's answer to the change was lost.
    outcome_unknown: bool,
    /// Dies with the [`OperationGuard`] the caller holds, so a dropped
    /// future cannot leave its authorization behind for a later call.
    alive: Weak<()>,
}

/// Keeps an operation active while its caller holds it.
#[must_use = "the operation ends when the guard is dropped"]
pub(super) struct OperationGuard(
    #[allow(dead_code, reason = "held only for its lifetime")] Arc<()>,
);

/// How a successful operation ended, for its receipt.
#[derive(Debug, Clone)]
pub(super) struct Outcome {
    pub state: OperationState,
    pub verification: Option<Verification>,
    pub unverified: Vec<String>,
    pub provider_reference: Option<String>,
    pub url: Option<String>,
    pub error_code: Option<&'static str>,
}

impl Outcome {
    pub(super) fn succeeded(verification: Option<Verification>) -> Self {
        Outcome {
            state: OperationState::Succeeded,
            verification,
            unverified: Vec::new(),
            provider_reference: None,
            url: None,
            error_code: None,
        }
    }

    pub(super) fn failed(error_code: &'static str) -> Self {
        Outcome {
            state: OperationState::Failed,
            error_code: Some(error_code),
            ..Outcome::succeeded(None)
        }
    }
}

/// Whether filing an approval request was useful.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRequested {
    /// A request now waits for the owner; `new` is false when the same one
    /// was already open.
    Pending {
        record: Box<ApprovalRecord>,
        new: bool,
    },
    /// The operation is already allowed (by a grant or an earlier approval).
    NotNeeded(PolicyDecision),
}

/// An identifier the caller supplied, quoted when it is a plain short name
/// and described instead of repeated when it is not.
pub fn printable_ident(raw: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':');
    if !raw.is_empty() && raw.len() <= 128 && raw.chars().all(plain) {
        format!("'{raw}'")
    } else {
        "(invalid identifier)".to_string()
    }
}

/// Whether an agent may do something now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Allowed,
    /// Not granted, but the owner can approve it case by case.
    OwnerApproval,
    /// Refused, and no approval can change that.
    Refused,
}

impl Access {
    pub fn as_str(&self) -> &'static str {
        match self {
            Access::Allowed => "allowed",
            Access::OwnerApproval => "owner_approval",
            Access::Refused => "refused",
        }
    }
}

impl From<&PolicyDecision> for Access {
    fn from(decision: &PolicyDecision) -> Self {
        if decision.allowed {
            Access::Allowed
        } else if decision.approval_can_help {
            Access::OwnerApproval
        } else {
            Access::Refused
        }
    }
}

/// What one agent may do in one vault.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultPermissions {
    pub vault: String,
    pub allowed: Vec<&'static str>,
    pub owner_can_approve: Vec<&'static str>,
    pub refused: Vec<&'static str>,
    /// End of the allowed operations that are granted for a limited time.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub allowed_until: std::collections::BTreeMap<&'static str, String>,
    /// Deployment targets of this vault.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<TargetPermissions>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetPermissions {
    pub target: String,
    pub deploy: Access,
    /// Running the approved maintenance scripts.
    pub run: Access,
}

/// Why an agent call was refused, in fields a client can act on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Denial {
    pub operation: &'static str,
    pub vault: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub basis: DecisionBasis,
    /// Command the owner can run to allow it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_command: Option<String>,
    /// `approval_request` can ask the owner for this one call.
    pub approval_can_help: bool,
}

impl Denial {
    fn new(op: Operation, vault: &str, target: Option<&str>, decision: &PolicyDecision) -> Self {
        Denial {
            operation: op.as_str(),
            vault: vault.to_string(),
            target: target.map(str::to_string),
            basis: decision.basis,
            owner_command: decision.owner_command.clone(),
            approval_can_help: decision.approval_can_help,
        }
    }
}

impl VaultEngine {
    fn approvals(&self) -> ApprovalStore {
        ApprovalStore::new(self.store.dir())
    }

    /// Current time; a fixed one when tests or benchmarks set it.
    pub fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.policy.now()
    }

    /// Fix the clock used for grants, approvals, receipts and audit entries
    /// (tests and reproducible benchmarks). `None` returns to system time.
    pub fn set_clock(&mut self, now: Option<chrono::DateTime<chrono::Utc>>) {
        self.policy.set_clock(now);
    }

    fn active_operation(&self) -> Option<&ActiveOperation> {
        self.active.as_ref().filter(|a| a.alive.strong_count() > 0)
    }

    /// Id recorded on audit entries written during an operation. Previews
    /// have none: they change nothing and leave no receipt.
    pub(super) fn active_operation_id(&self) -> Option<String> {
        self.active_operation()
            .filter(|a| a.purpose == Purpose::Perform)
            .map(|a| a.id.clone())
    }

    /// Remember that a change is about to be sent to a provider, so a
    /// failure after this point is not reported as "nothing happened".
    pub(super) fn note_provider_change(&mut self) {
        if let Some(active) = &mut self.active {
            active.provider_change = true;
        }
    }

    /// Record that nobody can tell from here whether the change took place.
    /// If the operation then ends with an error, its receipt says so.
    pub(super) fn note_outcome_unknown(&mut self) {
        if let Some(active) = &mut self.active {
            active.outcome_unknown = true;
        }
    }

    /// Take [`note_provider_change`](Self::note_provider_change) back: the
    /// provider said for certain that it changed nothing.
    pub(super) fn note_nothing_changed(&mut self) {
        if let Some(active) = &mut self.active {
            active.provider_change = false;
        }
    }

    /// Checks every operation starts with: killswitch, canonical vault name,
    /// idle auto-lock and, for agents, the owner's current policy file.
    pub(super) fn enter(&mut self, ctx: &CallerContext, vault: &str) -> Result<()> {
        self.op_vault = None;
        self.last_denial = None;
        if self.store.is_killed() {
            // Another process pulled the killswitch: drop every secret this
            // process holds, not just refuse the operation, so removing the
            // marker later cannot silently resume it.
            self.wipe_session();
            return Err(Self::killswitch_error());
        }
        // Reject aliases: the store maps every character outside
        // [A-Za-z0-9_-] to '-', so 'cf.prod' would open cf-prod's file while
        // policy and audit saw a different name.
        if !crate::policy::is_canonical_vault_name(vault) {
            return Err(VaultError::InvalidVaultName(vault.to_string()));
        }
        self.enforce_auto_lock();
        self.last_activity = Instant::now();
        if Self::is_agent(ctx) {
            self.refresh_owner_policy();
        }
        Ok(())
    }

    /// One authorization check, inside or outside an operation. Inside one,
    /// target-limited grants see its target, and the approval it runs under
    /// covers its own steps for as long as that approval stands.
    pub(super) fn authorize_step(
        &self,
        ctx: &CallerContext,
        op: Operation,
        vault: &str,
    ) -> Result<()> {
        let active = self.active_operation().filter(|a| a.scope.vault == vault);
        let target = active.and_then(|a| a.scope.target.as_deref());
        let decision = self.policy.decide(ctx, op, vault, target);
        if decision.allowed {
            return Ok(());
        }
        if let Some((active, approval)) = active.and_then(|a| Some((a, a.approval.as_deref()?))) {
            let covered = op == active.scope.operation
                || (op == Operation::CfApi && active.scope.uses_cloudflare())
                || (op == Operation::Deploy && active.scope.publishes_by_script())
                // The scope names the credentials it replaces.
                || (op == Operation::Write && active.scope.operation == Operation::ProviderRotate);
            if covered && decision.only_grant_missing {
                if self.approval_stands(active, approval)? {
                    return Ok(());
                }
                return Err(VaultError::Policy(format!(
                    "approval '{approval}' was revoked or expired while the operation was running, so Vaultly stopped it"
                )));
            }
        }
        Err(VaultError::Policy(decision.reason))
    }

    fn approval_stands(&self, active: &ActiveOperation, approval: &str) -> Result<bool> {
        let now = self.now();
        if active.spent {
            self.approvals().still_stands(approval, &active.id, now)
        } else {
            Ok(self.approvals().get(approval)?.status_at(now) == ApprovalStatus::Approved)
        }
    }

    /// Use up the approval the active operation runs under, if any. Called
    /// right before the operation first changes something, so a preparation
    /// that fails (a broken build, a missing confirmation) does not cost the
    /// owner another review. The scope is taken again from the current target
    /// and repository, and the use is on record before anything runs.
    pub(super) fn spend_approval(&mut self, ctx: &CallerContext) -> Result<()> {
        let Some((id, approval, scope)) = self
            .active_operation()
            .filter(|a| !a.spent && a.purpose == Purpose::Perform)
            .and_then(|a| Some((a.id.clone(), a.approval.clone()?, a.scope.clone())))
        else {
            return Ok(());
        };
        let (op, vault) = (scope.operation, scope.vault.clone());
        let reusable = self.approvals().get(&approval)?.mode == Some(ApprovalMode::Until);
        let result = match self.scope_changes(&scope, reusable)? {
            Some(changes) => Err(VaultError::Policy(format!(
                "approval '{approval}' no longer covers this operation: {changes}"
            ))),
            None => {
                let key = self.require_unlocked_copy()?;
                let agent = ctx.agent_name.as_deref().unwrap_or("unknown");
                self.approvals()
                    .use_once(&approval, agent, &scope, &id, &key, self.now())
            }
        };
        if let Err(e) = result {
            return Err(self.audit_denial(ctx, op, &vault, e));
        }
        if let Some(active) = &mut self.active {
            active.spent = true;
        }
        self.op_vault = Some(vault.clone());
        self.audit_required(
            APPROVAL_USED_ACTION,
            &format!("approval={approval} op={} vault={vault}", op.as_str()),
            ctx,
        )
    }

    /// The policy's answer for a fully described operation, including the
    /// sync rule an outbound copy needs.
    pub(super) fn decide_scope(
        &self,
        ctx: &CallerContext,
        scope: &OperationScope,
    ) -> PolicyDecision {
        let decision = self
            .policy
            .decide(ctx, scope.operation, &scope.vault, scope.grant_target());
        match scope.sync_request() {
            Some(request) => self
                .policy
                .decide_sync(ctx, scope.operation, &request, decision),
            None => decision,
        }
    }

    /// Authorize the operation `scope` describes (by grant, or else by a
    /// matching owner approval), charge it to the caller's rate limit, and
    /// make it the active operation until the returned guard is dropped. An
    /// approval is used up later, by `spend_approval`.
    pub(super) fn begin_operation(
        &mut self,
        ctx: &CallerContext,
        scope: OperationScope,
        purpose: Purpose,
    ) -> Result<OperationGuard> {
        let vault = scope.vault.clone();
        let named = traps::named_credentials(&scope);
        let started = self.start_operation(ctx, scope, purpose);
        if let Some((tool, keys)) = named {
            for key in keys {
                self.note_credential_call(ctx, tool, &vault, &key, started.is_ok())?;
            }
        }
        started
    }

    fn start_operation(
        &mut self,
        ctx: &CallerContext,
        scope: OperationScope,
        purpose: Purpose,
    ) -> Result<OperationGuard> {
        self.active = None;
        self.last_receipt = None;
        self.enter(ctx, &scope.vault)?;
        let (op, vault) = (scope.operation, scope.vault.clone());
        let decision = self.decide_scope(ctx, &scope);
        let mut approval = None;
        if !decision.allowed {
            match self.matching_approval(ctx, &scope, &decision) {
                Ok(record) => approval = Some(record.id),
                Err(e) => {
                    let e = self.audit_denial(ctx, op, &vault, e);
                    let target = scope.target.as_deref();
                    self.last_denial = Some(Denial::new(op, &vault, target, &decision));
                    return Err(e);
                }
            }
        }
        if let Err(e) = self.policy.charge(ctx) {
            return Err(self.audit_denial(ctx, op, &vault, e));
        }
        self.op_vault = Some(vault);
        let alive = Arc::new(());
        let active = ActiveOperation {
            id: new_id("op"),
            allowed_by: if approval.is_some() {
                DecisionBasis::Approval
            } else {
                decision.basis
            },
            approval,
            spent: false,
            started_at: self.now(),
            started: Instant::now(),
            provider_change: false,
            outcome_unknown: false,
            alive: Arc::downgrade(&alive),
            scope,
            purpose,
        };
        self.active = Some(active);
        Ok(OperationGuard(alive))
    }

    /// The owner approval that authorizes `scope`, or the denial to report:
    /// the policy's reason plus what the caller can do about it.
    pub(super) fn matching_approval(
        &self,
        ctx: &CallerContext,
        scope: &OperationScope,
        decision: &PolicyDecision,
    ) -> Result<ApprovalRecord> {
        let denial = |hint: String| VaultError::Policy(format!("{}{hint}", decision.reason));
        let (true, Some(key)) = (decision.approval_can_help, self.key.as_deref()) else {
            return Err(denial(String::new()));
        };
        let agent = ctx.agent_name.as_deref().unwrap_or("unknown");
        match self.find_approval(agent, scope, key) {
            Ok(ApprovalMatch::Usable(record)) => Ok(*record),
            Ok(ApprovalMatch::Refused { id, why }) => Err(denial(format!(
                " (approval request '{id}' does not allow it: it {why})"
            ))),
            Ok(ApprovalMatch::None) => Err(denial(
                " (for this one operation only, file an approval request instead: MCP tool approval_request, or `vaultly approvals request`)"
                    .into(),
            )),
            Err(e) => Err(denial(format!(" (the approvals file cannot be used: {e})"))),
        }
    }

    /// What allows the active operation, for its caller.
    pub(super) fn authorized_by(&self) -> String {
        match self.active.as_ref().and_then(|a| a.approval.as_deref()) {
            Some(id) => format!("Approved by the owner (approval '{id}')"),
            None => "Allowed by the owner's policy".into(),
        }
    }

    /// The approval that authorizes `scope`. The file's answer is compared
    /// with the log: where the file calls an approval usable and the log says
    /// that it ended, an older copy of the file was put back.
    fn find_approval(
        &self,
        agent: &str,
        scope: &OperationScope,
        key: &[u8],
    ) -> Result<ApprovalMatch> {
        let found = self.approvals().find(agent, scope, key, self.now())?;
        let ApprovalMatch::Usable(record) = &found else {
            return Ok(found);
        };
        Ok(match self.logged_end(record) {
            Some(why) => ApprovalMatch::Refused {
                id: record.id.clone(),
                why: why.into(),
            },
            None => found,
        })
    }

    /// How an approval ended, according to the log. Its grant is on record
    /// before it takes effect, so what stands after the grant came later.
    fn logged_end(&self, approval: &ApprovalRecord) -> Option<&'static str> {
        let about_it = |detail: &str| {
            detail
                .split_whitespace()
                .any(|word| word.strip_prefix("approval=") == Some(approval.id.as_str()))
        };
        let mut end = None;
        for line in self.read_all_audit_lines() {
            if !["\"APPROVAL_", "\"KILL\"", PHONE_REMOVED]
                .iter()
                .any(|action| line.contains(action))
            {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) else {
                continue;
            };
            match entry.action.as_str() {
                "APPROVAL_GRANT" if about_it(&entry.detail) => end = None,
                APPROVAL_USED_ACTION
                    if approval.mode == Some(ApprovalMode::Once) && about_it(&entry.detail) =>
                {
                    end = Some("was already used once");
                }
                "APPROVAL_REVOKE" if about_it(&entry.detail) => end = Some("was revoked"),
                "APPROVAL_REVOKE_ALL" | "KILL" => end = end.or(Some("was revoked")),
                // For good: a removed phone cannot approve again, even when an
                // older copy of the list of phones was put back.
                PHONE_REMOVED if approval.approved_on() == Some(entry.detail.as_str()) => {
                    return Some("came from a phone that was removed");
                }
                _ => {}
            }
        }
        end
    }

    /// End the active operation: write its receipt and hand the result back
    /// unchanged. A receipt that cannot be written is reported on stderr and
    /// never turns a completed operation into an error; readers then see the
    /// operation with an unknown outcome.
    pub(super) fn finish_operation<T>(
        &mut self,
        ctx: &CallerContext,
        guard: OperationGuard,
        result: Result<T>,
        describe: impl FnOnce(&T) -> Outcome,
    ) -> Result<T> {
        let active = self.active.take();
        drop(guard);
        let Some(active) = active.filter(|a| a.purpose == Purpose::Perform) else {
            return result;
        };
        let outcome = match &result {
            Ok(value) => describe(value),
            // Refused by Vaultly itself, with nothing sent to a provider.
            Err(e) if e.code() == "policy_denied" && !active.provider_change => Outcome {
                state: OperationState::Denied,
                ..Outcome::failed("policy_denied")
            },
            Err(e) if active.outcome_unknown => Outcome {
                state: OperationState::Unknown,
                ..Outcome::failed(e.code())
            },
            Err(e) => Outcome::failed(e.code()),
        };
        let repeatable = matches!(
            active.scope.operation,
            Operation::GithubSync | Operation::SecretSync | Operation::CfWrite
        );
        let receipt = Receipt {
            operation_id: active.id.clone(),
            operation: active.scope.operation.as_str().to_string(),
            vault: active.scope.vault.clone(),
            target: active.scope.target.clone(),
            details: active
                .scope
                .params
                .iter()
                .filter(|(name, _)| RECEIPT_DETAILS.contains(&name.as_str()))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            allowed_by: active.allowed_by,
            approval_id: active.approval,
            state: outcome.state,
            verification: outcome.verification,
            unverified: outcome.unverified,
            provider_change_attempted: active.provider_change,
            provider_reference: outcome.provider_reference,
            url: outcome.url,
            started_at: active
                .started_at
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            finished_at: self
                .now()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            duration_ms: active.started.elapsed().as_millis() as u64,
            error_code: outcome.error_code.map(str::to_string),
            retry: match outcome.state {
                // The same call would be refused again.
                OperationState::Succeeded | OperationState::Denied => None,
                _ if repeatable || !active.provider_change => Some(RetryAdvice::Safe),
                _ => Some(RetryAdvice::CheckFirst),
            },
        };
        self.op_vault = Some(receipt.vault.clone());
        if let Err(e) = self.write_audit(
            RECEIPT_ACTION,
            &receipt.summary(),
            ctx,
            Some(active.id),
            Some(&receipt),
        ) {
            eprintln!("⚠ Vaultly: failed to write the operation receipt: {e}");
        }
        self.last_receipt = Some(receipt);
        result
    }

    /// The receipt of the operation that just ended, if it was one that
    /// leaves a receipt. Front ends attach it to their response.
    pub fn take_last_receipt(&mut self) -> Option<Receipt> {
        self.last_receipt.take()
    }

    /// The fields of the denial that `error` reports, when policy caused it.
    pub(super) fn describe_denial(
        &self,
        ctx: &CallerContext,
        op: Operation,
        vault: &str,
        error: &VaultError,
    ) -> Option<Denial> {
        if !matches!(error, VaultError::Policy(_)) {
            return None;
        }
        let target = self
            .active_operation()
            .and_then(|a| a.scope.target.as_deref());
        let decision = self.policy.decide(ctx, op, vault, target);
        (!decision.allowed).then(|| Denial::new(op, vault, target, &decision))
    }

    /// Why the last agent call was refused. Front ends attach it to the
    /// error they return.
    pub fn take_last_denial(&mut self) -> Option<Denial> {
        self.last_denial.take()
    }

    /// What `ctx` may do in each of `vaults`, and on their deployment
    /// targets. Changes nothing and charges nothing.
    pub fn permissions(
        &mut self,
        ctx: &CallerContext,
        vaults: &[String],
    ) -> Result<Vec<VaultPermissions>> {
        self.refresh_owner_policy();
        let targets = self.store.load_deployment_targets()?;
        let report = |vault: &String| {
            let mut out = VaultPermissions {
                vault: vault.clone(),
                allowed: Vec::new(),
                owner_can_approve: Vec::new(),
                refused: Vec::new(),
                allowed_until: Default::default(),
                targets: Vec::new(),
            };
            for op in Operation::ALL {
                let decision = self.policy.decide(ctx, op, vault, None);
                match Access::from(&decision) {
                    Access::Allowed => out.allowed.push(op.as_str()),
                    Access::OwnerApproval => out.owner_can_approve.push(op.as_str()),
                    Access::Refused => out.refused.push(op.as_str()),
                }
                if let Some(at) = decision.expires_at.filter(|_| decision.allowed) {
                    out.allowed_until.insert(op.as_str(), at);
                }
            }
            let access =
                |op, target: &str| Access::from(&self.policy.decide(ctx, op, vault, Some(target)));
            out.targets = targets
                .iter()
                .filter(|t| &t.vault == vault)
                .map(|t| TargetPermissions {
                    target: t.id.clone(),
                    deploy: access(Operation::Deploy, &t.id),
                    run: access(Operation::Run, &t.id),
                })
                .collect();
            out
        };
        Ok(vaults.iter().map(report).collect())
    }

    /// Registered targets the caller may know about: those in vaults it may
    /// list, or that it may deploy or run scripts on.
    pub fn visible_targets(&self, ctx: &CallerContext) -> Result<Vec<DeploymentTarget>> {
        let mut targets = self.store.load_deployment_targets()?;
        targets.retain(|t| {
            self.policy_allows(ctx, Operation::List, &t.vault)
                || [Operation::Deploy, Operation::Run]
                    .iter()
                    .any(|op| self.policy.decide(ctx, *op, &t.vault, Some(&t.id)).allowed)
        });
        Ok(targets)
    }

    /// The registered target `id`. One the caller may not know about is
    /// reported as missing.
    pub fn deployment_target(&self, ctx: &CallerContext, id: &str) -> Result<DeploymentTarget> {
        self.visible_targets(ctx)?
            .into_iter()
            .find(|t| t.id == id)
            .ok_or_else(|| {
                VaultError::InvalidRequest(format!(
                    "deployment target {} was not found",
                    printable_ident(id)
                ))
            })
    }

    /// The operation an agent describes with a tool name and that tool's
    /// arguments, for an approval request. Performs nothing.
    pub fn call_scope(
        &self,
        ctx: &CallerContext,
        tool: &str,
        arguments: &serde_json::Value,
    ) -> Result<OperationScope> {
        use serde_json::Value;
        let optional = |name: &str| match arguments.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) if text.is_empty() => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.as_str())),
            Some(_) => Err(VaultError::InvalidRequest(format!(
                "'{name}' must be a string"
            ))),
        };
        let required = |name: &str| {
            optional(name)?
                .ok_or_else(|| VaultError::InvalidRequest(format!("the call needs '{name}'")))
        };
        if arguments.get("value").is_some() {
            return Err(VaultError::InvalidRequest(
                "leave 'value' out: an approval request never carries a credential value".into(),
            ));
        }
        match tool {
            "deploy_target" => {
                let target = self.deployment_target(ctx, required("targetId")?)?;
                Ok(OperationScope::deploy(&target))
            }
            "deploy_target_exec" => {
                let target = self.deployment_target(ctx, required("targetId")?)?;
                Self::exec_scope(&target, required("script")?)
            }
            "cf_secrets" => Self::worker_secret_scope(
                required("vaultName")?,
                required("action")?,
                required("scriptName")?,
                optional("name")?,
            ),
            "github_secret_sync" => Self::github_sync_scope(
                required("sourceVault")?,
                required("sourceKey")?,
                required("repo")?,
                required("secretName")?,
                optional("environment")?,
            ),
            "vercel_env_sync" => {
                let key = required("sourceKey")?;
                Self::vercel_sync_scope(
                    required("sourceVault")?,
                    key,
                    required("project")?,
                    optional("env")?.unwrap_or(key),
                    required("target")?,
                    optional("teamId")?,
                )
            }
            "secret_copy" => {
                let key = required("sourceKey")?;
                Self::secret_copy_scope(
                    required("sourceVault")?,
                    key,
                    required("destination")?,
                    optional("name")?.unwrap_or(key),
                    optional("environment")?,
                )
            }
            "secret_rotate_provider" => {
                let keys = arguments
                    .get("keys")
                    .and_then(Value::as_array)
                    .and_then(|keys| {
                        let name = |key: &Value| key.as_str().map(str::to_string);
                        keys.iter().map(name).collect::<Option<Vec<_>>>()
                    })
                    .ok_or_else(|| {
                        VaultError::InvalidRequest("the call needs 'keys', a list of names".into())
                    })?;
                Self::provider_rotation_scope(required("vaultName")?, required("role")?, &keys)
            }
            "vault_export_encrypted" => {
                Ok(OperationScope::export_encrypted(required("vaultName")?))
            }
            _ => Err(VaultError::InvalidRequest(
                "the owner cannot approve single calls of this tool; policy_info shows the grant it needs"
                    .into(),
            )),
        }
    }

    /// The policy entry that applies to `ctx`: its own, else `*`.
    pub fn policy_entry(&self, ctx: &CallerContext) -> &crate::policy::AgentPolicy {
        self.policy.entry_for(ctx)
    }

    /// Explain what `ctx` may do, without performing or charging anything.
    pub fn explain_policy(
        &mut self,
        ctx: &CallerContext,
        op: Operation,
        vault: &str,
        target: Option<&str>,
    ) -> Result<PolicyDecision> {
        if !crate::policy::is_canonical_vault_name(vault) {
            return Err(VaultError::InvalidVaultName(vault.to_string()));
        }
        self.refresh_owner_policy();
        Ok(self.policy.decide(ctx, op, vault, target))
    }

    // ─── Approval requests ────────────────────────────────

    /// File a request for the owner to approve one described operation. The
    /// request authorizes nothing by itself.
    pub fn request_approval(
        &mut self,
        ctx: &CallerContext,
        scope: OperationScope,
        reason: Option<&str>,
    ) -> Result<ApprovalRequested> {
        if !Self::is_agent(ctx) {
            return Err(VaultError::InvalidRequest(
                "approval requests are for agents; the owner can run the operation directly".into(),
            ));
        }
        self.enter(ctx, &scope.vault)?;
        // A request must not reveal vaults the agent cannot see.
        let gate = self
            .policy
            .authorize(ctx, Operation::List, &scope.vault)
            .and_then(|()| self.policy.charge(ctx));
        if let Some((_, keys)) = traps::named_credentials(&scope) {
            let vault = &scope.vault;
            for key in keys {
                self.note_credential_call(ctx, "approval_request", vault, &key, gate.is_ok())?;
            }
        }
        if let Err(e) = gate {
            return Err(self.audit_denial(ctx, scope.operation, &scope.vault, e));
        }
        let key = self.require_unlocked_copy()?;
        let decision = self.decide_scope(ctx, &scope);
        if decision.allowed {
            return Ok(ApprovalRequested::NotNeeded(decision));
        }
        if !decision.approval_can_help {
            let error = VaultError::Policy(decision.reason);
            return Err(self.audit_denial(ctx, scope.operation, &scope.vault, error));
        }
        let agent = ctx.agent_name.clone().unwrap_or_else(|| "unknown".into());
        let now = self.now();
        if let ApprovalMatch::Usable(record) = self.find_approval(&agent, &scope, &key)? {
            return Ok(ApprovalRequested::NotNeeded(PolicyDecision::approved(
                &record.id,
                &record.expires_at,
            )));
        }
        let (record, new) = self.approvals().request(&agent, scope, reason, now)?;
        self.op_vault = Some(record.scope.vault.clone());
        if new {
            self.audit_required(
                "APPROVAL_REQUEST",
                &format!(
                    "approval={} op={} target={}",
                    record.id,
                    record.scope.operation.as_str(),
                    record.scope.target.as_deref().unwrap_or("-")
                ),
                ctx,
            )?;
        }
        Ok(ApprovalRequested::Pending {
            record: Box::new(record),
            new,
        })
    }

    /// Requests and approvals the caller may see: an agent its own, the
    /// owner all of them. Newest first.
    pub fn list_approvals(&mut self, ctx: &CallerContext) -> Result<Vec<ApprovalRecord>> {
        let mut records = self.approvals().load()?;
        if Self::is_agent(ctx) {
            if self.store.is_killed() {
                self.wipe_session();
                return Err(Self::killswitch_error());
            }
            self.policy.charge(ctx)?;
            records.retain(|r| Some(&r.agent) == ctx.agent_name.as_ref());
        }
        records.reverse();
        Ok(records)
    }

    /// One request by id: any of them for the owner, its own for an agent.
    pub fn approval(&mut self, ctx: &CallerContext, id: &str) -> Result<ApprovalRecord> {
        self.list_approvals(ctx)?
            .into_iter()
            .find(|record| record.id == id)
            .ok_or_else(|| {
                VaultError::InvalidRequest(format!(
                    "there is no approval request '{}'",
                    printable_ident(id)
                ))
            })
    }

    /// Withdraw a pending request: its own agent, or the owner.
    pub fn cancel_approval(&mut self, ctx: &CallerContext, id: &str) -> Result<ApprovalRecord> {
        if Self::is_agent(ctx) {
            self.policy.charge(ctx)?;
        }
        let agent = ctx
            .is_agent()
            .then(|| ctx.agent_name.as_deref().unwrap_or("unknown"));
        let record = self.approvals().cancel(id, agent, self.now())?;
        self.audit_approval("APPROVAL_CANCEL", &record, "", ctx);
        Ok(record)
    }

    /// Owner decision: approve a pending request once, or repeatedly until a
    /// deadline. The caller must have proved it is the owner (the CLI needs
    /// the master password typed at a terminal). The request is compared with
    /// the target as it is now, so the owner never approves metadata that
    /// changed after the request was filed.
    pub fn approve_request(
        &mut self,
        ctx: &CallerContext,
        shown: &ApprovalRecord,
        mode: ApprovalMode,
        minutes: i64,
    ) -> Result<ApprovalRecord> {
        self.owner_only(ctx, "approve requests")?;
        if self.store.is_killed() {
            return Err(Self::killswitch_error());
        }
        let key = self.require_unlocked_copy()?;
        let (id, request) = (&shown.id, shown);
        if let Some(changes) = self.scope_changes(&request.scope, mode == ApprovalMode::Until)? {
            return Err(VaultError::InvalidRequest(format!(
                "the target changed since '{id}' was requested ({changes}); the agent must file a new request"
            )));
        }
        self.op_vault = Some(request.scope.vault.clone());
        let detail = Self::grant_detail(request, mode, minutes);
        self.audited_mutation("APPROVAL_GRANT", &detail, ctx, |engine| {
            engine
                .approvals()
                .approve(shown, mode, minutes, &key, engine.now())
        })
    }

    fn grant_detail(request: &ApprovalRecord, mode: ApprovalMode, minutes: i64) -> String {
        format!(
            "approval={} agent={} op={} target={} mode={} minutes={minutes}",
            request.id,
            request.agent,
            request.scope.operation.as_str(),
            request.scope.target.as_deref().unwrap_or("-"),
            match mode {
                ApprovalMode::Once => "once",
                ApprovalMode::Until => "until",
            }
        )
    }

    // ─── Approving on a phone ─────────────────────────────

    fn phone_store(&self) -> PhoneStore {
        PhoneStore::new(self.store.dir())
    }

    /// The paired phones as their file names them, for showing them.
    pub fn phones(&mut self, ctx: &CallerContext) -> Result<Vec<Phone>> {
        self.owner_only(ctx, "list phones")?;
        self.phone_store().listed()
    }

    /// The phones whose approvals count. Needs an unlocked store.
    pub fn trusted_phones(&mut self, ctx: &CallerContext) -> Result<Vec<Phone>> {
        self.owner_only(ctx, "list phones")?;
        let key = self.require_unlocked_copy()?;
        self.phone_store().sealed(&key)
    }

    /// Owner decision: let `phone` approve requests from now on. The caller
    /// must have proved it is the owner, as for `approve_request`.
    pub fn pair_phone(&mut self, ctx: &CallerContext, phone: &Phone) -> Result<()> {
        self.owner_only(ctx, "pair a phone")?;
        if self.store.is_killed() {
            return Err(Self::killswitch_error());
        }
        let key = self.require_unlocked_copy()?;
        self.op_vault = None;
        self.audited_mutation("PHONE_ADD", &phone.id, ctx, |engine| {
            engine.phone_store().add(phone.clone(), &key)
        })
    }

    /// Forget every phone: their seal belongs to a master password that is
    /// no longer in use.
    pub(super) fn forget_phones(&self) -> Result<()> {
        self.phone_store().clear()
    }

    /// Owner decision: a phone may no longer approve. Its approvals end too.
    pub fn remove_phone(&mut self, ctx: &CallerContext, id: &str) -> Result<Phone> {
        self.owner_only(ctx, "remove a phone")?;
        let key = self.require_unlocked_copy()?;
        let removed = self.phone_store().remove(id, &key)?;
        self.op_vault = None;
        self.audit_required(PHONE_REMOVED, id, ctx)?;
        Ok(removed)
    }

    /// The approval of a pending request, for a phone to sign. The request is
    /// compared with the target as it is now, as in `approve_request`.
    pub fn unsigned_approval(
        &mut self,
        ctx: &CallerContext,
        shown: &ApprovalRecord,
        mode: ApprovalMode,
        minutes: i64,
    ) -> Result<UnsignedApproval> {
        self.owner_only(ctx, "approve requests")?;
        if self.store.is_killed() {
            return Err(Self::killswitch_error());
        }
        if !(1..=MAX_PHONE_MINUTES).contains(&minutes) {
            return Err(VaultError::InvalidRequest(format!(
                "an approval from a phone lasts between 1 and {MAX_PHONE_MINUTES} minutes"
            )));
        }
        if let Some(changes) = self.scope_changes(&shown.scope, mode == ApprovalMode::Until)? {
            return Err(VaultError::InvalidRequest(format!(
                "the target changed since this was requested ({changes}); the agent must file a new request"
            )));
        }
        let now = self.now();
        self.approvals().unsigned(shown, mode, minutes, now)
    }

    /// Store an approval that a paired phone signed. Needs no vault key. The
    /// signature is checked here to answer the phone, and again with the
    /// sealed list of phones when an agent uses the approval.
    pub fn approve_on_phone(
        &mut self,
        ctx: &CallerContext,
        approval: &UnsignedApproval,
        assertion: &Assertion,
    ) -> Result<ApprovalRecord> {
        self.owner_only(ctx, "approve requests")?;
        if self.store.is_killed() {
            return Err(Self::killswitch_error());
        }
        let challenge = approval.challenge()?;
        let phone = self
            .phone_store()
            .listed()?
            .into_iter()
            .find(|phone| phone.credential_id == assertion.credential_id)
            .ok_or_else(|| VaultError::Policy("this phone is not paired".into()))?;
        phone
            .verify(&challenge, assertion)
            .map_err(|why| VaultError::Policy(format!("the phone's signature {why}")))?;
        let record = approval.record();
        let (mode, minutes) = (
            record.mode.unwrap_or(ApprovalMode::Once),
            approval.minutes(),
        );
        self.op_vault = Some(record.scope.vault.clone());
        let detail = format!(
            "{} phone={}",
            Self::grant_detail(record, mode, minutes),
            phone.id
        );
        self.audited_mutation("APPROVAL_GRANT", &detail, ctx, |engine| {
            let now = engine.now();
            engine
                .approvals()
                .approve_signed(approval, &phone, assertion, now)
        })
    }

    /// Owner decision: refuse a pending request.
    pub fn deny_request(
        &mut self,
        ctx: &CallerContext,
        id: &str,
        note: Option<&str>,
    ) -> Result<ApprovalRecord> {
        self.owner_only(ctx, "deny requests")?;
        let record = self.approvals().deny(id, note, self.now())?;
        self.audit_approval("APPROVAL_DENY", &record, "", ctx);
        Ok(record)
    }

    /// End an approval now. An agent may give up its own; the owner any. The
    /// change is made before it is logged: removing access never waits for
    /// the log.
    pub fn revoke_approval(&mut self, ctx: &CallerContext, id: &str) -> Result<ApprovalRecord> {
        let agent = ctx
            .is_agent()
            .then(|| ctx.agent_name.as_deref().unwrap_or("unknown"));
        let record = self.approvals().revoke(id, agent)?;
        self.audit_approval("APPROVAL_REVOKE", &record, "", ctx);
        Ok(record)
    }

    /// End every approval and withdraw every open request.
    pub fn revoke_all_approvals(&mut self, ctx: &CallerContext) -> Result<usize> {
        self.owner_only(ctx, "revoke every approval")?;
        let count = self.void_approvals()?;
        self.op_vault = None;
        self.audit("APPROVAL_REVOKE_ALL", &format!("count={count}"), ctx);
        Ok(count)
    }

    /// Void all approvals (killswitch, password change). A malformed file
    /// authorizes nothing, so it does not block these.
    pub(super) fn void_approvals(&self) -> Result<usize> {
        match self.approvals().revoke_all(self.now()) {
            Err(VaultError::ConfigCorrupt(_)) => Ok(0),
            other => other,
        }
    }

    /// How the operation a request describes differs from what the target's
    /// registration and repository say now. `None`: nothing changed.
    fn scope_changes(
        &self,
        scope: &OperationScope,
        ignore_revision: bool,
    ) -> Result<Option<String>> {
        let Some(id) = scope.target.as_deref() else {
            return Ok(None);
        };
        let targets = self.store.load_deployment_targets()?;
        let Some(target) = targets.iter().find(|t| t.id == id) else {
            return Ok(Some(format!("target '{id}' is no longer registered")));
        };
        let changes = scope.differences(&scope.again(target), ignore_revision);
        Ok((!changes.is_empty()).then(|| changes.join("; ")))
    }

    pub(super) fn owner_only(&mut self, ctx: &CallerContext, what: &str) -> Result<()> {
        if !Self::is_agent(ctx) {
            return Ok(());
        }
        let error = VaultError::Policy(format!("🚫 Only the owner can {what}, at a terminal."));
        Err(self.audit_denial(ctx, Operation::Admin, "*", error))
    }

    fn audit_approval(
        &mut self,
        action: &str,
        record: &ApprovalRecord,
        extra: &str,
        ctx: &CallerContext,
    ) {
        self.op_vault = Some(record.scope.vault.clone());
        self.audit(
            action,
            &format!(
                "approval={} agent={} op={}{extra}",
                record.id,
                record.agent,
                record.scope.operation.as_str()
            ),
            ctx,
        );
    }

    // ─── Receipts ─────────────────────────────────────────

    /// Receipts, denials and operations without a recorded outcome, newest
    /// first, from every audit generation still on disk. Agents see only
    /// entries about vaults they may list.
    pub fn receipts(
        &mut self,
        ctx: &CallerContext,
        filter: &ReceiptFilter,
        limit: usize,
    ) -> Result<ReceiptLog> {
        if limit == 0 {
            return Err(VaultError::InvalidRequest(
                "limit must be at least 1".into(),
            ));
        }
        if let (Some(start), Some(end)) = (filter.since, filter.before) {
            if start >= end {
                return Err(VaultError::InvalidRequest(
                    "the start of the receipt range must precede its end".into(),
                ));
            }
        }
        let visible = if Self::is_agent(ctx) {
            Some(self.list_vaults(ctx)?)
        } else {
            None
        };
        Ok(self.receipt_log(visible.as_deref(), filter, limit))
    }

    /// Summarize all visible matches from a single authorized read. Reuse the
    /// normal grouping, scope and time-window checks, including for denials.
    pub fn receipt_summary(
        &mut self,
        ctx: &CallerContext,
        filter: &ReceiptFilter,
    ) -> Result<ReceiptSummary> {
        if filter.offset != 0 {
            return Err(VaultError::InvalidRequest(
                "receipt summaries do not accept pagination".into(),
            ));
        }
        self.receipts(ctx, filter, usize::MAX)
            .map(ReceiptSummary::from_complete_log)
    }

    /// [`receipts`](Self::receipts) limited to `visible` vaults (`None`:
    /// all), for a caller that is already authorized.
    pub(super) fn receipt_log(
        &self,
        visible: Option<&[String]>,
        filter: &ReceiptFilter,
        limit: usize,
    ) -> ReceiptLog {
        let lines = self.read_all_audit_lines();
        let mut history_starts_at = None;
        // Operation id -> position in `entries` of its (so far) open entry.
        let mut open: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let mut entries: Vec<ReceiptEntry> = Vec::new();
        let mut meta: Vec<(Option<String>, Option<String>)> = Vec::new();
        for line in &lines {
            let Ok(entry) = serde_json::from_str::<AuditEntry>(line) else {
                continue;
            };
            if visible.is_some_and(|names| !entry.vault.as_ref().is_some_and(|v| names.contains(v)))
            {
                continue;
            }
            history_starts_at.get_or_insert_with(|| entry.ts.clone());
            let caller = entry.agent.clone().unwrap_or_else(|| "owner".into());
            // A denial inside an operation belongs to that operation.
            if entry.action == "DENY" && entry.op.is_none() {
                let operation = entry
                    .detail
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix("op="))
                    .map(str::to_string);
                entries.push(ReceiptEntry {
                    operation_id: None,
                    at: entry.ts,
                    caller,
                    state: OperationState::Denied,
                    summary: format!(
                        "{} {}: denied",
                        operation.as_deref().unwrap_or("operation"),
                        entry.vault.as_deref().unwrap_or("-")
                    ),
                    receipt: None,
                });
                meta.push((entry.vault, operation));
                continue;
            }
            let Some(id) = entry.op else { continue };
            let position = *open.entry(id.clone()).or_insert_with(|| {
                entries.push(ReceiptEntry {
                    operation_id: Some(id),
                    at: entry.ts.clone(),
                    caller,
                    state: OperationState::Unknown,
                    summary: format!(
                        "{}: started, no outcome recorded",
                        entry.vault.as_deref().unwrap_or("operation")
                    ),
                    receipt: None,
                });
                meta.push((entry.vault.clone(), None));
                entries.len() - 1
            });
            if let Some(receipt) = entry.receipt {
                let slot = &mut entries[position];
                slot.state = receipt.state;
                slot.summary = receipt.summary();
                meta[position].1 = Some(receipt.operation.clone());
                slot.receipt = Some(receipt);
            }
        }
        let wanted = |entry: &ReceiptEntry,
                      (vault, operation): &(Option<String>, Option<String>)| {
            let same = |want: &Option<String>, have: Option<&str>| {
                want.as_deref().is_none_or(|want| have == Some(want))
            };
            same(&filter.operation_id, entry.operation_id.as_deref())
                && same(&filter.vault, vault.as_deref())
                && same(
                    &filter.target,
                    entry.receipt.as_ref().and_then(|r| r.target.as_deref()),
                )
                && same(&filter.operation, operation.as_deref())
                && same(&filter.caller, Some(&entry.caller))
                && filter.state.is_none_or(|state| state == entry.state)
                && filter
                    .retry
                    .is_none_or(|retry| retry == entry.retry_category())
                && ((filter.since.is_none() && filter.before.is_none())
                    || chrono::DateTime::parse_from_rfc3339(&entry.at).is_ok_and(|at| {
                        filter.since.is_none_or(|start| at >= start)
                            && filter.before.is_none_or(|end| at < end)
                    }))
        };
        // Filter complete operations before paging. A denial may have no id,
        // and multiple events can have the same timestamp.
        let mut matches = entries
            .into_iter()
            .zip(meta)
            .rev()
            .filter(|(entry, meta)| wanted(entry, meta))
            .map(|(entry, _)| entry);
        let skipped = matches.by_ref().take(filter.offset).count();
        let entries: Vec<_> = matches.by_ref().take(limit).collect();
        let through = skipped + entries.len();
        let total_matches = through + matches.count();
        ReceiptLog {
            entries,
            total_matches,
            next_offset: (through < total_matches).then_some(through),
            history_starts_at,
            chain_intact: self.verify_audit_chain().is_ok_and(|bad| bad.is_empty()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::*;
    use crate::approval::{ApprovalMode::*, APPROVALS_FILE};
    use crate::phone::fake::FakePhone;
    use crate::test_support::{agent, Site, CF_TOKEN, DB_URL, PASSWORD, VAULT};

    fn at(text: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    fn denied(result: Result<impl std::fmt::Debug>) -> String {
        let error = result.unwrap_err();
        assert_eq!(error.code(), "policy_denied", "{error}");
        error.to_string()
    }

    /// Run `act` while the target's build is running, then let it finish.
    async fn deploy_while(
        site: &mut Site,
        act: impl FnOnce() + Send + 'static,
    ) -> Result<crate::DeploymentResult> {
        let (started, gate) = (site.repo.join("started"), site.repo.join("gate"));
        let opener = std::thread::spawn(move || {
            let begin = std::time::Instant::now();
            while !started.exists() {
                assert!(begin.elapsed().as_secs() < 120, "the build never started");
                std::thread::sleep(Duration::from_millis(10));
            }
            act();
            std::fs::write(gate, "").unwrap();
        });
        let result = site.deploy(&agent("a")).await;
        opener.join().unwrap();
        result
    }

    /// Make the target's build say that it started, then wait for
    /// [`deploy_while`].
    fn gated_build(site: &mut Site) {
        site.fake_program(
            "gated-build",
            "touch started\nuntil test -e gate; do sleep 0.05; done\nrm started gate",
        );
        site.target.build_command = "gated-build".into();
        site.register();
    }

    #[tokio::test]
    async fn an_approval_lets_an_agent_deploy_exactly_once() {
        let mut site = Site::new().await;
        let a = agent("a");
        let before = denied(site.deploy(&a).await);
        assert!(before.contains("approval_request"), "{before}");
        assert!(site.engine.take_last_receipt().is_none());

        let scope = OperationScope::deploy(&site.target);
        let id = site.request(&a, scope.clone());
        let waiting = denied(site.deploy(&a).await);
        assert!(
            waiting.contains(&id) && waiting.contains("is pending"),
            "{waiting}"
        );
        // Asking twice does not queue the owner a second copy.
        assert_eq!(site.request(&a, scope), id);

        site.decide(CallerContext::owner(), &id, Once).unwrap();
        // Looking first does not use the approval up.
        let target = site.target.clone();
        site.engine.preflight_target(&target, &a).await.unwrap();
        site.deploy(&a).await.unwrap();
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.state, OperationState::Succeeded);
        assert_eq!(receipt.allowed_by, DecisionBasis::Approval);
        assert_eq!(receipt.approval_id.as_deref(), Some(id.as_str()));
        assert_eq!(receipt.details["branch"], "main");

        let again = denied(site.deploy(&a).await);
        assert!(again.contains("is used"), "{again}");
        assert_eq!(site.cloud.account().deployment_count(), 1);
        // The log ties the approval to the operation that used it.
        let used: Vec<AuditEntry> = site
            .engine
            .read_all_audit_lines()
            .iter()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|e: &AuditEntry| e.action == APPROVAL_USED_ACTION)
            .collect();
        assert_eq!(used.len(), 1);
        assert_eq!(used[0].op.as_deref(), Some(receipt.operation_id.as_str()));
        assert!(used[0].detail.contains(&id));
    }

    #[tokio::test]
    async fn an_approval_covers_only_what_the_owner_reviewed() {
        let mut site = Site::new().await;
        let a = agent("a");
        let id = site.approve(&a, OperationScope::deploy(&site.target), Once);
        // Another agent cannot use it.
        assert!(!denied(site.deploy(&agent("b")).await).contains(&id));

        // The repository moved on after the review.
        site.commit("2222222222222222222222222222222222222222");
        let moved = denied(site.deploy(&a).await);
        assert!(moved.contains("revision was '111"), "{moved}");
        site.commit("1111111111111111111111111111111111111111");

        // The registered target changed, even in a field with no name of its own.
        let reviewed = site.target.clone();
        site.target.output_dir = "public".into();
        site.register();
        let changed = denied(site.deploy(&a).await);
        assert!(changed.contains("targetMetadata"), "{changed}");
        site.target = reviewed;
        site.register();
        site.deploy(&a).await.unwrap();

        // An approval for a time window lets the agent iterate on the code,
        // but still not on the target.
        site.approve(&a, OperationScope::deploy(&site.target), Until);
        for commit in ["3333333", "4444444"] {
            site.commit(&commit.repeat(6)[..40]);
            site.deploy(&a).await.unwrap();
        }
        site.target.branch = Some("staging".into());
        site.register();
        assert!(denied(site.deploy(&a).await).contains("branch was 'main', is 'staging'"));
        assert_eq!(site.cloud.account().deployment_count(), 3);
    }

    #[tokio::test]
    async fn an_owner_never_approves_a_target_that_changed_after_the_request() {
        let mut site = Site::new().await;
        let id = site.request(&agent("a"), OperationScope::deploy(&site.target));
        site.target.project = "another-site".into();
        site.register();
        let error = site
            .decide(CallerContext::owner(), &id, Once)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("project was 'site', is 'another-site'"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn agents_cannot_decide_requests() {
        let mut site = Site::new().await;
        let a = agent("a");
        let id = site.request(&a, OperationScope::deploy(&site.target));
        for ctx in [agent("a"), agent("b")] {
            denied(site.decide(&ctx, &id, Once));
            denied(site.engine.deny_request(&ctx, &id, None));
            denied(site.engine.revoke_all_approvals(&ctx));
        }
        assert_eq!(
            site.engine.list_approvals(&a).unwrap()[0].status,
            ApprovalStatus::Pending
        );
        // Another agent sees nothing of it and cannot withdraw it.
        assert!(site.engine.list_approvals(&agent("b")).unwrap().is_empty());
        assert!(site.engine.cancel_approval(&agent("b"), &id).is_err());
        site.engine.cancel_approval(&a, &id).unwrap();
        assert!(site
            .decide(CallerContext::owner(), &id, Once)
            .unwrap_err()
            .to_string()
            .contains("cancelled"));
    }

    #[tokio::test]
    async fn a_failed_build_does_not_cost_the_owner_another_review() {
        let mut site = Site::new().await;
        site.target.build_command = "test -f ready".into();
        site.register();
        let a = agent("a");
        site.approve(&a, OperationScope::deploy(&site.target), Once);
        assert_eq!(site.deploy(&a).await.unwrap_err().code(), "command_failed");
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.error_code.as_deref(), Some("command_failed"));
        assert_eq!(receipt.retry, Some(RetryAdvice::Safe));
        site.write("ready", "");
        site.deploy(&a).await.unwrap();
        denied(site.deploy(&a).await);
    }

    #[tokio::test]
    async fn revoking_or_changing_things_during_a_build_stops_the_deploy() {
        let mut site = Site::new().await;
        gated_build(&mut site);
        let a = agent("a");
        let approvals = ApprovalStore::new(&site.store);

        // The owner revokes it from another terminal.
        let id = site.approve(&a, OperationScope::deploy(&site.target), Once);
        let (store, revoked) = (approvals.clone(), id.clone());
        let stopped = deploy_while(&mut site, move || {
            store.revoke(&revoked, None).unwrap();
        })
        .await;
        assert!(denied(stopped).contains("was revoked or expired"));

        // The commit under review is not the one being deployed any more.
        let id = site.approve(&a, OperationScope::deploy(&site.target), Once);
        let head = site.repo.join(".git/refs/heads/main");
        let stopped = deploy_while(&mut site, move || {
            std::fs::write(head, "5555555555555555555555555555555555555555").unwrap();
        })
        .await;
        let stopped = denied(stopped);
        assert!(
            stopped.contains("no longer covers this operation"),
            "{stopped}"
        );
        assert_eq!(approvals.get(&id).unwrap().status, ApprovalStatus::Approved);

        // Two operations raced for one approval: only one may publish.
        site.commit("1111111111111111111111111111111111111111");
        let (store, spent) = (approvals.clone(), id.clone());
        let stopped = deploy_while(&mut site, move || {
            store
                .update_for_tests(|records| {
                    let record = records.iter_mut().find(|r| r.id == spent).unwrap();
                    record.status = ApprovalStatus::Used;
                    record.used_by = Some("op_other".into());
                })
                .unwrap();
        })
        .await;
        denied(stopped);
        assert_eq!(site.cloud.request_log(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn an_abandoned_operation_leaves_no_authorization_behind() {
        let mut site = Site::new().await;
        gated_build(&mut site);
        let a = agent("a");
        site.approve(&a, OperationScope::deploy(&site.target), Until);
        let target = site.target.clone();
        {
            let deploy = site.engine.deploy_target(&target, &a);
            assert!(tokio::time::timeout(Duration::from_millis(300), deploy)
                .await
                .is_err());
        }
        // The step check that the approval covered inside the operation.
        denied(site.engine.op(&a, Operation::Deploy, VAULT));
        assert_eq!(site.engine.active_operation_id(), None);
        // Its log entries stay visible as an operation without an outcome.
        let log = site
            .engine
            .receipts(CallerContext::owner(), &ReceiptFilter::default(), 10)
            .unwrap();
        assert!(log
            .entries
            .iter()
            .any(|e| e.state == OperationState::Unknown && e.receipt.is_none()));
    }

    #[tokio::test]
    async fn expiry_killswitch_and_password_change_end_approvals() {
        let mut site = Site::new().await;
        let a = agent("a");
        let start = at("2026-12-22T10:00:00Z");
        site.engine.set_clock(Some(start));
        site.approve(&a, OperationScope::deploy(&site.target), Until);
        site.engine
            .set_clock(Some(start + chrono::Duration::minutes(29)));
        site.deploy(&a).await.unwrap();
        site.engine
            .set_clock(Some(start + chrono::Duration::minutes(30)));
        assert!(denied(site.deploy(&a).await).contains("expired at 2026-12-22T10:30"));

        // Killswitch: nothing runs, and reopening does not bring it back.
        let id = site.approve(&a, OperationScope::deploy(&site.target), Until);
        site.engine.kill(CallerContext::owner()).unwrap();
        assert!(denied(site.deploy(&a).await).contains("Killswitch active"));
        site.engine.reopen_after_killswitch(PASSWORD).unwrap();
        assert!(denied(site.deploy(&a).await).contains("is revoked"));
        assert_eq!(
            ApprovalStore::new(&site.store).get(&id).unwrap().status,
            ApprovalStatus::Revoked
        );

        // A new master password ends them too.
        site.approve(&a, OperationScope::deploy(&site.target), Until);
        site.engine
            .rekey(PASSWORD, "another-synthetic-password")
            .unwrap();
        assert!(denied(site.deploy(&a).await).contains("is revoked"));
        assert_eq!(site.cloud.account().deployment_count(), 1);
    }

    #[tokio::test]
    async fn an_older_copy_of_the_approvals_file_cannot_replay_an_approval() {
        let mut site = Site::new().await;
        let a = agent("a");
        site.approve(&a, OperationScope::deploy(&site.target), Once);
        let file = site.store.join(APPROVALS_FILE);
        let unused = std::fs::read(&file).unwrap();
        site.deploy(&a).await.unwrap();
        crate::policy::write_private_atomic(&file, &unused).unwrap();
        let replay = denied(site.deploy(&a).await);
        assert!(replay.contains("already used once"), "{replay}");

        // The same for an approval the owner took back, in any of three ways.
        type End = fn(&mut VaultEngine, &str);
        let owner = CallerContext::owner;
        let ends: [End; 3] = [
            |engine, id| drop(engine.revoke_approval(CallerContext::owner(), id).unwrap()),
            |engine, _| assert!(engine.revoke_all_approvals(CallerContext::owner()).unwrap() > 0),
            |engine, _| {
                engine.kill(CallerContext::owner()).unwrap();
                engine.reopen_after_killswitch(PASSWORD).unwrap();
            },
        ];
        for (n, end) in ends.into_iter().enumerate() {
            let scope = OperationScope::deploy(&site.target);
            let id = site.approve(&a, scope.clone(), Until);
            let valid = std::fs::read(&file).unwrap();
            site.deploy(&a).await.unwrap();
            end(&mut site.engine, &id);
            crate::policy::write_private_atomic(&file, &valid).unwrap();
            let shown = site.engine.approval(owner(), &id).unwrap();
            assert_eq!(shown.status, ApprovalStatus::Approved, "the older copy");
            let replay = denied(site.deploy(&a).await);
            assert!(replay.contains("was revoked"), "{n}: {replay}");
            // Asking again files a new request instead of "not needed".
            let asked = site.engine.request_approval(&a, scope, None).unwrap();
            assert!(matches!(asked, ApprovalRequested::Pending { .. }), "{n}");
        }
        assert_eq!(site.cloud.account().deployment_count(), 4);
    }

    /// Approve `scope` on `phone`, as the page does: without the vault key.
    fn approve_by_phone(
        site: &mut Site,
        phone: &FakePhone,
        scope: OperationScope,
        mode: ApprovalMode,
    ) -> Result<ApprovalRecord> {
        let id = site.request(&agent("a"), scope);
        let owner = CallerContext::owner();
        let mut page = VaultEngine::with_dir(None, site.store.clone());
        page.set_clock(Some(site.engine.now()));
        assert!(!page.is_unlocked());
        let shown = page.approval(owner, &id)?;
        let approval = page.unsigned_approval(owner, &shown, mode, 30)?;
        let assertion = phone.sign(&crate::phone::encode(&approval.challenge()?));
        page.approve_on_phone(owner, &approval, &assertion)
    }

    fn pair(site: &mut Site, phone: &FakePhone) -> Phone {
        let passkey = phone.create(&crate::phone::encode(b"pair"));
        let now = site.engine.now();
        let paired =
            crate::phone::new_phone("Phone", &phone.origin, b"pair", &passkey, now).unwrap();
        site.engine
            .pair_phone(CallerContext::owner(), &paired)
            .unwrap();
        paired
    }

    #[tokio::test]
    async fn a_paired_phone_approves_without_the_vault_key() {
        let mut site = Site::new().await;
        let a = agent("a");
        let phone = FakePhone::new("https://desk.example.ts.net");
        let deploy = OperationScope::deploy(&site.target);
        let stranger = approve_by_phone(&mut site, &phone, deploy.clone(), Once);
        assert!(denied(stranger).contains("not paired"));

        let paired = pair(&mut site, &phone);
        let record = approve_by_phone(&mut site, &phone, deploy.clone(), Once).unwrap();
        assert_eq!(record.approved_on(), Some(paired.id.as_str()));
        site.deploy(&a).await.unwrap();
        assert!(denied(site.deploy(&a).await).contains("is used"));

        // Longer, more often, another agent or another operation: each is
        // something the phone did not sign.
        let file = site.store.join(APPROVALS_FILE);
        approve_by_phone(&mut site, &phone, deploy.clone(), Once).unwrap();
        let signed = std::fs::read_to_string(&file).unwrap();
        for (from, to) in [
            ("\"mode\": \"once\"", "\"mode\": \"until\""),
            ("\"branch\": \"main\"", "\"branch\": \"other\""),
        ] {
            assert!(signed.contains(from), "{from}");
            crate::policy::write_private_atomic(&file, signed.replace(from, to).as_bytes())
                .unwrap();
            denied(site.deploy(&a).await);
        }
        crate::policy::write_private_atomic(&file, signed.as_bytes()).unwrap();
        site.deploy(&a).await.unwrap();
        assert_eq!(site.cloud.account().deployment_count(), 2);
    }

    #[tokio::test]
    async fn a_removed_phone_approves_nothing_even_from_an_older_file() {
        let mut site = Site::new().await;
        let a = agent("a");
        let owner = CallerContext::owner();
        let phone = FakePhone::new("https://desk.example.ts.net");
        let paired = pair(&mut site, &phone);
        let deploy = OperationScope::deploy(&site.target);
        approve_by_phone(&mut site, &phone, deploy.clone(), Until).unwrap();
        site.deploy(&a).await.unwrap();

        let file = site.store.join(crate::phone::PHONES_FILE);
        let before = std::fs::read(&file).unwrap();
        site.engine.remove_phone(owner, &paired.id).unwrap();
        denied(site.deploy(&a).await);
        crate::policy::write_private_atomic(&file, &before).unwrap();
        assert!(denied(site.deploy(&a).await).contains("was removed"));
        approve_by_phone(&mut site, &phone, deploy, Until).unwrap();
        assert!(denied(site.deploy(&a).await).contains("was removed"));
        assert_eq!(site.cloud.account().deployment_count(), 1);
    }

    #[tokio::test]
    async fn a_new_master_password_forgets_the_phones() {
        let mut site = Site::new().await;
        let owner = CallerContext::owner();
        pair(&mut site, &FakePhone::new("https://desk.example.ts.net"));
        assert_eq!(site.engine.trusted_phones(owner).unwrap().len(), 1);
        site.engine.rekey(PASSWORD, "another-password-1").unwrap();
        assert!(site.engine.phones(owner).unwrap().is_empty());
    }

    #[tokio::test]
    async fn phones_are_the_owners_business_and_stop_with_everything_else() {
        let mut site = Site::new().await;
        let (a, owner) = (agent("a"), CallerContext::owner());
        let phone = FakePhone::new("https://desk.example.ts.net");
        let paired = pair(&mut site, &phone);
        denied(site.engine.pair_phone(&a, &paired));
        denied(site.engine.remove_phone(&a, &paired.id));
        denied(site.engine.phones(&a));
        let deploy = OperationScope::deploy(&site.target);
        let id = site.request(&a, deploy.clone());
        let shown = site.engine.approval(owner, &id).unwrap();
        denied(site.engine.unsigned_approval(&a, &shown, Once, 30));
        for minutes in [0, 61] {
            let asked = site.engine.unsigned_approval(owner, &shown, Until, minutes);
            assert!(asked.is_err(), "{minutes}");
        }
        // The target changed after the request.
        let reviewed = site.target.clone();
        site.target.output_dir = "public".into();
        site.register();
        let stale = site.engine.unsigned_approval(owner, &shown, Once, 30);
        assert!(stale.unwrap_err().to_string().contains("target changed"));
        site.target = reviewed;
        site.register();

        // Signed, but the owner stopped everything before it arrived.
        let approval = site
            .engine
            .unsigned_approval(owner, &shown, Once, 30)
            .unwrap();
        let assertion = phone.sign(&crate::phone::encode(&approval.challenge().unwrap()));
        site.engine.kill(owner).unwrap();
        assert!(site
            .engine
            .approve_on_phone(owner, &approval, &assertion)
            .is_err());
        site.engine.reopen_after_killswitch(PASSWORD).unwrap();
        // The request was withdrawn by the stop.
        assert!(site
            .engine
            .approve_on_phone(owner, &approval, &assertion)
            .is_err());
        denied(site.deploy(&a).await);
    }

    #[tokio::test]
    async fn a_deny_rule_beats_a_grant_and_an_approval() {
        let mut site = Site::new().await;
        let a = agent("a");
        site.approve(&a, OperationScope::deploy(&site.target), Until);
        site.grant("a", &[Operation::Deploy]);
        site.deploy(&a).await.unwrap();
        site.engine
            .update_owner_policy(|agents| {
                crate::policy::deny_operation(agents, "a", Operation::Deploy, Some(VAULT))
            })
            .unwrap();
        assert!(!denied(site.deploy(&a).await).contains("approval_request"));
        // A request for something no approval can allow is refused at once.
        denied(
            site.engine
                .request_approval(&a, OperationScope::deploy(&site.target), None),
        );
    }

    #[tokio::test]
    async fn a_grant_limited_to_a_target_and_a_time_authorizes_only_that() {
        let mut site = Site::new().await;
        let a = agent("a");
        let start = at("2026-12-22T10:00:00Z");
        site.engine.set_clock(Some(start));
        site.engine
            .update_owner_policy(|agents| {
                crate::policy::add_scoped_grant(
                    agents,
                    "a",
                    crate::policy::ScopedGrant {
                        operation: Operation::Deploy,
                        vault: VAULT.into(),
                        targets: vec!["site".into()],
                        expires_at: Some("2026-12-22T11:00:00Z".into()),
                    },
                )
            })
            .unwrap();
        site.deploy(&a).await.unwrap();
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.allowed_by, DecisionBasis::ScopedGrant);

        let mut other = site.target.clone();
        other.id = "other-site".into();
        site.engine
            .store
            .save_deployment_targets(&[site.target.clone(), other.clone()])
            .unwrap();
        denied(site.engine.deploy_target(&other, &a).await);

        site.engine.set_clock(Some(at("2026-12-22T11:00:00Z")));
        assert!(denied(site.deploy(&a).await).contains("expired"));
    }

    #[tokio::test]
    async fn copies_and_worker_secrets_can_be_approved_one_at_a_time() {
        let mut site = Site::new().await;
        site.cloud
            .account()
            .workers
            .insert("api".into(), Default::default());
        let a = agent("a");
        let engine_scope =
            VaultEngine::vercel_sync_scope(VAULT, "DATABASE_URL", "web", "DB", "preview", None)
                .unwrap();
        site.approve(&a, engine_scope, Once);
        let production = site
            .engine
            .sync_vercel_env(
                VAULT,
                "DATABASE_URL",
                "web",
                Some("DB"),
                "production",
                None,
                &a,
            )
            .await;
        assert!(denied(production).contains("environment was 'preview', is 'production'"));
        let preview = site
            .engine
            .sync_vercel_env(
                VAULT,
                "DATABASE_URL",
                "web",
                Some("DB"),
                "preview",
                None,
                &a,
            )
            .await
            .unwrap();
        assert!(!preview.contains(DB_URL));
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.verification, Some(Verification::Accepted));
        assert_eq!(
            site.cloud.account().vercel_env.iter().collect::<Vec<_>>(),
            ["web/preview/DB"]
        );

        let set = |name: &str| VaultEngine::worker_secret_scope(VAULT, "set", "api", Some(name));
        site.approve(&a, set("SESSION_KEY").unwrap(), Once);
        for (name, allowed) in [
            ("OTHER_KEY", false),
            ("SESSION_KEY", true),
            ("SESSION_KEY", false),
        ] {
            let result = site
                .engine
                .worker_secrets(VAULT, "api", "set", Some(name), Some("synthetic"), &a)
                .await;
            assert_eq!(result.is_ok(), allowed, "{name}: {result:?}");
        }
        // Deleting is a different operation from setting.
        let delete = site
            .engine
            .worker_secrets(VAULT, "api", "delete", Some("SESSION_KEY"), None, &a)
            .await;
        denied(delete);
        assert!(site.cloud.account().workers["api"].contains("SESSION_KEY"));
        assert!(!site.store_text().contains("synthetic"));
    }

    #[tokio::test]
    async fn a_provider_refusal_of_a_worker_secret_is_a_failed_receipt() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::CfWrite]);
        let result = site
            .engine
            .worker_secrets(
                VAULT,
                "missing",
                "set",
                Some("K"),
                Some("synthetic"),
                &agent("a"),
            )
            .await
            .unwrap();
        assert_eq!(result.status, 404);
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.state, OperationState::Failed);
        assert_eq!(receipt.error_code.as_deref(), Some("cloudflare_error"));
    }

    #[tokio::test]
    async fn an_export_can_be_approved_once_and_a_vault_deletion_never() {
        let mut site = Site::new().await;
        let a = agent("a");
        denied(site.engine.export_encrypted(VAULT, &a));
        site.approve(&a, OperationScope::export_encrypted(VAULT), Once);
        site.engine.export_encrypted(VAULT, &a).unwrap();
        denied(site.engine.export_encrypted(VAULT, &a));

        // No tool asks for these, so nobody is told that asking would help.
        denied(site.engine.delete_vault(VAULT, &a));
        let asked = site
            .engine
            .request_approval(&a, OperationScope::delete_vault(VAULT), None);
        denied(asked);
        for op in [
            Operation::DeleteVault,
            Operation::ReadValue,
            Operation::Admin,
        ] {
            let decision = site.engine.policy.decide(&a, op, VAULT, None);
            assert!(!decision.allowed && !decision.approval_can_help, "{op:?}");
        }
    }

    #[tokio::test]
    async fn a_script_that_publishes_needs_deploy_and_a_clean_build() {
        let mut site = Site::new().await;
        let a = agent("a");
        site.write(
            "package.json",
            r#"{"scripts":{"wrangler:pages-deploy":"wrangler pages deploy dist"}}"#,
        );
        site.config("name = \"site\"\npages_build_output_dir = \"dist\"\n");
        let ran = site.store.join("ran");
        site.fake_program("npm", &format!("echo ran >> '{}'", ran.display()));
        let target = site.target.clone();
        let exec = async |site: &mut Site| {
            site.engine
                .exec_target_script(&target, "wrangler:pages-deploy", Some("DEPLOY"), &a)
                .await
        };

        site.grant("a", &[Operation::Run]);
        let refused = denied(exec(&mut site).await);
        assert!(refused.contains("'deploy'"), "{refused}");

        site.grant("a", &[Operation::Deploy]);
        site.write("dist/app.js", &format!("const url = '{DB_URL}';"));
        let leaking = exec(&mut site).await.unwrap_err().to_string();
        assert!(!leaking.contains(DB_URL), "{leaking}");
        assert!(!ran.exists(), "the script must not start");

        site.write("dist/app.js", "const url = location.origin;");
        exec(&mut site).await.unwrap();
        assert!(ran.exists());
        // Vaultly did not check what the script published, and says so.
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.verification, Some(Verification::ExitCodeOnly));
        assert!(receipt.provider_change_attempted);
    }

    #[tokio::test]
    async fn reports_and_denials_say_what_the_agent_can_do_next() {
        let mut site = Site::new().await;
        let a = agent("a");
        denied(site.deploy(&a).await);
        let denial = site.engine.take_last_denial().unwrap();
        assert_eq!(denial.target.as_deref(), Some("site"));
        assert!(denial.approval_can_help);
        assert_eq!(
            denial.owner_command.as_deref(),
            Some("VAULTLY_HUMAN_MODE=1 vaultly policy grant a --op deploy --vault site-prod")
        );

        site.engine
            .update_owner_policy(|agents| {
                let grant = crate::policy::ScopedGrant {
                    operation: Operation::Deploy,
                    vault: VAULT.into(),
                    targets: vec!["site".into()],
                    expires_at: None,
                };
                crate::policy::add_scoped_grant(agents, "a", grant)?;
                crate::policy::deny_operation(agents, "a", Operation::Run, Some(VAULT))
            })
            .unwrap();
        let report = site.engine.permissions(&a, &[VAULT.into()]).unwrap();
        let vault = &report[0];
        assert_eq!(
            vault.allowed,
            ["list", "read_keys", "write", "delete", "cf_api"]
        );
        // `deploy` is granted for one target only, not for the vault.
        assert!(vault.owner_can_approve.contains(&"deploy"));
        assert!(vault.refused.contains(&"run") && vault.refused.contains(&"read_value"));
        assert_eq!(vault.targets[0].deploy, Access::Allowed);
        assert_eq!(vault.targets[0].run, Access::Refused);
        // The report is what the engine then does.
        site.deploy(&a).await.unwrap();
        let target = site.target.clone();
        denied(
            site.engine
                .exec_target_script(&target, "smoke", None, &a)
                .await,
        );
        let denial = site.engine.take_last_denial().unwrap();
        assert_eq!(denial.basis, DecisionBasis::DenyRule);
        assert!(!denial.approval_can_help);
    }

    #[tokio::test]
    async fn receipts_tell_denied_failed_and_done_apart_without_values() {
        let mut site = Site::new().await;
        let a = agent("a");
        denied(site.deploy(&a).await);
        site.grant("a", &[Operation::Deploy]);
        site.deploy(&a).await.unwrap();
        let done = site.engine.take_last_receipt().unwrap();
        site.cloud.account().deployment_stages = vec![("deploy", "failure")];
        site.deploy(&a).await.unwrap_err();
        // An owner's own operation leaves a receipt as well.
        site.engine
            .export_encrypted(VAULT, CallerContext::owner())
            .unwrap();

        let owner = CallerContext::owner();
        let all = site
            .engine
            .receipts(owner, &ReceiptFilter::default(), 50)
            .unwrap();
        assert!(all.chain_intact);
        let seen: Vec<(&str, OperationState)> = all
            .entries
            .iter()
            .map(|e| (e.caller.as_str(), e.state))
            .collect();
        assert_eq!(
            seen,
            [
                ("owner", OperationState::Succeeded),
                ("a", OperationState::Failed),
                ("a", OperationState::Succeeded),
                ("a", OperationState::Denied),
            ]
        );
        let text = serde_json::to_string(&all).unwrap();
        for hidden in [CF_TOKEN, DB_URL, crate::test_support::ACCOUNT, "\"true\""] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }

        let mut find = |filter: ReceiptFilter| {
            site.engine
                .receipts(owner, &filter, 50)
                .unwrap()
                .entries
                .len()
        };
        let any = ReceiptFilter::default;
        let one = ReceiptFilter {
            operation_id: Some(done.operation_id.clone()),
            ..any()
        };
        assert_eq!(find(one), 1);
        let failed = ReceiptFilter {
            state: Some(OperationState::Failed),
            ..any()
        };
        assert_eq!(find(failed), 1);
        let by_agent = ReceiptFilter {
            caller: Some("a".into()),
            operation: Some("deploy".into()),
            ..any()
        };
        assert_eq!(find(by_agent), 3);
        let elsewhere = ReceiptFilter {
            vault: Some("another-vault".into()),
            ..any()
        };
        assert_eq!(find(elsewhere), 0);
    }

    #[test]
    fn receipt_retry_filter_applies_before_paging_within_visible_vaults() {
        use crate::receipt::RetryFilter;
        let dir = crate::test_support::test_dir("receipt-retry");
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.store().init_vault(PASSWORD).unwrap();
        engine.unlock(PASSWORD).unwrap();
        let owner = CallerContext::owner();
        for vault in [VAULT, "other"] {
            engine.add_secret(vault, "TOKEN", CF_TOKEN, owner).unwrap();
        }

        // Exercise real receipt recording without contacting a provider.
        for (vault, attempted, unknown) in [
            (VAULT, true, false),
            (VAULT, false, false),
            (VAULT, true, true),
            ("other", true, false),
        ] {
            let scope = OperationScope {
                operation: Operation::Deploy,
                vault: vault.into(),
                target: Some("demo".into()),
                params: Default::default(),
            };
            let guard = engine
                .begin_operation(owner, scope, Purpose::Perform)
                .unwrap();
            if attempted {
                engine.note_provider_change();
            }
            if unknown {
                engine.note_outcome_unknown();
            }
            let result: Result<()> = engine.finish_operation(
                owner,
                guard,
                Err(VaultError::InvalidRequest("simulated failure".into())),
                |_| unreachable!(),
            );
            assert!(result.is_err());
        }
        denied(engine.export_encrypted(VAULT, &agent("limited")));
        engine.set_agent_policies([crate::AgentPolicy {
            name: "limited".into(),
            allowed_vaults: crate::AllowedVaults::List(vec![VAULT.into()]),
            ..Default::default()
        }]);
        let reader = agent("limited");
        let mut filter = ReceiptFilter {
            retry: Some(RetryFilter::CheckFirst),
            ..Default::default()
        };
        assert_eq!(
            engine
                .receipt_summary(owner, &filter)
                .unwrap()
                .total_matches,
            3
        );
        let summary = engine.receipt_summary(&reader, &filter).unwrap();
        assert_eq!(summary.total_matches, 2);
        assert_eq!(summary.retry.check_first, 2);
        let first = engine.receipts(&reader, &filter, 1).unwrap();
        assert_eq!(first.total_matches, 2);
        assert_eq!(first.next_offset, Some(1));
        assert_eq!(first.entries[0].state, OperationState::Unknown);
        filter.offset = 1;
        let second = engine.receipts(&reader, &filter, 1).unwrap();
        assert_eq!(second.next_offset, None);
        assert_eq!(second.entries[0].state, OperationState::Failed);
        assert_eq!(second.entries[0].receipt.as_ref().unwrap().vault, VAULT);
        filter.offset = 0;
        filter.state = Some(OperationState::Failed);
        assert_eq!(
            engine
                .receipt_summary(&reader, &filter)
                .unwrap()
                .total_matches,
            1
        );
        filter.retry = Some(RetryFilter::Safe);
        let safe = engine.receipts(&reader, &filter, 10).unwrap();
        assert_eq!(safe.total_matches, 1);
        assert!(
            !safe.entries[0]
                .receipt
                .as_ref()
                .unwrap()
                .provider_change_attempted
        );
        filter.retry = Some(RetryFilter::NoAdvice);
        assert_eq!(
            engine
                .receipt_summary(&reader, &filter)
                .unwrap()
                .total_matches,
            0
        );
        filter.state = None;
        let denied = engine.receipt_summary(&reader, &filter).unwrap();
        assert_eq!(denied.total_matches, 1);
        assert_eq!(denied.by_state["denied"], 1);
    }

    #[test]
    fn receipt_summary_separates_retry_advice_and_omits_identifiers() {
        let dir = crate::test_support::test_dir("receipt-summary");
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.store().init_vault(PASSWORD).unwrap();
        engine.unlock(PASSWORD).unwrap();
        let owner = CallerContext::owner();
        engine.add_secret(VAULT, "TOKEN", CF_TOKEN, owner).unwrap();
        engine.export_encrypted(VAULT, owner).unwrap();
        engine.export_encrypted(VAULT, owner).unwrap();
        denied(engine.export_encrypted(VAULT, &agent("limited")));
        let mut log = engine
            .receipts(owner, &ReceiptFilter::default(), 3)
            .unwrap();
        // Simulate two provider outcomes without making provider requests.
        for (entry, advice) in log.entries[1..]
            .iter_mut()
            .zip([RetryAdvice::Safe, RetryAdvice::CheckFirst])
        {
            let receipt = entry.receipt.as_mut().unwrap();
            receipt.state = OperationState::Failed;
            entry.state = OperationState::Failed;
            receipt.retry = Some(advice);
            receipt.provider_reference = Some("test-reference".into());
        }
        let mut interrupted = log.entries[1].clone();
        interrupted.receipt = None;
        interrupted.state = OperationState::Unknown;
        assert_eq!(
            interrupted.retry_category(),
            crate::receipt::RetryFilter::NoAdvice
        );
        log.entries.push(interrupted);
        log.total_matches += 1;
        log.chain_intact = false;
        let report = ReceiptSummary::from_complete_log(log);
        let data = serde_json::to_value(&report).unwrap();
        assert_eq!(
            data,
            serde_json::json!({
                "totalMatches": 4, "chainIntact": false,
                "byState": {"succeeded":0, "submitted":0, "unverified":0, "failed":2, "denied":1, "unknown":1},
                "retry": {"safe":1, "checkFirst":1, "noAdvice":2}
            })
        );
        let text = report.to_string();
        assert!(text.contains("integrity check failed"));
        assert!(text.contains("unknown outcome"));
        for hidden in [VAULT, CF_TOKEN, "limited", "test-reference"] {
            assert!(!text.contains(hidden));
        }
    }

    #[test]
    fn receipt_pages_count_only_visible_matches_and_keep_time_boundaries() {
        let dir = crate::test_support::test_dir("receipt-pages");
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.store().init_vault(PASSWORD).unwrap();
        engine.unlock(PASSWORD).unwrap();
        let owner = CallerContext::owner();
        engine.add_secret(VAULT, "TOKEN", CF_TOKEN, owner).unwrap();
        let start = at("2026-12-22T10:00:00Z");
        let end = at("2026-12-22T11:00:00Z");
        engine.set_clock(Some(start));
        engine.export_encrypted(VAULT, owner).unwrap();
        let earlier = engine.take_last_receipt().unwrap().operation_id;
        denied(engine.export_encrypted(VAULT, &agent("a")));
        engine.export_encrypted(VAULT, owner).unwrap();
        let later = engine.take_last_receipt().unwrap().operation_id;
        engine.set_clock(Some(end));
        engine.export_encrypted(VAULT, owner).unwrap();

        // The credential health report asks for the entire retained history.
        // A narrower TUI page must return the same prefix and total.
        let all = engine
            .receipts(owner, &ReceiptFilter::default(), usize::MAX)
            .unwrap();
        assert_eq!(all.entries.len(), 4);
        assert_eq!(all.total_matches, 4);
        assert_eq!(all.next_offset, None);
        let recent = engine
            .receipts(owner, &ReceiptFilter::default(), 2)
            .unwrap();
        assert_eq!(recent.entries, all.entries[..2]);
        assert_eq!(recent.total_matches, 4);
        assert_eq!(recent.next_offset, Some(2));

        let mut filter = ReceiptFilter {
            caller: Some("owner".into()),
            since: Some(start),
            before: Some(end),
            ..Default::default()
        };
        let first = engine.receipts(owner, &filter, 1).unwrap();
        let summary = engine.receipt_summary(owner, &filter).unwrap();
        assert_eq!(summary.total_matches, 2);
        assert_eq!(summary.by_state["succeeded"], 2);
        assert_eq!(summary.by_state["denied"], 0);
        assert_eq!(first.entries[0].operation_id.as_ref(), Some(&later));
        assert_eq!(first.total_matches, 2);
        assert_eq!(first.next_offset, Some(1));
        filter.offset = 1;
        assert!(engine.receipt_summary(owner, &filter).is_err());
        let second = engine.receipts(owner, &filter, 1).unwrap();
        assert_eq!(second.entries[0].operation_id.as_ref(), Some(&earlier));
        assert_eq!(second.total_matches, 2);
        assert_eq!(second.next_offset, None);
        filter.offset = usize::MAX;
        let past = engine.receipts(owner, &filter, 1).unwrap();
        assert!(past.entries.is_empty());
        assert_eq!(past.total_matches, 2);
        assert_eq!(past.next_offset, None);
        assert!(engine.receipts(owner, &filter, 0).is_err());
        filter.before = Some(start);
        assert!(engine.receipts(owner, &filter, 1).is_err());

        engine.set_agent_policies([crate::AgentPolicy {
            name: "limited".into(),
            allowed_vaults: crate::AllowedVaults::List(vec!["elsewhere".into()]),
            ..Default::default()
        }]);
        let hidden = engine
            .receipts(&agent("limited"), &ReceiptFilter::default(), 1)
            .unwrap();
        assert_eq!(hidden.total_matches, 0);
        assert_eq!(hidden.next_offset, None);
        assert_eq!(hidden.history_starts_at, None);
    }

    #[tokio::test]
    async fn an_agent_reads_receipts_only_for_vaults_it_may_list() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.deploy(&agent("a")).await.unwrap();
        site.engine
            .update_owner_policy(|agents| {
                agents.insert(
                    "b".into(),
                    serde_json::json!({"allowed_vaults": ["elsewhere"]}),
                );
                Ok(())
            })
            .unwrap();
        let count = |site: &mut Site, name: &str| {
            site.engine
                .receipts(&agent(name), &ReceiptFilter::default(), 50)
                .unwrap()
                .entries
                .len()
        };
        assert_eq!(count(&mut site, "a"), 1);
        assert_eq!(count(&mut site, "b"), 0);
    }
}
