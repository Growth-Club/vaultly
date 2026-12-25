//! Receipts: what one consequential operation did, in metadata only.
//!
//! A receipt is written to the hash-chained audit log when a deploy,
//! maintenance script, outbound copy, Worker secret change, encrypted export
//! or vault deletion ends, whatever the outcome. It answers: who asked, what
//! allowed it, what was changed, what the provider confirmed, and whether it
//! is safe to try again. It holds identifiers only: never a credential value,
//! command line, environment, provider body or authorization header.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::policy::DecisionBasis;

/// How an operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// It finished, and everything Vaultly can check about it holds.
    Succeeded,
    /// The provider accepted it but was still processing when Vaultly
    /// stopped waiting. Not a success yet.
    Submitted,
    /// It ran, but some checks of the result could not be completed.
    Unverified,
    /// It did not complete. See `error_code` and `provider_change_attempted`.
    Failed,
    /// Vaultly refused it before anything was changed. A refusal at the
    /// start leaves no receipt; it is read from the log's denial entries.
    Denied,
    /// The log shows it started but holds no outcome: the process ended
    /// early, it is still running, or the outcome could not be written. Or
    /// the provider's answer was lost, and it did not say afterwards what it
    /// had done.
    Unknown,
}

impl OperationState {
    pub const ALL: [OperationState; 6] = [
        OperationState::Succeeded,
        OperationState::Submitted,
        OperationState::Unverified,
        OperationState::Failed,
        OperationState::Denied,
        OperationState::Unknown,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            OperationState::Succeeded => "succeeded",
            OperationState::Submitted => "submitted",
            OperationState::Unverified => "unverified",
            OperationState::Failed => "failed",
            OperationState::Denied => "denied",
            OperationState::Unknown => "unknown",
        }
    }

    pub fn parse(name: &str) -> Option<OperationState> {
        Self::ALL.into_iter().find(|state| state.as_str() == name)
    }
}

/// What the claimed result rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// Read back from the provider after the change.
    Confirmed,
    /// The provider acknowledged the write. It never returns the stored
    /// value, so there is nothing to read back.
    Accepted,
    /// Some checks could not be completed; `unverified` names them.
    Partial,
    /// The provider was still processing.
    Pending,
    /// A repository script exited with code 0. Vaultly did not check what
    /// the script did.
    ExitCodeOnly,
    /// No check exists for this kind of target.
    NotChecked,
}

impl Verification {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verification::Confirmed => "confirmed",
            Verification::Accepted => "accepted",
            Verification::Partial => "partial",
            Verification::Pending => "pending",
            Verification::ExitCodeOnly => "exit_code_only",
            Verification::NotChecked => "not_checked",
        }
    }
}

/// Whether running the same operation again is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryAdvice {
    /// Nothing was changed at the provider, or repeating the change has the
    /// same result as doing it once.
    Safe,
    /// The provider may have acted. Look at the current state first.
    CheckFirst,
}

/// One operation's record. See the module documentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub operation_id: String,
    /// Policy operation name, such as `deploy` or `github_sync`.
    pub operation: String,
    pub vault: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Identifiers that describe the operation: provider, project, branch,
    /// script, destination, revision.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
    /// What allowed it: a grant, the owner, or an approval.
    pub allowed_by: DecisionBasis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    pub state: OperationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
    /// Checks of the result that could not be completed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified: Vec<String>,
    /// Whether a change was sent to a provider (or a credentialed script
    /// started) before the operation ended.
    pub provider_change_attempted: bool,
    /// The provider's own id for the result, such as a deployment id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Present when the operation did not fully succeed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RetryAdvice>,
}

impl Receipt {
    /// One line for a person, also used as the audit entry's text.
    pub fn summary(&self) -> String {
        let subject = self
            .target
            .as_deref()
            .or_else(|| self.details.get("destination").map(String::as_str))
            .unwrap_or(&self.vault);
        let mut text = format!("{} {subject}: {}", self.operation, self.state.as_str());
        if let Some(verification) = self.verification {
            text.push_str(&format!(" ({})", verification.as_str()));
        }
        if let Some(code) = &self.error_code {
            text.push_str(&format!(" [{code}]"));
        }
        text
    }
}

/// A receipt together with who caused it, as read back from the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptEntry {
    pub operation_id: Option<String>,
    pub at: String,
    /// Agent identity, or `owner`.
    pub caller: String,
    pub state: OperationState,
    pub summary: String,
    /// Absent for denials and operations without a recorded outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Receipt>,
}

/// Receipts plus how far they can be trusted to be complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptLog {
    /// Newest first.
    pub entries: Vec<ReceiptEntry>,
    /// Time of the oldest audit entry still on disk. Older history was
    /// rotated out, so an operation from before it is not listed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_starts_at: Option<String>,
    /// Whether the audit log's hash chain verified when it was read.
    pub chain_intact: bool,
}

/// Which receipts to return. Every set field must match.
#[derive(Debug, Clone, Default)]
pub struct ReceiptFilter {
    pub operation_id: Option<String>,
    pub vault: Option<String>,
    pub target: Option<String>,
    pub operation: Option<String>,
    pub caller: Option<String>,
    pub state: Option<OperationState>,
    pub since: Option<chrono::DateTime<chrono::Utc>>,
}
