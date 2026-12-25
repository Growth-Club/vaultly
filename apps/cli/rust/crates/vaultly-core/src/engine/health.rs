//! Credential health: expiry, age and what depends on each credential.
//! Names and dates only.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

use super::copies::Service;
use super::{target_credential_keys, VaultEngine};
use crate::crypto::SecretMeta;
use crate::deploy::DeploymentTarget;
use crate::error::Result;
use crate::policy::{CallerContext, Operation, SyncRule};
use crate::receipt::{OperationState, Receipt, ReceiptFilter};

/// A credential that expires within this many days counts as expiring soon,
/// in every interface.
pub const EXPIRING_SOON_DAYS: i64 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryState {
    Expired,
    ExpiringSoon,
    Valid,
    NoExpiry,
}

impl ExpiryState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExpiryState::Expired => "expired",
            ExpiryState::ExpiringSoon => "expiring_soon",
            ExpiryState::Valid => "valid",
            ExpiryState::NoExpiry => "no_expiry",
        }
    }

    /// An expiry date that cannot be read counts as expired, as it does
    /// wherever the credential is used.
    pub fn of(meta: &SecretMeta, now: DateTime<Utc>) -> Self {
        match meta.expires_at.as_deref() {
            None if meta.expired => ExpiryState::Expired,
            None => ExpiryState::NoExpiry,
            Some(at) => match DateTime::parse_from_rfc3339(at) {
                Ok(at) if at > now + Duration::days(EXPIRING_SOON_DAYS) => ExpiryState::Valid,
                Ok(at) if at > now => ExpiryState::ExpiringSoon,
                _ => ExpiryState::Expired,
            },
        }
    }
}

/// Something that uses a credential, or holds a copy of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Dependent {
    /// `target`, `github`, `vercel` or the id of a [`Service`].
    pub kind: &'static str,
    /// Target id, repository or project.
    pub name: String,
    /// Name of the copy at the destination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copied_as: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
}

impl std::fmt::Display for Dependent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.kind {
            "target" => "deployment target",
            "github" => "GitHub",
            other => Service::from_id(other).map_or("Vercel", Service::name),
        };
        write!(f, "{kind} {}", self.name)?;
        if let Some(name) = &self.copied_as {
            write!(f, " as {name}")?;
        }
        match &self.environment {
            Some(environment) => write!(f, " ({environment})"),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialHealth {
    pub vault: String,
    pub key: String,
    pub state: ExpiryState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Whole days until expiry; negative when it has passed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_left: Option<i64>,
    /// Days since the stored value last changed. Absent for a credential
    /// migrated from a format without dates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_days: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub used_by: Vec<Dependent>,
}

/// Whether a copy at a provider still matches the vault, as far as Vaultly's
/// own records show. Providers do not let anyone read the value back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyState {
    /// Copied after the credential last changed.
    UpToDate,
    /// The credential changed after the last recorded copy.
    OutOfDate,
    /// The audit log holds no successful copy. It may have rotated out.
    NoRecord,
    /// The credential is not in the vault.
    SourceMissing,
}

impl CopyState {
    pub fn as_str(&self) -> &'static str {
        match self {
            CopyState::UpToDate => "up_to_date",
            CopyState::OutOfDate => "out_of_date",
            CopyState::NoRecord => "no_record",
            CopyState::SourceMissing => "source_missing",
        }
    }
}

/// One outbound copy and when it last succeeded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyStatus {
    pub vault: String,
    pub key: String,
    pub destination: Dependent,
    pub state: CopyState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_copied_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_changed_at: Option<String>,
}

/// A place Vaultly may copy, or has copied, one credential to.
struct KnownCopy {
    vault: String,
    key: String,
    destination: Dependent,
    team: Option<String>,
    last_copied_at: Option<String>,
}

impl KnownCopy {
    fn from_rule(rule: SyncRule) -> Self {
        let named = rule
            .destination
            .split_once(':')
            .and_then(|(id, place)| Some((Service::from_id(id)?.id(), place.to_string())));
        let (kind, name) = named.unwrap_or_else(|| {
            let github = rule.destination.contains('/');
            (if github { "github" } else { "vercel" }, rule.destination)
        });
        KnownCopy {
            destination: Dependent {
                kind,
                name,
                copied_as: Some(rule.name.unwrap_or_else(|| rule.key.clone())),
                environment: rule.environment,
            },
            vault: rule.vault,
            key: rule.key,
            team: rule.team,
            last_copied_at: None,
        }
    }

    /// The copy a successful sync receipt records.
    fn from_receipt(receipt: Receipt) -> Option<Self> {
        let mut details = receipt.details;
        let destination = details.remove("destination")?;
        let (kind, name) = destination.split_once(':')?;
        Some(KnownCopy {
            destination: Dependent {
                kind: match kind {
                    "github" => "github",
                    "vercel" => "vercel",
                    other => Service::from_id(other)?.id(),
                },
                name: name.to_string(),
                copied_as: Some(details.remove("name")?),
                environment: details.remove("environment"),
            },
            vault: receipt.vault,
            key: details.remove("key")?,
            team: details.remove("team"),
            last_copied_at: Some(receipt.started_at),
        })
    }

    fn same_place(&self, other: &KnownCopy) -> bool {
        (&self.vault, &self.key, &self.destination, &self.team)
            == (&other.vault, &other.key, &other.destination, &other.team)
    }
}

impl VaultEngine {
    /// Vaults whose credential names the caller may read, out of those it
    /// may list. One charged call.
    pub(super) fn readable_vaults(&mut self, ctx: &CallerContext) -> Result<Vec<String>> {
        let mut vaults = self.list_vaults(ctx)?;
        vaults.retain(|v| self.policy.authorize(ctx, Operation::ReadKeys, v).is_ok());
        Ok(vaults)
    }

    /// Copies the policy authorizes (an agent's own rules, everyone's for
    /// the owner) and copies the audit log shows were made, for `vaults`.
    fn known_copies(&mut self, ctx: &CallerContext, vaults: &[String]) -> Vec<KnownCopy> {
        let entries = if Self::is_agent(ctx) {
            vec![self.policy.entry_for(ctx).clone()]
        } else {
            self.policy.policy_summaries()
        };
        let filter = ReceiptFilter {
            state: Some(OperationState::Succeeded),
            ..Default::default()
        };
        let made = self.receipt_log(Some(vaults), &filter, usize::MAX).entries;
        let candidates = entries
            .into_iter()
            .flat_map(|entry| entry.sync_rules)
            .map(KnownCopy::from_rule)
            // Newest first, so the first receipt for a place is the last copy.
            .chain(
                made.into_iter()
                    .filter_map(|entry| KnownCopy::from_receipt(entry.receipt?)),
            );
        let mut copies: Vec<KnownCopy> = Vec::new();
        for copy in candidates.filter(|copy| vaults.contains(&copy.vault)) {
            match copies.iter_mut().find(|known| known.same_place(&copy)) {
                Some(known) if known.last_copied_at.is_none() => {
                    known.last_copied_at = copy.last_copied_at
                }
                Some(_) => {}
                None => copies.push(copy),
            }
        }
        copies
    }

    /// Everything that needs attention when `key` of `vault` changes.
    fn uses(
        targets: &[DeploymentTarget],
        copies: &[KnownCopy],
        vault: &str,
        key: &str,
    ) -> Vec<Dependent> {
        let targets = targets
            .iter()
            .filter(|t| t.vault == vault && target_credential_keys(t).contains(&key))
            .map(|t| Dependent {
                kind: "target",
                name: t.id.clone(),
                copied_as: None,
                environment: None,
            });
        let copies = copies
            .iter()
            .filter(|c| c.vault == vault && c.key == key)
            .map(|c| c.destination.clone());
        targets.chain(copies).collect()
    }

    /// What uses `key` of `vault`, or holds a copy of it. Front ends show it
    /// after the credential changed; the caller has already been authorized
    /// for the vault.
    pub fn dependents(&mut self, ctx: &CallerContext, vault: &str, key: &str) -> Vec<Dependent> {
        let copies = self.known_copies(ctx, &[vault.to_string()]);
        let targets = self.store.load_deployment_targets().unwrap_or_default();
        Self::uses(&targets, &copies, vault, key)
    }

    /// Copies of `keys` that Vaultly made and that are therefore older than
    /// the vault, now that these credentials have just changed.
    pub(super) fn outdated_copies(
        &mut self,
        ctx: &CallerContext,
        vault: &str,
        keys: &[String],
    ) -> Vec<Dependent> {
        self.known_copies(ctx, &[vault.to_string()])
            .into_iter()
            .filter(|copy| copy.last_copied_at.is_some() && keys.contains(&copy.key))
            .map(|copy| copy.destination)
            .collect()
    }

    /// Expiry, age and dependents of every credential the caller may see,
    /// the most urgent first. `vault` limits it to one vault.
    pub fn credential_health(
        &mut self,
        ctx: &CallerContext,
        vault: Option<&str>,
    ) -> Result<Vec<CredentialHealth>> {
        let vaults = match vault {
            Some(vault) => {
                self.op(ctx, Operation::ReadKeys, vault)?;
                vec![vault.to_string()]
            }
            None => self.readable_vaults(ctx)?,
        };
        let key = self.require_unlocked_copy()?;
        let now = self.now();
        let copies = self.known_copies(ctx, &vaults);
        let targets = self.store.load_deployment_targets()?;
        let mut out = Vec::new();
        for vault in vaults {
            for meta in self.store.get_secret_meta(&vault, &key)?.into_values() {
                let days = |at: &str| {
                    DateTime::parse_from_rfc3339(at)
                        .ok()
                        .map(|at| at.with_timezone(&Utc) - now)
                };
                out.push(CredentialHealth {
                    state: ExpiryState::of(&meta, now),
                    days_left: meta
                        .expires_at
                        .as_deref()
                        .and_then(days)
                        .map(|left| left.num_seconds().div_euclid(86_400)),
                    age_days: (!meta.unknown_timestamps)
                        .then(|| days(&meta.updated_at))
                        .flatten()
                        .map(|left| (-left).num_days().max(0)),
                    used_by: Self::uses(&targets, &copies, &vault, &meta.key),
                    vault: vault.clone(),
                    key: meta.key,
                    expires_at: meta.expires_at,
                });
            }
        }
        out.sort_by(|a, b| {
            (a.state, a.days_left, &a.vault, &a.key).cmp(&(b.state, b.days_left, &b.vault, &b.key))
        });
        Ok(out)
    }

    /// How many credentials of `vaults` are expired, and how many expire
    /// soon, among those the caller may see. For status lines: not charged.
    pub fn expiry_counts(
        &mut self,
        ctx: &CallerContext,
        vaults: &[String],
    ) -> Result<(usize, usize)> {
        let key = self.require_unlocked_copy()?;
        let now = self.now();
        let (mut expired, mut soon) = (0, 0);
        for vault in vaults {
            if !self.policy_allows(ctx, Operation::ReadKeys, vault) {
                continue;
            }
            for meta in self.store.get_secret_meta(vault, &key)?.values() {
                match ExpiryState::of(meta, now) {
                    ExpiryState::Expired => expired += 1,
                    ExpiryState::ExpiringSoon => soon += 1,
                    _ => {}
                }
            }
        }
        Ok((expired, soon))
    }

    /// Every known outbound copy: when it last succeeded, and whether the
    /// credential has changed since.
    pub fn copy_status(&mut self, ctx: &CallerContext) -> Result<Vec<CopyStatus>> {
        let vaults = self.readable_vaults(ctx)?;
        let key = self.require_unlocked_copy()?;
        let mut out = Vec::new();
        for copy in self.known_copies(ctx, &vaults) {
            let source_changed_at = self
                .store
                .get_secret_meta(&copy.vault, &key)?
                .get(&copy.key)
                .map(|meta| meta.updated_at.clone());
            let time = |at: &Option<String>| {
                at.as_deref()
                    .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
            };
            let state = match (&source_changed_at, time(&copy.last_copied_at)) {
                (None, _) => CopyState::SourceMissing,
                (_, None) => CopyState::NoRecord,
                (_, Some(copied)) => match time(&source_changed_at) {
                    Some(changed) if changed <= copied => CopyState::UpToDate,
                    _ => CopyState::OutOfDate,
                },
            };
            out.push(CopyStatus {
                vault: copy.vault,
                key: copy.key,
                destination: copy.destination,
                state,
                last_copied_at: copy.last_copied_at,
                source_changed_at,
            });
        }
        Ok(out)
    }
}
