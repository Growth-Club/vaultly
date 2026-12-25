//! What `vaultly platform send` tells a self-hosted Platform about finished
//! operations.
//!
//! An event is an id, a time and one line of text. `ActivityEvent::new`
//! builds that line from a fixed list of a receipt's fields: who, which
//! operation, target, vault, state and error code. The rest of a receipt stays
//! here, the names of credentials above all: nobody can tell from an event, or
//! from a missing one, that a credential is a [trap](super::traps).

use serde::Serialize;

use super::{AuditEntry, VaultEngine};
use crate::error::{Result, VaultError};
use crate::policy::CallerContext;
use crate::receipt::Receipt;
use crate::scrubber::Scrubber;

/// Longer names are cut, so that the line fits into the 256 bytes that the
/// Platform takes.
const NAME_MAX: usize = 52;
const CODE_MAX: usize = 24;

/// One finished operation, exactly as it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActivityEvent {
    /// The operation id. The Platform records each id once.
    pub id: String,
    /// When the operation ended, in seconds since 1970.
    pub ts: i64,
    pub label: String,
}

/// The operations that a Platform has not heard of.
#[derive(Debug)]
pub struct Activity {
    /// Oldest first.
    pub events: Vec<ActivityEvent>,
    /// Whether the audit log's hash chain verified.
    pub chain_intact: bool,
}

/// A name from the log, which a program of the same OS user can edit.
fn plain(name: &str, max: usize) -> String {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@');
    if name.is_empty() || !name.chars().all(allowed) {
        return "(invalid name)".into();
    }
    match name.get(..max) {
        Some(start) if name.len() > max => format!("{start}..."),
        _ => name.into(),
    }
}

impl ActivityEvent {
    fn new(caller: &str, receipt: &Receipt) -> Option<Self> {
        let id = &receipt.operation_id;
        let hex = id.strip_prefix("op_")?;
        if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let ended = chrono::DateTime::parse_from_rfc3339(&receipt.finished_at).ok()?;
        let mut label = format!(
            "{}: {}",
            plain(caller, NAME_MAX),
            plain(&receipt.operation, CODE_MAX)
        );
        if let Some(target) = &receipt.target {
            label += &format!(" {}", plain(target, NAME_MAX));
        }
        label += &format!(
            " in {}: {}",
            plain(&receipt.vault, NAME_MAX),
            receipt.state.as_str()
        );
        if let Some(code) = &receipt.error_code {
            label += &format!(" [{}]", plain(code, CODE_MAX));
        }
        Some(ActivityEvent {
            id: id.clone(),
            ts: ended.timestamp(),
            label,
        })
    }
}

impl VaultEngine {
    /// Owner-only: the operations that ended after `last_sent`, in the order of
    /// the audit log. All of them, when the log no longer holds that one.
    /// Refused as a whole when a line would hold a stored value.
    pub fn unsent_activity(
        &mut self,
        last_sent: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<Activity> {
        self.owner_only(ctx, "send activity to a Platform")?;
        if self.store.is_killed() {
            return Err(Self::killswitch_error());
        }
        let values = self.redaction_values()?;
        let mut events = Vec::new();
        for line in self.read_all_audit_lines() {
            let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) else {
                continue;
            };
            let Some(receipt) = &entry.receipt else {
                continue;
            };
            events.extend(ActivityEvent::new(
                entry.agent.as_deref().unwrap_or("owner"),
                receipt,
            ));
            if last_sent == Some(receipt.operation_id.as_str()) {
                events.clear();
            }
        }
        // Only the label has text that somebody chose. Short values would
        // match by chance in the digits of an id or a time.
        let values: Vec<&str> = values.iter().map(String::as_str).collect();
        let scrubber = Scrubber::new(&values);
        if let Some(event) = events.iter().find(|e| scrubber.scrub(&e.label) != e.label) {
            return Err(VaultError::Policy(format!(
                "The name of an agent, a vault or a target contains a stored value, so nothing was sent. To see which: vaultly receipts show {}",
                event.id
            )));
        }
        Ok(Activity {
            events,
            chain_intact: self.verify_audit_chain().is_ok_and(|bad| bad.is_empty()),
        })
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::*;
    use crate::approval::ApprovalMode::Once;
    use crate::engine::traps::TrapFormat;
    use crate::policy::{DecisionBasis, Operation};
    use crate::receipt::{OperationState, RetryAdvice, Verification};
    use crate::test_support::{agent, Site, ACCOUNT, CF_TOKEN, DB_URL, PASSWORD, VAULT};

    /// A receipt with a marker in every field that must stay here.
    fn receipt() -> Receipt {
        Receipt {
            operation_id: "op_0123456789abcdef".into(),
            operation: "deploy".into(),
            vault: "site-prod".into(),
            target: Some("site".into()),
            details: [
                ("key", "PRIVATE"),
                ("destination", "PRIVATE"),
                ("branch", "PRIVATE"),
            ]
            .map(|(name, value)| (name.into(), value.into()))
            .into(),
            allowed_by: DecisionBasis::Approval,
            approval_id: Some("PRIVATE".into()),
            state: OperationState::Failed,
            verification: Some(Verification::Partial),
            unverified: vec!["PRIVATE".into()],
            provider_change_attempted: true,
            provider_reference: Some("PRIVATE".into()),
            url: Some("https://PRIVATE.example".into()),
            started_at: "2026-12-25T10:00:00.000Z".into(),
            finished_at: "2026-12-25T10:01:00.000Z".into(),
            duration_ms: 60_000,
            error_code: Some("provider_error".into()),
            retry: Some(RetryAdvice::CheckFirst),
        }
    }

    #[test]
    fn an_event_holds_the_listed_fields_and_nothing_else() {
        let event = ActivityEvent::new("release-bot", &receipt()).unwrap();
        assert_eq!(
            serde_json::to_string(&event).unwrap(),
            r#"{"id":"op_0123456789abcdef","ts":1798192860,"label":"release-bot: deploy site in site-prod: failed [provider_error]"}"#
        );
    }

    #[test]
    fn every_line_fits_and_odd_names_are_left_out() {
        let long = "n".repeat(500);
        let mut odd = Receipt {
            operation: long.clone(),
            vault: long.clone(),
            target: Some(long.clone()),
            error_code: Some(long.clone()),
            ..receipt()
        };
        let label = ActivityEvent::new(&long, &odd).unwrap().label;
        assert!(label.len() <= 256, "{}", label.len());
        for (codes, _) in crate::capability::ERROR_CODES {
            assert!(codes.iter().all(|code| code.len() <= CODE_MAX), "{codes:?}");
        }
        for name in ["", "two\nlines", "ünicode", "a b", "https://x.example/?t=1"] {
            odd.target = Some(name.into());
            let label = ActivityEvent::new("owner", &odd).unwrap().label;
            assert!(label.contains(" (invalid name) in "), "{label}");
        }
        for id in ["", "op_", "op_0123456789abcdeg", "0123456789abcdef"] {
            odd.operation_id = id.into();
            assert_eq!(ActivityEvent::new("owner", &odd), None, "{id}");
        }
    }

    fn unsent(site: &mut Site, last: Option<&str>) -> Vec<ActivityEvent> {
        let activity = site.engine.unsent_activity(last, CallerContext::owner());
        let activity = activity.unwrap();
        assert!(activity.chain_intact);
        activity.events
    }

    #[tokio::test]
    async fn only_what_ended_since_the_last_time_is_listed() {
        let mut site = Site::new().await;
        // A refusal has no receipt.
        site.deploy(&agent("a")).await.unwrap_err();
        assert_eq!(unsent(&mut site, None), []);
        site.grant("a", &[Operation::Deploy]);
        for _ in 0..3 {
            site.deploy(&agent("a")).await.unwrap();
        }
        let all = unsent(&mut site, None);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].label, "a: deploy site in site-prod: succeeded");
        assert_eq!(unsent(&mut site, Some(&all[0].id)), all[1..]);
        assert_eq!(unsent(&mut site, Some(&all[2].id)), []);
        // The log was rotated since, or the note about it was changed.
        assert_eq!(unsent(&mut site, Some("op_gone")), all);

        let error = site.engine.unsent_activity(None, &agent("a")).unwrap_err();
        assert_eq!(error.code(), "policy_denied");
    }

    #[tokio::test]
    async fn a_stored_value_in_a_name_stops_everything() {
        let mut site = Site::new().await;
        let owner = CallerContext::owner();
        site.deploy(owner).await.unwrap();
        let sent = serde_json::to_string(&unsent(&mut site, None)).unwrap();
        for private in [CF_TOKEN, DB_URL, ACCOUNT, "pages.dev", "11111111"] {
            assert!(!sent.contains(private), "{sent}");
        }
        let id = unsent(&mut site, None)[0].id.clone();
        site.engine
            .add_secret(VAULT, "ODD", "site-prod", owner)
            .unwrap();
        let error = site.engine.unsent_activity(None, owner).unwrap_err();
        assert!(error.to_string().contains(&id), "{error}");
        assert!(!error.to_string().contains("site-prod"), "{error}");
        // What was sent earlier is not looked at again.
        assert_eq!(unsent(&mut site, Some(&id)), []);
        site.engine.lock(owner);
        assert!(site.engine.unsent_activity(None, owner).is_err());
        site.engine.unlock(PASSWORD).unwrap();
        std::fs::write(site.store.join("killswitch"), "").unwrap();
        assert!(site.engine.unsent_activity(Some(&id), owner).is_err());
    }

    /// An agent copies a trap and then a real credential. The Platform hears the
    /// same about both.
    #[tokio::test]
    async fn an_event_does_not_show_that_a_trap_was_used() {
        const TRAP: &str = "PAYMENTS_KEY";
        let mut site = Site::new().await;
        let (owner, bot) = (CallerContext::owner(), agent("a"));
        site.engine
            .add_trap(VAULT, TRAP, TrapFormat::Stripe, None, owner)
            .unwrap();
        site.engine
            .add_secret(VAULT, "RENDER_API_KEY", "marker-render-token-0005", owner)
            .unwrap();
        for key in [TRAP, "DATABASE_URL"] {
            let to = "render:srv-abc123";
            let scope = VaultEngine::secret_copy_scope(VAULT, key, to, key, None).unwrap();
            site.approve(&bot, scope, Once);
            site.engine
                .copy_secret(VAULT, key, to, None, None, &bot)
                .await
                .unwrap();
        }
        assert!(!site.engine.traps(owner).unwrap()[0].uses.is_empty());
        let events = unsent(&mut site, None);
        let labels: Vec<&str> = events.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels, ["a: secret_sync in site-prod: succeeded"; 2]);
    }
}
