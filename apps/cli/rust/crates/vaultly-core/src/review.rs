//! Review of the owner's agent policy: what a person would want to know
//! about it that a file which loads without an error does not say.

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::deploy::DeploymentTarget;
use crate::policy::{
    is_known_agent_identity, AgentPolicy, AllowedOperations, AllowedVaults, Operation,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// The entry does not do what it seems to say, or allows more than it
    /// probably should.
    Warning,
    /// Worth knowing; nothing is wrong.
    Note,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub agent: String,
    pub message: String,
}

/// What exists besides the policy file.
pub struct Known<'a> {
    pub identities: &'a [String],
    pub vaults: &'a [String],
    pub targets: &'a [DeploymentTarget],
    pub now: DateTime<Utc>,
}

/// `unscoped`: entries that omit `allowed_vaults`.
pub fn review(agents: &[AgentPolicy], unscoped: &[String], known: &Known<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    for policy in agents {
        let mut add = |severity, message: String| {
            out.push(Finding {
                severity,
                agent: policy.name.clone(),
                message,
            });
        };
        if policy.name != "*"
            && !is_known_agent_identity(&policy.name)
            && !known.identities.contains(&policy.name)
        {
            add(
                Severity::Warning,
                format!(
                    "no caller has this identity yet; it takes effect once an MCP server runs with `vaultly mcp --agent {}`",
                    policy.name
                ),
            );
        }
        if policy.blocked {
            add(
                Severity::Note,
                "blocked: its grants have no effect until it is unblocked".into(),
            );
        }
        if unscoped.contains(&policy.name) {
            add(
                Severity::Warning,
                "allowed_vaults is missing, so only its per-vault grants apply".into(),
            );
        }
        check_names(policy, known, &mut add);
        check_grants(policy, known.now, &mut add);
        check_copies(policy, &mut add);
    }
    out.sort_by_key(|finding| finding.severity);
    out
}

/// Vault and target names that do not exist.
fn check_names(policy: &AgentPolicy, known: &Known<'_>, add: &mut impl FnMut(Severity, String)) {
    let listed: &[String] = match &policy.allowed_vaults {
        AllowedVaults::All => &[],
        AllowedVaults::List(vaults) => vaults,
    };
    let mut vaults: Vec<&str> = listed
        .iter()
        .chain(policy.vault_operations.keys())
        .chain(policy.vault_roles.keys())
        .chain(policy.denied_operations.keys())
        .map(String::as_str)
        .chain(policy.scoped_grants.iter().map(|g| g.vault.as_str()))
        .chain(policy.sync_rules.iter().map(|r| r.vault.as_str()))
        .filter(|name| *name != "*" && !known.vaults.iter().any(|v| v == name))
        .collect();
    vaults.sort_unstable();
    vaults.dedup();
    for vault in vaults {
        add(
            Severity::Warning,
            format!("there is no vault '{vault}'; a vault created with that name later would be covered"),
        );
    }
    for grant in &policy.scoped_grants {
        // Their targets are roles at a provider, not deployment targets.
        if grant.operation.needs_named_target() {
            continue;
        }
        for id in &grant.targets {
            let message = match known.targets.iter().find(|target| &target.id == id) {
                Some(target) if target.vault == grant.vault => continue,
                Some(target) => format!(
                    "the grant for target '{id}' names vault '{}', but the target uses '{}', so it allows nothing",
                    grant.vault, target.vault
                ),
                None => format!("there is no deployment target '{id}'"),
            };
            add(Severity::Warning, message);
        }
    }
}

/// Grants that are wide, over, or cancelled out.
fn check_grants(policy: &AgentPolicy, now: DateTime<Utc>, add: &mut impl FnMut(Severity, String)) {
    let everywhere = |op: Operation| match &policy.allowed_operations {
        AllowedOperations::All => true,
        AllowedOperations::List(ops) => ops.contains(&op),
    };
    if policy.allowed_operations == AllowedOperations::All {
        add(
            Severity::Warning,
            "every operation is granted, including ones added in later versions; name the needed ones instead".into(),
        );
    } else if policy.allowed_vaults == AllowedVaults::All {
        let wide: Vec<&str> = [
            Operation::Deploy,
            Operation::Run,
            Operation::CfWrite,
            Operation::ExportEncrypted,
            Operation::DeleteVault,
        ]
        .into_iter()
        .filter(|op| everywhere(*op))
        .map(|op| op.as_str())
        .collect();
        if !wide.is_empty() {
            add(
                Severity::Warning,
                format!(
                    "granted on every vault, including later ones: {}. `vaultly policy grant --vault` limits it to one",
                    wide.join(", ")
                ),
            );
        }
    }
    for grant in &policy.scoped_grants {
        if let Some(at) = grant.expires_at.as_ref().filter(|_| !grant.is_active(now)) {
            add(
                Severity::Note,
                format!(
                    "the {} grant on '{}' ended on {at}",
                    grant.operation.as_str(),
                    grant.vault
                ),
            );
        }
    }
    let denied_everywhere = |op: &Operation| match policy.denied_operations.get("*") {
        Some(AllowedOperations::All) => true,
        Some(AllowedOperations::List(ops)) => ops.contains(op),
        None => false,
    };
    let cancelled: Vec<&str> = Operation::ALL
        .into_iter()
        .filter(|op| denied_everywhere(op) && everywhere(*op))
        .map(|op| op.as_str())
        .collect();
    if !cancelled.is_empty() {
        add(
            Severity::Note,
            format!("granted, but a deny rule wins: {}", cancelled.join(", ")),
        );
    }
}

/// Outbound copies need both the operation and a rule, or an approval.
fn check_copies(policy: &AgentPolicy, add: &mut impl FnMut(Severity, String)) {
    let grants = |op: Operation, vault: Option<&str>| {
        let has = |ops: &AllowedOperations| match ops {
            AllowedOperations::All => true,
            AllowedOperations::List(ops) => ops.contains(&op),
        };
        let about = |name: &str| vault.is_none_or(|v| v == name);
        has(&policy.allowed_operations)
            || policy
                .vault_operations
                .iter()
                .any(|(name, ops)| about(name) && has(ops))
            || policy
                .scoped_grants
                .iter()
                .any(|g| g.operation == op && about(&g.vault))
    };
    let syncs = [Operation::GithubSync, Operation::SecretSync];
    let granted: Vec<&str> = syncs
        .into_iter()
        .filter(|op| grants(*op, None))
        .map(|op| op.as_str())
        .collect();
    if policy.sync_rules.is_empty() {
        // A policy that grants everything has its own finding.
        if !granted.is_empty() && policy.allowed_operations != AllowedOperations::All {
            add(
                Severity::Warning,
                format!(
                    "granted without a sync rule, so every copy still needs your approval: {}",
                    granted.join(", ")
                ),
            );
        }
        return;
    }
    for rule in &policy.sync_rules {
        if !syncs.iter().any(|op| grants(*op, Some(&rule.vault))) {
            add(
                Severity::Warning,
                format!(
                    "the rule for {}/{} has no github_sync or secret_sync grant, so every copy still needs your approval",
                    rule.vault, rule.key
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn findings(policy: serde_json::Value) -> Vec<String> {
        let raw = serde_json::to_vec(&json!({ "mcp-agent": policy })).unwrap();
        let (agents, unscoped) = crate::policy::parse_policy_bytes_report(&raw, "test").unwrap();
        review(
            &agents,
            &unscoped,
            &Known {
                identities: &[],
                vaults: &["prod".to_string()],
                targets: &[],
                now: DateTime::parse_from_rfc3339("2026-12-22T00:00:00Z")
                    .unwrap()
                    .to_utc(),
            },
        )
        .into_iter()
        .map(|finding| finding.message)
        .collect()
    }

    #[test]
    fn a_tight_policy_has_no_findings() {
        let tight = json!({
            "allowed_vaults": ["prod"],
            "allowed_operations": ["list", "read_keys", "cf_api"],
            "vault_operations": {"prod": ["deploy", "github_sync"]},
            "sync_rules": [{"vault": "prod", "key": "TOKEN", "destination": "acme/web"}],
        });
        assert_eq!(findings(tight), Vec::<String>::new());
    }

    #[test]
    fn grants_that_are_wide_over_or_without_effect_are_named() {
        let cases = [
            (
                json!({"allowed_operations": ["list"]}),
                "allowed_vaults is missing",
            ),
            (
                json!({"allowed_vaults": ["prd"], "allowed_operations": ["list"]}),
                "there is no vault 'prd'",
            ),
            (
                json!({"allowed_vaults": "*", "allowed_operations": "*"}),
                "every operation is granted",
            ),
            (
                json!({"allowed_vaults": "*", "allowed_operations": ["list", "run"]}),
                "granted on every vault, including later ones: run",
            ),
            (
                json!({"allowed_vaults": ["prod"], "allowed_operations": ["github_sync"]}),
                "granted without a sync rule, so every copy still needs your approval: github_sync",
            ),
            (
                json!({
                    "allowed_vaults": ["prod"], "allowed_operations": ["list"],
                    "sync_rules": [{"vault": "prod", "key": "TOKEN", "destination": "acme/web"}],
                }),
                "the rule for prod/TOKEN has no github_sync or secret_sync grant",
            ),
            (
                json!({
                    "allowed_vaults": ["prod"], "allowed_operations": ["list"],
                    "scoped_grants": [{
                        "operation": "deploy", "vault": "prod",
                        "expires_at": "2026-12-01T00:00:00Z",
                    }],
                }),
                "the deploy grant on 'prod' ended on 2026-12-01",
            ),
            (
                json!({
                    "allowed_vaults": ["prod"], "allowed_operations": ["list"],
                    "scoped_grants": [{"operation": "deploy", "vault": "prod", "targets": ["web"]}],
                }),
                "there is no deployment target 'web'",
            ),
            (
                json!({
                    "allowed_vaults": ["prod"], "allowed_operations": ["list", "write"],
                    "denied_operations": {"*": ["write"]},
                }),
                "granted, but a deny rule wins: write",
            ),
            (
                json!({
                    "allowed_vaults": ["prod"], "allowed_operations": ["list"], "blocked": true,
                }),
                "blocked: its grants have no effect",
            ),
        ];
        for (policy, expected) in cases {
            let found = findings(policy.clone());
            assert!(
                found.len() == 1 && found[0].contains(expected),
                "{policy}: {found:?}"
            );
        }
    }
}
