//! Rotation at the provider that issued a credential.
//!
//! The provider makes the new value and shows it once. From that moment until
//! the vault has it, Vaultly holds the only copy, so the order matters: what
//! can be checked is checked first, the vault proves that it can be written,
//! and the new value is stored before anything else is asked or reported.
//! When the answer is lost or the vault fails all the same, the caller gets an
//! error that says what the provider did and how to get back in.
//!
//! A role always names its provider (`neon:<project>/<branch>/<role>`), in the
//! tool call, in the owner's grant, in an approval and in the receipt.

use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use super::health::Dependent;
use super::{
    credential_issuer, http_client, retry_delay_ms, send_with_retry, urlencode, VaultEngine,
};
use crate::approval::OperationScope;
use crate::error::{Result, VaultError};
use crate::policy::{CallerContext, Operation};
use crate::receipt::{OperationState, Verification};
use crate::scrubber::scrub_output;

use super::operations::{Outcome, Purpose};

/// The credential of the same vault that signs the requests to Neon.
pub const NEON_KEY: &str = "NEON_API_KEY";
const NEON_URL: &str = "https://console.neon.tech";
/// Most credentials one rotation updates.
const MAX_KEYS: usize = 20;
/// How often a change the provider refused as "busy", or a write to the
/// vault, is tried.
const ATTEMPTS: u32 = 4;
/// Shortest old password that is looked for in other credentials.
const MIN_SEARCHED: usize = 8;

/// A Postgres role of one Neon branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NeonRole<'a> {
    project: &'a str,
    branch: &'a str,
    name: &'a str,
}

impl<'a> NeonRole<'a> {
    /// Only characters that cannot change the path of a request.
    fn parse(role: &'a str) -> Result<Self> {
        let id = |text: &str| {
            !text.is_empty()
                && text.len() <= 60
                && !text.starts_with('-')
                && text
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        let parts: Vec<&str> = role
            .strip_prefix("neon:")
            .map(|place| place.split('/').collect())
            .unwrap_or_default();
        match parts.as_slice() {
            [project, branch, name]
                if id(project)
                    && branch.strip_prefix("br-").is_some_and(id)
                    && !name.is_empty()
                    && name.len() <= 63
                    && !name.starts_with('.')
                    && name.chars().all(plain) =>
            {
                Ok(NeonRole {
                    project,
                    branch,
                    name,
                })
            }
            _ => Err(VaultError::InvalidRequest(
                "the role must be neon:<project id>/<branch id, starts with br->/<role name>"
                    .into(),
            )),
        }
    }
}

/// Where the password stands in one stored credential.
struct Place {
    key: String,
    before: Zeroizing<String>,
    old: Zeroizing<String>,
    after: Zeroizing<String>,
    /// First label of the host in a connection address, without `-pooler`.
    endpoint: Option<String>,
}

impl Place {
    /// `value` is a Postgres address of `role`, or its password alone.
    /// Everything else in an address stays as it is.
    fn find(key: &str, value: &str, role: &NeonRole<'_>) -> Result<Self> {
        let refuse = |why: &str| {
            Err(VaultError::InvalidRequest(format!(
                "'{key}' {why}. Nothing was changed"
            )))
        };
        let Some((scheme, rest)) = value.split_once("://") else {
            if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return refuse("does not hold a password or a Postgres address");
            }
            return Ok(Place {
                key: key.into(),
                before: Zeroizing::default(),
                old: Zeroizing::new(value.into()),
                after: Zeroizing::default(),
                endpoint: None,
            });
        };
        // `postgresql+asyncpg://` names a driver.
        let kind = scheme.split('+').next().unwrap_or_default();
        if !matches!(kind, "postgres" | "postgresql") {
            return refuse("holds an address of something else than Postgres");
        }
        let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        let Some(((user, old), host)) = authority
            .rsplit_once('@')
            .and_then(|(login, host)| Some((login.split_once(':')?, host)))
        else {
            return refuse("holds an address without a user and password in front of the host");
        };
        if user != role.name {
            return refuse("holds the address of another role");
        }
        // Neon's workaround for clients without SNI puts the endpoint there.
        if ["endpoint", "project"]
            .iter()
            .any(|word| old.starts_with(word) && (old.contains('=') || old.contains("%3D")))
        {
            return refuse("has more than the password in the password's place");
        }
        let start = scheme.len() + "://".len() + user.len() + 1;
        let label = host.split(['.', ':']).next().unwrap_or_default();
        Ok(Place {
            key: key.into(),
            before: Zeroizing::new(value[..start].into()),
            old: Zeroizing::new(old.into()),
            after: Zeroizing::new(value[start + old.len()..].into()),
            endpoint: Some(label.strip_suffix("-pooler").unwrap_or(label).into()),
        })
    }

    fn with(&self, password: &str) -> Zeroizing<String> {
        Zeroizing::new(if self.endpoint.is_some() {
            let password = Zeroizing::new(urlencode(password));
            format!("{}{}{}", *self.before, *password, *self.after)
        } else {
            password.to_string()
        })
    }

    fn holds(&self, password: &str) -> bool {
        *self.old == password || *self.old == *Zeroizing::new(urlencode(password))
    }
}

/// How Neon answered the reset.
enum Reset {
    /// The new password, and the operations that bring it into effect.
    Done(Zeroizing<String>, Vec<Value>),
    /// Neon said no, or was never reached: nothing changed.
    Refused(String),
    /// The request left, and no usable answer came back.
    Lost,
}

/// Whether the new password works at Neon.
enum Applied {
    Yes,
    NotYet,
    /// Names of the operations that did not succeed.
    Failed(Vec<String>),
}

/// The end of a rotation that changed something, or may have.
struct Ended {
    outcome: Outcome,
    /// Set when the caller must see an error.
    error: Option<VaultError>,
    still_old: Option<Vec<String>>,
}

/// A finished rotation. Names only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRotation {
    pub vault: String,
    pub role: String,
    /// Credentials that hold the new password.
    pub replaced: Vec<String>,
    pub state: OperationState,
    /// What could not be checked.
    pub unverified: Vec<String>,
    /// Other credentials of the vault that still contain the old password.
    /// Only for the owner: an agent chooses what it stores in the credential
    /// it rotates, so the answer would tell it whether a guess is right.
    pub still_old: Option<Vec<String>>,
    /// Copies at other services, all older than the vault now.
    pub outdated_copies: Vec<Dependent>,
}

impl std::fmt::Display for ProviderRotation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Reset the password of {} and stored it in vault '{}' as {}. The value was never shown; the previous one is in the history.",
            self.role,
            self.vault,
            self.replaced.join(", ")
        )?;
        match self.state {
            OperationState::Succeeded => {
                write!(f, "\nNeon has applied it: the old password no longer works.")?
            }
            OperationState::Submitted => write!(
                f,
                "\nNeon is still applying it: until then the old password works and the new one may not."
            )?,
            _ => write!(f, "\nNot confirmed: {}.", self.unverified.join("; "))?,
        }
        match self.still_old.as_deref() {
            Some([]) => {}
            Some(names) => write!(
                f,
                "\nStill with the old password in this vault: {}. Update them, or rotate again and name them too.",
                names.join(", ")
            )?,
            None => write!(
                f,
                "\nNo other credential was changed. If one holds the same password, it needs the new one too."
            )?,
        }
        if !self.outdated_copies.is_empty() {
            write!(f, "\nCopies that are now older than the vault:")?;
            for copy in &self.outdated_copies {
                write!(f, "\n  - {copy}")?;
            }
        }
        Ok(())
    }
}

impl VaultEngine {
    /// Whether `role` has the form a grant or a rotation needs.
    pub fn check_provider_role(role: &str) -> Result<()> {
        NeonRole::parse(role).map(|_| ())
    }

    /// Describe a rotation at a provider, refusing malformed input before
    /// any authorization or approval request is based on it.
    pub fn provider_rotation_scope(
        vault: &str,
        role: &str,
        keys: &[String],
    ) -> Result<OperationScope> {
        NeonRole::parse(role)?;
        if keys.is_empty() || keys.len() > MAX_KEYS {
            return Err(VaultError::InvalidRequest(format!(
                "name between 1 and {MAX_KEYS} credentials that hold the password"
            )));
        }
        let mut names = Vec::new();
        for key in keys {
            Self::validate_source_key(key)?;
            if key.contains(',') {
                return Err(VaultError::InvalidRequest(
                    "a credential whose name has a comma cannot be rotated at a provider".into(),
                ));
            }
            if let Some(issuer) = credential_issuer(key) {
                return Err(VaultError::InvalidRequest(format!(
                    "'{key}' is a credential from {issuer}, not a database password"
                )));
            }
            names.push(key.as_str());
        }
        // The order in which an agent names them makes no difference.
        names.sort_unstable();
        names.dedup();
        Ok(OperationScope::provider_rotation(vault, role, &names))
    }

    /// Reset the password of a Neon role and store the new one in every
    /// credential of `vault` named in `keys`: a Postgres address keeps
    /// everything but its password, any other value is the password itself.
    /// The value is never returned, logged, or placed on a command line.
    pub async fn rotate_at_provider(
        &mut self,
        vault: &str,
        role: &str,
        keys: &[String],
        ctx: &CallerContext,
    ) -> Result<ProviderRotation> {
        let scope = Self::provider_rotation_scope(vault, role, keys)?;
        let mut replaced = keys.to_vec();
        replaced.sort_unstable();
        replaced.dedup();
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        let result = self
            .rotate_authorized(vault, NeonRole::parse(role)?, &replaced, ctx)
            .await;
        let ended = self.finish_operation(ctx, guard, result, |ended| ended.outcome.clone())?;
        if let Some(error) = ended.error {
            return Err(error);
        }
        Ok(ProviderRotation {
            outdated_copies: self.outdated_copies(ctx, vault, &replaced),
            vault: vault.into(),
            role: role.into(),
            replaced,
            state: ended.outcome.state,
            unverified: ended.outcome.unverified,
            still_old: ended.still_old,
        })
    }

    async fn rotate_authorized(
        &mut self,
        vault: &str,
        role: NeonRole<'_>,
        keys: &[String],
        ctx: &CallerContext,
    ) -> Result<Ended> {
        // A grant names the role, not the credentials to replace.
        self.gate(ctx, Operation::Write, vault)?;
        self.keep_traps_apart(ctx, vault, keys.iter().map(String::as_str))?;
        // Everything that can be wrong is found before Neon changes anything.
        let secrets = self.read_secrets(vault)?;
        let stored = |key: &str| {
            secrets
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| VaultError::SecretNotFound(key.into(), vault.into()))
        };
        let token = Zeroizing::new(stored(NEON_KEY)?.to_string());
        self.reject_expired_keys(vault, &secrets, &[NEON_KEY])?;
        let places = keys
            .iter()
            .map(|key| Place::find(key, stored(key)?, &role))
            .collect::<Result<Vec<_>>>()?;
        self.check_neon_branch(&role, &places, &token).await?;
        let vault_key = self.require_unlocked_copy()?;
        self.store.check_rotation(vault, keys, &vault_key)?;

        let subject = format!(
            "vault={vault} role=neon:{}/{}/{} keys={}",
            role.project,
            role.branch,
            role.name,
            keys.join(",")
        );
        self.spend_approval(ctx)?;
        // Mandatory intent entry: no reset without its record.
        self.audit_required("PROVIDER_ROTATE", &subject, ctx)?;
        self.note_provider_change();

        let (password, operations) = match self.reset_neon_password(&role, &token).await? {
            Reset::Done(password, operations) => (password, Some(operations)),
            Reset::Refused(why) => {
                self.note_nothing_changed();
                self.audit(
                    "PROVIDER_ROTATE_RESULT",
                    &format!("{subject} status=refused"),
                    ctx,
                );
                let known: Vec<&str> = places.iter().map(|p| p.old.as_str()).collect();
                let why = scrub_output(&why, &[&known[..], &[&token]].concat());
                return Err(neon_error(format!("{why}. Nothing was changed")));
            }
            Reset::Lost => match self.reveal_neon_password(&role, &token).await {
                Some(password) if !places.iter().any(|place| place.holds(&password)) => {
                    (password, None)
                }
                seen => {
                    self.audit(
                        "PROVIDER_ROTATE_RESULT",
                        &format!("{subject} status=unknown"),
                        ctx,
                    );
                    let seen = match seen {
                        Some(_) => {
                            "Neon still shows the old password, but the reset may yet arrive"
                        }
                        None => "Neon did not say which password is valid now",
                    };
                    return Ok(Ended {
                        outcome: Outcome {
                            state: OperationState::Unknown,
                            ..Outcome::failed("provider_error")
                        },
                        error: Some(neon_error(format!(
                            "the answer to the password reset of '{}' was lost, and {seen}. Vault '{vault}' was not changed. Check whether the database still accepts the stored password. If it does not, run the same rotation again: it sets another new password and stores it",
                            role.name
                        ))),
                        still_old: None,
                    });
                }
            },
        };

        // Store it before anything else can go wrong.
        let values: Vec<(String, Zeroizing<String>)> = places
            .iter()
            .map(|place| (place.key.clone(), place.with(&password)))
            .collect();
        if let Err(e) = self.store_rotated(vault, &values, &vault_key).await {
            self.audit(
                "PROVIDER_ROTATE_RESULT",
                &format!("{subject} status=changed_at_provider_not_stored"),
                ctx,
            );
            return Ok(Ended {
                outcome: Outcome::failed("io"),
                error: Some(VaultError::Io(std::io::Error::other(format!(
                    "Neon changed the password of '{}', but vault '{vault}' could not store the new one: {e}. The vault still has the old password, which stops working, and the new one was not kept anywhere. Correct the cause, then run the same rotation again: it sets another new password and stores it",
                    role.name
                )))),
                still_old: None,
            });
        }
        self.audit(
            "PROVIDER_ROTATE_RESULT",
            &format!("{subject} status=stored"),
            ctx,
        );

        let mut outcome = Outcome::succeeded(Some(Verification::Confirmed));
        let applied = match &operations {
            Some(operations) => self.wait_for_neon(&role, operations, &token).await,
            None => Applied::Failed(Vec::new()),
        };
        match applied {
            Applied::Yes => {}
            Applied::NotYet => {
                outcome.state = OperationState::Submitted;
                outcome.verification = Some(Verification::Pending);
            }
            Applied::Failed(actions) => {
                outcome.state = OperationState::Unverified;
                outcome.verification = Some(Verification::Partial);
                outcome.unverified = vec![if operations.is_some() {
                    format!(
                        "Neon could not apply the new password ({}), so the old one may still be the one that works",
                        actions.join(", ")
                    )
                } else {
                    "Neon's answer to the reset was lost, so the stored password is the one Neon showed afterwards".into()
                }];
            }
        }
        let old_ones = secrets
            .iter()
            .filter(|(key, value)| {
                !keys.contains(key)
                    && value.as_str().is_some_and(|value| {
                        places.iter().any(|place| {
                            place.old.len() >= MIN_SEARCHED && value.contains(place.old.as_str())
                        })
                    })
            })
            .map(|(key, _)| key.clone());
        let still_old = (!ctx.is_agent()).then(|| old_ones.collect());
        Ok(Ended {
            outcome,
            error: None,
            still_old,
        })
    }

    /// The vault was writable a moment ago, so a failure can pass: another
    /// process holds the store, for example.
    async fn store_rotated(
        &self,
        vault: &str,
        values: &[(String, Zeroizing<String>)],
        vault_key: &[u8],
    ) -> Result<()> {
        let mut attempt = 1;
        loop {
            match self.store.store_rotated(vault, values, vault_key) {
                Err(_) if attempt < ATTEMPTS => {
                    tokio::time::sleep(Duration::from_millis(retry_delay_ms(attempt))).await;
                    attempt += 1;
                }
                result => return result,
            }
        }
    }

    // ─── Requests to Neon ─────────────────────────────────

    fn neon_project(&self, role: &NeonRole<'_>) -> String {
        format!(
            "{}/api/v2/projects/{}",
            self.copy_base.as_deref().unwrap_or(NEON_URL),
            urlencode(role.project)
        )
    }

    fn neon_role(&self, role: &NeonRole<'_>) -> String {
        format!(
            "{}/branches/{}/roles/{}",
            self.neon_project(role),
            urlencode(role.branch),
            urlencode(role.name)
        )
    }

    /// The token works, the branch exists, and every address belongs to it:
    /// a role of the same name (`neondb_owner`) exists in most projects.
    async fn check_neon_branch(
        &self,
        role: &NeonRole<'_>,
        places: &[Place],
        token: &str,
    ) -> Result<()> {
        let url = format!(
            "{}/branches/{}/endpoints",
            self.neon_project(role),
            urlencode(role.branch)
        );
        let answer = send_with_retry(http_client()?.get(url).bearer_auth(token))
            .await
            .map_err(|_| neon_error("no answer. Nothing was changed".into()))?;
        let status = answer.status().as_u16();
        let body: Value = answer.json().await.unwrap_or_default();
        if status != 200 {
            let known: Vec<&str> = places.iter().map(|p| p.old.as_str()).collect();
            let why = scrub_output(
                &neon_refusal(status, &body),
                &[&known[..], &[token]].concat(),
            );
            return Err(neon_error(format!("{why}. Nothing was changed")));
        }
        let endpoints: Vec<&str> = body["endpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|endpoint| endpoint["id"].as_str())
            .collect();
        for place in places {
            if let Some(endpoint) = &place.endpoint {
                if !endpoints.contains(&endpoint.as_str()) {
                    return Err(VaultError::InvalidRequest(format!(
                        "the host in '{}' is not an endpoint of Neon branch '{}', so the address belongs to another database. Nothing was changed",
                        place.key, role.branch
                    )));
                }
            }
        }
        Ok(())
    }

    async fn reset_neon_password(&self, role: &NeonRole<'_>, token: &str) -> Result<Reset> {
        let client = http_client()?;
        let url = format!("{}/reset_password", self.neon_role(role));
        let mut attempt = 1;
        loop {
            let answer = match client.post(&url).bearer_auth(token).send().await {
                Ok(answer) => answer,
                Err(e) if e.is_connect() => return Ok(Reset::Refused("no connection".into())),
                Err(_) => return Ok(Reset::Lost),
            };
            let status = answer.status().as_u16();
            let body = answer.json::<Value>().await;
            match status {
                200..=299 => {
                    let mut body = body.unwrap_or_default();
                    let password = match body["role"]["password"].take() {
                        Value::String(password) => Zeroizing::new(password),
                        _ => return Ok(Reset::Lost),
                    };
                    if password.is_empty() || password.chars().any(char::is_control) {
                        return Ok(Reset::Lost);
                    }
                    let operations = match body["operations"].take() {
                        Value::Array(operations) => operations,
                        _ => Vec::new(),
                    };
                    return Ok(Reset::Done(password, operations));
                }
                // Neon documents both as safe to send again, unlike every
                // other failure of a POST.
                423 | 503 if attempt < ATTEMPTS => {
                    tokio::time::sleep(Duration::from_millis(retry_delay_ms(attempt))).await;
                    attempt += 1;
                }
                408 => return Ok(Reset::Lost),
                400..=499 | 503 => {
                    return Ok(Reset::Refused(neon_refusal(
                        status,
                        &body.unwrap_or_default(),
                    )))
                }
                _ => return Ok(Reset::Lost),
            }
        }
    }

    /// The password Neon has for the role now, when it stores passwords.
    async fn reveal_neon_password(
        &self,
        role: &NeonRole<'_>,
        token: &str,
    ) -> Option<Zeroizing<String>> {
        let url = format!("{}/reveal_password", self.neon_role(role));
        let answer = send_with_retry(http_client().ok()?.get(url).bearer_auth(token))
            .await
            .ok()
            .filter(|answer| answer.status().is_success())?;
        match answer.json::<Value>().await.ok()?["password"].take() {
            Value::String(password) if !password.is_empty() => Some(Zeroizing::new(password)),
            _ => None,
        }
    }

    /// Follow the operations of a reset. The old password works until the
    /// last one has finished.
    async fn wait_for_neon(
        &self,
        role: &NeonRole<'_>,
        operations: &[Value],
        token: &str,
    ) -> Applied {
        let Ok(client) = http_client() else {
            return Applied::NotYet;
        };
        let mut open = operations.to_vec();
        let mut failed = Vec::new();
        let mut waits = self.pages_status_waits.iter();
        loop {
            open.retain(|operation| match operation["status"].as_str() {
                Some("finished" | "skipped") => false,
                Some("failed" | "error" | "cancelled") => {
                    failed.push(plain(operation["action"].as_str().unwrap_or("operation")));
                    false
                }
                _ => true,
            });
            if open.is_empty() && failed.is_empty() {
                return Applied::Yes;
            }
            if open.is_empty() {
                return Applied::Failed(failed);
            }
            let Some(wait) = waits.next() else {
                return Applied::NotYet;
            };
            tokio::time::sleep(*wait).await;
            for operation in &mut open {
                let id = plain(operation["id"].as_str().unwrap_or_default());
                let url = format!("{}/operations/{id}", self.neon_project(role));
                // An answer that does not come leaves the operation open.
                if let Ok(answer) = send_with_retry(client.get(url).bearer_auth(token)).await {
                    if let Ok(mut body) = answer.json::<Value>().await {
                        if body["operation"]["status"].is_string() {
                            *operation = body["operation"].take();
                        }
                    }
                }
            }
        }
    }
}

fn neon_error(text: String) -> VaultError {
    VaultError::Provider("Neon".into(), text)
}

/// Neon's reason for a refusal, short and without control characters.
fn neon_refusal(status: u16, body: &Value) -> String {
    let message: String = body["message"]
        .as_str()
        .unwrap_or("no reason given")
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect();
    format!("refused (HTTP {status}): {}", message.trim_end_matches('.'))
}

/// An identifier from Neon, safe in a path and in a message.
fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect()
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::*;
    use crate::approval::ApprovalMode::Once;
    use crate::policy::ScopedGrant;
    use crate::receipt::{Receipt, RetryAdvice};
    use crate::sandbox::{
        FakeFailure, NEON_BRANCH, NEON_ENDPOINT, NEON_NEW_PASSWORD, NEON_PROJECT, NEON_ROLE,
    };
    use crate::test_support::{agent, Site, VAULT};
    use crate::vault::RotationExpiry;

    const API_KEY: &str = "marker-neon-key-0005";
    const OLD: &str = "marker-old-password-0006";

    fn role() -> String {
        format!("neon:{NEON_PROJECT}/{NEON_BRANCH}/{NEON_ROLE}")
    }

    fn address(user: &str, password: &str, host: &str) -> String {
        format!("postgresql://{user}:{password}@{host}.eu.aws.neon.tech:5432/db?sslmode=require")
    }

    /// The pooled address, the direct one and the password alone.
    async fn site() -> Site {
        let mut site = Site::new().await;
        site.cloud.account().neon.password = OLD.into();
        let pooled = format!("{NEON_ENDPOINT}-pooler");
        for (key, value) in [
            (NEON_KEY, API_KEY.to_string()),
            ("DATABASE_URL", address(NEON_ROLE, OLD, &pooled)),
            ("DIRECT_URL", address(NEON_ROLE, OLD, NEON_ENDPOINT)),
            ("PGPASSWORD", OLD.into()),
        ] {
            site.put(key, &value);
        }
        site
    }

    impl Site {
        fn put(&mut self, key: &str, value: &str) {
            self.engine
                .add_secret(VAULT, key, value, CallerContext::owner())
                .unwrap();
        }

        fn value(&mut self, key: &str) -> String {
            let secrets = self.engine.read_secrets(VAULT).unwrap();
            secrets[key].as_str().unwrap().to_string()
        }

        async fn rotate(&mut self, keys: &[&str]) -> Result<ProviderRotation> {
            self.rotate_as(CallerContext::owner(), &role(), keys).await
        }

        async fn rotate_as(
            &mut self,
            ctx: &CallerContext,
            role: &str,
            keys: &[&str],
        ) -> Result<ProviderRotation> {
            let keys: Vec<String> = keys.iter().map(|key| key.to_string()).collect();
            self.engine
                .rotate_at_provider(VAULT, role, &keys, ctx)
                .await
        }

        /// The receipt of the last call. Nothing that was written or said
        /// may hold a password or the token.
        fn receipt(&mut self, said: &str) -> Receipt {
            let receipt = self.engine.take_last_receipt().unwrap();
            let new = NEON_NEW_PASSWORD.to_string();
            let text = format!("{said}{receipt:?}{}", self.store_text());
            for value in [OLD, API_KEY, &new, &urlencode(&new)] {
                assert!(!text.contains(value), "{value} in {text}");
            }
            receipt
        }

        fn fail(&self, method: &str, path: &str, status: u16) {
            self.cloud.account().failures.push(FakeFailure {
                method: method.into(),
                path_contains: path.into(),
                status,
                times: usize::MAX,
            });
        }
    }

    #[tokio::test]
    async fn a_rotation_replaces_the_password_and_nothing_else() {
        let mut site = site().await;
        let old = site.value("DATABASE_URL");
        let done = site.rotate(&["PGPASSWORD", "DATABASE_URL"]).await.unwrap();
        assert_eq!(done.state, OperationState::Succeeded);
        assert_eq!(done.replaced, ["DATABASE_URL", "PGPASSWORD"]);
        // The one that was forgotten.
        assert_eq!(done.still_old, Some(vec!["DIRECT_URL".to_string()]));
        assert!(done.to_string().contains("DIRECT_URL"), "{done}");

        let new = site.cloud.account().neon.password.clone();
        assert_eq!(site.value("PGPASSWORD"), new);
        // `/` and `@` would end the password too early.
        let expected = old.replace(OLD, &urlencode(&new));
        assert_eq!(site.value("DATABASE_URL"), expected);
        assert!(site.value("DIRECT_URL").contains(OLD));

        let receipt = site.receipt(&done.to_string());
        assert_eq!(receipt.state, OperationState::Succeeded);
        assert_eq!(receipt.verification, Some(Verification::Confirmed));
        assert_eq!(receipt.details["destination"], role());
        assert_eq!(receipt.details["key"], "DATABASE_URL, PGPASSWORD");
        let account_requests = site.cloud.account().requests.clone();
        assert!(account_requests.iter().all(|r| r.authenticated));
        assert!(account_requests.iter().all(|r| r.body.is_empty()));

        // The previous version can be restored.
        let owner = CallerContext::owner();
        let history = site.engine.secret_history(VAULT, "DATABASE_URL", owner);
        let last = history.unwrap().len() - 1;
        site.engine
            .rollback_secret(VAULT, "DATABASE_URL", last, owner)
            .unwrap();
        assert_eq!(site.value("DATABASE_URL"), old);
    }

    #[tokio::test]
    async fn copies_made_before_are_named_as_outdated() {
        let mut site = site().await;
        site.put("GITLAB_TOKEN", "marker-gitlab-token-0004");
        let owner = CallerContext::owner();
        site.engine
            .copy_secret(
                VAULT,
                "DATABASE_URL",
                "gitlab:acme/web",
                None,
                Some("production"),
                owner,
            )
            .await
            .unwrap();
        let done = site.rotate(&["DATABASE_URL"]).await.unwrap();
        assert_eq!(done.outdated_copies.len(), 1, "{done}");
        assert!(done.to_string().contains("GitLab acme/web"), "{done}");
        let status = site.engine.copy_status(owner).unwrap();
        assert_eq!(status[0].state, crate::engine::health::CopyState::OutOfDate);
        let done = site.rotate(&["PGPASSWORD"]).await.unwrap();
        assert!(done.outdated_copies.is_empty(), "{done}");
    }

    #[tokio::test]
    async fn an_unfinished_or_failed_operation_is_not_reported_as_done() {
        let mut site = site().await;
        for (statuses, state, retry) in [
            (vec!["running"], OperationState::Submitted, "still applying"),
            (
                vec!["scheduling", "failed"],
                OperationState::Unverified,
                "apply_config",
            ),
            (
                vec!["running", "skipped"],
                OperationState::Succeeded,
                "no longer works",
            ),
        ] {
            site.cloud.account().neon.statuses = statuses;
            let done = site.rotate(&["PGPASSWORD"]).await.unwrap();
            assert_eq!(done.state, state);
            assert!(done.to_string().contains(retry), "{done}");
            // In every case the vault has what Neon has.
            let new = site.cloud.account().neon.password.clone();
            assert_eq!(site.value("PGPASSWORD"), new);
            let receipt = site.receipt(&done.to_string());
            assert_eq!(receipt.state, state);
            let expected = (state != OperationState::Succeeded).then_some(RetryAdvice::CheckFirst);
            assert_eq!(receipt.retry, expected);
        }
    }

    #[tokio::test]
    async fn a_refusal_changes_nothing_and_may_be_repeated() {
        let mut site = site().await;
        for (path, status) in [
            ("/endpoints", 401),
            ("/endpoints", 0),
            ("/reset_password", 403),
            ("/reset_password", 423),
        ] {
            site.cloud.account().failures.clear();
            site.fail(
                if status == 0 || path == "/endpoints" {
                    "GET"
                } else {
                    "POST"
                },
                path,
                status,
            );
            let error = site.rotate(&["PGPASSWORD"]).await.unwrap_err();
            assert_eq!(error.code(), "provider_error", "{path} {status}");
            assert!(error.to_string().contains("Nothing was changed"), "{error}");
            let receipt = site.receipt(&error.to_string());
            assert_eq!(receipt.state, OperationState::Failed);
            assert_eq!(receipt.retry, Some(RetryAdvice::Safe));
        }
        assert_eq!(site.cloud.account().neon.resets, 0);
        assert_eq!(site.value("PGPASSWORD"), OLD);

        // Neon was busy only for a moment.
        site.cloud.account().failures.clear();
        site.fail("POST", "/reset_password", 423);
        site.cloud.account().failures[0].times = 2;
        site.rotate(&["PGPASSWORD"]).await.unwrap();
        assert_eq!(site.cloud.account().neon.resets, 1);
    }

    /// Neon changed the password, and the answer with the new one is lost.
    #[tokio::test]
    async fn a_lost_answer_is_read_back_from_neon() {
        let mut site = site().await;
        for status in [1, 502] {
            // A gateway error may come before or after the change.
            site.cloud.account().failures.clear();
            site.fail("POST", "/reset_password", status);
            if status == 502 {
                site.cloud.account().neon.password = format!("{NEON_NEW_PASSWORD}gateway");
            }
            let done = site.rotate(&["PGPASSWORD", "DATABASE_URL"]).await.unwrap();
            let new = site.cloud.account().neon.password.clone();
            assert_eq!(site.value("PGPASSWORD"), new);
            assert_eq!(done.state, OperationState::Unverified);
            let receipt = site.receipt(&done.to_string());
            assert_eq!(receipt.verification, Some(Verification::Partial));
            assert_eq!(receipt.retry, Some(RetryAdvice::CheckFirst));
        }
        // The request itself was sent once each time.
        let resets = site.cloud.request_log();
        let resets = resets.iter().filter(|r| r.ends_with("/reset_password"));
        assert_eq!(resets.count(), 2);
    }

    #[tokio::test]
    async fn an_unknown_outcome_is_reported_as_unknown_and_can_be_repaired() {
        let mut site = site().await;
        for (reset, reveal, says) in [
            // The reset did not arrive, as far as one can see.
            (0, None, "still shows the old password"),
            // Neon keeps no passwords for this project.
            (1, Some(412), "did not say"),
        ] {
            site.cloud.account().failures.clear();
            site.fail("POST", "/reset_password", reset);
            if let Some(status) = reveal {
                site.fail("GET", "/reveal_password", status);
            }
            let error = site.rotate(&["PGPASSWORD"]).await.unwrap_err();
            assert!(error.to_string().contains(says), "{error}");
            assert!(error.to_string().contains("run the same rotation again"));
            let receipt = site.receipt(&error.to_string());
            assert_eq!(receipt.state, OperationState::Unknown);
            assert_eq!(receipt.retry, Some(RetryAdvice::CheckFirst));
            assert!(receipt.provider_change_attempted);
            assert_eq!(site.value("PGPASSWORD"), OLD);
        }
        site.cloud.account().failures.clear();
        site.rotate(&["PGPASSWORD"]).await.unwrap();
        let new = site.cloud.account().neon.password.clone();
        assert_eq!(site.value("PGPASSWORD"), new);
    }

    /// Neon changed the password, and the vault cannot be written any more.
    #[tokio::test]
    async fn a_vault_that_fails_after_the_change_is_never_silent() {
        let mut site = site().await;
        let (vaults, away) = (site.store.join("vaults"), site.store.join("away"));
        let paths = (vaults.clone(), away.clone());
        site.cloud.account().neon.on_reset = Some(Box::new(move || {
            std::fs::rename(&paths.0, &paths.1).unwrap();
            std::fs::write(&paths.0, "in the way").unwrap();
        }));
        let error = site.rotate(&["PGPASSWORD"]).await.unwrap_err();
        for part in [
            "Neon changed the password",
            "could not store",
            "run the same rotation again",
        ] {
            assert!(error.to_string().contains(part), "{error}");
        }
        let receipt = site.receipt(&error.to_string());
        assert_eq!(receipt.state, OperationState::Failed);
        assert_eq!(receipt.error_code.as_deref(), Some(error.code()));
        assert!(receipt.provider_change_attempted);
        assert_eq!(receipt.retry, Some(RetryAdvice::CheckFirst));
        assert!(site.store_text().contains("changed_at_provider_not_stored"));

        // With the cause gone, the advice in the message works.
        std::fs::remove_file(&vaults).unwrap();
        std::fs::rename(&away, &vaults).unwrap();
        site.cloud.account().neon.on_reset = None;
        assert_eq!(site.value("PGPASSWORD"), OLD);
        site.rotate(&["PGPASSWORD"]).await.unwrap();
        let new = site.cloud.account().neon.password.clone();
        assert_eq!(site.value("PGPASSWORD"), new);
    }

    /// A vault that cannot be written is found before Neon is asked.
    #[tokio::test]
    async fn an_unwritable_vault_stops_the_rotation_before_neon() {
        let mut site = site().await;
        // The history of the vault cannot be replaced by a file.
        site.put("PGPASSWORD", OLD);
        let history = site.store.join("history").join(format!("{VAULT}.vault"));
        std::fs::remove_file(&history).unwrap();
        std::fs::create_dir(&history).unwrap();
        let error = site.rotate(&["PGPASSWORD"]).await.unwrap_err();
        let receipt = site.receipt(&error.to_string());
        assert_eq!(receipt.retry, Some(RetryAdvice::Safe));
        assert_eq!(site.cloud.account().neon.resets, 0);
    }

    #[tokio::test]
    async fn credentials_that_do_not_belong_to_the_role_are_refused_first() {
        let mut site = site().await;
        let host = NEON_ENDPOINT;
        for (key, value) in [
            ("OTHER_ROLE", address("other", OLD, host)),
            ("OTHER_BRANCH", address(NEON_ROLE, OLD, "ep-elsewhere-1")),
            ("NO_PASSWORD", format!("postgres://{NEON_ROLE}@{host}/db")),
            ("MYSQL", format!("mysql://{NEON_ROLE}:{OLD}@{host}/db")),
            (
                "NO_SNI",
                address(NEON_ROLE, &format!("endpoint={host};{OLD}"), host),
            ),
            ("CERTIFICATE", "-----BEGIN\nmarker\n".into()),
        ] {
            site.put(key, &value);
            let error = site.rotate(&["PGPASSWORD", key]).await.unwrap_err();
            assert_eq!(error.code(), "invalid_request", "{key}: {error}");
            site.receipt(&error.to_string());
        }
        let missing = site.rotate(&["MISSING"]).await.unwrap_err();
        assert_eq!(missing.code(), "secret_not_found");
        site.engine
            .add_secret_with_expiry(
                VAULT,
                NEON_KEY,
                API_KEY,
                Some("2020-01-01T00:00:00Z"),
                CallerContext::owner(),
            )
            .unwrap();
        let expired = site.rotate(&["PGPASSWORD"]).await.unwrap_err();
        assert_eq!(expired.code(), "credential_expired");
        assert_eq!(site.cloud.account().neon.resets, 0);
        assert_eq!(site.value("PGPASSWORD"), OLD);
    }

    #[tokio::test]
    async fn malformed_requests_are_refused_before_any_request() {
        let mut site = site().await;
        for role in [
            "acme/br-main/owner",
            "neon:acme/main/owner",
            "neon:acme/br-main",
            "neon:acme/br-main/owner/more",
            "neon:../br-main/owner",
            "neon:acme/br-main/..",
            "neon:acme/br-main/a b",
            "neon:acme/br-/owner",
            "neon:acme?x=1/br-main/owner",
            "gitlab:acme/web",
        ] {
            let result = site.rotate_as(CallerContext::owner(), role, &["PGPASSWORD"]);
            assert_eq!(
                result.await.unwrap_err().code(),
                "invalid_request",
                "{role}"
            );
        }
        for keys in [&[][..], &["A,B"], &[NEON_KEY], &["VERCEL_TOKEN"], &[""]] {
            let error = site.rotate(keys).await.unwrap_err();
            assert_eq!(error.code(), "invalid_request", "{keys:?}");
        }
        assert!(site.cloud.request_log().is_empty());
    }

    #[tokio::test]
    async fn an_approval_covers_one_role_and_its_credentials() {
        let mut site = site().await;
        let a = agent("a");
        let keys = ["PGPASSWORD".to_string()];
        let scope = VaultEngine::provider_rotation_scope(VAULT, &role(), &keys).unwrap();
        assert_eq!(scope.side_effects().len(), 3);
        site.approve(&a, scope, Once);
        let elsewhere = role().replace("br-", "br-x");
        let other_role = format!("{}2", role());
        let other_project = role().replace("neon:", "neon:x");
        for (role, keys, allowed) in [
            (&elsewhere, &["PGPASSWORD"][..], false),
            (&other_role, &["PGPASSWORD"], false),
            (&other_project, &["PGPASSWORD"], false),
            (&role(), &["PGPASSWORD", "DATABASE_URL"], false),
            (&role(), &["PGPASSWORD"], true),
            (&role(), &["PGPASSWORD"], false),
        ] {
            let result = site.rotate_as(&a, role, keys).await;
            assert_eq!(result.is_ok(), allowed, "{role} {keys:?}: {result:?}");
        }
        assert_eq!(site.cloud.account().neon.resets, 1);
    }

    /// A refusal in the preparation does not cost the owner another review.
    #[tokio::test]
    async fn a_failed_preparation_keeps_the_approval() {
        let mut site = site().await;
        let a = agent("a");
        let keys = ["PGPASSWORD".to_string()];
        let scope = VaultEngine::provider_rotation_scope(VAULT, &role(), &keys).unwrap();
        site.approve(&a, scope, Once);
        // The approval names the credentials, so it covers storing them.
        site.engine
            .update_owner_policy(|agents| {
                crate::policy::revoke_operation(agents, "a", Operation::Write)
            })
            .unwrap();
        site.fail("GET", "/endpoints", 401);
        assert!(site.rotate_as(&a, &role(), &["PGPASSWORD"]).await.is_err());
        site.cloud.account().failures.clear();
        let done = site.rotate_as(&a, &role(), &["PGPASSWORD"]).await;
        // Two addresses have the old password too. That confirms a guess, so
        // only the owner is told.
        let done = done.unwrap();
        assert_eq!(done.still_old, None);
        assert!(!done.to_string().contains("DIRECT_URL"), "{done}");
    }

    #[tokio::test]
    async fn only_a_grant_that_names_the_role_counts() {
        let mut site = site().await;
        let a = agent("a");
        let denied = |result: Result<ProviderRotation>| {
            let error = result.unwrap_err();
            assert_eq!(error.code(), "policy_denied", "{error}");
            error.to_string()
        };
        let refused = denied(site.rotate_as(&a, &role(), &["PGPASSWORD"]).await);
        assert!(
            refused.contains(&format!("--target {}", role())),
            "{refused}"
        );
        // Neither the whole vault nor a time limit names a role.
        site.grant("a", &[Operation::ProviderRotate]);
        denied(site.rotate_as(&a, &role(), &["PGPASSWORD"]).await);
        let grant = |targets: Vec<String>| ScopedGrant {
            operation: Operation::ProviderRotate,
            vault: VAULT.into(),
            targets,
            expires_at: None,
        };
        for (targets, allowed) in [
            (Vec::new(), false),
            (vec![format!("{}2", role())], false),
            (vec![role()], true),
        ] {
            site.engine
                .update_owner_policy(|agents| {
                    crate::policy::add_scoped_grant(agents, "a", grant(targets))
                })
                .unwrap();
            let result = site.rotate_as(&a, &role(), &["PGPASSWORD"]).await;
            assert_eq!(result.is_ok(), allowed, "{result:?}");
        }
        // The grant does not say which credentials may be replaced.
        site.engine
            .update_owner_policy(|agents| {
                crate::policy::deny_operation(agents, "a", Operation::Write, Some(VAULT))
            })
            .unwrap();
        denied(site.rotate_as(&a, &role(), &["PGPASSWORD"]).await);
        assert_eq!(site.cloud.account().neon.resets, 1);
    }

    #[tokio::test]
    async fn a_random_value_never_replaces_the_neon_key() {
        let mut site = site().await;
        let error = site
            .engine
            .rotate_secret(
                VAULT,
                NEON_KEY,
                "random",
                &RotationExpiry::Clear,
                CallerContext::owner(),
            )
            .unwrap_err();
        assert!(error.to_string().contains("Neon"), "{error}");
        assert_eq!(site.value(NEON_KEY), API_KEY);
    }
}
