//! Copies of one credential to a hosting or CI service over its HTTP API.
//!
//! A destination always names its service (`gitlab:acme/web`), in the tool
//! call, in the owner's rule, in an approval and in the receipt. A rule for one
//! service therefore never fits a project of the same name at another.

use serde_json::json;

use super::{http_client, send_once, send_with_retry, urlencode, VaultEngine};
use crate::approval::OperationScope;
use crate::error::{Result, VaultError};
use crate::policy::CallerContext;
use crate::receipt::Verification;
use crate::scrubber::scrub_output;

use super::operations::{Outcome, Purpose};

/// A service that takes one variable per request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    GitLab,
    Render,
    Supabase,
}

impl Service {
    pub const ALL: [Service; 3] = [Service::GitLab, Service::Render, Service::Supabase];

    /// First part of a destination.
    pub fn id(self) -> &'static str {
        match self {
            Service::GitLab => "gitlab",
            Service::Render => "render",
            Service::Supabase => "supabase",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Service::GitLab => "GitLab",
            Service::Render => "Render",
            Service::Supabase => "Supabase",
        }
    }

    /// The credential of the same vault that signs the request.
    pub fn token_key(self) -> &'static str {
        match self {
            Service::GitLab => "GITLAB_TOKEN",
            Service::Render => "RENDER_API_KEY",
            Service::Supabase => "SUPABASE_ACCESS_TOKEN",
        }
    }

    fn base_url(self) -> &'static str {
        match self {
            Service::GitLab => "https://gitlab.com",
            Service::Render => "https://api.render.com",
            Service::Supabase => "https://api.supabase.com",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|service| service.id() == id)
    }

    /// The service whose requests the credential `key` signs.
    pub fn of_token(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.token_key() == key)
    }

    /// Whether `place` can be a project of this service. Only characters that
    /// cannot change the path of the request.
    fn accepts_place(self, place: &str) -> bool {
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        match self {
            // group/project, or group/subgroup/project.
            Service::GitLab => {
                place.len() <= 255
                    && place.contains('/')
                    && place.split('/').all(|part| {
                        !part.is_empty() && !part.starts_with('.') && part.chars().all(plain)
                    })
            }
            Service::Render => place.strip_prefix("srv-").is_some_and(|id| {
                !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric())
            }),
            Service::Supabase => place.len() == 20 && place.chars().all(|c| c.is_ascii_lowercase()),
        }
    }

    fn place_help(self) -> &'static str {
        match self {
            Service::GitLab => "gitlab:<group>/<project>",
            Service::Render => "render:srv-<service id>",
            Service::Supabase => "supabase:<project ref, 20 lowercase letters>",
        }
    }
}

/// Split `gitlab:acme/web` into the service and its project.
fn parse_destination(destination: &str) -> Result<(Service, &str)> {
    let unknown = || {
        let forms: Vec<&str> = Service::ALL.iter().map(|s| s.place_help()).collect();
        VaultError::InvalidRequest(format!("the destination must be {}", forms.join(" or ")))
    };
    let (id, place) = destination.split_once(':').ok_or_else(unknown)?;
    let service = Service::from_id(id).ok_or_else(unknown)?;
    if !service.accepts_place(place) {
        return Err(VaultError::InvalidRequest(format!(
            "a {} destination must be {}",
            service.name(),
            service.place_help()
        )));
    }
    Ok((service, place))
}

fn valid_variable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl VaultEngine {
    /// Describe a copy to a [`Service`], refusing malformed input before any
    /// authorization or approval request is based on it.
    pub fn secret_copy_scope(
        source_vault: &str,
        source_key: &str,
        destination: &str,
        name: &str,
        environment: Option<&str>,
    ) -> Result<OperationScope> {
        let (service, _) = parse_destination(destination)?;
        if !valid_variable_name(name) {
            return Err(VaultError::InvalidRequest(
                "the variable name may have letters, digits and underscores only".into(),
            ));
        }
        match (service, environment) {
            // Without a scope GitLab would mean every environment. Say it.
            (Service::GitLab, None) => {
                return Err(VaultError::InvalidRequest(
                    "GitLab needs an environment: its name, or * for every environment".into(),
                ))
            }
            (Service::GitLab, Some(scope)) => {
                let allowed =
                    |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.' | '*');
                if scope.is_empty() || scope.len() > 255 || !scope.chars().all(allowed) {
                    return Err(VaultError::InvalidRequest(
                        "invalid GitLab environment".into(),
                    ));
                }
            }
            (_, Some(_)) => {
                return Err(VaultError::InvalidRequest(format!(
                    "{} variables have no environment: leave it out",
                    service.name()
                )))
            }
            (_, None) => {}
        }
        if service == Service::Supabase && name.starts_with("SUPABASE_") {
            return Err(VaultError::InvalidRequest(
                "Supabase reserves names that start with SUPABASE_".into(),
            ));
        }
        Self::validate_source_key(source_key)?;
        Ok(OperationScope::secret_copy(
            source_vault,
            source_key,
            destination,
            name,
            environment,
        ))
    }

    /// Copy one credential to a [`Service`], signed with that service's token
    /// from the same vault. The value is never returned, logged, or placed on
    /// a command line.
    pub async fn copy_secret(
        &mut self,
        source_vault: &str,
        source_key: &str,
        destination: &str,
        name: Option<&str>,
        environment: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<String> {
        let name = name.unwrap_or(source_key);
        let scope =
            Self::secret_copy_scope(source_vault, source_key, destination, name, environment)?;
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        let result = self
            .copy_authorized(
                source_vault,
                source_key,
                destination,
                name,
                environment,
                ctx,
            )
            .await;
        self.finish_operation(ctx, guard, result, |_| {
            Outcome::succeeded(Some(Verification::Accepted))
        })
    }

    async fn copy_authorized(
        &mut self,
        source_vault: &str,
        source_key: &str,
        destination: &str,
        name: &str,
        environment: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<String> {
        let (service, place) = parse_destination(destination)?;
        let token_key = service.token_key();
        let secrets = self.read_secrets(source_vault)?;
        let stored = |key: &str| {
            secrets
                .get(key)
                .and_then(|v| v.as_str())
                .ok_or_else(|| VaultError::SecretNotFound(key.into(), source_vault.into()))
        };
        let (value, token) = (stored(source_key)?, stored(token_key)?);
        if value.is_empty() || token.is_empty() {
            return Err(VaultError::InvalidRequest(
                "the credential or the service's token is empty".into(),
            ));
        }
        self.reject_expired_keys(source_vault, &secrets, &[source_key, token_key])?;

        let subject = format!(
            "vault={source_vault} key={source_key} destination={destination} name={name} environment={}",
            environment.unwrap_or("-")
        );
        self.spend_approval(ctx)?;
        // Mandatory intent entry: no outbound copy without its record.
        self.audit_required("SECRET_COPY", &subject, ctx)?;
        self.note_provider_change();

        let sent = self
            .send_copy(service, place, name, environment, value, token)
            .await;
        let (status, text) = match sent {
            Ok(answer) => answer,
            Err(e) => {
                self.audit(
                    "SECRET_COPY_RESULT",
                    &format!("{subject} status=error (request failed)"),
                    ctx,
                );
                return Err(VaultError::Provider(service.name().into(), e.to_string()));
            }
        };
        let done = (200..300).contains(&status);
        self.audit(
            "SECRET_COPY_RESULT",
            &format!(
                "{subject} status={} http={status}",
                if done { "success" } else { "failed" }
            ),
            ctx,
        );
        if !done {
            let detail: String = scrub_output(&text, &[value, token])
                .chars()
                .take(400)
                .collect();
            return Err(VaultError::Provider(
                service.name().into(),
                format!("the copy failed (HTTP {status}): {detail}"),
            ));
        }
        Ok(format!(
            "Copied '{source_key}' from vault '{source_vault}' to {destination} as '{name}'{} — value never shown",
            environment.map(|e| format!(" ({e})")).unwrap_or_default()
        ))
    }

    /// Send the request and return the HTTP status with the answer's text.
    async fn send_copy(
        &self,
        service: Service,
        place: &str,
        name: &str,
        environment: Option<&str>,
        value: &str,
        token: &str,
    ) -> Result<(u16, String)> {
        let base = self
            .copy_base
            .as_deref()
            .unwrap_or_else(|| service.base_url());
        let client = http_client()?;
        let answer = match service {
            Service::GitLab => {
                let variables = format!("{base}/api/v4/projects/{}/variables", urlencode(place));
                let scope = environment.unwrap_or("*");
                // An existing variable keeps its own protection and masking.
                let update = json!({
                    "value": value, "raw": true, "filter": { "environment_scope": scope },
                });
                let updated = send_with_retry(
                    client
                        .put(format!("{variables}/{}", urlencode(name)))
                        .bearer_auth(token)
                        .json(&update),
                )
                .await?;
                if updated.status().as_u16() != 404 {
                    updated
                } else {
                    // A new one starts as strict as GitLab allows. Not sent
                    // twice: the second request would find the first.
                    let create = json!({
                        "key": name, "value": value, "raw": true, "environment_scope": scope,
                        "protected": true, "masked_and_hidden": true,
                    });
                    send_once(client.post(&variables).bearer_auth(token).json(&create)).await?
                }
            }
            Service::Render => {
                send_with_retry(
                    client
                        .put(format!(
                            "{base}/v1/services/{}/env-vars/{}",
                            urlencode(place),
                            urlencode(name)
                        ))
                        .bearer_auth(token)
                        .json(&json!({ "value": value })),
                )
                .await?
            }
            Service::Supabase => {
                send_with_retry(
                    client
                        .post(format!("{base}/v1/projects/{}/secrets", urlencode(place)))
                        .bearer_auth(token)
                        .json(&json!([{ "name": name, "value": value }])),
                )
                .await?
            }
        };
        let status = answer.status().as_u16();
        Ok((status, answer.text().await.unwrap_or_default()))
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::*;
    use crate::approval::ApprovalMode::Once;
    use crate::policy::{Operation, SyncRequest};
    use crate::receipt::OperationState;
    use crate::sandbox::FakeFailure;
    use crate::test_support::{agent, Site, DB_URL, VAULT};

    const PROJECT_REF: &str = "abcdefghijklmnopqrst";

    async fn site() -> Site {
        let mut site = Site::new().await;
        for service in Service::ALL {
            let token = format!("marker-{}-token-0004", service.id());
            site.engine
                .add_secret(VAULT, service.token_key(), &token, CallerContext::owner())
                .unwrap();
        }
        site
    }

    async fn copy(site: &mut Site, to: &str, env: Option<&str>) -> Result<String> {
        let owner = CallerContext::owner();
        site.engine
            .copy_secret(VAULT, "DATABASE_URL", to, None, env, owner)
            .await
    }

    #[tokio::test]
    async fn each_service_gets_its_own_request_and_no_answer_shows_the_value() {
        let mut site = site().await;
        let places = [
            ("gitlab:acme/web", Some("production")),
            // The second time the variable is there.
            ("gitlab:acme/web", Some("production")),
            ("gitlab:acme/tools/web", Some("*")),
            ("render:srv-abc123", None),
            (&format!("supabase:{PROJECT_REF}"), None),
        ];
        for (to, env) in places {
            let answer = copy(&mut site, to, env).await.unwrap();
            assert!(answer.contains(to) && !answer.contains(DB_URL), "{answer}");
            let receipt = site.engine.take_last_receipt().unwrap();
            assert_eq!(receipt.state, OperationState::Succeeded);
            assert_eq!(receipt.verification, Some(Verification::Accepted));
            assert_eq!(receipt.details["destination"], to);
        }
        assert_eq!(
            site.cloud.request_log(),
            [
                "PUT /api/v4/projects/acme%2Fweb/variables/DATABASE_URL",
                "POST /api/v4/projects/acme%2Fweb/variables",
                "PUT /api/v4/projects/acme%2Fweb/variables/DATABASE_URL",
                "PUT /api/v4/projects/acme%2Ftools%2Fweb/variables/DATABASE_URL",
                "POST /api/v4/projects/acme%2Ftools%2Fweb/variables",
                "PUT /v1/services/srv-abc123/env-vars/DATABASE_URL",
                "POST /v1/projects/abcdefghijklmnopqrst/secrets",
            ]
        );
        let account = site.cloud.account();
        assert!(account.requests.iter().all(|r| r.authenticated));
        // The path would show up in the provider's logs.
        assert!(account.requests.iter().all(|r| !r.path.contains(DB_URL)));
        let created = &account.requests[1].body;
        assert!(created.contains(r#""protected":true"#), "{created}");
        assert!(created.contains(r#""masked_and_hidden":true"#), "{created}");
        let updated = &account.requests[2].body;
        assert!(!updated.contains("protected"), "{updated}");
    }

    #[tokio::test]
    async fn a_refusal_fails_without_repeating_the_credential() {
        let mut site = site().await;
        for (to, env, method) in [
            ("gitlab:acme/web", Some("*"), "PUT"),
            ("gitlab:acme/web", Some("*"), "POST"),
            ("render:srv-abc123", None, "PUT"),
            (&format!("supabase:{PROJECT_REF}"), None, "POST"),
        ] {
            for status in [403, 0] {
                site.cloud.account().failures = vec![FakeFailure {
                    method: method.into(),
                    path_contains: "/v".into(),
                    status,
                    times: usize::MAX,
                }];
                let error = copy(&mut site, to, env).await.unwrap_err();
                assert_eq!(error.code(), "provider_error", "{to} {method} {status}");
                assert!(!error.to_string().contains(DB_URL));
                assert!(!error.to_string().contains("marker-"));
                let receipt = site.engine.take_last_receipt().unwrap();
                assert_ne!(receipt.state, OperationState::Succeeded);
            }
        }
        assert!(site.cloud.account().copies.is_empty());
    }

    #[tokio::test]
    async fn malformed_destinations_are_refused_before_any_request() {
        let mut site = site().await;
        for (to, env) in [
            ("acme/web", Some("*")),
            ("gitlab:web", Some("*")),
            ("gitlab:acme/../web", Some("*")),
            ("gitlab:acme/web?x=1", Some("*")),
            ("gitlab:acme/web", None),
            ("gitlab:acme/web", Some("a b")),
            ("gitlab:acme/web", Some("")),
            ("render:web", None),
            ("render:srv-a/b", None),
            ("render:srv-abc123", Some("production")),
            ("supabase:short", None),
            ("github:acme/web", None),
            ("other:acme", None),
        ] {
            let error = copy(&mut site, to, env).await.unwrap_err();
            assert_eq!(error.code(), "invalid_request", "{to} {env:?}: {error}");
        }
        let reserved = VaultEngine::secret_copy_scope(
            VAULT,
            "DATABASE_URL",
            &format!("supabase:{PROJECT_REF}"),
            "SUPABASE_URL",
            None,
        );
        assert_eq!(reserved.unwrap_err().code(), "invalid_request");
        assert!(site.cloud.request_log().is_empty());
    }

    #[tokio::test]
    async fn an_approval_covers_one_service_and_one_environment() {
        let mut site = site().await;
        let a = agent("a");
        let scope = |env| {
            VaultEngine::secret_copy_scope(
                VAULT,
                "DATABASE_URL",
                "gitlab:acme/web",
                "DATABASE_URL",
                Some(env),
            )
            .unwrap()
        };
        site.approve(&a, scope("staging"), Once);
        for (env, allowed) in [("production", false), ("staging", true), ("staging", false)] {
            let result = site
                .engine
                .copy_secret(
                    VAULT,
                    "DATABASE_URL",
                    "gitlab:acme/web",
                    None,
                    Some(env),
                    &a,
                )
                .await;
            assert_eq!(result.is_ok(), allowed, "{env}: {result:?}");
        }
    }

    /// `acme/web` exists at GitHub and at GitLab, and a rule names one place.
    #[test]
    fn a_rule_for_one_service_never_fits_another() {
        let destination = |scope: &OperationScope| -> String {
            let SyncRequest { destination, .. } = scope.sync_request().unwrap();
            destination.to_string()
        };
        let github = OperationScope::github_sync("v", "K", "acme/web", "K", None);
        let vercel = OperationScope::vercel_sync("v", "K", "web", "K", None, None);
        assert_eq!(destination(&github), "acme/web");
        assert_eq!(destination(&vercel), "web");
        let gitlab =
            VaultEngine::secret_copy_scope("v", "K", "gitlab:acme/web", "K", Some("*")).unwrap();
        assert_eq!(destination(&gitlab), "gitlab:acme/web");
        assert_eq!(gitlab.operation, Operation::SecretSync);
    }
}
