//! Migrations that a D1 database has applied and whose SQL file is lost.
//!
//! Such an entry stops every script that changes something, because nobody
//! can say what the database went through. When the file cannot be recovered,
//! the owner can accept one entry after a review. Vaultly records that next to
//! the target and never writes to the database's ledger. Pending migrations
//! are judged as before.

use crate::deploy::{AcceptedMigration, D1Preflight, DeploymentTarget};
use crate::error::{Result, VaultError};
use crate::policy::CallerContext;

use super::VaultEngine;

const REASON_MAX: usize = 300;

impl VaultEngine {
    /// Owner-only: accept that `migration` is applied to one of the target's
    /// databases without a local file. The live ledger has to show exactly
    /// that. `database` is a name or an id, and may be left out when only one
    /// database lacks this file. Returns the record, and whether it is new.
    pub async fn accept_missing_migration(
        &mut self,
        target: &DeploymentTarget,
        database: Option<&str>,
        migration: &str,
        reason: &str,
        ctx: &CallerContext,
    ) -> Result<(AcceptedMigration, bool)> {
        self.owner_only(ctx, "accept a migration without its file")?;
        let reason = reason.trim();
        if reason.is_empty()
            || reason.chars().count() > REASON_MAX
            || reason.chars().any(char::is_control)
        {
            return Err(VaultError::InvalidRequest(format!(
                "Give a reason of one line, at most {REASON_MAX} characters"
            )));
        }
        let databases = self.target_d1_verdicts(target, None, ctx).await?;
        let db = Self::database_missing(&databases, database, migration)?;
        if let Some(existing) = target
            .accepted_migrations
            .iter()
            .find(|accepted| accepted.covers(&db.database_id, &db.migrations_table, migration))
        {
            return Ok((existing.clone(), false));
        }
        let accepted = AcceptedMigration {
            database_id: db.database_id.clone(),
            migrations_table: db.migrations_table.clone(),
            migration: migration.to_string(),
            reason: reason.to_string(),
            accepted_at: self.now().to_rfc3339(),
        };
        let detail = format!(
            "target={} database={} table={} migration={migration} reason={reason}",
            target.id, accepted.database_id, accepted.migrations_table
        );
        let record = accepted.clone();
        self.change_accepted("TARGET_ACCEPT_MIGRATION", &detail, target, ctx, |list| {
            list.push(record);
            true
        })?;
        Ok((accepted, true))
    }

    /// Owner-only: take back every acceptance of `migration` for the target,
    /// or only the one for the database with the id `database`. Returns
    /// whether there was one.
    pub fn revoke_accepted_migration(
        &mut self,
        target: &DeploymentTarget,
        database: Option<&str>,
        migration: &str,
        ctx: &CallerContext,
    ) -> Result<bool> {
        self.owner_only(ctx, "take back an accepted migration")?;
        let detail = format!(
            "target={} database={} migration={migration}",
            target.id,
            database.unwrap_or("*")
        );
        self.change_accepted("TARGET_REVOKE_MIGRATION", &detail, target, ctx, |list| {
            let before = list.len();
            list.retain(|accepted| {
                accepted.migration != migration
                    || database.is_some_and(|id| id != accepted.database_id)
            });
            list.len() != before
        })
    }

    /// The one database whose ledger has `migration` without a local file.
    fn database_missing<'a>(
        databases: &'a [D1Preflight],
        wanted: Option<&str>,
        migration: &str,
    ) -> Result<&'a D1Preflight> {
        let named: Vec<&D1Preflight> = databases
            .iter()
            .filter(|db| wanted.is_none_or(|w| w == db.database_name || w == db.database_id))
            .collect();
        let missing: Vec<&D1Preflight> = named
            .iter()
            .filter(|db| {
                db.applied_without_local_file
                    .iter()
                    .chain(&db.accepted_without_local_file)
                    .any(|name| name == migration)
            })
            .copied()
            .collect();
        match missing[..] {
            [db] => Ok(db),
            [] => {
                // An unreadable ledger is not the same as one without the entry.
                let unread: Vec<String> = named
                    .iter()
                    .filter_map(|db| Some(format!("{}: {}", db.database_name, db.error.as_ref()?)))
                    .collect();
                Err(if unread.is_empty() {
                    VaultError::InvalidRequest(format!(
                        "No database of this target has '{migration}' applied without a local file. `vaultly preflight` shows the exact names"
                    ))
                } else {
                    VaultError::Policy(format!(
                        "Cannot read the applied migrations of {}",
                        unread.join("; ")
                    ))
                })
            }
            _ => Err(VaultError::InvalidRequest(format!(
                "More than one database has '{migration}' applied without a local file. Name one by its id with --database: {}",
                missing
                    .iter()
                    .map(|db| format!("{} ({})", db.database_name, db.database_id))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    fn change_accepted(
        &mut self,
        action: &str,
        detail: &str,
        target: &DeploymentTarget,
        ctx: &CallerContext,
        change: impl FnOnce(&mut Vec<AcceptedMigration>) -> bool,
    ) -> Result<bool> {
        self.audited_change(action, detail, ctx, |engine| {
            engine.store.update_deployment_targets(|targets| {
                // The record as it was checked, not one replaced meanwhile.
                let Some(registered) = targets.iter_mut().find(|t| *t == target) else {
                    return Err(VaultError::Policy(format!(
                        "Deployment target '{}' has changed. Try again",
                        target.id
                    )));
                };
                let changed = change(&mut registered.accepted_migrations);
                Ok((changed, changed))
            })
        })
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::engine::preflight::{Readiness, TargetPreflight};
    use crate::policy::Operation;
    use crate::test_support::{agent, Site};

    const LOST: &str = "0002_lost.sql";
    const WHY: &str = "Schema compared with production on 2026-12-25";

    /// A database that has applied a migration whose file is gone, and one
    /// more that is pending.
    async fn site() -> Site {
        let mut site = Site::new().await;
        // A stand-in, so that the tests do not depend on an installed npm.
        let programs = site.store.join("bin");
        std::fs::create_dir(&programs).unwrap();
        let npm = programs.join("npm");
        std::fs::write(&npm, "#!/bin/sh\necho applied\n").unwrap();
        std::fs::set_permissions(&npm, std::fs::Permissions::from_mode(0o755)).unwrap();
        let provider = site.cloud.base_url().to_string();
        site.engine
            .use_fake_provider(&provider, Some(programs))
            .unwrap();
        site.grant("a", &[Operation::Deploy, Operation::Run]);
        site.write(
            "package.json",
            r#"{"scripts":{"migrate:apply":"echo applied"}}"#,
        );
        site.config(
            "name = \"site\"\npages_build_output_dir = \"dist\"\n\
             [[d1_databases]]\nbinding = \"DB\"\ndatabase_name = \"app\"\ndatabase_id = \"db-main\"\n",
        );
        site.write("migrations/0001_init.sql", "CREATE TABLE a (id INTEGER);");
        site.write("migrations/0003_fill.sql", "UPDATE a SET id = 1;");
        site.cloud
            .account()
            .add_database("db-main", "app", &["0001_init.sql", LOST]);
        site
    }

    fn reload(site: &mut Site) {
        site.target = site.engine.store().load_deployment_targets().unwrap()[0].clone();
    }

    async fn accept(site: &mut Site, migration: &str) -> Result<(AcceptedMigration, bool)> {
        let target = site.target.clone();
        let done = site
            .engine
            .accept_missing_migration(&target, None, migration, WHY, CallerContext::owner())
            .await;
        reload(site);
        done
    }

    async fn preflight(site: &mut Site) -> TargetPreflight {
        let target = site.target.clone();
        site.engine
            .preflight_target(&target, &agent("a"))
            .await
            .unwrap()
    }

    /// The refusal of a script that changes something, if the guard gives one.
    async fn guard(site: &mut Site) -> String {
        let target = site.target.clone();
        site.engine
            .exec_target_script(&target, "migrate:apply", Some("APPLY"), &agent("a"))
            .await
            .map(|_| String::new())
            .unwrap_or_else(|e| e.to_string())
    }

    #[tokio::test]
    async fn an_accepted_entry_unblocks_scripts_and_stays_visible() {
        let mut site = site().await;
        let refused = guard(&mut site).await;
        assert!(
            refused.contains("applied remotely but missing locally"),
            "{refused}"
        );
        let before = preflight(&mut site).await;
        assert_eq!(before.databases[0].applied_without_local_file, [LOST]);
        let next = before.next_actions.join("\n");
        assert!(next.contains("target accept-migration"), "{next}");

        let (record, new) = accept(&mut site, LOST).await.unwrap();
        assert!(new);
        assert_eq!((&*record.database_id, &*record.reason), ("db-main", WHY));
        assert!(!accept(&mut site, LOST).await.unwrap().1, "accepted twice");
        assert_eq!(site.target.accepted_migrations.len(), 1);

        let after = preflight(&mut site).await;
        assert_eq!(
            after.readiness,
            Readiness::NeedsAttention,
            "0003 is pending"
        );
        assert!(after.databases[0].applied_without_local_file.is_empty());
        assert_eq!(after.databases[0].accepted_without_local_file, [LOST]);
        assert_eq!(after.databases[0].pending, ["0003_fill.sql"]);
        assert_eq!(guard(&mut site).await, "", "the script runs");

        // Pending files are judged as before.
        site.write("migrations/0004_drop.sql", "DROP TABLE a;");
        let refused = guard(&mut site).await;
        assert!(
            refused.contains("unsafe pending migrations [0004_drop.sql]"),
            "{refused}"
        );

        // The next lost file needs its own decision.
        std::fs::remove_file(site.repo.join("migrations/0001_init.sql")).unwrap();
        let refused = guard(&mut site).await;
        assert!(
            refused.contains("missing locally [0001_init.sql]"),
            "{refused}"
        );

        let target = site.target.clone();
        let revoke = |site: &mut Site, target: &DeploymentTarget| {
            site.engine
                .revoke_accepted_migration(target, None, LOST, CallerContext::owner())
        };
        assert!(revoke(&mut site, &target).unwrap());
        reload(&mut site);
        let target = site.target.clone();
        assert!(!revoke(&mut site, &target).unwrap());
        assert!(guard(&mut site).await.contains(LOST));
    }

    #[tokio::test]
    async fn an_acceptance_holds_for_one_database_only() {
        let mut site = site().await;
        accept(&mut site, LOST).await.unwrap();
        assert_eq!(guard(&mut site).await, "");
        // The same name in another database, or in another ledger of this one.
        let accepted = site.target.accepted_migrations[0].clone();
        for (database, table) in [("db-other", "d1_migrations"), ("db-main", "other")] {
            site.target.accepted_migrations = vec![AcceptedMigration {
                database_id: database.into(),
                migrations_table: table.into(),
                ..accepted.clone()
            }];
            site.register();
            let refused = guard(&mut site).await;
            assert!(
                refused.contains("missing locally [0002_lost.sql]"),
                "{refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn only_the_owner_accepts_and_only_what_the_ledger_shows() {
        let mut site = site().await;
        let target = site.target.clone();
        let denied = site
            .engine
            .accept_missing_migration(&target, None, LOST, WHY, &agent("a"))
            .await
            .unwrap_err();
        assert_eq!(denied.code(), "policy_denied", "{denied}");
        let denied = site
            .engine
            .revoke_accepted_migration(&target, None, LOST, &agent("a"))
            .unwrap_err();
        assert_eq!(denied.code(), "policy_denied", "{denied}");

        for name in ["0001_init.sql", "0003_fill.sql", "0009_never.sql", "0002"] {
            let error = accept(&mut site, name).await.unwrap_err();
            assert_eq!(error.code(), "invalid_request", "{name}: {error}");
        }
        for reason in ["", "  ", "two\nlines"] {
            let error = site
                .engine
                .accept_missing_migration(&target, None, LOST, reason, CallerContext::owner())
                .await
                .unwrap_err();
            assert_eq!(error.code(), "invalid_request", "{reason:?}: {error}");
        }
        site.cloud.account().databases.clear();
        let error = accept(&mut site, LOST).await.unwrap_err();
        assert!(error.to_string().contains("Cannot read"), "{error}");
        assert!(site.target.accepted_migrations.is_empty());
    }
}
