//! `vaultly project`: the environments of a repository and the credentials
//! it needs, from its `vaultly.json`.

use std::collections::BTreeMap;

use clap::Subcommand;
use colored::Colorize;
use vaultly_core::engine::project::{
    example_names, Environment, ProjectManifest, VaultAccess, MANIFEST_FILE,
};

use crate::{
    cmd_diff, engine, exit, fail, print_json, quiet, target_context, unlock_for_report, usage_error,
};

#[derive(Subcommand)]
pub enum ProjectCommand {
    /// Write a vaultly.json that names each environment's vault
    Init {
        #[arg(
            long = "env",
            required = true,
            value_name = "ENVIRONMENT=VAULT",
            value_parser = parse_environment,
            help = "An environment and its vault, e.g. production=acme-production (repeatable)"
        )]
        environments: Vec<(String, String)>,
        #[arg(long, help = "Project name (default: this directory's name)")]
        name: Option<String>,
    },
    /// Say which required credentials are missing or expired; exits with 1
    /// if any is
    Check {
        #[arg(help = "Only this environment")]
        environment: Option<String>,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Compare the credential names of two environments
    Diff {
        environment_a: String,
        environment_b: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
}

fn parse_environment(raw: &str) -> Result<(String, String), String> {
    match raw.split_once('=') {
        Some((environment, vault)) if !environment.is_empty() && !vault.is_empty() => {
            Ok((environment.to_string(), vault.to_string()))
        }
        _ => Err("use ENVIRONMENT=VAULT, e.g. staging=acme-staging".into()),
    }
}

pub fn project(command: ProjectCommand) {
    match command {
        ProjectCommand::Init { environments, name } => init(environments, name),
        ProjectCommand::Check { environment, json } => check(environment.as_deref(), json),
        ProjectCommand::Diff {
            environment_a,
            environment_b,
            json,
        } => {
            let vault = |name: &str| {
                engine()
                    .project_manifest()
                    .and_then(|(_, manifest)| Ok(manifest.environment(name)?.vault.clone()))
                    .unwrap_or_else(|e| fail(&e, json))
            };
            cmd_diff(&vault(&environment_a), &vault(&environment_b), json)
        }
    }
}

fn init(pairs: Vec<(String, String)>, name: Option<String>) {
    let here = std::env::current_dir()
        .and_then(vaultly_core::platform::canonicalize)
        .unwrap_or_else(|e| usage_error(&format!("cannot read this directory: {e}")));
    let file = here.join(MANIFEST_FILE);
    if std::fs::symlink_metadata(&file).is_ok() {
        usage_error(&format!(
            "{} already exists; edit it, or delete it first",
            file.display()
        ));
    }
    let mut engine = unlock_for_report("project init");
    let ctx = target_context();
    let targets = engine
        .visible_targets(&ctx)
        .unwrap_or_else(|e| fail(&e, false));
    let mut environments = BTreeMap::new();
    let mut names_by_vault: Vec<Vec<String>> = Vec::new();
    for (environment, vault) in pairs {
        match engine.list_keys_meta(&vault, &ctx) {
            Ok(keys) => names_by_vault.push(keys.into_iter().map(|meta| meta.key).collect()),
            Err(e) => fail(&e, false),
        }
        let targets = targets
            .iter()
            .filter(|t| t.vault == vault && std::path::Path::new(&t.project_dir).starts_with(&here))
            .map(|t| t.id.clone())
            .collect();
        let details = Environment {
            vault,
            required: Vec::new(),
            targets,
        };
        if environments.insert(environment.clone(), details).is_some() {
            usage_error(&format!("--env {environment} is given twice"));
        }
    }
    let (required, source) = match example_names(&here) {
        Some((file, names)) => (names, format!("the names in {file}")),
        None => {
            let mut shared = names_by_vault.first().cloned().unwrap_or_default();
            shared.retain(|name| names_by_vault.iter().all(|names| names.contains(name)));
            (shared, "the names all these vaults have".to_string())
        }
    };
    let directory = || {
        here.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let manifest = ProjectManifest {
        project: name.unwrap_or_else(directory),
        required,
        environments,
    };
    let text = serde_json::to_string_pretty(&manifest).expect("plain data serializes") + "\n";
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .and_then(|mut out| std::io::Write::write_all(&mut out, text.as_bytes()));
    if let Err(e) = written {
        usage_error(&format!("cannot write {}: {e}", file.display()));
    }
    // The same rules apply as when it is read back.
    if let Err(e) = ProjectManifest::load(&file) {
        let _ = std::fs::remove_file(&file);
        fail(&e, false);
    }
    println!("{} Wrote {}", "✓".green(), file.display());
    println!(
        "  {} required credential(s), from {source}. Edit the file if that is not right.",
        manifest.required.len()
    );
    if !quiet() {
        println!(
            "  {}",
            "It holds names only and grants nothing, so it is safe to commit. Next: vaultly project check"
                .dimmed()
        );
    }
}

fn check(environment: Option<&str>, json: bool) {
    let mut engine = unlock_for_report("project check");
    let status = engine
        .project_status(&target_context(), environment)
        .unwrap_or_else(|e| fail(&e, json));
    if json {
        print_json(&status);
    } else {
        println!("{}", status.project.bold());
        for environment in &status.environments {
            let mark = match (environment.access, environment.complete) {
                (VaultAccess::Ok, true) => "✓".green(),
                (VaultAccess::NoAccess, _) => "?".yellow(),
                _ => "✗".red(),
            };
            println!("  {mark} {environment}");
        }
        for note in &status.notes {
            println!("  {} {note}", "!".yellow());
        }
        if !status.complete && !quiet() {
            println!(
                "\n{}",
                "Store a missing credential: vaultly add <VAULT> <NAME>".dimmed()
            );
        }
    }
    if !status.complete {
        exit(1);
    }
}
