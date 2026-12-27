//! End-to-end summary from a synthetic, isolated store. The CLI runs only
//! read-only agent commands, with no inherited session, policy or credentials.
#![allow(clippy::unwrap_used, reason = "a failed step fails the test")]

use serde_json::{json, Value};
use std::process::Command;
use vaultly_core::{CallerContext, VaultEngine};

#[test]
fn receipt_summary_reports_filtered_counts_without_details() {
    let home = tempfile::tempdir().unwrap();
    let store = home.path().join("synthetic-store");
    let caller = CallerContext::agent("report-fixture");
    let mut engine = VaultEngine::with_dir(None, store.clone());
    let password = "fixture-password-only";
    engine.store().init_vault(password).unwrap();
    engine.unlock(password).unwrap();
    for name in ["fixture-blue", "fixture-green"] {
        engine
            .add_secret(name, "TOKEN", "fixture-data", &caller)
            .unwrap();
        let denied = engine.export_encrypted(name, &caller).unwrap_err();
        assert_eq!(denied.code(), "policy_denied");
    }
    drop(engine);

    let report = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_vaultly"))
            .env_clear()
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("VAULTLY_DIR", &store)
            .args(["receipts", "--summary"])
            .args(args)
            .output()
            .unwrap()
    };
    let result = report(&[
        "--json",
        "--vault",
        "fixture-blue",
        "--state",
        "denied",
        "--retry",
        "no_advice",
    ]);
    assert!(result.status.success());
    let data: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        data,
        json!({
            "totalMatches": 1,
            "chainIntact": true,
            "byState": {"succeeded":0, "submitted":0, "unverified":0, "failed":0, "denied":1, "unknown":0},
            "retry": {"safe":0, "checkFirst":0, "noAdvice":1}
        })
    );
    for advice in ["safe", "check_first"] {
        let result = report(&["--json", "--retry", advice]);
        assert!(result.status.success());
        let data: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(data["totalMatches"], 0);
    }
    assert!(!report(&["--retry", "unknown"]).status.success());
    let result = report(&["--agent", "report-fixture"]);
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("2 without advice"));
    assert!(!text.contains("fixture"));
    assert!(!String::from_utf8(result.stderr)
        .unwrap()
        .contains("fixture"));
    assert!(!report(&["--limit", "1"]).status.success());
    assert!(!report(&["show", "invalid"]).status.success());
}
