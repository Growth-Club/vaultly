//! Stores of earlier releases (`fixtures/README.md`) must open unchanged.
#![allow(clippy::unwrap_used, reason = "a failed step fails the test")]

use std::fs;
use std::path::Path;
use vaultly_core::policy::CallerContext;
use vaultly_core::VaultEngine;

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

#[test]
fn a_store_of_1_2_4_opens_with_everything_in_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    copy_dir(&fixtures.join("store-1.2.4"), &store);
    let owner = CallerContext::owner();
    let value = |engine: &mut VaultEngine, key| {
        let value = engine.get_secret_value("demo", key, owner);
        value.unwrap()
    };

    let mut engine = VaultEngine::with_dir(None, store.clone());
    engine.load_default_policy_file().unwrap();
    assert!(engine.unlock("another password").is_err());
    engine.unlock("container-only-password").unwrap();
    assert_eq!(engine.list_vaults(owner).unwrap(), ["cf-old", "demo"]);
    assert_eq!(value(&mut engine, "DEPLOY_TOKEN"), "old-value-2");

    let health = engine.credential_health(owner, Some("demo")).unwrap();
    let expired = health.iter().filter(|h| h.state.as_str() == "expired");
    let expired: Vec<_> = expired.map(|h| h.key.as_str()).collect();
    assert_eq!(expired, ["SHORT_LIVED"]);

    engine
        .rollback_secret("demo", "DEPLOY_TOKEN", 0, owner)
        .unwrap();
    assert_eq!(value(&mut engine, "DEPLOY_TOKEN"), "old-value-1");
    engine.restore_trash("demo", "REMOVED", owner).unwrap();
    assert_eq!(value(&mut engine, "REMOVED"), "old-value-4");

    // The narrower policy is for new stores: agents keep what they had here.
    let agent = CallerContext::agent("mcp-agent");
    assert!(engine.delete_secret("demo", "REMOVED", &agent).unwrap());
    assert!(!store.join("agent-policy.json").exists());
    assert!(engine.verify_audit_chain().unwrap().is_empty());
}
