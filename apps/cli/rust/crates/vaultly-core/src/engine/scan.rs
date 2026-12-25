//! Search a project's files for values that are stored in a vault.
//!
//! For the owner only. An agent could write a guess into a file and learn from
//! the answer whether it is a stored value.

use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use super::{read_regular_file, scan_published_asset, ScanFinding, VaultEngine};
use crate::crypto::SecretEntry;
use crate::error::{Result, VaultError};
use crate::policy::CallerContext;
use crate::scrubber::SecretDetector;

/// Larger files are named as not searched.
const MAX_FILE_BYTES: u64 = 25 * 1024 * 1024;
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
/// Downloaded or generated, and too large to search each time.
const SKIPPED_DIRECTORIES: &[&str] = &["node_modules", "target"];
/// Ids that belong into configuration files.
const NOT_SECRET: &[&str] = &["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_EMAIL"];

/// A stored value in a file. Never the value itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FoundValue {
    /// Path below the searched directory.
    pub file: String,
    /// First line with the value. None in compressed files, and for a value
    /// that spans lines.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub vault: String,
    /// None for a replaced or deleted value, which may still work.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The value was made up as a trap (`engine::traps`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub trap: bool,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub files_searched: usize,
    pub found: Vec<FoundValue>,
    /// Files that could not be read, or are too large.
    pub not_searched: Vec<String>,
    /// Directories left out by name.
    pub skipped_directories: Vec<String>,
}

struct StoredValue {
    vault: String,
    key: Option<String>,
    trap: bool,
    value: Zeroizing<String>,
}

impl VaultEngine {
    /// Search the regular files below `root`. Links are not followed.
    pub fn scan_directory(&mut self, root: &Path, ctx: &CallerContext) -> Result<ScanReport> {
        if Self::is_agent(ctx) {
            return Err(VaultError::Policy(
                "only the owner may search files for stored values".into(),
            ));
        }
        if !root.is_dir() {
            return Err(VaultError::InvalidRequest(
                "the path to search must be a directory".into(),
            ));
        }
        let stored = self.values_to_find()?;
        let refs: Vec<&str> = stored.iter().map(|s| s.value.as_str()).collect();
        let any = SecretDetector::new(&refs);

        let mut report = ScanReport::default();
        let mut open = vec![root.to_path_buf()];
        while let Some(directory) = open.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                report.not_searched.push(below(root, &directory));
                continue;
            };
            for entry in entries {
                let Ok(entry) = entry else {
                    report.not_searched.push(below(root, &directory));
                    continue;
                };
                let path = entry.path();
                let Ok(kind) = entry.file_type() else {
                    report.not_searched.push(below(root, &path));
                    continue;
                };
                let name = entry.file_name();
                if kind.is_dir() && name == ".git" {
                    // Objects are compressed; the config can hold a token in
                    // the address of a remote.
                    let config = path.join("config");
                    if config.is_file() {
                        search(root, &config, &any, &stored, &mut report);
                    }
                } else if kind.is_dir() && SKIPPED_DIRECTORIES.iter().any(|skip| name == *skip) {
                    report.skipped_directories.push(below(root, &path));
                } else if kind.is_dir() {
                    open.push(path);
                } else if kind.is_file() {
                    search(root, &path, &any, &stored, &mut report);
                }
            }
        }
        report.found.sort_by(|a, b| {
            (&a.file, a.line, &a.vault, &a.key).cmp(&(&b.file, b.line, &b.vault, &b.key))
        });
        report.not_searched.sort();
        report.skipped_directories.sort();
        self.audit(
            "SCAN",
            &format!(
                "files={} found={} not_searched={}",
                report.files_searched,
                report.found.len(),
                report.not_searched.len()
            ),
            ctx,
        );
        Ok(report)
    }

    /// Current, replaced and deleted values of every vault. A vault that
    /// cannot be read stops the search: "nothing found" would be wrong.
    fn values_to_find(&mut self) -> Result<Vec<StoredValue>> {
        let key = self.require_unlocked_copy()?;
        let mut stored = Vec::new();
        for vault in self.store.try_list_vaults()? {
            let mut ids: Vec<Zeroizing<String>> = Vec::new();
            for (name, entry) in self.store.get_secret_entries(&vault, &key)? {
                let trap = entry.is_trap();
                let value = Zeroizing::new(entry.value);
                if NOT_SECRET.contains(&name.as_str()) {
                    ids.push(value);
                } else {
                    stored.push(StoredValue {
                        vault: vault.clone(),
                        key: Some(name),
                        trap,
                        value,
                    });
                }
            }
            for (name, old) in self.store.sidecar_items(&vault, &key)? {
                let old = SecretEntry::from_value(&name, &old)?;
                let trap = old.is_trap();
                let value = Zeroizing::new(old.value);
                let current = stored.iter().any(|s| s.vault == vault && s.value == value);
                if !current && !ids.contains(&value) {
                    stored.push(StoredValue {
                        vault: vault.clone(),
                        key: None,
                        trap,
                        value,
                    });
                }
            }
        }
        Ok(stored)
    }
}

fn below(root: &Path, path: &Path) -> String {
    let path: PathBuf = path.strip_prefix(root).unwrap_or(path).into();
    path.to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn search(
    root: &Path,
    path: &Path,
    any: &SecretDetector,
    stored: &[StoredValue],
    report: &mut ScanReport,
) {
    let file = below(root, path);
    let Ok(Some(bytes)) = read_regular_file(path, MAX_FILE_BYTES) else {
        report.not_searched.push(file);
        return;
    };
    let hit = |detector: &SecretDetector| {
        scan_published_asset(detector, &file, &bytes, MAX_DECOMPRESSED_BYTES)
    };
    match hit(any) {
        None => report.files_searched += 1,
        Some(ScanFinding::DecompressionLimit | ScanFinding::Undecodable) => {
            report.not_searched.push(file);
        }
        Some(ScanFinding::StoredValue) => {
            report.files_searched += 1;
            for value in stored {
                let one = SecretDetector::new(&[value.value.as_str()]);
                if hit(&one) != Some(ScanFinding::StoredValue) {
                    continue;
                }
                let line = bytes
                    .split(|b| *b == b'\n')
                    .position(|line| one.contains(line))
                    .map(|index| index + 1);
                report.found.push(FoundValue {
                    file: file.clone(),
                    line,
                    vault: value.vault.clone(),
                    key: value.key.clone(),
                    trap: value.trap,
                });
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::*;
    use crate::test_support::{agent, Site, ACCOUNT, CF_TOKEN, DB_URL, VAULT};

    #[tokio::test]
    async fn stored_values_are_found_by_name_and_line_only() {
        let mut site = Site::new().await;
        let owner = CallerContext::owner();
        let root = site.repo.to_path_buf();
        // Clean at first; the account id is allowed in a config file.
        site.write("wrangler.toml", &format!("account_id = \"{ACCOUNT}\"\n"));
        let clean = site.engine.scan_directory(&root, owner).unwrap();
        assert!(clean.found.is_empty(), "{clean:?}");
        assert!(clean.not_searched.is_empty(), "{clean:?}");

        site.engine
            .add_secret(VAULT, "OLD", "marker-replaced-value-0009", owner)
            .unwrap();
        site.engine
            .add_secret(VAULT, "OLD", "marker-current-value-0010", owner)
            .unwrap();
        site.write(".env", &format!("A=1\n\nDATABASE_URL={DB_URL}\n"));
        site.write("notes/old.md", "was marker-replaced-value-0009");
        site.write("node_modules/x/index.js", CF_TOKEN);
        let remote = format!("[remote]\n\turl = https://x:{CF_TOKEN}@example.test/a\n");
        site.write(".git/config", &remote);
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), CF_TOKEN).unwrap();
        crate::platform::testing::symlink(outside.path(), &root.join("link"));
        std::fs::File::create(root.join("big.bin"))
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();

        let report = site.engine.scan_directory(&root, owner).unwrap();
        let found: Vec<_> = report
            .found
            .iter()
            .map(|f| (f.file.as_str(), f.line, f.key.as_deref()))
            .collect();
        assert_eq!(
            found,
            [
                (".env", Some(3), Some("DATABASE_URL")),
                (".git/config", Some(2), Some("CLOUDFLARE_API_TOKEN")),
                ("notes/old.md", Some(1), None),
            ]
        );
        assert_eq!(report.not_searched, ["big.bin"]);
        assert_eq!(report.skipped_directories, ["node_modules"]);
        let shown = serde_json::to_string(&report).unwrap();
        for value in [DB_URL, CF_TOKEN, "marker-replaced-value-0009"] {
            assert!(!shown.contains(value), "{shown}");
        }
    }

    /// Otherwise a guess in a file would tell an agent what is stored.
    #[tokio::test]
    async fn an_agent_cannot_search() {
        let mut site = Site::new().await;
        let root = site.repo.to_path_buf();
        let refused = site.engine.scan_directory(&root, &agent("a")).unwrap_err();
        assert_eq!(refused.code(), "policy_denied");
    }
}
