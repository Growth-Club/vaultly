//! The repository's documents, checked against the code they describe.
//!
//! Tables between `<!-- generated: … -->` markers come from the code. To
//! write them again after a change:
//!
//! ```bash
//! UPDATE_DOCS=1 cargo +stable test -p vaultly docs::
//! ```

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use clap::CommandFactory;
use vaultly_core::capability::{
    Capability, CredentialHandling, CAPABILITIES, COMMON_ERRORS, ERROR_CODES, RETIRED_TOOLS,
    UNRELEASED,
};
use vaultly_core::policy::default_agent_operations;
use vaultly_core::Operation;

use crate::reports::{capabilities_markdown, error_codes_markdown};

/// Documents about the source tree.
const SOURCE_DOCS: &[&str] = &[
    "AGENTS.md",
    "README.md",
    "apps/cli/README.md",
    "apps/cli/ARCHITECTURE.md",
    "apps/cli/CONTRIBUTING.md",
    "apps/cli/docs",
    "docs/engineering",
];
/// The website, which describes the latest release.
const WEBSITE: &[&str] = &["apps/web/src/app", "apps/web/public/llms.txt"];

/// First words of tool names; other words with an underscore are ignored.
const TOOL_PREFIXES: &[&str] = &[
    "vault_",
    "cf_",
    "deploy_target",
    "approval_",
    "receipt_",
    "project_check",
    "policy_info",
    "github_secret",
    "vercel_env",
    "secret_copy",
    "secret_rotate",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../..")
}

/// The text files under `places`, with their path from the repository root.
fn documents(places: &[&str]) -> Vec<(String, String)> {
    fn collect(path: &Path, found: &mut Vec<PathBuf>) {
        if path.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                collect(&entry.unwrap().path(), found);
            }
        } else if ["md", "tsx", "txt"]
            .map(Some)
            .contains(&path.extension().and_then(|e| e.to_str()))
        {
            found.push(path.to_path_buf());
        }
    }
    let root = root();
    let mut found = Vec::new();
    for place in places {
        collect(&root.join(place), &mut found);
    }
    found.sort();
    found
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).unwrap();
            let name = path.strip_prefix(&root).unwrap();
            (name.display().to_string(), text)
        })
        .collect()
}

/// Compare the generated part `name` of a document with `expected`, or
/// write it when `UPDATE_DOCS` is set.
fn check_generated(document: &str, name: &str, expected: &str) {
    let path = root().join(document);
    let text = std::fs::read_to_string(&path).unwrap();
    let begin = format!("<!-- generated: {name} -->\n");
    let end = format!("<!-- end: {name} -->");
    let (before, rest) = text
        .split_once(&begin)
        .unwrap_or_else(|| panic!("{document} has no '{}'", begin.trim_end()));
    let (current, after) = rest
        .split_once(&end)
        .unwrap_or_else(|| panic!("{document} has no '{end}'"));
    let expected = format!("\n{}\n\n", expected.trim());
    if std::env::var_os("UPDATE_DOCS").is_some() {
        if current != expected {
            std::fs::write(&path, format!("{before}{begin}{expected}{end}{after}")).unwrap();
        }
        return;
    }
    assert!(
        current == expected,
        "'{name}' in {document} is out of date. Run: UPDATE_DOCS=1 cargo +stable test -p vaultly docs::"
    );
}

/// Every command with its one-line description.
fn commands_markdown() -> String {
    fn add(command: &clap::Command, path: &str, out: &mut String) {
        for sub in command.get_subcommands().filter(|s| s.get_name() != "help") {
            let path = format!("{path} {}", sub.get_name());
            if sub.has_subcommands() {
                add(sub, &path, out);
            }
            if !sub.has_subcommands() || !sub.is_subcommand_required_set() {
                let about = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
                let about = about.lines().next().unwrap_or_default();
                let _ = writeln!(out, "| `{path}` | {} |", about.replace('|', "\\|"));
            }
        }
    }
    let mut out = String::from("| Command | What it does |\n|---|---|\n");
    add(&crate::Cli::command(), "vaultly", &mut out);
    out
}

/// The contract of every tool, one row each.
fn matrix_markdown() -> String {
    let list = |names: &[&str]| match names {
        [] => "-".to_string(),
        names => names
            .iter()
            .map(|name| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", "),
    };
    let mut out = String::from(
        "| Tool | Category | Operations | Default | One approval | Credentials | Audit events | Own error codes | Broker |\n|---|---|---|---|---|---|---|---|---|\n",
    );
    for tool in CAPABILITIES {
        let operations: Vec<&str> = tool.operations().iter().map(Operation::as_str).collect();
        let credentials = match tool.credentials {
            CredentialHandling::NamesOnly => "names only",
            CredentialHandling::WriteOnly => "accepts, never returns",
            CredentialHandling::Generated => "generates, never returns",
            CredentialHandling::UsedInternally => "uses internally",
        };
        let yes = |value| if value { "yes" } else { "no" };
        let granted: Vec<&str> = tool
            .operations()
            .iter()
            .filter(|op| !default_agent_operations().contains(op))
            .map(Operation::as_str)
            .collect();
        let default = match tool.allowed_by_default() {
            true if !tool.allowed_in_new_store() => "in older stores".into(),
            true if granted.is_empty() => "yes".into(),
            true => format!("without {}", list(&granted)),
            false => "no".to_string(),
        };
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {credentials} | {} | {} | {} |",
            tool.tool,
            tool.category.title(),
            list(&operations),
            default,
            yes(tool.approvable),
            list(tool.audit),
            list(tool.errors),
            yes(offered_by_broker(tool)),
        );
    }
    let _ = writeln!(
        out,
        "\nEvery tool can also return: {}.",
        list(COMMON_ERRORS)
    );
    out
}

#[cfg(unix)]
fn offered_by_broker(tool: &Capability) -> bool {
    !vaultly_mcp::NOT_OFFERED_BY_BROKER.contains(&tool.tool)
}

#[test]
#[cfg(unix)] // The command list depends on the platform.
fn generated_parts_are_current() {
    let tools = "apps/cli/docs/mcp-tools.md";
    check_generated(tools, "tools", &capabilities_markdown());
    check_generated(tools, "error codes", &error_codes_markdown());
    check_generated(
        "apps/cli/docs/cli-reference.md",
        "commands",
        &commands_markdown(),
    );
    check_generated(
        "docs/engineering/04-agent-capability-matrix.md",
        "matrix",
        &matrix_markdown(),
    );
}

#[test]
fn the_agent_contract_names_every_tool() {
    let contract = std::fs::read_to_string(root().join("AGENTS.md")).unwrap();
    let missing: Vec<&str> = CAPABILITIES
        .iter()
        .map(|tool| tool.tool)
        .filter(|tool| !contract.contains(&format!("`{tool}`")))
        .collect();
    assert!(missing.is_empty(), "AGENTS.md does not name {missing:?}");
}

#[test]
fn the_agent_contract_explains_only_real_error_codes() {
    let contract = std::fs::read_to_string(root().join("AGENTS.md")).unwrap();
    let (_, table) = contract.split_once("| Error code | Do this |\n").unwrap();
    let rows: Vec<&str> = table
        .lines()
        .skip(1)
        .take_while(|line| line.starts_with('|'))
        .map(|line| line.split('`').nth(1).unwrap())
        .collect();
    assert!(rows.len() > 4, "{rows:?}");
    for code in rows {
        let known = ERROR_CODES.iter().any(|(codes, _)| codes.contains(&code));
        assert!(
            known,
            "AGENTS.md explains '{code}', which is not an error code"
        );
    }
}

/// `init` removes what is on this list, and `doctor` checks its permissions.
#[test]
fn the_files_of_a_store_are_the_documented_ones() {
    let text = std::fs::read_to_string(root().join("apps/cli/docs/config.md")).unwrap();
    let documented: BTreeSet<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("├── ").or(line.strip_prefix("└── ")))
        .flat_map(|line| line.split('#').next().unwrap().split([',', '…']))
        .map(|name| name.trim().trim_end_matches('/'))
        .collect();
    for name in &documented {
        assert!(
            crate::is_store_owned_entry(name),
            "{name} is not known to `init`"
        );
    }
    for name in crate::STORE_ENTRIES {
        assert!(documented.contains(name), "{name} is not in config.md");
    }
}

#[test]
fn documents_name_only_tools_that_exist() {
    let mut known: BTreeSet<&str> = RETIRED_TOOLS.iter().map(|(tool, _)| *tool).collect();
    known.extend(Operation::ALL.iter().map(Operation::as_str));
    known.extend(ERROR_CODES.iter().flat_map(|(codes, _)| codes.iter()));
    // Fields of the policy file, and reasons for a decision.
    known.extend(["vault_operations", "vault_roles"]);
    known.extend(["vault_grant", "vault_not_allowed"]);
    let latest = latest_release();
    let released: BTreeSet<&str> = CAPABILITIES
        .iter()
        .filter(|tool| is_released(tool, &latest))
        .map(|tool| tool.tool)
        .collect();
    let all: BTreeSet<&str> = CAPABILITIES.iter().map(|tool| tool.tool).collect();
    let mut wrong = Vec::new();
    for (places, tools) in [(SOURCE_DOCS, &all), (WEBSITE, &released)] {
        for (document, text) in documents(places) {
            let words = text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            for word in words {
                let looks_like_a_tool = TOOL_PREFIXES.iter().any(|p| word.starts_with(p))
                    && !word.ends_with('_')
                    && word.chars().all(|c| !c.is_ascii_uppercase());
                if looks_like_a_tool && !tools.contains(word) && !known.contains(word) {
                    wrong.push(format!("{document}: {word}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "no such tool:\n{}", wrong.join("\n"));
}

/// "38 tools", "38 MCP tools", "MCP-38_tools", …
fn stated_counts(text: &str) -> Vec<usize> {
    let words: Vec<&str> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let mut counts = Vec::new();
    for (i, word) in words.iter().enumerate() {
        if !word.eq_ignore_ascii_case("tools") {
            continue;
        }
        let number = words[..i]
            .iter()
            .rev()
            .find(|word| !["agent", "MCP", "mcp"].contains(word));
        counts.extend(number.and_then(|n| n.parse::<usize>().ok()));
    }
    counts
}

#[test]
fn stated_tool_counts_are_right() {
    assert_eq!(
        stated_counts("MCP-38_tools, 7 MCP tools and 9 agent tools; some tools; 3 other tools"),
        [38, 7, 9]
    );
    let latest = latest_release();
    let released = CAPABILITIES
        .iter()
        .filter(|tool| is_released(tool, &latest))
        .count();
    for (places, right) in [(SOURCE_DOCS, CAPABILITIES.len()), (WEBSITE, released)] {
        for (document, text) in documents(places) {
            // The record of a benchmark run states what was there that day.
            if document.starts_with("docs/engineering/benchmarks/") {
                continue;
            }
            for count in stated_counts(&text) {
                assert_eq!(count, right, "{document} says there are {count} tools");
            }
        }
    }
}

/// `vaultly …` commands in a document, and whether each one is shown as a
/// complete command (in a code block) or only mentioned (in the text).
fn shown_commands(text: &str) -> Vec<(String, bool)> {
    let command = |line: &str| {
        let line = line.trim();
        let line = line.strip_prefix("VAULTLY_HUMAN_MODE=1 ").unwrap_or(line);
        line.starts_with("vaultly ").then(|| line.to_string())
    };
    let mut found = Vec::new();
    for (i, part) in text.replace("\\\n", " ").split("```").enumerate() {
        if i % 2 == 1 {
            let lines = part.lines().skip(1);
            found.extend(lines.filter_map(command).map(|line| (line, true)));
        } else {
            let inline = part.split('`').skip(1).step_by(2);
            found.extend(inline.filter_map(command).map(|line| (line, false)));
        }
    }
    found
}

/// Split like a shell, for the quoting the documents use.
fn shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '\'' | '"') => quote = Some(c),
            (None, '#') if word.is_empty() => break,
            (None, c) if c.is_whitespace() => words.extend(take_word(&mut word)),
            (_, c) => word.push(c),
        }
    }
    words.extend(take_word(&mut word));
    words
}

fn take_word(word: &mut String) -> Option<String> {
    (!word.is_empty()).then(|| std::mem::take(word))
}

#[test]
#[cfg(unix)] // `tui` and `broker` exist only there.
fn documented_commands_exist() {
    use clap::error::ErrorKind;
    use clap::Parser;
    let mut checked = 0;
    let mut wrong = Vec::new();
    for (document, text) in documents(SOURCE_DOCS) {
        for (line, complete) in shown_commands(&text) {
            // Syntax summaries and shortened commands.
            let marks = ["[", "|", "…", "...", "{", "vaultly <"];
            if marks.iter().any(|mark| line.contains(mark)) {
                continue;
            }
            let words = shell_words(&line.replace("<seconds>", "60"));
            checked += 1;
            let Err(error) = crate::Cli::try_parse_from(words) else {
                continue;
            };
            let allowed = match error.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => true,
                ErrorKind::MissingRequiredArgument
                | ErrorKind::MissingSubcommand
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => !complete,
                // A placeholder such as <CLIENT>.
                ErrorKind::InvalidValue | ErrorKind::ValueValidation => line.contains('<'),
                _ => false,
            };
            if !allowed {
                let why = error.to_string();
                let why = why.lines().next().unwrap_or_default().to_string();
                wrong.push(format!("{document}: {line}\n    {why}"));
            }
        }
    }
    assert!(checked > 60, "found only {checked} commands");
    assert!(wrong.is_empty(), "not a command:\n{}", wrong.join("\n"));
}

#[test]
fn example_files_are_valid() {
    let read = |path: &str| std::fs::read_to_string(root().join(path)).unwrap();
    let policy = read("apps/cli/docs/agent-policy.example.json");
    let agents = vaultly_core::policy::parse_policy_bytes(policy.as_bytes(), "the example");
    assert_eq!(agents.unwrap().len(), 3);

    let reference = read("apps/cli/docs/cli-reference.md");
    let manifest = reference
        .split("```json\n")
        .filter_map(|block| block.split_once("```"))
        .map(|(json, _)| json)
        .find(|json| json.contains("\"environments\""))
        .expect("the reference shows a vaultly.json");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("vaultly.json");
    std::fs::write(&file, manifest).unwrap();
    let manifest = vaultly_core::engine::project::ProjectManifest::load(&file).unwrap();
    assert_eq!(manifest.environments.len(), 2);
}

/// Relative links in the documents lead to files of this repository.
#[test]
fn links_lead_somewhere() {
    let root = root();
    let mut places = SOURCE_DOCS.to_vec();
    places.extend([
        "SECURITY.md",
        "apps/cli/CHANGELOG.md",
        "apps/platform/README.md",
    ]);
    let mut broken = Vec::new();
    for (document, text) in documents(&places) {
        let here = root.join(&document);
        for link in text
            .split("](")
            .skip(1)
            .filter_map(|rest| rest.split(')').next())
        {
            let file = link.split('#').next().unwrap_or_default();
            let elsewhere = file.is_empty() || file.contains("://") || file.starts_with("mailto:");
            if !elsewhere && !here.parent().unwrap().join(file).exists() {
                broken.push(format!("{document}: {link}"));
            }
        }
    }
    assert!(broken.is_empty(), "broken links:\n{}", broken.join("\n"));
}

/// The version number that follows `before` in a text.
fn version_after(text: &str, before: &str) -> String {
    let rest = text.split(before).nth(1).unwrap_or_default();
    rest.chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect()
}

/// The release that the README installs.
fn latest_release() -> String {
    let readme = std::fs::read_to_string(root().join("README.md")).unwrap();
    version_after(&readme, "/releases/download/v")
}

fn number(version: &str) -> Vec<u32> {
    let parts = version.split('.').map(|part| part.parse().unwrap());
    parts.collect()
}

/// While a release is prepared, its new tools already carry its version, but
/// the published program does not have them yet.
fn is_released(tool: &Capability, latest: &str) -> bool {
    tool.since != UNRELEASED && number(tool.since) <= number(latest)
}

/// No tool claims a later version than the program, and a version that is
/// ready for its release leaves no tool marked as unreleased.
#[test]
fn a_release_names_the_version_of_every_tool() {
    let source = env!("CARGO_PKG_VERSION");
    let changelog = std::fs::read_to_string(root().join("apps/cli/CHANGELOG.md")).unwrap();
    let pending = changelog
        .split("\n## [")
        .find_map(|section| section.strip_prefix("Unreleased]"))
        .is_some_and(|section| !section.trim().is_empty());
    for tool in CAPABILITIES {
        if tool.since == UNRELEASED {
            assert!(
                pending,
                "{}: the changelog has no unreleased changes",
                tool.tool
            );
        } else {
            assert!(number(tool.since) <= number(source), "{}", tool.tool);
        }
    }
}

/// The install commands, the formula and the website name the same release,
/// and the changelog describes both that one and the source tree's version.
/// They may be one release behind the source while a new one is published.
#[test]
fn one_released_version_is_stated_everywhere() {
    let read = |file: &str| std::fs::read_to_string(root().join(file)).unwrap();
    let released = latest_release();
    let install = format!(
        "/releases/download/v{released}/install-release.sh -o install-release.sh && bash install-release.sh v{released}"
    );
    assert!(read("README.md").contains(&install), "README.md: {install}");
    let newest = "curl -fsSL https://usevaultly.dev/install.sh | bash";
    for file in [
        "README.md",
        "apps/web/public/install.sh",
        "apps/web/src/app/page.tsx",
        "apps/web/src/app/docs/page.tsx",
    ] {
        assert!(read(file).contains(newest), "{file}: {newest}");
    }
    let website = read("apps/web/src/app/changelog/page.tsx");
    assert_eq!(
        version_after(&website, "ver: \"v"),
        released,
        "website changelog"
    );
    let formula = read("Formula/vaultly.rb");
    let archive = version_after(&formula, "/archive/refs/tags/v");
    assert_eq!(
        archive.trim_end_matches('.'),
        released,
        "Formula/vaultly.rb"
    );
    let tools = read("apps/cli/docs/mcp-tools.md");
    let latest = version_after(&tools, "the latest release, ");
    assert_eq!(latest, released, "apps/cli/docs/mcp-tools.md");

    let source = env!("CARGO_PKG_VERSION");
    assert!(number(source) >= number(&released), "{source} is older");
    let changelog = read("apps/cli/CHANGELOG.md");
    for version in [source, &released] {
        let section = format!("\n## [{version}] - ");
        assert!(changelog.contains(&section), "CHANGELOG.md: {version}");
    }
}

/// Review rules and audits cover files that exist, and every npm lockfile is
/// audited.
#[test]
fn repository_automation_covers_what_exists() {
    let read = |file: &str| std::fs::read_to_string(root().join(file)).unwrap();
    for line in read(".github/CODEOWNERS").lines() {
        let Some(path) = line
            .split_whitespace()
            .next()
            .filter(|p| p.starts_with('/'))
        else {
            continue;
        };
        // A pattern is checked by its directory.
        let place = match path.split_once('*') {
            Some((start, _)) => &start[..start.rfind('/').unwrap()],
            None => path,
        };
        let place = root().join(place.trim_matches('/'));
        assert!(place.exists(), "CODEOWNERS: {path}");
    }
    let audit = read(".github/workflows/audit.yml");
    for place in [
        "apps/web",
        "apps/platform",
        "packages/db",
        ".github/ci-tools",
    ] {
        assert!(root().join(place).join("package-lock.json").exists());
        assert!(audit.contains(place), "audit.yml: {place}");
    }
}

/// The website lists every released tool once, and says for each whether it
/// works without a grant.
#[test]
fn the_website_lists_every_released_tool_with_its_permission() {
    let page = std::fs::read_to_string(root().join("apps/web/src/app/agents/page.tsx")).unwrap();
    let latest = latest_release();
    for tool in CAPABILITIES.iter().filter(|c| is_released(c, &latest)) {
        let groups: Vec<&str> = page
            .lines()
            .filter(|line| line.contains(" · "))
            .filter(|line| line.split([' ', '"']).any(|word| word == tool.tool))
            .collect();
        assert_eq!(groups.len(), 1, "{}", tool.tool);
        // `cf_secrets` lists names without a grant; the page says so.
        let free = tool.allowed_by_default() && tool.tool != "cf_secrets";
        let stated = groups[0].contains("allowed from the start");
        assert_eq!(stated, free, "{}", tool.tool);
    }
}
