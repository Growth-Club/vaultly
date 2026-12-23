//! Scenarios B01 to B10: what Vaultly does, compared with what it should do,
//! and how long it takes. All data is made up, providers are simulated on the
//! loopback interface, and every store lives in a temporary directory.
//!
//! ```bash
//! cargo +stable build --release -p vaultly
//! cargo +stable run --release -p vaultly-bench -- \
//!   --vaultly target/release/vaultly --out ../../../docs/engineering/benchmarks
//! ```
//!
//! Options: `--only B03,B04`; `--platform <KIND[=PATH OR TAG]>` (repeatable)
//! with the kinds of `apps/platform/scripts/contract-test.mjs`. Without
//! `--vaultly` the parts that start the program are left out, and the result
//! says so.

mod engine;
mod programs;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;

/// One expectation and what happened.
#[derive(Serialize)]
struct Check {
    what: String,
    expected: String,
    actual: String,
    holds: bool,
}

#[derive(Serialize)]
struct Measure {
    name: String,
    value: f64,
    unit: &'static str,
}

/// The first cell of each row is its name.
#[derive(Serialize)]
struct Table {
    title: &'static str,
    columns: Vec<String>,
    rows: Vec<Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Scenario {
    id: &'static str,
    title: &'static str,
    fixture: &'static str,
    seconds: f64,
    checks: Vec<Check>,
    measures: Vec<Measure>,
    tables: Vec<Table>,
    limits: Vec<String>,
}

impl Scenario {
    fn new(id: &'static str, title: &'static str, fixture: &'static str) -> Self {
        Scenario {
            id,
            title,
            fixture,
            seconds: 0.0,
            checks: Vec::new(),
            measures: Vec::new(),
            tables: Vec::new(),
            limits: Vec::new(),
        }
    }

    fn check(&mut self, what: impl Into<String>, expected: impl ToString, actual: impl ToString) {
        let (expected, actual) = (expected.to_string(), actual.to_string());
        self.checks.push(Check {
            what: what.into(),
            holds: expected == actual,
            expected,
            actual,
        });
    }

    fn measure(&mut self, name: impl Into<String>, value: f64, unit: &'static str) {
        self.measures.push(Measure {
            name: name.into(),
            value: (value * 1000.0).round() / 1000.0,
            unit,
        });
    }

    fn limit(&mut self, text: impl Into<String>) {
        self.limits.push(text.into());
    }
}

/// What this machine offers for the scenarios.
#[derive(Default)]
struct Setup {
    /// A release build without test features.
    vaultly: Option<PathBuf>,
    platforms: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    vaultly_version: &'static str,
    commit: String,
    /// Uncommitted changes were part of the build.
    modified: bool,
    system: String,
    rust: String,
    processor: String,
    /// Average number of programs that wanted a processor before the start.
    /// More than there are processors means that times include waiting.
    load: String,
    optimized: bool,
    at: String,
    scenarios: Vec<Scenario>,
}

/// First line a program prints, or nothing.
fn first_line(program: &str, args: &[&str]) -> String {
    let output = std::process::Command::new(program).args(args).output();
    let text = output.map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
    let text = text.unwrap_or_default();
    text.lines().next().unwrap_or_default().trim().to_string()
}

fn markdown(report: &Report) -> String {
    let mut out = format!(
        "# Benchmark results\n\nVaultly {} at `{}`{}, {}, {}, {}, load {}. {}\n\n\
         Written by `vaultly-bench`; do not edit. [How to read this](../08-benchmark-results.md)\n\n\
         | Scenario | Expectations met | Seconds |\n|---|---|---|\n",
        report.vaultly_version,
        report.commit,
        if report.modified { " with local changes" } else { "" },
        report.system,
        report.processor,
        report.rust,
        report.load,
        report.at,
    );
    for s in &report.scenarios {
        let met = s.checks.iter().filter(|c| c.holds).count();
        let _ = writeln!(
            out,
            "| [{} {}](#{}) | {met} of {} | {:.1} |",
            s.id,
            s.title,
            s.id.to_lowercase(),
            s.checks.len(),
            s.seconds
        );
    }
    for s in &report.scenarios {
        let _ = write!(
            out,
            "\n<a id=\"{}\"></a>\n\n## {} {}\n\n{}\n",
            s.id.to_lowercase(),
            s.id,
            s.title,
            s.fixture
        );
        if !s.checks.is_empty() {
            out.push_str("\n| Check | Expected | Actual | |\n|---|---|---|---|\n");
        }
        for c in &s.checks {
            let mark = if c.holds { "ok" } else { "**differs**" };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {mark} |",
                c.what, c.expected, c.actual
            );
        }
        if !s.measures.is_empty() {
            out.push_str("\n| Measured | |\n|---|---|\n");
        }
        for m in &s.measures {
            let _ = writeln!(out, "| {} | {} {} |", m.name, m.value, m.unit);
        }
        for table in &s.tables {
            let line = |cells: &[String]| format!("| {} |\n", cells.join(" | "));
            let _ = write!(out, "\n{}:\n\n{}", table.title, line(&table.columns));
            out += &format!("|{}\n", "---|".repeat(table.columns.len()));
            out.extend(table.rows.iter().map(|row| line(row)));
        }
        if !s.limits.is_empty() {
            out.push_str("\nLimits:\n\n");
        }
        for limit in &s.limits {
            let _ = writeln!(out, "- {limit}");
        }
    }
    out
}

/// Written after every scenario, so that one that breaks off costs only itself.
fn save(report: &Report, dir: &Path) {
    std::fs::create_dir_all(dir).expect("create the output directory");
    let json = serde_json::to_string_pretty(report).expect("plain data") + "\n";
    std::fs::write(dir.join("results.json"), json).expect("write results.json");
    std::fs::write(dir.join("results.md"), markdown(report)).expect("write results.md");
}

#[tokio::main]
async fn main() {
    let mut setup = Setup::default();
    let (mut only, mut out) = (Vec::new(), None);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args.next().unwrap_or_else(|| panic!("{arg} needs a value"));
        let path = || std::fs::canonicalize(&value).unwrap_or_else(|e| panic!("{value}: {e}"));
        match arg.as_str() {
            "--vaultly" => setup.vaultly = Some(path()),
            "--platform" => setup.platforms.push(value),
            "--only" => only = value.split(',').map(str::to_uppercase).collect(),
            "--out" => out = Some(PathBuf::from(value)),
            _ => panic!("unknown option {arg}"),
        }
    }

    let load = first_line("cat", &["/proc/loadavg"]);
    let processors = std::thread::available_parallelism().map_or(0, usize::from);
    let load = load.split(' ').next().unwrap_or("unknown");
    let cpu = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut report = Report {
        vaultly_version: env!("CARGO_PKG_VERSION"),
        commit: first_line("git", &["rev-parse", "--short", "HEAD"]),
        modified: !first_line("git", &["status", "--porcelain"]).is_empty(),
        system: first_line("uname", &["-srm"]),
        rust: first_line("rustc", &["+stable", "--version"]),
        processor: cpu
            .lines()
            .find_map(|line| line.strip_prefix("model name")?.split_once(": "))
            .map_or_else(|| "unknown processor".into(), |(_, name)| name.to_string()),
        load: format!("{load} on {processors} processors"),
        optimized: !cfg!(debug_assertions),
        at: chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
        scenarios: Vec::new(),
    };
    macro_rules! run {
        ($id:literal, $scenario:expr) => {
            if only.is_empty() || only.iter().any(|id| id == $id) {
                let start = Instant::now();
                let mut scenario = $scenario.await;
                scenario.seconds = (start.elapsed().as_secs_f64() * 10.0).round() / 10.0;
                let missed: Vec<_> = scenario.checks.iter().filter(|c| !c.holds).collect();
                eprintln!(
                    "{} {}: {} checks, {} differ, {:.1} s",
                    scenario.id,
                    scenario.title,
                    scenario.checks.len(),
                    missed.len(),
                    scenario.seconds
                );
                for c in missed {
                    eprintln!("  {}: expected {}, got {}", c.what, c.expected, c.actual);
                }
                report.scenarios.push(scenario);
                if let Some(dir) = &out {
                    save(&report, dir);
                }
            }
        };
    }
    run!("B01", programs::first_operation(&setup));
    run!("B02", engine::agent_interface(&setup));
    run!("B03", engine::permissions(&setup));
    run!("B04", engine::approvals());
    run!("B05", engine::lifecycle());
    run!("B06", engine::deployments());
    run!("B07", engine::outbound_copies());
    run!("B08", programs::clients(&setup));
    run!("B09", programs::scale(&setup));
    run!("B10", programs::platform(&setup));

    let failed = report.scenarios.iter().flat_map(|s| &s.checks);
    let failed = failed.filter(|c| !c.holds).count();
    if out.is_none() {
        println!("{}", markdown(&report));
    }
    std::process::exit(i32::from(failed > 0));
}
