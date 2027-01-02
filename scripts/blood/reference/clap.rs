//! Export the public CLI grammar for the Blood compatibility checks.
//! Only the command factory is used. No handlers or store operations run.
use clap::{Command, CommandFactory, ValueEnum};
use serde_json::{json, Value};

// Extend the pinned grammar only in the parser and completion probes.
// Public comparisons still use the unmodified pre-port executable.
pub(super) fn candidate_command() -> Command {
    crate::Cli::command().mut_subcommands(|cmd| {
        match cmd.get_name() {
            "demo" => cmd.arg(
                clap::Arg::new("practice")
                    .long("practice")
                    .action(clap::ArgAction::SetTrue)
                    .conflicts_with("step")
                    .help("Try four review questions in a terminal without a store or provider"),
            ),
            "capabilities" => cmd.arg(
                clap::Arg::new("schemas")
                    .long("schemas")
                    .action(clap::ArgAction::SetTrue)
                    .conflicts_with_all(["json", "markdown", "verify"])
                    .help("Export the full MCP input and output schemas as JSON"),
            ),
            _ => cmd,
        }
    })
}

fn collect(mut cmd: Command, path: &str, rows: &mut Vec<Value>) {
    let args: Vec<_> = cmd
        .get_arguments()
        .filter(|a| {
            matches!(
                a.get_action(),
                clap::ArgAction::SetTrue | clap::ArgAction::Set | clap::ArgAction::Append
            )
        })
        .map(|a| {
            let choices: Vec<_> = a
                .get_possible_values()
                .iter()
                .map(|v| v.get_name().to_string())
                .collect();
            let conflicts: Vec<_> = cmd
                .get_arg_conflicts_with(a)
                .iter()
                .map(|v| v.get_id().to_string())
                .collect();
            json!({
                "id": a.get_id().as_str(),
                "index": a.get_index(),
                "long": a.get_long(),
                "short": a.get_short(),
                "action": format!("{:?}", a.get_action()),
                "type": format!("{:?}", a.get_value_parser().type_id()),
                "name": a.to_string(),
                "required": a.is_required_set(),
                "trailing": a.is_trailing_var_arg_set(),
                "hyphens": a.is_allow_hyphen_values_set(),
                "global": a.is_global_set(),
                "default": a.get_default_values().first().map(|s| s.to_string_lossy()),
                "choices": choices,
                "conflicts": conflicts,
            })
        })
        .collect();
    let children: Vec<_> = cmd
        .get_subcommands()
        .filter(|c| c.get_name() != "help")
        .cloned()
        .collect();
    let names: Vec<_> = children.iter().map(|c| c.get_name()).collect();
    let aliases: Vec<_> = cmd.get_all_aliases().map(str::to_owned).collect();
    let groups: Vec<_> = cmd
        .get_groups()
        .cloned()
        .filter_map(|mut group| {
            let multiple = group.is_multiple();
            let required = group.is_required_set();
            group.get_args().next()?;
            let members: Vec<_> = group.get_args().map(|id| id.as_str()).collect();
            Some(json!({"required": required, "multiple": multiple, "members": members}))
        })
        .collect();
    // Clap uses the compact layout even for --help when there isn't
    // any additional long help on this particular command.
    let long = cmd.get_long_about().is_some()
        || cmd.get_before_long_help().is_some()
        || cmd.get_after_long_help().is_some()
        || cmd.get_arguments().any(|a| {
            !a.is_hide_set()
                && (a.get_long_help().is_some()
                    || a.is_hide_long_help_set()
                    || a.is_hide_short_help_set()
                    || (!a.is_hide_possible_values_set()
                        && a.get_possible_values()
                            .iter()
                            .any(|v| !v.is_hide_set() && v.get_help().is_some())))
        });
    let help = if long {
        cmd.render_long_help()
    } else {
        cmd.render_help()
    };
    // The parser lazily creates a compact page for the help command itself.
    // Command::build() expands it into a different tree for shell completion.
    let help_topic = (!names.is_empty()).then(|| {
        let args = std::iter::once("vaultly")
            .chain(path.split_whitespace())
            .chain(["help", "help"]);
        let page = candidate_command()
            .try_get_matches_from(args)
            .expect_err("Clap should display the help topic without dispatching a command");
        assert_eq!(page.kind(), clap::error::ErrorKind::DisplayHelp);
        page.render().ansi().to_string()
    });
    rows.push(json!({
        "path": path,
        "children": names,
        "aliases": aliases,
        "required": cmd.is_subcommand_required_set(),
        "args": args,
        "groups": groups,
        "usage": cmd.render_usage().ansi().to_string(),
        "help": help.ansi().to_string(),
        "help_topic": help_topic,
        "short": cmd.render_help().ansi().to_string(),
    }));
    for child in children {
        let next = format!("{path} {}", child.get_name());
        collect(child, next.trim_start(), rows);
    }
}

// Public metadata used by the interactive palette, including the clap
// help subcommands and aliases that aren't distinct dispatch paths.
fn catalog(cmd: &Command, prefix: &str, out: &mut Vec<Value>) {
    for sub in cmd.get_subcommands().filter(|c| !c.is_hide_set()) {
        for name in std::iter::once(sub.get_name()).chain(sub.get_all_aliases()) {
            let path = format!("{prefix}{name}");
            let flags: Vec<_> = sub
                .get_arguments()
                .filter(|a| !a.is_hide_set())
                .filter_map(|arg| {
                    Some(json!({
                        "long": format!("--{}", arg.get_long()?),
                        "short": arg.get_short().map(|s| format!("-{s}")).unwrap_or_default(),
                        "about": arg.get_help().map(ToString::to_string).unwrap_or_default(),
                        "takes": arg.get_action().takes_values(),
                    }))
                })
                .collect();
            out.push(json!({
                "path": path,
                "about": sub.get_about().map(ToString::to_string).unwrap_or_default(),
                "usage": sub.clone().render_usage().to_string().replacen("Usage: vaultly ", "/", 1),
                "trailing": sub.get_positionals().find(|a| a.is_trailing_var_arg_set()).and_then(|a| a.get_index()).unwrap_or(0),
                "flags": flags,
            }));
            if name != "help" {
                catalog(sub, &format!("{path} "), out);
            }
        }
    }
}

// Pack a new range only where the terminal column width changes.
fn widths() -> Vec<u32> {
    use unicode_width::UnicodeWidthChar;
    let mut table = Vec::new();
    let mut previous = None;
    for c in char::MIN..=char::MAX {
        let width = c.width().unwrap_or(0) as u32;
        if previous != Some(width) {
            table.push((c as u32) << 2 | width);
            previous = Some(width);
        }
    }
    table
}

#[test]
#[ignore = "explicit input to the Blood grammar sync"]
fn export() {
    let mut root = candidate_command();
    root.build();
    let mut rows = Vec::new();
    let mut hints = Vec::new();
    catalog(&root, "", &mut hints);
    collect(root, "", &mut rows);
    let mut scripts = serde_json::Map::new();
    for shell in clap_complete::Shell::value_variants() {
        let mut text = Vec::new();
        clap_complete::generate(*shell, &mut candidate_command(), "vaultly", &mut text);
        scripts.insert(
            shell.to_string(),
            Value::String(String::from_utf8(text).unwrap()),
        );
    }
    println!(
        "VAULTLY_CLI_SCHEMA {}",
        json!({"commands": rows, "completions": scripts, "catalog": hints, "widths": widths()})
    );
}

// A pure syntax oracle for generated, public grammar examples. Return only
// the canonical path and explicit argument IDs, or the error category,
// synopsis and SHA-256 of both plain and styled diagnostics. Include public
// help and version text for exact comparison. Never print supplied values.
#[test]
#[ignore = "read synthetic syntax cases on stdin"]
fn syntax() {
    use clap::{error::ErrorKind, parser::ValueSource};
    use vaultly_core::vault::sha256_hex;
    let cases: Vec<Vec<String>> = serde_json::from_reader(std::io::stdin().lock()).unwrap();
    // Parse with the same lazy command as Cli::parse(). Only the metadata
    // lookup needs the fully built tree.
    let parser = candidate_command();
    let mut root = parser.clone();
    root.build();
    for words in cases {
        let args = std::iter::once("vaultly").chain(words.iter().map(String::as_str));
        let output = match parser.clone().try_get_matches_from(args) {
            Ok(matches) => {
                let mut command = &root;
                let mut current = &matches;
                let mut path = Vec::new();
                let mut ids = Vec::new();
                loop {
                    for arg in command.get_arguments() {
                        let id = arg.get_id().as_str();
                        if current.value_source(id) == Some(ValueSource::CommandLine)
                            && (path.is_empty() || !arg.is_global_set())
                        {
                            ids.extend(current.get_raw(id).unwrap().map(|_| id));
                        }
                    }
                    let Some((child, sub)) = current.subcommand() else {
                        break;
                    };
                    path.push(child);
                    command = command.find_subcommand(child).unwrap();
                    current = sub;
                }
                ids.sort_unstable();
                format!("{}|{}", path.join(" "), ids.join(","))
            }
            Err(err) => match err.kind() {
                ErrorKind::DisplayHelp
                | ErrorKind::DisplayVersion
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                    let class = match err.kind() {
                        ErrorKind::DisplayHelp => "@help",
                        ErrorKind::DisplayVersion => "@version",
                        _ => "error/DisplayHelpOnMissingArgumentOrSubcommand",
                    };
                    format!(
                        "{class}|{}|{}",
                        sha256_hex(err.render().ansi().to_string().as_bytes()),
                        err.to_string().replace('\\', "\\\\").replace('\n', "\\n")
                    )
                }
                kind => {
                    let synopsis = err
                        .get(clap::error::ContextKind::Usage)
                        .map(|s| s.to_string())
                        .unwrap_or_default();
                    let digest = sha256_hex(err.to_string().as_bytes());
                    let colored = sha256_hex(err.render().ansi().to_string().as_bytes());
                    format!(
                        "error/{kind:?}|{digest}:{colored}|{}",
                        synopsis.replace('\n', "\\n")
                    )
                }
            },
        };
        println!("SYNTAX {output}");
    }
}
