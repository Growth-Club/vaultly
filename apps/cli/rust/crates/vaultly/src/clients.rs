//! `vaultly mcp install`: the configuration that starts Vaultly's MCP server
//! in each client.
//!
//! The formats follow each client's own documentation as read on 2026-12-22.

use std::path::{Path, PathBuf};

use colored::Colorize;
use serde_json::{json, Map, Value};
use vaultly_core::platform;

use crate::{agent_mode, exit, quiet, run_as_owner, shell_quote, usage_error, write_private};

/// How a client writes down one server.
#[derive(Clone, Copy)]
enum Format {
    /// `{"command": …, "args": […]}`
    Plain,
    /// The same with `"type": "stdio"`.
    Typed,
    /// Typed, with the list of tools to offer.
    Copilot,
    /// `{"type": "local", "command": [program, args…]}`
    CommandList,
    /// A `[mcp_servers.vaultly]` table.
    Toml,
}

struct Client {
    name: &'static str,
    title: &'static str,
    format: Format,
    /// Where the map of servers sits in the file.
    root: &'static [&'static str],
    file: fn(&Path) -> PathBuf,
    /// The client's own command that adds the server, up to its settings.
    add_command: Option<&'static str>,
}

const CLIENTS: &[Client] = &[
    Client {
        name: "claude-code",
        title: "Claude Code",
        format: Format::Plain,
        root: &["mcpServers"],
        file: |_| ".mcp.json".into(),
        add_command: Some("claude mcp add --scope user vaultly"),
    },
    Client {
        name: "claude",
        title: "Claude Desktop",
        format: Format::Plain,
        root: &["mcpServers"],
        file: |home| {
            platform::config_dir()
                .unwrap_or_else(|| home.join(".config"))
                .join("Claude/claude_desktop_config.json")
        },
        add_command: None,
    },
    Client {
        name: "codex",
        title: "Codex",
        format: Format::Toml,
        root: &["mcp_servers"],
        file: |home| home.join(".codex/config.toml"),
        add_command: Some("codex mcp add vaultly"),
    },
    Client {
        name: "cursor",
        title: "Cursor",
        format: Format::Typed,
        root: &["mcpServers"],
        file: |home| home.join(".cursor/mcp.json"),
        add_command: None,
    },
    Client {
        name: "gemini",
        title: "Gemini CLI",
        format: Format::Plain,
        root: &["mcpServers"],
        file: |home| home.join(".gemini/settings.json"),
        add_command: None,
    },
    Client {
        name: "opencode",
        title: "OpenCode",
        format: Format::CommandList,
        root: &["mcp", "servers"],
        file: |_| "opencode.jsonc".into(),
        add_command: Some("opencode mcp add vaultly --global"),
    },
    Client {
        name: "vscode",
        title: "VS Code",
        format: Format::Copilot,
        root: &["mcpServers"],
        file: |home| {
            std::env::var_os("COPILOT_HOME")
                .map_or_else(|| home.join(".copilot"), PathBuf::from)
                .join("mcp-config.json")
        },
        add_command: None,
    },
    Client {
        name: "zed",
        title: "Zed",
        format: Format::Plain,
        root: &["context_servers"],
        file: |home| match platform::config_dir() {
            Some(config) if cfg!(windows) => config.join("Zed").join("settings.json"),
            _ => home.join(".config/zed/settings.json"),
        },
        add_command: None,
    },
];

/// Values of `--client`.
pub fn names() -> Vec<&'static str> {
    CLIENTS.iter().map(|client| client.name).collect()
}

/// Arguments a client passes to start the server, with an optional policy
/// identity.
fn server_args(agent: Option<&str>) -> Vec<String> {
    let mut args = vec!["mcp".to_string()];
    if let Some(name) = agent {
        args.push("--agent".to_string());
        args.push(name.to_string());
    }
    args
}

/// Store settings the server needs and a client does not pass on by itself.
/// Never a password: the server gets it from the OS credential store.
fn server_env() -> Map<String, Value> {
    ["VAULTLY_DIR", "VAULTLY_ALLOW_KEYCHAIN"]
        .into_iter()
        .filter_map(|name| Some((name.to_string(), json!(std::env::var(name).ok()?))))
        .collect()
}

fn entry(format: Format, program: &str, args: &[String], env: &Map<String, Value>) -> Value {
    let (mut out, env_field) = match format {
        Format::Plain | Format::Toml => (json!({ "command": program, "args": args }), "env"),
        Format::Typed => (
            json!({ "type": "stdio", "command": program, "args": args }),
            "env",
        ),
        Format::Copilot => (
            json!({ "type": "stdio", "command": program, "args": args, "tools": ["*"] }),
            "env",
        ),
        Format::CommandList => {
            let command: Vec<&str> = std::iter::once(program)
                .chain(args.iter().map(String::as_str))
                .collect();
            (
                json!({ "type": "local", "command": command }),
                "environment",
            )
        }
    };
    if !env.is_empty() {
        out[env_field] = json!(env);
    }
    out
}

/// `entry` below the map the client reads servers from.
fn document(root: &[&str], entry: Value) -> Value {
    root.iter().rev().fold(
        json!({ "vaultly": entry }),
        |inner, name| json!({ (*name): inner }),
    )
}

/// JSON strings and arrays of strings are valid TOML values too.
fn toml_table(entry: &Value) -> String {
    let mut out = String::from("[mcp_servers.vaultly]\n");
    for name in ["command", "args"] {
        out.push_str(&format!("{name} = {}\n", entry[name]));
    }
    if let Some(env) = entry["env"].as_object() {
        out.push_str("\n[mcp_servers.vaultly.env]\n");
        for (name, value) in env {
            out.push_str(&format!("{name} = {value}\n"));
        }
    }
    out
}

pub fn install(name: &str, write: bool, path: Option<&str>, agent: Option<&str>) {
    let Some(client) = CLIENTS.iter().find(|client| client.name == name) else {
        usage_error(&format!("unknown client '{name}'"));
    };
    let home = platform::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let file = path.map_or_else(|| (client.file)(&home), PathBuf::from);
    // The format VS Code kept in a workspace before it moved to Copilot's
    // files. VS Code drops it in February 2027.
    let (format, root) = if client.name == "vscode" && file.ends_with(".vscode/mcp.json") {
        (Format::Typed, &["servers"][..])
    } else {
        (client.format, client.root)
    };
    let program = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "vaultly".to_string());
    let (args, env) = (server_args(agent), server_env());
    let entry = entry(format, &program, &args, &env);
    let snippet = if matches!(format, Format::Toml) {
        toml_table(&entry)
    } else {
        serde_json::to_string_pretty(&document(root, entry.clone())).expect("plain JSON")
    };

    if write {
        // It only edits the owner's own client files, so a confirmation at
        // the terminal is enough.
        run_as_owner("mcp install --write");
    }

    // The owner declares the identity: record it so `policy grant`/`policy
    // list` know entries under that name match a caller.
    if let (Some(name), false) = (agent, agent_mode()) {
        let store = vaultly_core::vault::VaultStore::new();
        if let Err(e) = vaultly_core::policy::record_configured_agent_identity(store.dir(), name) {
            eprintln!(
                "{} Could not record agent identity '{name}': {e}",
                "⚠".yellow()
            );
        }
    }

    // Agents must never read, merge or write an existing client config:
    // those files often contain other servers' credentials.
    if write {
        return merge_into(client, &file, root, entry, &snippet);
    }
    // A program gets the entry alone. Only Vaultly's own entry is ever
    // printed, for the same reason as above.
    if agent_mode() && !platform::stdout_is_terminal() {
        println!("{snippet}");
        return;
    }
    if let Some(add) = client.add_command {
        println!("# {} can add it itself:\n", client.title);
        println!("{}\n", add_line(add, &program, &args, &env));
        println!("# Or add this to {}:\n", file.display());
    } else {
        println!(
            "# Merge into {} (or re-run with --write):\n",
            file.display()
        );
    }
    println!("{snippet}");
    if agent.is_none() && !quiet() {
        eprintln!(
            "\n{}",
            format!(
                "Add `--agent {}` to give {} its own permissions, limits and audit entries.",
                client.name, client.title
            )
            .dimmed()
        );
    }
}

fn add_line(add: &str, program: &str, args: &[String], env: &Map<String, Value>) -> String {
    let mut line = add.to_string();
    for (name, value) in env {
        let setting = format!("{name}={}", value.as_str().unwrap_or_default());
        line.push_str(&format!(" --env {}", shell_quote_if_needed(&setting)));
    }
    line.push_str(" --");
    for part in std::iter::once(program).chain(args.iter().map(String::as_str)) {
        line.push(' ');
        line.push_str(&shell_quote_if_needed(part));
    }
    line
}

fn shell_quote_if_needed(part: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+=:@%".contains(c);
    if !part.is_empty() && part.chars().all(plain) {
        part.to_string()
    } else {
        shell_quote(part)
    }
}

/// Put `entry` into the client's file and leave the rest as it is.
fn merge_into(client: &Client, file: &Path, root: &[&str], entry: Value, snippet: &str) {
    let refuse = |why: String| -> ! {
        eprintln!("{} {why}", "✗".red());
        eprintln!("  Nothing was changed. Add this yourself:\n\n{snippet}");
        exit(1);
    };
    if matches!(client.format, Format::Toml) {
        refuse(format!(
            "Vaultly does not edit {}'s TOML file.",
            client.title
        ));
    }
    let mut config: Value = if file.exists() {
        match std::fs::read_to_string(file)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
        {
            Some(config) => config,
            None => refuse(format!(
                "'{}' is not plain JSON (comments count too); refusing to overwrite it.",
                file.display()
            )),
        }
    } else {
        json!({})
    };
    let mut servers = &mut config;
    for name in root {
        let Some(object) = servers.as_object_mut() else {
            refuse(format!("'{}' has an unexpected structure.", file.display()))
        };
        servers = object.entry(name.to_string()).or_insert_with(|| json!({}));
    }
    match servers.as_object_mut() {
        Some(servers) => servers.insert("vaultly".to_string(), entry),
        None => refuse(format!("'{}' has an unexpected structure.", file.display())),
    };
    let rendered = serde_json::to_string_pretty(&config).expect("plain JSON");
    if let Err(e) = write_private(&file.to_string_lossy(), &rendered) {
        eprintln!("{} Could not write '{}': {e}", "✗".red(), file.display());
        exit(1);
    }
    println!("{} Updated {}", "✓".green(), file.display());
    println!(
        "  {}",
        format!(
            "Restart {}. Unlock via `vaultly keychain store` to avoid a password prompt.",
            client.title
        )
        .dimmed()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(name: &str, env: &[(&str, &str)]) -> Value {
        let client = CLIENTS.iter().find(|c| c.name == name).unwrap();
        let env = env.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        let args = server_args(Some("bot"));
        document(
            client.root,
            entry(client.format, "/opt/vaultly", &args, &env),
        )
    }

    #[test]
    fn every_client_gets_the_shape_its_documentation_shows() {
        let args = json!(["mcp", "--agent", "bot"]);
        for (name, expected) in [
            (
                "claude-code",
                json!({"mcpServers": {"vaultly": {"command": "/opt/vaultly", "args": args}}}),
            ),
            (
                "cursor",
                json!({"mcpServers": {"vaultly": {
                    "type": "stdio", "command": "/opt/vaultly", "args": args,
                }}}),
            ),
            (
                "opencode",
                json!({"mcp": {"servers": {"vaultly": {
                    "type": "local", "command": ["/opt/vaultly", "mcp", "--agent", "bot"],
                }}}}),
            ),
            (
                "vscode",
                json!({"mcpServers": {"vaultly": {
                    "type": "stdio", "command": "/opt/vaultly", "args": args, "tools": ["*"],
                }}}),
            ),
            (
                "zed",
                json!({"context_servers": {"vaultly": {"command": "/opt/vaultly", "args": args}}}),
            ),
        ] {
            assert_eq!(rendered(name, &[]), expected, "{name}");
        }
        let env = [("VAULTLY_DIR", "/srv/vault")];
        assert_eq!(
            rendered("gemini", &env)["mcpServers"]["vaultly"]["env"]["VAULTLY_DIR"],
            "/srv/vault"
        );
        assert_eq!(
            rendered("opencode", &env)["mcp"]["servers"]["vaultly"]["environment"]["VAULTLY_DIR"],
            "/srv/vault"
        );
    }

    #[test]
    fn the_add_command_carries_the_store_and_quotes_paths() {
        let env = Map::from_iter([("VAULTLY_DIR".to_string(), json!("/srv/my vault"))]);
        assert_eq!(
            add_line(
                "claude mcp add --scope user vaultly",
                "/opt/vaultly",
                &server_args(Some("claude-code")),
                &env
            ),
            "claude mcp add --scope user vaultly --env 'VAULTLY_DIR=/srv/my vault' -- /opt/vaultly mcp --agent claude-code"
        );
    }

    #[test]
    fn the_codex_table_is_quoted_toml() {
        let env = Map::from_iter([("VAULTLY_DIR".to_string(), json!("/srv/my vault"))]);
        let entry = entry(
            Format::Toml,
            "/opt/a \"b\"/vaultly",
            &server_args(Some("codex")),
            &env,
        );
        assert_eq!(
            toml_table(&entry),
            "[mcp_servers.vaultly]\n\
             command = \"/opt/a \\\"b\\\"/vaultly\"\n\
             args = [\"mcp\",\"--agent\",\"codex\"]\n\
             \n[mcp_servers.vaultly.env]\n\
             VAULTLY_DIR = \"/srv/my vault\"\n"
        );
    }
}
