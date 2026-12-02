use crate::Cli;
use clap::{Command, CommandFactory};
use std::ops::Range;

pub(super) struct Entry {
    pub path: String,
    pub about: String,
    pub usage: String,
    flags: Vec<Flag>,
    trailing_command_index: Option<usize>,
}

struct Flag {
    long: String,
    short: Option<String>,
    about: String,
    takes_value: bool,
}

pub(super) fn entries() -> Vec<Entry> {
    fn visit(cmd: &Command, prefix: &str, out: &mut Vec<Entry>) {
        for sub in cmd.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            for name in std::iter::once(sub.get_name()).chain(sub.get_all_aliases()) {
                let path = format!("{prefix}{name}");
                out.push(Entry {
                    path: path.clone(),
                    about: sub.get_about().map(ToString::to_string).unwrap_or_default(),
                    usage: sub.clone().render_usage().to_string().replacen(
                        "Usage: vaultly ",
                        "/",
                        1,
                    ),
                    flags: sub
                        .get_arguments()
                        .filter(|a| !a.is_hide_set())
                        .filter_map(|arg| {
                            Some(Flag {
                                long: format!("--{}", arg.get_long()?),
                                short: arg.get_short().map(|s| format!("-{s}")),
                                about: arg.get_help().map(ToString::to_string).unwrap_or_default(),
                                takes_value: arg.get_action().takes_values(),
                            })
                        })
                        .collect(),
                    trailing_command_index: sub
                        .get_positionals()
                        .find(|arg| arg.is_trailing_var_arg_set())
                        .and_then(|arg| arg.get_index()),
                });
                // Clap synthesizes a parallel tree under help. Its arguments already
                // accept every nested command path.
                if name != "help" {
                    visit(sub, &format!("{path} "), out);
                }
            }
        }
    }
    let mut cli = Cli::command();
    cli.build();
    let mut out = Vec::new();
    visit(&cli, "", &mut out);
    for (name, about) in [
        ("exit", "End the session"),
        ("quit", "End the session"),
        ("vaults", "Browse vaults and key names"),
        ("clear", "Clear the session screen"),
    ] {
        out.push(Entry {
            path: name.into(),
            about: about.into(),
            usage: format!("/{name}"),
            flags: Vec::new(),
            trailing_command_index: None,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

pub(super) fn command_for<'a, 'w>(
    catalog: &'a [Entry],
    words: impl Iterator<Item = &'w str> + Clone,
) -> Option<&'a Entry> {
    catalog
        .iter()
        .filter(|entry| {
            let mut words = words
                .clone()
                .filter(|word| !matches!(*word, "-q" | "--quiet"));
            entry.path.split(' ').all(|part| words.next() == Some(part))
        })
        .max_by_key(|entry| entry.path.len())
}

pub(super) struct Suggestion<'a> {
    pub name: &'a str,
    pub about: &'a str,
}

pub(super) struct Menu<'a> {
    pub items: Vec<Suggestion<'a>>,
    pub flags: bool,
    pub span: Range<usize>,
    pub usage: Option<&'a str>,
}

impl<'a> Menu<'a> {
    pub fn for_draft(catalog: &'a [Entry], text: &str, cursor: usize, recall: bool) -> Self {
        let command = command_for(
            catalog,
            text.trim_start_matches('/').split_ascii_whitespace(),
        );
        let mut menu = Self {
            items: Vec::new(),
            span: 0..cursor,
            usage: command.map(|c| c.usage.as_str()),
            flags: false,
        };
        if recall {
            return menu;
        }
        if cursor == text.len() {
            if let Some(query) = text.strip_prefix('/') {
                menu.items = catalog
                    .iter()
                    .filter(|e| e.path.starts_with(query))
                    .map(|e| Suggestion {
                        name: &e.path,
                        about: &e.about,
                    })
                    .collect();
            }
        }
        if !menu.items.is_empty() {
            return menu;
        }
        let Some(command) = command else {
            return menu;
        };
        let before = &text[..cursor];
        let fragment = before
            .rsplit(char::is_whitespace)
            .next()
            .unwrap_or_default();
        let start = before.len() - fragment.len();
        if !fragment.starts_with('-') {
            return menu;
        }
        let end = cursor
            + text[cursor..]
                .find(char::is_whitespace)
                .unwrap_or(text.len() - cursor);
        // Only replace plain option names. Quoted arguments, attached values,
        // and the argument vector after "--" belong to the user.
        if !text[start..end]
            .bytes()
            .all(|b| b == b'-' || b.is_ascii_alphanumeric())
        {
            return menu;
        }
        let Ok(mut args) = shell_words::split(before.trim_start_matches('/')) else {
            return menu;
        };
        if args.pop().as_deref() != Some(fragment) || args.iter().any(|a| a == "--") {
            return menu;
        }
        if command
            .trailing_command_index
            .is_some_and(|index| has_child_command(command, &args, index))
        {
            return menu;
        }
        menu.span = start..end;
        menu.flags = true;
        for flag in &command.flags {
            for name in std::iter::once(&flag.long).chain(flag.short.iter()) {
                if name.starts_with(fragment) {
                    menu.items.push(Suggestion {
                        name,
                        about: &flag.about,
                    });
                }
            }
        }
        menu.items.sort_by_key(|s| s.name);
        menu
    }
}

// Vaultly run accepts another program's flags after its command positional.
fn has_child_command(command: &Entry, args: &[String], index: usize) -> bool {
    let mut positional = 0;
    let mut words = args
        .iter()
        .skip_while(|a| matches!(a.as_str(), "-q" | "--quiet"))
        .skip(command.path.split(' ').count());
    while let Some(word) = words.next() {
        if word.starts_with('-') {
            if command
                .flags
                .iter()
                .any(|f| f.takes_value && (&f.long == word || f.short.as_ref() == Some(word)))
            {
                words.next();
            }
        } else {
            positional += 1;
            if positional >= index {
                return true;
            }
        }
    }
    false
}
