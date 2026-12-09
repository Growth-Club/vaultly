use super::{
    char_columns, fit_width,
    input::{input_ready, read_key, Key},
    terminal_size,
};
mod hints;
use crate::Cli;
use clap::{
    error::{ContextKind, ContextValue, ErrorKind},
    Parser,
};
use hints::{entries, Entry, Menu};
use std::io::{self, Write};

pub(super) enum Action {
    Quit,
    Browse,
    Clear,
    Run { args: Vec<String>, path: String },
}

// Only the editable block is redrawn. Completed output belongs to the terminal
// and can be scrolled, selected and copied with the terminal's normal controls.
#[derive(Default)]
struct InlineBlock {
    rows: usize,
}

impl InlineBlock {
    fn erase(&mut self, out: &mut impl Write) -> io::Result<()> {
        if self.rows > 1 {
            write!(out, "\x1b[{}A", self.rows - 1)?;
        }
        write!(out, "\r\x1b[J")?;
        self.rows = 0;
        Ok(())
    }

    fn show(&mut self, lines: &[String]) -> io::Result<()> {
        let mut out = io::stdout().lock();
        self.erase(&mut out)?;
        // Prevent the right margin or a wide glyph from creating uncounted rows.
        write!(out, "\x1b[?7l{}\x1b[?7h", lines.join("\r\n"))?;
        self.rows = lines.len();
        out.flush()
    }
}

impl Drop for InlineBlock {
    fn drop(&mut self) {
        let mut out = io::stdout().lock();
        let _ = self.erase(&mut out);
        let _ = out.flush();
    }
}

#[derive(Default)]
struct Draft {
    text: String,
    cursor: usize,
}

impl Draft {
    fn set(&mut self, text: String) {
        self.cursor = text.len();
        self.text = text;
    }

    fn complete(&mut self, menu: &Menu<'_>, selected: usize) {
        let name = menu.items[selected].name;
        if !menu.flags {
            self.set(format!("/{name} "));
            return;
        }
        self.text.replace_range(menu.span.clone(), name);
        self.cursor = menu.span.start + name.len();
        if let Some(space) = self.text[self.cursor..]
            .chars()
            .next()
            .filter(|c| c.is_whitespace())
        {
            self.cursor += space.len_utf8();
        } else {
            self.text.insert(self.cursor, ' ');
            self.cursor += 1;
        }
    }

    fn edit(&mut self, key: Key) {
        let prev = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
        match key {
            Key::Char(c) => {
                self.text.insert(self.cursor, c);
                self.cursor += c.len_utf8();
            }
            Key::Paste(s) => {
                self.text.insert_str(self.cursor, &s);
                self.cursor += s.len();
            }
            Key::Left => self.cursor = prev,
            Key::Right => {
                self.cursor += self.text[self.cursor..]
                    .chars()
                    .next()
                    .map_or(0, char::len_utf8)
            }
            Key::Home => self.cursor = 0,
            Key::Last => self.cursor = self.text.len(),
            Key::Backspace => {
                self.text.drain(prev..self.cursor);
                self.cursor = prev;
            }
            Key::EraseWord => {
                let start = self.text[..self.cursor]
                    .trim_end()
                    .trim_end_matches(|c: char| !c.is_whitespace())
                    .len();
                self.text.drain(start..self.cursor);
                self.cursor = start;
            }
            Key::EraseLeft => {
                self.text.drain(..self.cursor);
                self.cursor = 0;
            }
            Key::EraseRight => self.text.truncate(self.cursor),
            Key::Delete if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            _ => {}
        }
    }

    /// The draft cut to `width` terminal columns around the cursor, so the
    /// cursor marker stays visible even with wide (CJK, emoji) text.
    fn display(&self, width: usize) -> String {
        if self.text.is_empty() {
            return fit_width("Type a Vaultly command, or / to browse", width);
        }
        let budget = width.saturating_sub(1);
        let mut used = 0;
        let left: Vec<char> = self.text[..self.cursor]
            .chars()
            .rev()
            .take_while(|c| {
                used += char_columns(*c);
                used <= budget
            })
            .collect();
        let used_left: usize = left.iter().map(|c| char_columns(*c)).sum();
        let mut used = used_left;
        let right: String = self.text[self.cursor..]
            .chars()
            .take_while(|c| {
                used += char_columns(*c);
                used <= budget
            })
            .collect();
        format!("{}▏{right}", left.into_iter().rev().collect::<String>())
    }
}

pub(super) struct Composer {
    catalog: Vec<Entry>,
    // Arguments may contain credentials. Recall only known command paths.
    history: Vec<String>,
}

impl Composer {
    pub(super) fn new() -> Self {
        Self {
            catalog: entries(),
            history: Vec::new(),
        }
    }

    fn submit(&mut self, text: &str) -> Result<Action, String> {
        let args = shell_words::split(text.trim_start_matches('/'))
            .map_err(|_| "Finish the quoted argument before running.")?;
        let Some(first) = args.first() else {
            return Err("Type a command or choose one from the menu.".into());
        };
        if args.len() == 1 {
            match first.as_str() {
                "exit" | "quit" => return Ok(Action::Quit),
                "vaults" => return Ok(Action::Browse),
                "clear" => return Ok(Action::Clear),
                _ => {}
            }
        }
        if matches!(first.as_str(), "clear" | "vaults" | "exit" | "quit") {
            return Err("This session command takes no arguments.".into());
        }
        let path = hints::command_for(&self.catalog, args.iter().map(String::as_str))
            .ok_or("Unknown Vaultly command. Type / to browse.")?
            .path
            .clone();
        match Cli::try_parse_from(std::iter::once("vaultly").chain(args.iter().map(String::as_str)))
        {
            Ok(Cli {
                command: Some(crate::Command::Tui),
                ..
            }) => return Ok(Action::Browse),
            Ok(_) => {}
            Err(error) => match error.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {}
                ErrorKind::MissingSubcommand
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                    return Err("Choose a subcommand. Add a space to see the list.".into())
                }
                ErrorKind::MissingRequiredArgument => {
                    if let Some(ContextValue::Strings(names)) = error.get(ContextKind::InvalidArg) {
                        return Err(format!("Required: {}", names.join(", ")));
                    }
                    return Err("Fill in the required arguments.".into());
                }
                // Other parser diagnostics can quote user-supplied credential values.
                ErrorKind::UnknownArgument => {
                    return Err(format!("Unrecognized argument. See /help {path}."))
                }
                _ => return Err(format!("Check the arguments and values. See /help {path}.")),
            },
        }
        if self.history.last() != Some(&path) {
            if self.history.len() == 64 {
                self.history.remove(0);
            }
            self.history.push(path.clone());
        }
        Ok(Action::Run { args, path })
    }

    pub(super) fn prompt(&mut self, open_menu: bool, plain: bool) -> io::Result<Action> {
        let mut draft = Draft::default();
        if open_menu {
            draft.set("/".into());
        }
        let mut block = InlineBlock::default();
        let mut selected: usize = 0;
        let mut picked = false;
        let mut recalled = self.history.len();
        let mut notice = String::new();
        let accent = if plain { "" } else { "\x1b[1;36m" };
        let muted = if plain { "" } else { "\x1b[90m" };
        let reset = if plain { "" } else { "\x1b[0m" };
        'render: loop {
            let (width, height) = terminal_size()?;
            let menu = Menu::for_draft(
                &self.catalog,
                &draft.text,
                draft.cursor,
                recalled < self.history.len(),
            );
            let matches = &menu.items;
            let limit = height
                .saturating_sub(5 + usize::from(menu.usage.is_some()))
                .min(6);
            let rule = "─".repeat(width.saturating_sub(1).min(100));
            let prompt = draft.display(width.saturating_sub(4));
            let mut lines = vec![
                format!("{muted}{rule}{reset}"),
                format!("{accent}❯{reset} {prompt}"),
                format!("{muted}{rule}{reset}"),
            ];
            if let Some(usage) = menu.usage {
                let usage: String = usage.chars().take_while(|c| !c.is_control()).collect();
                let usage = fit_width(&usage, width.saturating_sub(1));
                lines.push(format!("{muted}{usage}{reset}"));
            }
            let start = selected.saturating_sub(limit.saturating_sub(1));
            for (i, entry) in matches.iter().enumerate().skip(start).take(limit) {
                let row = format!(
                    "{} {}{:<21} {}",
                    if i == selected { "›" } else { " " },
                    if menu.flags { "" } else { "/" },
                    entry.name,
                    entry.about
                );
                let row = fit_width(&row, width.saturating_sub(1));
                lines.push(if i == selected {
                    format!("{accent}{row}{reset}")
                } else {
                    row
                });
            }
            let hint = if !notice.is_empty() {
                notice.as_str()
            } else if menu.flags && !matches.is_empty() {
                if picked {
                    "↑↓ select   tab or enter insert"
                } else {
                    "↑↓ select   tab insert   enter run"
                }
            } else if !matches.is_empty() {
                "↑↓ select   tab complete   enter run   esc cancel"
            } else {
                "/ commands   ↑ recall   /vaults browse   ctrl-d exit"
            };
            lines.push(format!(
                "{muted}{}{reset}",
                fit_width(hint, width.saturating_sub(1))
            ));
            if height < lines.len() {
                // Keep the editor visible even on a one-line terminal.
                lines.remove(0);
                lines.truncate(height.max(1));
            }
            block.show(&lines)?;
            while !input_ready(250)? {
                if terminal_size()? != (width, height) {
                    continue 'render;
                }
            }
            match read_key()? {
                Key::End => return Ok(Action::Quit),
                Key::Interrupt if draft.text.is_empty() => return Ok(Action::Quit),
                Key::Cancel | Key::Interrupt => {
                    draft.set(String::new());
                }
                key @ (Key::Up | Key::Down)
                    if matches.is_empty()
                        && (draft.text.is_empty() || recalled < self.history.len()) =>
                {
                    recalled = if key == Key::Up {
                        recalled.saturating_sub(1)
                    } else {
                        (recalled + 1).min(self.history.len())
                    };
                    draft.set(
                        self.history
                            .get(recalled)
                            .map(|s| format!("/{s}"))
                            .unwrap_or_default(),
                    );
                    notice.clear();
                    continue;
                }
                Key::Up | Key::Down if matches.is_empty() => continue,
                Key::Tab if !matches.is_empty() => {
                    draft.complete(&menu, selected);
                }
                Key::Enter => {
                    if draft.text.trim().is_empty() {
                        continue;
                    }
                    if (picked || draft.text == "/") && !matches.is_empty() {
                        draft.complete(&menu, selected);
                        if menu.flags {
                            picked = false;
                            selected = 0;
                            notice.clear();
                            continue;
                        }
                    }
                    match self.submit(&draft.text) {
                        Ok(action) => return Ok(action),
                        Err(error) => {
                            notice = error;
                            selected = 0;
                            picked = false;
                            continue;
                        }
                    }
                }
                key @ (Key::Up | Key::Down) => {
                    selected = if key == Key::Up {
                        selected.saturating_sub(1)
                    } else {
                        (selected + 1).min(matches.len() - 1)
                    };
                    picked = true;
                    continue;
                }
                key => draft.edit(key),
            }
            selected = 0;
            picked = false;
            notice.clear();
            recalled = self.history.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Command, CommandFactory};

    #[test]
    fn session_recall_and_command_headers_omit_arguments() {
        let mut composer = Composer::new();
        let Action::Run { args, path } = composer
            .submit("/cf secrets demo worker --set KEY --value example")
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(args.last().unwrap(), "example");
        assert_eq!(path, "cf secrets");
        assert_eq!(composer.history, ["cf secrets"]);
        assert!(matches!(composer.submit("/vaults"), Ok(Action::Browse)));
        assert!(composer.submit("unknown command").is_err());
    }

    #[test]
    fn nested_usage_and_options_come_from_the_cli() {
        let catalog = entries();
        let input = "/cf dns list --j";
        let menu = Menu::for_draft(&catalog, input, input.len(), false);
        assert_eq!(
            menu.items.iter().map(|s| s.name).collect::<Vec<_>>(),
            ["--json"]
        );
        let usage = menu.usage.unwrap();
        assert!(usage.starts_with("/cf dns list "), "{usage}");
        assert!(
            usage.contains("<ACCOUNT>") && usage.contains("<ZONE>"),
            "{usage}"
        );
        let short = "/audit -n";
        assert_eq!(
            Menu::for_draft(&catalog, short, short.len(), false).items[0].name,
            "-n"
        );
        for text in [
            "/audit -- --j",
            "/audit --vault 'unfinished --j",
            "/audit --vault=--j",
            "/run demo node --h",
            "/run --cwd dir demo node --h",
        ] {
            assert!(
                Menu::for_draft(&catalog, text, text.len(), false)
                    .items
                    .is_empty(),
                "{text}"
            );
        }
    }

    #[test]
    fn flag_completion_and_keyboard_edits_preserve_surrounding_text() {
        let catalog = entries();
        let mut draft = Draft::default();
        draft.set("/audit --veri --json".into());
        draft.cursor = "/audit --ve".len();
        let menu = Menu::for_draft(&catalog, &draft.text, draft.cursor, false);
        draft.complete(&menu, 0);
        assert_eq!(draft.text, "/audit --verify --json");
        assert_eq!(draft.cursor, "/audit --verify ".len());
        draft.set("/list café 終".into());
        draft.edit(Key::Left);
        draft.edit(Key::EraseWord);
        assert_eq!(draft.text, "/list 終");
        draft.edit(Key::EraseLeft);
        assert_eq!((draft.text.as_str(), draft.cursor), ("終", 0));
        draft.edit(Key::EraseRight);
        assert!(draft.text.is_empty());
    }

    #[test]
    fn draft_display_fits_wide_text_and_keeps_the_cursor() {
        let mut draft = Draft::default();
        draft.set("/list 終わり終わり".into());
        // 9 columns: 8 for text plus the cursor marker.
        let shown = draft.display(9);
        assert!(shown.ends_with('▏'), "{shown}");
        let cols: usize = shown.trim_end_matches('▏').chars().map(char_columns).sum();
        assert!(cols <= 8, "{shown} uses {cols} columns");
        draft.cursor = 0;
        let shown = draft.display(9);
        assert!(shown.starts_with('▏'), "{shown}");
        let cols: usize = shown
            .trim_start_matches('▏')
            .chars()
            .map(char_columns)
            .sum();
        assert!(cols <= 8, "{shown} uses {cols} columns");
    }

    #[test]
    fn incomplete_commands_can_be_fixed_before_dispatch() {
        let mut composer = Composer::new();
        let missing = composer.submit("/preflight").err().unwrap();
        assert!(missing.contains("<TARGET>"), "{missing}");
        let error = composer
            .submit("/audit --caller private-example")
            .err()
            .unwrap();
        assert!(!error.contains("private-example"));
        assert!(composer.history.is_empty());
        assert!(matches!(
            composer.submit("/preflight --help"),
            Ok(Action::Run { .. })
        ));
        assert!(matches!(
            composer.submit("/preflight demo"),
            Ok(Action::Run { .. })
        ));
    }

    #[test]
    fn catalog_contains_every_declared_path_and_alias() {
        fn verify(cmd: Command, prefix: &str, paths: &[String]) {
            for sub in cmd.get_subcommands() {
                for name in std::iter::once(sub.get_name()).chain(sub.get_all_aliases()) {
                    let path = format!("{prefix}{name}");
                    assert!(paths.contains(&path), "missing /{path}");
                    verify(sub.clone(), &format!("{path} "), paths);
                }
            }
        }
        let paths: Vec<_> = entries().into_iter().map(|e| e.path).collect();
        verify(Cli::command(), "", &paths);
        assert!(paths.contains(&"help".into()));
    }
}
