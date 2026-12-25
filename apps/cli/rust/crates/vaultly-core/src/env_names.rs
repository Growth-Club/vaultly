//! Which secret key names may become environment variables.
//!
//! `vaultly run` injects a vault's keys as environment variables and
//! `vaultly env` prints them as `export NAME='value'` for the owner to `eval`.
//! Agents with the default Write operation can choose key names, so a name is
//! only ever emitted or injected by default when it is a plain shell
//! identifier and is not a variable that makes a shell, loader or interpreter
//! run code (`BASH_ENV`, `LD_PRELOAD`, `NODE_OPTIONS`, `PROMPT_COMMAND`, ...).
//! The owner can still inject a sensitive identifier by naming it explicitly
//! (`--keys`); a non-identifier name is never emitted as shell code.

/// Exact names that change how shells, loaders, interpreters or common tools
/// execute code or resolve programs.
const SENSITIVE_EXACT: &[&str] = &[
    "PATH",
    "HOME",
    "SHELL",
    "IFS",
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PROMPT_COMMAND",
    "PS0",
    "PS1",
    "PS2",
    "PS4",
    "CDPATH",
    "GLOBIGNORE",
    "ZDOTDIR",
    "TERMINFO",
    "NODE_OPTIONS",
    "NODE_PATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "MANPAGER",
    "LESSOPEN",
    "LESSCLOSE",
    "BROWSER",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "TMPDIR",
];

/// Name prefixes of the same kind (loader, interpreter, VCS and package
/// manager control variables, exported shell functions).
const SENSITIVE_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "PERL5",
    "PERLLIB",
    "RUBY",
    "GIT_",
    "NPM_CONFIG_",
    "YARN_",
    "BASH_FUNC_",
    "GCONV_",
    "MALLOC_",
];

/// The same for Windows, where also the case of a name does not matter.
const SENSITIVE_WINDOWS: &[&str] = &[
    "COMSPEC",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PSMODULEPATH",
];

/// `[A-Za-z_][A-Za-z0-9_]*`
pub fn is_shell_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether `name` is a code-executing / program-resolving variable. Compared
/// ASCII-case-insensitively (npm reads `npm_config_*`, for example).
pub fn is_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SENSITIVE_EXACT.contains(&upper.as_str())
        || (cfg!(windows) && SENSITIVE_WINDOWS.contains(&upper.as_str()))
        || SENSITIVE_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

/// Whether a key is injected/emitted when the owner did not name it.
pub fn injectable_by_default(name: &str) -> bool {
    is_shell_identifier(name) && !is_sensitive_env_name(name)
}

/// Whether a key the owner named explicitly can be injected into a child's
/// environment (`vaultly run --keys`): any name the OS accepts.
pub fn injectable_when_named(name: &str) -> bool {
    !name.is_empty() && !name.contains('=') && !name.contains('\0')
}

/// Why a key is withheld by default, for owner-facing warnings.
pub fn withheld_reason(name: &str) -> Option<&'static str> {
    if !is_shell_identifier(name) {
        Some("not a shell identifier")
    } else if is_sensitive_env_name(name) {
        Some("security-sensitive variable name")
    } else {
        None
    }
}

/// Quote `value` as one POSIX shell word: `'...'` with embedded single quotes
/// written as `'\''`. Safe for any content (`$`, backticks, newlines).
pub fn shell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for c in value.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        for ok in ["A", "_", "API_KEY", "a1", "_X_9"] {
            assert!(is_shell_identifier(ok), "{ok}");
        }
        for bad in [
            "",
            "1A",
            "A-B",
            "zz=$(cmd)",
            "a b",
            "x`id`",
            "é",
            "A.B",
            "A;B",
            "$(x)",
        ] {
            assert!(!is_shell_identifier(bad), "{bad}");
        }
    }

    #[test]
    fn sensitive_names_are_withheld_by_default() {
        for name in [
            "PATH",
            "LD_PRELOAD",
            "ld_preload",
            "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS",
            "BASH_ENV",
            "ENV",
            "PROMPT_COMMAND",
            "PS4",
            "IFS",
            "PYTHONSTARTUP",
            "PERL5OPT",
            "RUBYOPT",
            "GIT_SSH_COMMAND",
            "npm_config_script_shell",
            "JAVA_TOOL_OPTIONS",
        ] {
            assert!(is_sensitive_env_name(name), "{name}");
            assert!(!injectable_by_default(name), "{name}");
            assert!(withheld_reason(name).is_some());
        }
        for name in [
            "CLOUDFLARE_API_TOKEN",
            "DATABASE_URL",
            "GITHUB_TOKEN",
            "API_KEY",
        ] {
            assert!(injectable_by_default(name), "{name}");
            assert!(withheld_reason(name).is_none());
        }
        assert!(!injectable_by_default("zz=$(touch /tmp/pwn)"));
        assert!(injectable_when_named("NODE_OPTIONS"));
        assert!(!injectable_when_named("A=B"));
    }

    #[test]
    fn single_quoting_is_eval_safe() {
        assert_eq!(shell_single_quote("abc"), "'abc'");
        assert_eq!(shell_single_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_single_quote("$(id) `id` \n"), "'$(id) `id` \n'");
        // Round-trip through a real shell.
        for value in ["plain", "it's", "$(echo pwned)", "`id`", "a\nb", "'\"\\"] {
            let script = format!("printf '%s' {}", shell_single_quote(value));
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .output()
                .unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout), value);
        }
    }
}
