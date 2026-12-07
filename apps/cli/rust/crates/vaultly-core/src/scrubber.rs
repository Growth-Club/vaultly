//! Output Scrubber — removes secret values from command output before agents see it.
//! Defense-in-depth: the primary protection is that agents never receive raw values;
//! if a child process leaks them in stdout/stderr, we catch them here.
//! Mirrors the TypeScript scrubber exactly.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::Regex;
use unicode_normalization::UnicodeNormalization;

pub const REDACTED: &str = "[REDACTED]";

/// JS `encodeURIComponent` compatibility: leaves `A-Za-z0-9-_.!~*'()` unescaped.
fn encode_uri_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        let c = *byte as char;
        if c.is_ascii_alphanumeric() || "-_.!~*'()".contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn escape_regex(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 2);
    for c in value.chars() {
        if ".*+?^${}()|[]\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Lowercase only `%AB` escape triplets, leaving literal characters alone.
fn lowercase_percent_escapes(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push(bytes[i + 1].to_ascii_lowercase() as char);
            out.push(bytes[i + 2].to_ascii_lowercase() as char);
            i += 3;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Every textual representation we know how to recognize. Keeping this as a
/// list of explicit variants avoids case-insensitive matching of short values.
fn replacement_variants(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |v: String| {
        if !v.is_empty() && !out.contains(&v) {
            out.push(v);
        }
    };
    push(value.to_string());
    push(value.nfc().collect());
    push(value.nfd().collect());

    let uri = encode_uri_component(value);
    push(uri.clone());
    push(lowercase_percent_escapes(&uri));
    let form = uri.replace("%20", "+");
    push(form.clone());
    push(lowercase_percent_escapes(&form));

    for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        push(engine.encode(value.as_bytes()));
    }

    // JSON escaping of the inner string (without the surrounding quotes).
    if let Ok(json) = serde_json::to_string(value) {
        if json.len() >= 2 {
            push(json[1..json.len() - 1].to_string());
        }
    }
    out
}

/// Pick a marker that cannot reintroduce any known secret.
fn redaction_marker(secret_values: &[&str]) -> &'static str {
    const CANDIDATES: [&str; 3] = [REDACTED, "[FILTERED]", "[HIDDEN]"];
    for candidate in CANDIDATES {
        if !secret_values
            .iter()
            .any(|secret| !secret.is_empty() && candidate.contains(*secret))
        {
            return candidate;
        }
    }
    "[X]"
}

/// Scrub all known secret values from output text.
/// Handles: exact, URL-encoded, base64, quoted, prefix/suffix partials,
/// and dense interior windows of long whitespace-free secrets.
/// Takes `&[&str]` (not `&[String]`) to avoid cloning secret values.
pub fn scrub_output(output: &str, secret_values: &[&str]) -> String {
    if output.is_empty() || secret_values.is_empty() {
        return output.to_string();
    }

    let mut scrubbed = output.to_string();
    let marker = redaction_marker(secret_values);

    for &value in secret_values {
        if value.is_empty() {
            continue;
        }

        // Exact, URI/form encoded (upper and lower percent triplets), all
        // common base64 dialects, JSON-escaped text, and Unicode NFC/NFD.
        for variant in replacement_variants(value) {
            if let Ok(re) = Regex::new(&escape_regex(&variant)) {
                scrubbed = re.replace_all(&scrubbed, marker).to_string();
            }
        }

        // Quoted versions: "value" and 'value'
        let quoted = format!("\"{}\"", escape_regex(value));
        if let Ok(re) = Regex::new(&quoted) {
            scrubbed = re
                .replace_all(&scrubbed, format!("\"{}\"", marker))
                .to_string();
        }
        let quoted = format!("'{}'", escape_regex(value));
        if let Ok(re) = Regex::new(&quoted) {
            scrubbed = re
                .replace_all(&scrubbed, format!("'{}'", marker))
                .to_string();
        }

        // 5. For long values, also catch partial leaks (first 8 + last 8 chars).
        //    Work in characters, never raw bytes: slicing a multibyte secret at
        //    an arbitrary byte offset panics on a non-char-boundary.
        if value.len() > 20 {
            let chars: Vec<char> = value.chars().collect();
            let prefix: String = chars.iter().take(8).copied().collect();
            let tail: Vec<char> = chars.iter().rev().take(8).copied().collect();
            let suffix: String = tail.into_iter().rev().collect();
            let re_src = format!(
                "{}.{{0,1000}}?{}",
                escape_regex(&prefix),
                escape_regex(&suffix)
            );
            if let Ok(re) = Regex::new(&re_src) {
                scrubbed = re.replace_all(&scrubbed, marker).to_string();
            }

            // 6. Interior fragments: dense overlapping windows across the whole
            //    value (single regex pass) catch any fragment of ~16+ chars.
            //    Windows count characters, so multibyte secrets are safe.
            //    Token-style secrets only (no whitespace) to avoid false
            //    positives on passphrases.
            if !value.chars().any(char::is_whitespace) {
                const WINDOW: usize = 16;
                const STEP: usize = 4;
                let mut windows: Vec<String> = Vec::new();
                let mut i = 0;
                while i + WINDOW <= chars.len() {
                    let fragment: String = chars[i..i + WINDOW].iter().copied().collect();
                    windows.push(escape_regex(&fragment));
                    i += STEP;
                }
                if !windows.is_empty() {
                    if let Ok(re) = Regex::new(&windows.join("|")) {
                        scrubbed = re.replace_all(&scrubbed, marker).to_string();
                    }
                }
            }
        }
    }

    scrubbed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> &str {
        v
    }

    #[test]
    fn encoded_and_normalized_variants_are_scrubbed() {
        let out = scrub_output("value=a%2fbc", &[s("a/bc")]);
        assert!(!out.contains("a%2fbc"), "{out}");

        let out = scrub_output("value=a+bc", &[s("a bc")]);
        assert!(!out.contains("a+bc"), "{out}");

        let out = scrub_output("value=Pz8_Pw== tail=Pz8_Pw", &[s("????")]);
        assert!(!out.contains("Pz8_Pw"), "{out}");

        let out = scrub_output("{\"x\":\"a\\\"bc\"}", &[s("a\"bc")]);
        assert!(!out.contains("a\\\"bc"), "{out}");

        let composed = "éééé";
        let decomposed: String = composed.nfd().collect();
        let out = scrub_output(&format!("value={decomposed}"), &[s(composed)]);
        assert!(!out.contains(&decomposed), "{out}");
    }

    #[test]
    fn redaction_marker_never_becomes_the_secret() {
        let out = scrub_output("x [REDACTED] y", &[s("[REDACTED]")]);
        assert!(!out.contains("[REDACTED]"), "{out}");
        assert!(out.contains("[FILTERED]"), "{out}");
    }

    #[test]
    fn exact_match() {
        let out = scrub_output("token=sk-live-abc123456", &[s("sk-live-abc123456")]);
        assert!(!out.contains("sk-live-abc123456"));
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn short_values_are_scrubbed() {
        // Even short credentials must never survive in agent-visible output.
        assert_eq!(scrub_output("abc", &[s("abc")]), "[REDACTED]");
        assert_eq!(scrub_output("abcd", &[s("abcd")]), "[REDACTED]");
    }

    #[test]
    fn url_encoded_match() {
        // JS encodeURIComponent leaves ! ~ * ' ( ) unescaped — same as ours
        let secret = "super secret value!";
        let encoded = "super%20secret%20value!";
        let out = scrub_output(&format!("url={}", encoded), &[s(secret)]);
        assert!(!out.contains("super%20secret"));
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn base64_match() {
        let secret = "op://secrets/credential/password";
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let out = scrub_output(&format!("token={}", b64), &[s(secret)]);
        assert!(!out.contains(&b64));
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn quoted_versions() {
        let secret = "ghp_abcdef123456";
        let out = scrub_output(&format!("token=\"{}\"", secret), &[s(secret)]);
        assert!(out.contains("\"[REDACTED]\""));
        assert!(!out.contains(secret));
    }

    #[test]
    fn prefix_suffix_partial_leak() {
        let secret = "sk-live-0123456789abcdefghijklmnop";
        // Leak: first 8 + middle + last 8
        let leak = format!(
            "{}middle-chars{}",
            &secret[..8],
            &secret[secret.len() - 8..]
        );
        let out = scrub_output(&leak, &[s(secret)]);
        assert!(!out.contains(&secret[..8]));
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn interior_fragment_leak() {
        let secret = "abcdefghijklmnopqrstuvwxyz0123456789"; // >20, no whitespace
                                                             // Only the middle ~20 chars leak (no prefix/suffix match possible)
        let middle = &secret[10..30];
        let out = scrub_output(&format!("leak: {}", middle), &[s(secret)]);
        assert!(!out.contains(middle));
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn passphrases_with_spaces_do_not_window_scrub() {
        // passphrase with spaces: prefix/suffix still applies (>20 chars)
        let secret = "correct horse battery staple 42";
        let leak = format!("{}xxxx{}", &secret[..8], &secret[secret.len() - 8..]);
        let out = scrub_output(&leak, &[s(secret)]);
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn no_values_noop() {
        assert_eq!(scrub_output("hello world", &[]), "hello world");
    }

    #[test]
    fn unicode_secret_scrubbed() {
        let secret = "pässwörd-über-sicher";
        let out = scrub_output(&format!("token={}", secret), &[s(secret)]);
        assert!(!out.contains(secret));
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn multibyte_long_secret_partial_leaks_do_not_panic() {
        // Byte offsets 8, len-8, and every 4-byte window step land inside an
        // emoji/euro for these values. The old byte-slicing implementation
        // panicked; character-based windows must redact them safely.
        for secret in [
            "🔐".repeat(16),
            "€".repeat(20),
            format!("a{}b", "🔑".repeat(20)),
        ] {
            let chars: Vec<char> = secret.chars().collect();
            // The first 16-character window is always generated by the
            // stepping loop; assert it is redacted (and that no panic occurs).
            let first_window: String = chars[..16].iter().copied().collect();
            let out = scrub_output(&format!("leaked={}", first_window), &[s(&secret)]);
            assert!(out.contains(REDACTED), "leak not scrubbed: {}", out);
            // A tail fragment may fall between generated windows; it must at
            // least not panic.
            let last_window: String = chars[chars.len() - 16..].iter().copied().collect();
            let _ = scrub_output(&format!("leaked={}", last_window), &[s(&secret)]);
        }
    }

    #[test]
    fn multibyte_passphrase_prefix_suffix_leak_is_scrubbed() {
        // Passphrases with whitespace are exempt from window scrubbing but the
        // first/last-8-character regex must still work on multibyte text.
        let secret = "pässwörd über sicherheit 🔐";
        let chars: Vec<char> = secret.chars().collect();
        let head: String = chars.iter().take(8).copied().collect();
        let tail_vec: Vec<char> = chars.iter().rev().take(8).copied().collect();
        let tail: String = tail_vec.into_iter().rev().collect();
        let out = scrub_output(&format!("leak={}...{}", head, tail), &[s(secret)]);
        assert!(
            out.contains(REDACTED),
            "prefix/suffix leak not scrubbed: {}",
            out
        );
    }

    #[test]
    fn multiple_secrets_all_scrubbed() {
        let s1 = "sk-live-abcdef1234567890ghijklmnop";
        let s2 = "ghp_1234567890abcdef1234567890abcdef";
        let out = scrub_output(&format!("a={} b={}", s1, s2), &[s(s1), s(s2)]);
        assert!(!out.contains(s1));
        assert!(!out.contains(s2));
    }

    #[test]
    fn overlapping_secret_values() {
        // A value that is a substring of another must not leave the tail.
        let short = "abcdefghijklmnopqr";
        let long = format!("{}stuvwxyz", short);
        let out = scrub_output(&format!("x={}", long), &[s(&long), s(short)]);
        assert!(!out.contains(&long));
        // After scrubbing `long`, the short remnant should also be gone.
        assert!(!out.contains("nopqr"));
    }

    #[test]
    fn empty_output_noop() {
        assert_eq!(scrub_output("", &[s("secret")]), "");
    }

    #[test]
    fn regex_special_chars_are_escaped() {
        let secret = "tok.en+x?$^{}|()[]\\*";
        let out = scrub_output(&format!("x={}", secret), &[s(secret)]);
        assert!(!out.contains(&secret[..5]));
        assert!(out.contains(REDACTED));
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// For any non-empty secret (>=10 chars) and any output containing it,
        /// the scrubbed output must not contain the secret.
        #[test]
        fn proptest_scrub_removes_secret(
            secret in "[a-zA-Z0-9._~+/=-]{10,80}",
            prefix in "\\PC{0,40}",
            suffix in "\\PC{0,40}",
        ) {
            let output = format!("{}{}{}", prefix, secret, suffix);
            let scrubbed = scrub_output(&output, &[secret.as_str()]);
            prop_assert!(!scrubbed.contains(&secret),
                "secret leaked after scrubbing: {}", scrubbed);
        }

        /// Arbitrary Unicode secrets must never panic, whatever byte offsets
        /// the partial-leak logic lands on.
        #[test]
        fn proptest_scrub_unicode_never_panics(
            chars in prop::collection::vec(any::<char>(), 21..80),
            prefix in "\\PC{0,40}",
            suffix in "\\PC{0,40}",
        ) {
            let secret: String = chars.into_iter().collect();
            let output = format!("{}{}{}", prefix, secret, suffix);
            let _ = scrub_output(&output, &[secret.as_str()]);
        }

        /// URL-encoded form of the secret must also be scrubbed.
        #[test]
        fn proptest_scrub_removes_url_encoded(
            secret in "[a-zA-Z0-9._~+/=-]{10,80}",
        ) {
            let encoded = encode_uri_component(&secret);
            if encoded != secret {
                let output = format!("url={}", encoded);
                let scrubbed = scrub_output(&output, &[secret.as_str()]);
                prop_assert!(!scrubbed.contains(&encoded),
                    "url-encoded secret leaked: {}", scrubbed);
            }
        }
    }
}
