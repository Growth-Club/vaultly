//! Final MCP redaction boundary.
//!
//! Defense in depth for the agent-visible MCP surface: if a stored credential
//! reaches a tool response through a provider reply, an error message or the
//! audit log, it is replaced with `[REDACTED]` before the response is
//! written. The boundary is built so that it cannot be used as an oracle for
//! stored values (audit 7.12):
//!
//! * Only guess-resistant values are matched ([`guess_resistant`]), and only
//!   as whole values in their known encodings. No prefixes, suffixes or
//!   interior windows, so a known prefix cannot be extended step by step.
//!   Short or low-entropy values (PINs, usernames, short passwords) are never
//!   redacted here, so they can never be confirmed by watching redaction.
//! * A match that lies wholly inside text the agent sent in the same request
//!   is left alone: the agent's own input is echoed back unchanged whether or
//!   not it equals a stored value.
//! * The marker is a constant, so it never switches with the stored set.
//!
//! The redaction set covers current, history and trash values, is cached per
//! unlock and rebuilt when any vault file or the config changes (including
//! writes by other processes), accumulates every value seen during the
//! session, and is wiped on lock. Building it fails closed: if any vault
//! cannot be read, tool responses are withheld instead of passing unscrubbed.

use std::path::Path;

use serde_json::Value;
use vaultly_core::scrubber::encoded_variants;
use vaultly_core::{VaultEngine, VaultError};
use zeroize::Zeroizing;

pub(crate) const REDACTED: &str = "[REDACTED]";
/// Shortest value (in characters) the final boundary will redact.
pub(crate) const MIN_REDACT_CHARS: usize = 16;
/// Number of first-8-byte hash buckets in the matcher index.
const BUCKETS: usize = 4096;
const PREFIX: usize = 8;

/// True when a value is long and varied enough that an agent cannot
/// realistically produce it by guessing, so redacting it reveals nothing.
/// Requires at least 16 characters, at least 8 distinct characters, an
/// empirical Shannon entropy of 3 bits per character and about 56 bits in
/// total (a random 16-character alphanumeric token passes; `1234`,
/// `hunter2`, `aaaaaaaaaaaaaaaa` and short hosts do not).
pub(crate) fn guess_resistant(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let n = chars.len();
    if n < MIN_REDACT_CHARS {
        return false;
    }
    let mut counts: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    for c in &chars {
        *counts.entry(*c).or_default() += 1;
    }
    if counts.len() < 8 {
        return false;
    }
    let len = n as f64;
    let per_char: f64 = counts
        .values()
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum();
    per_char >= 3.0 && per_char * len >= 56.0
}

/// Cheap change detector for everything that can hold a value or the key
/// verifier: name, inode, size and mtime of config.json and every file in
/// vaults/, history/ and trash/.
type Fingerprint = Vec<(std::ffi::OsString, u64, u64, i64, i64)>;

fn fingerprint(dir: &Path) -> std::io::Result<Fingerprint> {
    fn stat(path: &Path) -> std::io::Result<(u64, u64, i64, i64)> {
        let meta = std::fs::metadata(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok((meta.ino(), meta.len(), meta.mtime(), meta.mtime_nsec()))
        }
        #[cfg(not(unix))]
        {
            let nanos = meta
                .modified()?
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);
            Ok((0, meta.len(), nanos, 0))
        }
    }
    let mut out = Fingerprint::new();
    let (ino, len, sec, nsec) = stat(&dir.join("config.json"))?;
    out.push(("config.json".into(), ino, len, sec, nsec));
    for sub in ["vaults", "history", "trash"] {
        let entries = match std::fs::read_dir(dir.join(sub)) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let (ino, len, sec, nsec) = stat(&entry.path())?;
            let mut name = std::ffi::OsString::from(sub);
            name.push("/");
            name.push(entry.file_name());
            out.push((name, ino, len, sec, nsec));
        }
    }
    out.sort();
    Ok(out)
}

fn bucket(bytes: &[u8]) -> usize {
    let mut word = [0u8; PREFIX];
    word.copy_from_slice(&bytes[..PREFIX]);
    let mixed = u64::from_le_bytes(word).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (mixed >> 52) as usize % BUCKETS
}

/// Why a response had to be withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unavailable {
    /// A vault, history or trash file could not be listed or decrypted, or
    /// the store lock timed out.
    StoreUnreadable,
}

#[derive(Default)]
pub(crate) struct Redactor {
    fingerprint: Option<Fingerprint>,
    /// Every encoded form of every guess-resistant value seen this session.
    /// Each pattern is at least 16 bytes long.
    patterns: Vec<Zeroizing<String>>,
    /// Bucket → pattern indexes, keyed by a 12-bit hash of the first 8 bytes.
    index: Vec<Vec<u32>>,
    unavailable: Option<Unavailable>,
}

impl Redactor {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// True when a redaction set exists for the current unlock.
    pub(crate) fn has_snapshot(&self) -> bool {
        self.fingerprint.is_some()
    }

    pub(crate) fn unavailable(&self) -> Option<Unavailable> {
        self.unavailable
    }

    /// Drop the cached set (zeroizing every pattern). Called on lock.
    pub(crate) fn wipe(&mut self) {
        self.fingerprint = None;
        self.patterns.clear();
        self.index.clear();
        self.unavailable = None;
    }

    /// Bring the set up to date with the store. Locked → wiped (no snapshot);
    /// unreadable store → marked unavailable so responses fail closed.
    pub(crate) fn refresh(&mut self, engine: &mut VaultEngine) {
        if !engine.is_unlocked() {
            self.wipe();
            return;
        }
        let fp = match fingerprint(engine.store().dir()) {
            Ok(fp) => fp,
            Err(_) => {
                self.unavailable = Some(Unavailable::StoreUnreadable);
                return;
            }
        };
        if self.unavailable.is_none() && self.fingerprint.as_ref() == Some(&fp) {
            return;
        }
        match engine.all_secret_values() {
            Ok(values) => {
                self.absorb(values);
                self.fingerprint = Some(fp);
                self.unavailable = None;
            }
            Err(VaultError::Locked) | Err(VaultError::SessionExpired) => self.wipe(),
            Err(_) => self.unavailable = Some(Unavailable::StoreUnreadable),
        }
    }

    /// Add values to the set. The set only grows until the next lock, so a
    /// value displaced into history or trash, or purged, stays redacted.
    pub(crate) fn absorb(&mut self, values: Vec<Zeroizing<String>>) {
        for value in values {
            if !guess_resistant(&value) {
                continue;
            }
            for variant in encoded_variants(&value) {
                let variant = Zeroizing::new(variant);
                if variant.len() >= PREFIX {
                    self.patterns.push(variant);
                }
            }
        }
        self.patterns
            .sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        self.patterns.dedup_by(|a, b| a.as_str() == b.as_str());
        self.index = vec![Vec::new(); BUCKETS];
        for (i, pattern) in self.patterns.iter().enumerate() {
            self.index[bucket(pattern.as_bytes())].push(i as u32);
        }
    }

    /// Every byte range in `text` that holds a known pattern.
    fn matches(&self, text: &str) -> Vec<(usize, usize)> {
        let bytes = text.as_bytes();
        let mut found = Vec::new();
        if self.patterns.is_empty() || bytes.len() < PREFIX {
            return found;
        }
        for start in 0..=bytes.len() - PREFIX {
            for &i in &self.index[bucket(&bytes[start..])] {
                let pattern = self.patterns[i as usize].as_bytes();
                if bytes[start..].starts_with(pattern) {
                    found.push((start, start + pattern.len()));
                }
            }
        }
        found
    }

    /// Redact one dynamic string. `echoes` is text the agent sent in this
    /// request; a match wholly inside an occurrence of it is left unchanged.
    /// Returns the number of redacted regions.
    pub(crate) fn redact_text(&self, text: &mut String, echoes: &[String]) -> usize {
        let mut total = 0;
        for _ in 0..3 {
            let mut hits = self.matches(text);
            if hits.is_empty() {
                return total;
            }
            let shields = echo_ranges(text, echoes);
            hits.retain(|&(s, e)| !shields.iter().any(|&(ss, se)| ss <= s && e <= se));
            if hits.is_empty() {
                return total;
            }
            hits.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for (s, e) in hits {
                match merged.last_mut() {
                    Some(last) if s <= last.1 => last.1 = last.1.max(e),
                    _ => merged.push((s, e)),
                }
            }
            total += merged.len();
            let mut out = String::with_capacity(text.len());
            let mut at = 0;
            for (s, e) in merged {
                out.push_str(&text[at..s]);
                out.push_str(REDACTED);
                at = e;
            }
            out.push_str(&text[at..]);
            *text = out;
        }
        // A value that embeds the marker could re-form around it; never
        // return a string that still matches.
        if self.matches(text).iter().any(|&(s, e)| {
            !echo_ranges(text, echoes)
                .iter()
                .any(|&(ss, se)| ss <= s && e <= se)
        }) {
            *text = REDACTED.to_string();
            total += 1;
        }
        total
    }

    /// Redact every string inside `value`. Object keys are left alone.
    pub(crate) fn redact_value(&self, value: &mut Value, echoes: &[String]) -> usize {
        match value {
            Value::String(text) => self.redact_text(text, echoes),
            Value::Array(items) => items
                .iter_mut()
                .map(|item| self.redact_value(item, echoes))
                .sum(),
            Value::Object(map) => map
                .values_mut()
                .map(|item| self.redact_value(item, echoes))
                .sum(),
            _ => 0,
        }
    }
}

/// Byte ranges of every (possibly overlapping) occurrence of each echo.
fn echo_ranges(text: &str, echoes: &[String]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for echo in echoes {
        if echo.is_empty() {
            continue;
        }
        let mut from = 0;
        while let Some(pos) = text[from..].find(echo.as_str()) {
            let start = from + pos;
            out.push((start, start + echo.len()));
            // Advance one character so overlapping occurrences are found.
            from = start
                + text[start..]
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(1);
            if from >= text.len() {
                break;
            }
        }
    }
    out
}

/// Collect the agent-supplied strings of a request that could contain a
/// redactable value: every string leaf of `params` that is at least
/// [`MIN_REDACT_CHARS`] long, plus the string leaves of any such leaf that is
/// itself JSON (for example `entriesJson`).
pub(crate) fn request_echoes(params: &Value) -> Vec<String> {
    fn walk(value: &Value, out: &mut Vec<String>, depth: usize) {
        if depth > 64 {
            return;
        }
        match value {
            Value::String(s) => {
                if s.chars().count() >= MIN_REDACT_CHARS {
                    if depth < 2 {
                        if let Ok(inner) = serde_json::from_str::<Value>(s) {
                            if inner.is_object() || inner.is_array() {
                                walk(&inner, out, depth + 1);
                            }
                        }
                    }
                    out.push(s.clone());
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, out, depth);
                }
            }
            Value::Object(map) => {
                for (key, item) in map {
                    if key.chars().count() >= MIN_REDACT_CHARS {
                        out.push(key.clone());
                    }
                    walk(item, out, depth);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(params, &mut out, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "ghp_9fK2mQ7xLp4Zr8Tn1Vb6Wc3Yd5Hs0Je";

    fn redactor(values: &[&str]) -> Redactor {
        let mut r = Redactor::new();
        r.absorb(
            values
                .iter()
                .map(|v| Zeroizing::new(v.to_string()))
                .collect(),
        );
        r
    }

    #[test]
    fn gate_rejects_guessable_values_and_accepts_tokens() {
        for weak in [
            "0",
            "2.0",
            "1234",
            "hunter2",
            "text",
            "string",
            "aaaaaaaaaaaaaaaaaaaaaaaa",
            "abababababababababab",
            "Password1234",
            "db.internal.lan",
        ] {
            assert!(!guess_resistant(weak), "{weak}");
        }
        for strong in [
            TOKEN,
            "Xq7#pL2!vR9@kM4$",
            "sk-e2e-super-secret-token-1234567890",
        ] {
            assert!(guess_resistant(strong), "{strong}");
        }
    }

    #[test]
    fn redacts_exact_and_encoded_values_only() {
        let r = redactor(&[TOKEN, "1234"]);
        let mut text = format!("a {TOKEN} b 1234 c {}", TOKEN.replace('_', "%5F"));
        let hits = r.redact_text(&mut text, &[]);
        assert!(!text.contains(TOKEN), "{text}");
        assert!(text.contains("1234"), "{text}");
        assert_eq!(hits, 1, "{text}");
        // A prefix or interior window of the token is not matched.
        let mut partial = TOKEN[..20].to_string();
        assert_eq!(r.redact_text(&mut partial, &[]), 0);
    }

    #[test]
    fn overlapping_values_are_merged_regardless_of_order() {
        let long = format!("{TOKEN}Zz9Yy8Xx7");
        let r = redactor(&[TOKEN, &long]);
        let mut text = format!("<{long}>");
        r.redact_text(&mut text, &[]);
        assert_eq!(text, "<[REDACTED]>");
    }

    #[test]
    fn echoed_agent_input_is_returned_unchanged() {
        let r = redactor(&[TOKEN]);
        let echo = vec![format!("guess-{TOKEN}")];
        let mut text = format!("Vault 'guess-{TOKEN}' not found");
        assert_eq!(r.redact_text(&mut text, &echo), 0);
        assert!(text.contains(TOKEN));
        // A shorter echo cannot shield a longer stored value elsewhere.
        let echo = vec![TOKEN[..20].to_string()];
        let mut text = format!("audit: {TOKEN}");
        r.redact_text(&mut text, &echo);
        assert!(!text.contains(TOKEN), "{text}");
    }

    #[test]
    fn request_echoes_include_nested_json_strings() {
        let params = serde_json::json!({
            "name": "vault_import",
            "arguments": { "entriesJson": format!("{{\"K\":\"{TOKEN}\"}}"), "short": "x" }
        });
        let echoes = request_echoes(&params);
        assert!(echoes.iter().any(|e| e == TOKEN), "{echoes:?}");
        assert!(!echoes.iter().any(|e| e == "x"));
    }
}
