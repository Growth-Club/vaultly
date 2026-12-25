//! Output Scrubber — removes secret values from command output before agents see it.
//! Defense-in-depth: the primary protection is that agents never receive raw values;
//! if a child process leaks them in stdout/stderr, we catch them here.
//!
//! Matching is span-based: every variant of every value is searched on the
//! ORIGINAL text (and on whitespace-stripped and percent-decoded views of it,
//! mapped back through an index map), overlapping spans are merged, and each
//! merged span is redacted once. Nothing is replaced sequentially, so the
//! order of values and partial overlaps between values cannot leave tails.
//! Matchers are compiled once per redaction set and cached; any build failure
//! fails closed (the whole string is redacted).

use crate::pattern_index::{PatternIndex, MIN_LEN};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use unicode_normalization::UnicodeNormalization;

pub const REDACTED: &str = "[REDACTED]";

/// Interior-fragment window length, in characters.
const WINDOW: usize = 16;
/// Values with at least this many characters get partial-leak handling
/// (interior windows and the prefix/suffix pass).
const PARTIAL_MIN_CHARS: usize = WINDOW + 1;
/// Prefix/suffix length for the partial-leak pass, in characters.
const PREFIX_SUFFIX_CHARS: usize = 8;
/// Maximum gap between a leaked prefix and suffix, in characters.
const PREFIX_SUFFIX_GAP: usize = 1000;
/// Minimum pattern length matched on the whitespace-stripped view, so short
/// values do not over-redact ordinary words that happen to join up.
const NORMALIZED_MIN: usize = 8;
/// Minimum length of an offset-independent base64 fragment.
const B64_INNER_MIN: usize = 8;
/// Minimum value length (bytes) that gets hex variants.
const HEX_MIN_VALUE: usize = 6;
/// Minimum value length (bytes) the publication detector looks for.
const DETECTOR_MIN_VALUE: usize = 8;
/// Minimum offset-independent base64 fragment for the detector (higher than
/// the scrubber's, because a detector hit refuses a whole deployment).
const DETECTOR_B64_INNER_MIN: usize = 12;
/// Number of compiled redaction sets kept in the process-wide cache.
const CACHE_ENTRIES: usize = 8;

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

/// JSON-escape `value` (without the surrounding quotes) in the style of
/// several common encoders.
fn json_variants(value: &str) -> Vec<String> {
    let Ok(json) = serde_json::to_string(value) else {
        return Vec::new();
    };
    let inner = json[1..json.len() - 1].to_string();
    let escape_non_ascii = |s: &str, upper: bool| -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            if c.is_ascii() {
                out.push(c);
            } else {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    if upper {
                        out.push_str(&format!("\\u{:04X}", unit));
                    } else {
                        out.push_str(&format!("\\u{:04x}", unit));
                    }
                }
            }
        }
        out
    };
    // Go's encoding/json escapes HTML-sensitive characters and U+2028/2029.
    let go = inner
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let slash = inner.replace('/', "\\/");
    vec![
        // Python `json.dumps` (ensure_ascii) uses lowercase hex.
        escape_non_ascii(&inner, false),
        escape_non_ascii(&inner, true),
        // PHP `json_encode` escapes `/` and non-ASCII.
        escape_non_ascii(&slash, false),
        go,
        slash,
        inner,
    ]
}

/// Offset-independent base64 fragments: the characters of
/// `base64(filler[k] + value)` that do not depend on neighbouring bytes, for
/// k = 0, 1, 2 leading bytes. A value embedded anywhere inside a larger
/// base64 payload (Basic auth `user:pass`, `.npmrc` `_auth`, docker auths)
/// contains one of these.
fn base64_inner_variants(value: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let n = value.len();
    for engine in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
        for k in 0..3usize {
            let mut buf = vec![0u8; k];
            buf.extend_from_slice(value);
            let encoded = engine.encode(&buf);
            let start = (8 * k).div_ceil(6);
            let end = (8 * (k + n)) / 6;
            if end > start && end - start >= min_len && end <= encoded.len() {
                out.push(encoded[start..end].to_string());
            }
        }
    }
    out
}

fn hex_variants(value: &[u8]) -> Vec<String> {
    let lower = hex::encode(value);
    let upper = lower.to_ascii_uppercase();
    let sep = |hex: &str, prefix: &str, sep: &str| -> String {
        let mut out = String::with_capacity(hex.len() * 2);
        for (i, digit) in hex.chars().enumerate() {
            if i.is_multiple_of(2) {
                out.push_str(if i > 0 { sep } else { "" });
                out.push_str(prefix);
            }
            out.push(digit);
        }
        out
    };
    vec![
        sep(&lower, "\\x", ""),
        sep(&upper, "\\x", ""),
        sep(&lower, "", ":"),
        sep(&upper, "", ":"),
        lower,
        upper,
    ]
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Kind {
    /// Redact exactly the matched span.
    Literal,
    /// An offset-independent base64 fragment: redact the enclosing run.
    Base64Inner,
}

/// Every textual representation we know how to recognize on the original
/// text. Keeping this as a list of explicit variants avoids case-insensitive
/// matching of short values.
fn replacement_variants(value: &str) -> Vec<(String, Kind)> {
    let mut out: Vec<(String, Kind)> = Vec::new();
    let mut push = |v: String, kind: Kind| {
        if v.is_empty() {
            return;
        }
        if let Some(existing) = out.iter_mut().find(|(e, _)| *e == v) {
            if kind == Kind::Base64Inner {
                existing.1 = kind;
            }
        } else {
            out.push((v, kind));
        }
    };
    push(value.to_string(), Kind::Literal);
    if !value.is_ascii() {
        push(value.nfc().collect(), Kind::Literal);
        push(value.nfd().collect(), Kind::Literal);
    }

    let uri = encode_uri_component(value);
    push(uri.clone(), Kind::Literal);
    push(lowercase_percent_escapes(&uri), Kind::Literal);
    let form = uri.replace("%20", "+");
    push(form.clone(), Kind::Literal);
    push(lowercase_percent_escapes(&form), Kind::Literal);

    for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        push(engine.encode(value.as_bytes()), Kind::Literal);
    }
    for inner in base64_inner_variants(value.as_bytes(), B64_INNER_MIN) {
        push(inner, Kind::Base64Inner);
    }
    for json in json_variants(value) {
        push(json, Kind::Literal);
    }
    // Hex of very short values would redact ordinary numbers (dates, ids).
    if value.len() >= HEX_MIN_VALUE {
        for hex in hex_variants(value.as_bytes()) {
            push(hex, Kind::Literal);
        }
    }
    out
}

/// Public view of the exact encoded forms the scrubber recognizes for one
/// value (exact, Unicode-normalized, URI/form, base64, JSON-escaped). Used by
/// the MCP final redactor, which matches only whole encoded values.
pub fn encoded_variants(value: &str) -> Vec<String> {
    replacement_variants(value)
        .into_iter()
        .map(|(variant, _)| variant)
        .collect()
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

/// A set of literal byte patterns.
struct LiteralSet {
    /// Patterns too short for the index.
    short: Option<AhoCorasick>,
    short_kinds: Vec<Kind>,
    long: PatternIndex<Kind>,
}

impl LiteralSet {
    fn build(patterns: Vec<(Vec<u8>, Kind)>) -> Option<Self> {
        let (long, mut short): (Vec<_>, Vec<_>) =
            patterns.into_iter().partition(|(p, _)| p.len() >= MIN_LEN);
        short.retain(|(p, _)| !p.is_empty());
        short.sort_unstable();
        short.dedup();
        let (short, short_kinds): (Vec<_>, Vec<_>) = short.into_iter().unzip();
        let short = if short.is_empty() {
            None
        } else {
            // Standard semantics so overlapping search reports every match
            // of every pattern; spans are unioned afterwards.
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&short)
                    .ok()?,
            )
        };
        let mut set = Self {
            short,
            short_kinds,
            long: PatternIndex::default(),
        };
        set.long.add(long);
        Some(set)
    }

    fn is_empty(&self) -> bool {
        self.short.is_none() && self.long.is_empty()
    }

    /// Report every occurrence until `found` returns true.
    fn visit(&self, text: &[u8], mut found: impl FnMut(usize, usize, Kind) -> bool) -> bool {
        let mut short = self
            .short
            .iter()
            .flat_map(|ac| ac.find_overlapping_iter(text));
        short.any(|m| found(m.start(), m.end(), self.short_kinds[m.pattern().as_usize()]))
            || self.long.visit(text, found)
    }
}

/// A transformed view of the text plus, for each view byte, the original
/// byte range it came from.
struct View {
    bytes: Vec<u8>,
    map: Vec<(usize, usize)>,
}

impl View {
    fn map_span(&self, start: usize, end: usize) -> (usize, usize) {
        (self.map[start].0, self.map[end - 1].1)
    }

    /// Whitespace-stripped view (handles hard-wrapped tokens, CRLF, spaced
    /// groups and MIME-wrapped base64).
    fn stripped(text: &str) -> Option<Self> {
        if !text.chars().any(char::is_whitespace) {
            return None;
        }
        let mut bytes = Vec::with_capacity(text.len());
        let mut map = Vec::with_capacity(text.len());
        for (i, c) in text.char_indices() {
            if c.is_whitespace() {
                continue;
            }
            let end = i + c.len_utf8();
            for b in &text.as_bytes()[i..end] {
                bytes.push(*b);
                map.push((i, end));
            }
        }
        Some(Self { bytes, map })
    }

    /// Percent-decoded view (any encoder's escape set, either hex case).
    fn percent_decoded(bytes: &[u8], map: Option<&[(usize, usize)]>) -> Option<Self> {
        if !bytes.contains(&b'%') {
            return None;
        }
        let orig = |i: usize| map.map(|m| m[i]).unwrap_or((i, i + 1));
        let mut out = Vec::with_capacity(bytes.len());
        let mut out_map = Vec::with_capacity(bytes.len());
        let mut changed = false;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let hex = [bytes[i + 1], bytes[i + 2]];
                let s = std::str::from_utf8(&hex).unwrap_or("00");
                out.push(u8::from_str_radix(s, 16).unwrap_or(0));
                out_map.push((orig(i).0, orig(i + 2).1));
                changed = true;
                i += 3;
            } else {
                out.push(bytes[i]);
                out_map.push(orig(i));
                i += 1;
            }
        }
        changed.then_some(Self {
            bytes: out,
            map: out_map,
        })
    }
}

/// The first and last characters of each value, by number.
#[derive(Default)]
struct PrefixSuffix {
    prefixes: PatternIndex<usize>,
    suffixes: PatternIndex<usize>,
    /// Prefix number → numbers of the suffixes of the values that start so.
    pairs: Vec<Vec<usize>>,
}

struct Compiled {
    /// Variants matched on the original text.
    original: LiteralSet,
    /// Whitespace-stripped variants matched on the stripped view.
    stripped: LiteralSet,
    /// Raw/normalized/form values matched on the percent-decoded view.
    decoded: LiteralSet,
    /// Every run of `WINDOW` characters of the values that get partial-leak
    /// handling, so misaligned fragments and the tail are covered.
    windows: PatternIndex<()>,
    prefix_suffix: PrefixSuffix,
}

/// A compiled redaction set. Build once per set of values and reuse.
pub struct Scrubber {
    marker: &'static str,
    /// `None` when there is nothing to redact; `Some(Err)` when a matcher
    /// could not be built, which fails closed.
    compiled: Option<std::result::Result<Compiled, ()>>,
}

impl Scrubber {
    pub fn new(secret_values: &[&str]) -> Self {
        let marker = redaction_marker(secret_values);
        let values: Vec<&str> = secret_values
            .iter()
            .copied()
            .filter(|v| !v.is_empty())
            .collect();
        if values.is_empty() {
            return Self {
                marker,
                compiled: None,
            };
        }
        Self {
            marker,
            compiled: Some(Self::compile(&values).ok_or(())),
        }
    }

    fn compile(values: &[&str]) -> Option<Compiled> {
        let mut original = Vec::new();
        let mut stripped = Vec::new();
        let mut decoded = Vec::new();
        let mut windows = Vec::new();
        let mut prefixes: HashMap<String, usize> = HashMap::new();
        let mut suffixes: HashMap<String, usize> = HashMap::new();
        let mut pairs: Vec<Vec<usize>> = Vec::new();

        for value in values {
            for (variant, kind) in replacement_variants(value) {
                let squeezed: String = variant.chars().filter(|c| !c.is_whitespace()).collect();
                if squeezed.len() >= NORMALIZED_MIN {
                    stripped.push((squeezed.into_bytes(), kind));
                }
                original.push((variant.into_bytes(), kind));
            }
            for v in [
                value.to_string(),
                value.nfc().collect::<String>(),
                value.nfd().collect::<String>(),
                value.replace(' ', "+"),
            ] {
                decoded.push((v.into_bytes(), Kind::Literal));
            }

            let chars: Vec<char> = value.chars().collect();
            if chars.len() >= PARTIAL_MIN_CHARS {
                let prefix: String = chars[..PREFIX_SUFFIX_CHARS].iter().collect();
                let suffix: String = chars[chars.len() - PREFIX_SUFFIX_CHARS..].iter().collect();
                let next = prefixes.len();
                let prefix = *prefixes.entry(prefix).or_insert(next);
                let next = suffixes.len();
                let suffix = *suffixes.entry(suffix).or_insert(next);
                pairs.resize(prefixes.len(), Vec::new());
                pairs[prefix].push(suffix);
                // Interior windows for token-style secrets only (no
                // whitespace), to avoid false positives on passphrases.
                if !chars.iter().any(|c| c.is_whitespace()) {
                    let runs = chars.windows(WINDOW).map(String::from_iter);
                    windows.extend(runs.map(|run| (run.into_bytes(), ())));
                }
            }
        }

        let mut prefix_suffix = PrefixSuffix::default();
        let bytes = |(text, number): (String, usize)| (text.into_bytes(), number);
        prefix_suffix.prefixes.add(prefixes.into_iter().map(bytes));
        prefix_suffix.suffixes.add(suffixes.into_iter().map(bytes));
        for mut suffixes in pairs {
            suffixes.sort_unstable();
            suffixes.dedup();
            prefix_suffix.pairs.push(suffixes);
        }
        let mut window_index = PatternIndex::default();
        window_index.add(windows);

        Some(Compiled {
            original: LiteralSet::build(original)?,
            stripped: LiteralSet::build(stripped)?,
            decoded: LiteralSet::build(decoded)?,
            windows: window_index,
            prefix_suffix,
        })
    }

    /// Redact every known representation of every value in `output`.
    pub fn scrub(&self, output: &str) -> String {
        if output.is_empty() {
            return String::new();
        }
        let compiled = match &self.compiled {
            None => return output.to_string(),
            // Fail closed: never return text a broken matcher did not check.
            Some(Err(())) => return self.marker.to_string(),
            Some(Ok(c)) => c,
        };
        let text = output.as_bytes();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut add = |start, end, kind| {
            spans.push(match kind {
                Kind::Literal => (start, end),
                Kind::Base64Inner => extend_base64_run(text, start, end),
            });
            false
        };
        compiled.original.visit(text, &mut add);
        compiled
            .windows
            .visit(text, |start, end, ()| add(start, end, Kind::Literal));

        if let Some(view) = View::stripped(output) {
            let mut add = |start, end, kind| {
                let (start, end) = view.map_span(start, end);
                add(start, end, kind)
            };
            compiled.stripped.visit(&view.bytes, &mut add);
            compiled
                .windows
                .visit(&view.bytes, |start, end, ()| add(start, end, Kind::Literal));
        }

        if !compiled.decoded.is_empty() {
            let mut current = View::percent_decoded(text, None);
            // One extra pass covers double encoding (`%2541` → `%41` → `A`).
            for _ in 0..2 {
                let Some(view) = current else { break };
                compiled.decoded.visit(&view.bytes, |start, end, kind| {
                    let (start, end) = view.map_span(start, end);
                    add(start, end, kind)
                });
                current = View::percent_decoded(&view.bytes, Some(&view.map));
            }
        }

        prefix_suffix_spans(output, &compiled.prefix_suffix, &mut spans);
        redact_spans(output, spans, self.marker)
    }
}

/// `prefix(?s:.{0,1000}?)suffix` without a regex: for each prefix hit take
/// the nearest following suffix of a value sharing that prefix.
fn prefix_suffix_spans(text: &str, ps: &PrefixSuffix, out: &mut Vec<(usize, usize)>) {
    // Start and end of each suffix in the text, by suffix number.
    let mut suffixes: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
    ps.suffixes.visit(text.as_bytes(), |start, end, number| {
        suffixes.entry(number).or_default().push((start, end));
        false
    });
    if suffixes.is_empty() {
        return;
    }
    ps.prefixes.visit(text.as_bytes(), |start, p_end, number| {
        for hits in ps.pairs[number].iter().filter_map(|n| suffixes.get(n)) {
            let idx = hits.partition_point(|&(s, _)| s < p_end);
            if let Some(&(s_start, s_end)) = hits.get(idx) {
                let gap = s_start - p_end;
                let within = gap <= PREFIX_SUFFIX_GAP
                    || (gap <= PREFIX_SUFFIX_GAP * 4
                        && text[p_end..s_start].chars().count() <= PREFIX_SUFFIX_GAP);
                if within {
                    out.push((start, s_end));
                }
            }
        }
        false
    });
}

fn is_base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

/// Widen a base64 fragment match to the whole enclosing base64 run (plus
/// trailing padding), so boundary characters that mix secret and
/// neighbouring bits are redacted too.
fn extend_base64_run(text: &[u8], mut start: usize, mut end: usize) -> (usize, usize) {
    while start > 0 && is_base64_char(text[start - 1]) {
        start -= 1;
    }
    while end < text.len() && is_base64_char(text[end]) {
        end += 1;
    }
    while end < text.len() && text[end] == b'=' {
        end += 1;
    }
    (start, end)
}

/// Merge overlapping/adjacent spans and replace each merged span once.
fn redact_spans(text: &str, mut spans: Vec<(usize, usize)>, marker: &str) -> String {
    if spans.is_empty() {
        return text.to_string();
    }
    for span in spans.iter_mut() {
        while span.0 > 0 && !text.is_char_boundary(span.0) {
            span.0 -= 1;
        }
        span.1 = span.1.min(text.len());
        while span.1 < text.len() && !text.is_char_boundary(span.1) {
            span.1 += 1;
        }
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    let mut current: Option<(usize, usize)> = None;
    for (s, e) in spans {
        match current {
            Some((cs, ce)) if s <= ce => current = Some((cs, ce.max(e))),
            Some((cs, ce)) => {
                out.push_str(&text[cursor..cs]);
                out.push_str(marker);
                cursor = ce;
                current = Some((s, e));
            }
            None => current = Some((s, e)),
        }
    }
    if let Some((cs, ce)) = current {
        out.push_str(&text[cursor..cs]);
        out.push_str(marker);
        cursor = ce;
    }
    out.push_str(&text[cursor..]);
    out
}

fn set_digest(values: &[&str]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for v in values {
        hasher.update(&(v.len() as u64).to_le_bytes());
        hasher.update(v.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

type ScrubCache = Mutex<Vec<([u8; 32], Arc<Scrubber>)>>;

fn cache() -> &'static ScrubCache {
    static CACHE: OnceLock<ScrubCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

/// Compiled scrubber for `secret_values`, from the process-wide cache.
fn cached_scrubber(secret_values: &[&str]) -> Arc<Scrubber> {
    let digest = set_digest(secret_values);
    if let Ok(mut entries) = cache().lock() {
        if let Some(pos) = entries.iter().position(|(d, _)| *d == digest) {
            let entry = entries.remove(pos);
            let scrubber = entry.1.clone();
            entries.push(entry);
            return scrubber;
        }
    }
    let scrubber = Arc::new(Scrubber::new(secret_values));
    if let Ok(mut entries) = cache().lock() {
        if entries.len() >= CACHE_ENTRIES {
            entries.remove(0);
        }
        entries.push((digest, scrubber.clone()));
    }
    scrubber
}

/// Drop every cached compiled redaction set (e.g. when the vault locks), so
/// matcher copies of secret values do not outlive the session.
pub fn clear_scrub_cache() {
    if let Ok(mut entries) = cache().lock() {
        entries.clear();
    }
}

/// Scrub all known secret values from output text.
/// Handles: exact, URL-encoded (any encoder, via a percent-decoded view),
/// base64 (any offset), hex, JSON-escaped (several encoders), whitespace-
/// wrapped, prefix/suffix partials, and step-1 interior windows of
/// whitespace-free secrets. Takes `&[&str]` (not `&[String]`) to avoid
/// cloning secret values. Compiled matchers are cached per value set.
pub fn scrub_output(output: &str, secret_values: &[&str]) -> String {
    if output.is_empty() || secret_values.iter().all(|v| v.is_empty()) {
        return output.to_string();
    }
    cached_scrubber(secret_values).scrub(output)
}

/// Byte-level detector for stored secret values inside files about to be
/// published (Pages assets, worker bundles, routing files). Detects; never
/// rewrites. Values shorter than 8 bytes are ignored to keep false
/// positives on public content rare.
pub struct SecretDetector {
    set: Option<LiteralSet>,
    failed: bool,
}

impl SecretDetector {
    pub fn new(values: &[&str]) -> Self {
        let mut patterns: Vec<(Vec<u8>, Kind)> = Vec::new();
        for value in values.iter().filter(|v| v.len() >= DETECTOR_MIN_VALUE) {
            let mut push = |v: String| patterns.push((v.into_bytes(), Kind::Literal));
            push(value.to_string());
            push(value.nfc().collect());
            push(value.nfd().collect());
            let uri = encode_uri_component(value);
            push(lowercase_percent_escapes(&uri));
            push(uri.replace("%20", "+"));
            push(uri);
            for engine in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
                push(engine.encode(value.as_bytes()));
            }
            for inner in base64_inner_variants(value.as_bytes(), DETECTOR_B64_INNER_MIN) {
                push(inner);
            }
            for json in json_variants(value) {
                push(json);
            }
            let lower = hex::encode(value.as_bytes());
            push(lower.to_ascii_uppercase());
            push(lower);
        }
        if patterns.is_empty() {
            return Self {
                set: None,
                failed: false,
            };
        }
        match LiteralSet::build(patterns) {
            Some(set) => Self {
                set: Some(set),
                failed: false,
            },
            None => Self {
                set: None,
                failed: true,
            },
        }
    }

    /// True when `haystack` contains any known representation of a value.
    /// Fails closed: a detector that could not be built reports a match.
    pub fn contains(&self, haystack: &[u8]) -> bool {
        if self.failed {
            return true;
        }
        self.set
            .as_ref()
            .is_some_and(|set| set.visit(haystack, |_, _, _| true))
    }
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
            // Every 16-character window is indexed; assert the first one is
            // redacted (and that no panic occurs).
            let first_window: String = chars[..16].iter().copied().collect();
            let out = scrub_output(&format!("leaked={}", first_window), &[s(&secret)]);
            assert!(out.contains(REDACTED), "leak not scrubbed: {}", out);
            // Step-1 windows also cover the tail fragment.
            let last_window: String = chars[chars.len() - 16..].iter().copied().collect();
            let out = scrub_output(&format!("leaked={}", last_window), &[s(&secret)]);
            assert_eq!(out, "leaked=[REDACTED]");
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

#[cfg(test)]
mod regression_tests {
    use super::*;

    fn assert_clean(out: &str, forbidden: &str) {
        assert!(!out.contains(forbidden), "leaked {forbidden:?} in {out:?}");
    }

    // 3.1: order-dependence and partial overlaps.
    #[test]
    fn short_prefix_value_first_does_not_leak_long_tail() {
        let short = "abcdefghijklmnopqr";
        let long = "abcdefghijklmnopqrstuvwxyz";
        let out = scrub_output(&format!("x={long} y"), &[short, long]);
        assert_eq!(out, "x=[REDACTED] y");
    }

    #[test]
    fn partially_overlapping_values_leak_nothing_in_either_order() {
        let a = "AAAA1111BBBB2222";
        let b = "BBBB2222CCCC3333";
        for values in [[a, b], [b, a]] {
            let out = scrub_output("dsn=AAAA1111BBBB2222CCCC3333;", &values);
            assert_eq!(out, "dsn=[REDACTED];");
        }
    }

    // 3.2: newline-crossing prefix/suffix and hard-wrapped tokens.
    #[test]
    fn prefix_suffix_crosses_newlines() {
        let secret = "sk-live-0123456789abcdefghijklmnop";
        let leak = format!(
            "{}\nchanged\nmiddle\n{}",
            &secret[..8],
            &secret[secret.len() - 8..]
        );
        let out = scrub_output(&leak, &[secret]);
        assert_clean(&out, &secret[..8]);
        assert_clean(&out, &secret[secret.len() - 8..]);
    }

    #[test]
    fn hard_wrapped_token_is_redacted_at_any_width() {
        let token: String = (0..64)
            .map(|i| char::from(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEF"[i * 7 % 42]))
            .collect();
        for width in 4..=40 {
            for sep in ["\n", "\r\n", " "] {
                let wrapped: Vec<String> = token
                    .as_bytes()
                    .chunks(width)
                    .map(|c| String::from_utf8(c.to_vec()).unwrap())
                    .collect();
                let text = format!("begin\n{}\nend", wrapped.join(sep));
                let out = scrub_output(&text, &[token.as_str()]);
                for chunk in &wrapped {
                    if chunk.len() >= 4 {
                        assert_clean(&out, chunk);
                    }
                }
                assert!(
                    out.starts_with("begin\n") && out.ends_with("\nend"),
                    "{out}"
                );
            }
        }
    }

    // 3.3: misaligned fragments, the tail, 17-20 character values.
    #[test]
    fn every_sixteen_char_fragment_is_redacted() {
        for secret in [
            "abcdefghijklmnopq",
            "abcdefghijklmnopqrst",
            "abcdefghijklmnopqrstuvwxyz0123456789",
        ] {
            let chars: Vec<char> = secret.chars().collect();
            for start in 0..=chars.len() - WINDOW {
                let frag: String = chars[start..start + WINDOW].iter().collect();
                let out = scrub_output(&format!("leak: {frag} done"), &[secret]);
                assert_eq!(
                    out, "leak: [REDACTED] done",
                    "fragment at {start} of {secret}"
                );
            }
        }
    }

    #[test]
    fn multibyte_tail_window_is_redacted() {
        let secret = format!("a{}b", "🔑".repeat(20));
        let chars: Vec<char> = secret.chars().collect();
        let tail: String = chars[chars.len() - 16..].iter().collect();
        let out = scrub_output(&format!("leaked={tail}"), &[secret.as_str()]);
        assert_eq!(out, "leaked=[REDACTED]");
    }

    // 3.5: hex dumps.
    #[test]
    fn hex_encodings_are_redacted() {
        let secret = "hunter2-password";
        let lower = hex::encode(secret);
        let upper = lower.to_ascii_uppercase();
        let spaced: Vec<String> = lower
            .as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        let escaped: String = spaced.iter().map(|p| format!("\\x{p}")).collect();
        for text in [
            lower.clone(),
            upper,
            spaced.join(" "),
            spaced.join(":"),
            escaped,
        ] {
            let out = scrub_output(&format!("dump {text} end"), &[secret]);
            assert_eq!(out, "dump [REDACTED] end", "{text}");
        }
    }

    // 3.6: other encoders' escape sets and hex case.
    #[test]
    fn python_and_go_url_encodings_are_redacted() {
        let secret = "p!a*s(s)w'o~rd/x";
        // Python urllib.parse.quote(safe=''): escapes !*()'~? (~ kept), mixed case.
        let python = "p%21a%2As%28s%29w%27o~rd%2Fx";
        let mixed = "p%21a%2as%28s%29w%27o%7Erd%2fx";
        let double = "p%2521a%252As%2528s%2529w%2527o~rd%252Fx";
        for text in [python, mixed, double] {
            let out = scrub_output(&format!("url=https://h/?q={text}&n=1"), &[secret]);
            assert_eq!(out, "url=https://h/?q=[REDACTED]&n=1", "{text}");
        }
    }

    // 3.7: base64 at any byte offset (Basic auth, .npmrc _auth).
    #[test]
    fn base64_embedded_at_any_offset_is_redacted() {
        let secret = "s3cr3t-pa55word";
        for user in ["u", "us", "usr", "admin", "deploy-bot"] {
            let creds = format!("{user}:{secret}");
            for engine in [STANDARD, URL_SAFE_NO_PAD] {
                let b64 = engine.encode(creds.as_bytes());
                let out = scrub_output(&format!("Authorization: Basic {b64}\nnext"), &[secret]);
                assert_eq!(out, "Authorization: Basic [REDACTED]\nnext", "{user}");
            }
        }
        // MIME-wrapped base64 of a long value.
        let long = "x".repeat(10) + "0123456789abcdefghijklmnopqrstuvwxyz";
        let b64 = STANDARD.encode(format!("prefix-{long}-suffix"));
        let wrapped: Vec<String> = b64
            .as_bytes()
            .chunks(19)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect();
        let out = scrub_output(&wrapped.join("\r\n"), &[long.as_str()]);
        assert!(out.contains(REDACTED), "{out}");
        let inner = &base64_inner_variants(long.as_bytes(), B64_INNER_MIN)[0];
        assert_clean(&out.replace("\r\n", ""), &inner[..16]);
    }

    // 3.8: JSON escape styles of other encoders.
    #[test]
    fn foreign_json_escapes_are_redacted() {
        let secret = "a/b<c>&d-ünï-😀";
        let cases = [
            // Go encoding/json
            "a/b\\u003cc\\u003e\\u0026d-ünï-😀".to_string(),
            // Python json.dumps (ensure_ascii)
            "a/b<c>&d-\\u00fcn\\u00ef-\\ud83d\\ude00".to_string(),
            "a/b<c>&d-\\u00FCn\\u00EF-\\uD83D\\uDE00".to_string(),
            // PHP json_encode / escaped slash
            "a\\/b<c>&d-\\u00fcn\\u00ef-\\ud83d\\ude00".to_string(),
            "a\\/b<c>&d-ünï-😀".to_string(),
        ];
        for case in cases {
            let out = scrub_output(&format!("{{\"k\":\"{case}\"}}"), &[secret]);
            assert_eq!(out, "{\"k\":\"[REDACTED]\"}", "{case}");
        }
    }

    // 3.9: compiled once, fast on repeated calls, no size-limit fail-open.
    #[test]
    fn large_value_is_compiled_once_and_scrubs_quickly() {
        let big: String = (0..256 * 1024)
            .map(|i| char::from(b'a' + ((i * 7919) % 26) as u8))
            .collect();
        let values = [big.as_str(), "short-secret-1"];
        let first = scrub_output(&format!("x={big}"), &values);
        assert_eq!(first, "x=[REDACTED]");
        // Time one compiled scrubber: the process-wide cache is shared with
        // tests running in parallel (and cleared by engine locks), so timing
        // `scrub_output` here would measure their evictions.
        let scrubber = Scrubber::new(&values);
        let start = std::time::Instant::now();
        for _ in 0..200 {
            assert_eq!(scrubber.scrub("ok short-secret-1"), "ok [REDACTED]");
        }
        // Debug builds: well under a second for 200 cached calls.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        let partial = &big[1000..1040];
        assert_eq!(
            scrub_output(&format!("[{partial}]"), &values),
            "[[REDACTED]]"
        );
    }

    #[test]
    fn explicit_scrubber_matches_cached_function() {
        let s = Scrubber::new(&["tok-abc-123456789"]);
        assert_eq!(s.scrub("a tok-abc-123456789 b"), "a [REDACTED] b");
        assert_eq!(s.scrub(""), "");
        let none = Scrubber::new(&[""]);
        assert_eq!(none.scrub("unchanged"), "unchanged");
    }

    #[test]
    fn failed_build_fails_closed() {
        let broken = Scrubber {
            marker: REDACTED,
            compiled: Some(Err(())),
        };
        assert_eq!(broken.scrub("anything at all"), REDACTED);
    }

    // 3.4: publication detector.
    #[test]
    fn detector_finds_encoded_values_and_ignores_others() {
        let secret = "sk_live_51ExampleSecretValue";
        let det = SecretDetector::new(&[secret, "short"]);
        let hits: Vec<Vec<u8>> = vec![
            format!("const k=\"{secret}\";").into_bytes(),
            STANDARD.encode(format!("user:{secret}")).into_bytes(),
            URL_SAFE_NO_PAD.encode(secret).into_bytes(),
            encode_uri_component(&format!("{secret} ")).into_bytes(),
            hex::encode(secret).into_bytes(),
            {
                let mut b = vec![0u8, 159, 146, 150];
                b.extend_from_slice(secret.as_bytes());
                b
            },
        ];
        for h in hits {
            assert!(det.contains(&h), "{:?}", String::from_utf8_lossy(&h));
        }
        assert!(!det.contains(b"const k=\"short\"; nothing secret here"));
        assert!(!det.contains(b""));
        assert!(!SecretDetector::new(&[]).contains(b"anything"));
        let big = "Z".repeat(300) + secret;
        let det = SecretDetector::new(&[big.as_str()]);
        assert!(det.contains(format!("--{big}--").as_bytes()));
        assert!(!det.contains(secret.as_bytes()));
    }
}
