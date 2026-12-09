//! Cryptographically strong random secret generation.
//! Used by the CLI `gen`/`rotate` commands and the MCP `vault_generate` tool.

use rand::Rng;

const ALPHANUMERIC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// Symbol mode adds only RFC 3986 "unreserved" punctuation, so a generated
/// secret can be pasted into a URL (for example `postgres://u:${PW}@host`),
/// a query string or a shell single-quoted string without escaping.
const SYMBOLS: &[u8] = b"-._~";

/// Shortest secret a caller may request. Shorter values are rejected by
/// [`try_generate_secret`] instead of being silently produced.
pub const MIN_LENGTH: usize = 16;
/// Longest secret a caller may request.
pub const MAX_LENGTH: usize = 4096;

/// Validate a caller-requested length.
pub fn check_length(length: usize) -> Result<usize, String> {
    if (MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        Ok(length)
    } else {
        Err(format!(
            "secret length must be between {MIN_LENGTH} and {MAX_LENGTH} characters (got {length})"
        ))
    }
}

/// Generate a secret of exactly `length` characters, or explain why the
/// length is not allowed. Use this for any length that comes from a user or
/// an agent.
pub fn try_generate_secret(length: usize, use_symbols: bool) -> Result<String, String> {
    check_length(length).map(|length| generate_secret(length, use_symbols))
}

/// Generate a random secret of `length` characters, clamped to
/// [`MIN_LENGTH`]..=[`MAX_LENGTH`]. Intended for fixed internal lengths;
/// caller-supplied lengths go through [`try_generate_secret`].
///
/// Uses the cryptographic RNG from `rand` (thread_rng → OS entropy).
/// When `use_symbols` is true, the pool also includes `-._~`, which never
/// need quoting in URLs or shell single quotes.
pub fn generate_secret(length: usize, use_symbols: bool) -> String {
    let length = length.clamp(MIN_LENGTH, MAX_LENGTH);
    let mut rng = rand::thread_rng();
    if use_symbols {
        let mut pool = Vec::with_capacity(ALPHANUMERIC.len() + SYMBOLS.len());
        pool.extend_from_slice(ALPHANUMERIC);
        pool.extend_from_slice(SYMBOLS);
        let mut out = String::with_capacity(length);
        for _ in 0..length {
            let idx = rng.gen_range(0..pool.len());
            out.push(pool[idx] as char);
        }
        out
    } else {
        let mut out = String::with_capacity(length);
        for _ in 0..length {
            let idx = rng.gen_range(0..ALPHANUMERIC.len());
            out.push(ALPHANUMERIC[idx] as char);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{generate_secret, try_generate_secret, MAX_LENGTH, MIN_LENGTH};

    #[test]
    fn generates_requested_length() {
        assert_eq!(generate_secret(24, false).len(), 24);
        assert_eq!(generate_secret(64, true).len(), 64);
    }

    #[test]
    fn clamps_extreme_lengths() {
        assert_eq!(generate_secret(0, false).len(), MIN_LENGTH);
        assert_eq!(generate_secret(10_000, true).len(), MAX_LENGTH);
    }

    #[test]
    fn rejects_out_of_range_requested_lengths() {
        assert!(try_generate_secret(0, false).is_err());
        assert!(try_generate_secret(MIN_LENGTH - 1, true).is_err());
        assert!(try_generate_secret(MAX_LENGTH + 1, false).is_err());
        assert_eq!(
            try_generate_secret(MIN_LENGTH, false).unwrap().len(),
            MIN_LENGTH
        );
    }

    #[test]
    fn symbols_are_url_unreserved() {
        for _ in 0..50 {
            let s = generate_secret(256, true);
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)),
                "{s}"
            );
        }
    }

    #[test]
    fn alphanumeric_output_only() {
        let s = generate_secret(200, false);
        assert!(s.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn symbols_mode_is_not_purely_alphanumeric() {
        // Over many draws, symbol mode should include a symbol somewhere.
        let any_symbol = (0..100).any(|_| {
            generate_secret(64, true)
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric())
        });
        assert!(any_symbol, "symbol mode should occasionally emit a symbol");
    }
}
