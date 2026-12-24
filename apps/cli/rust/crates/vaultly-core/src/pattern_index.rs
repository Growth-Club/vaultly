//! Finds any of many byte strings in a text.
//!
//! Redaction looks for every known form of every stored value: hundreds of
//! thousands of patterns for a large store, in what is often one line of
//! output. So building the matcher must cost little. The patterns stay as
//! they are, sorted by their last bytes, and one bit for each such ending
//! rules out nearly every position of the text at once.

use zeroize::Zeroizing;

/// Length of the shortest pattern the index can hold, in bytes.
pub const MIN_LEN: usize = 8;

/// Patterns, each with a tag that is reported with its matches. They and
/// their endings are wiped from memory when the index is dropped.
pub struct PatternIndex<T> {
    /// Sorted by ending, then by content.
    patterns: Vec<(Zeroizing<Vec<u8>>, T)>,
    /// The last [`MIN_LEN`] bytes of each pattern.
    endings: Zeroizing<Vec<u64>>,
    /// One bit for the hash of each ending; the length is a power of two.
    seen: Vec<u64>,
}

impl<T> Default for PatternIndex<T> {
    fn default() -> Self {
        PatternIndex {
            patterns: Vec::new(),
            endings: Zeroizing::default(),
            seen: vec![0],
        }
    }
}

fn ending(bytes: &[u8]) -> u64 {
    let mut last = [0; MIN_LEN];
    last.copy_from_slice(&bytes[bytes.len() - MIN_LEN..]);
    u64::from_le_bytes(last)
}

impl<T: Copy + Ord> PatternIndex<T> {
    /// Add patterns of at least [`MIN_LEN`] bytes. Shorter ones cannot be
    /// found by their ending, so adding one is a programming error.
    pub fn add(&mut self, patterns: impl IntoIterator<Item = (Vec<u8>, T)>) {
        let new = patterns
            .into_iter()
            .map(|(p, tag)| (Zeroizing::new(p), tag));
        self.patterns.extend(new);
        self.patterns.sort_by(|(a, x), (b, y)| {
            (ending(a), a.as_slice(), x).cmp(&(ending(b), b.as_slice(), y))
        });
        self.patterns.dedup();
        let endings = self.patterns.iter().map(|(p, _)| ending(p));
        self.endings = Zeroizing::new(endings.collect());
        self.seen = vec![0; (self.patterns.len() / 2).max(1).next_power_of_two()];
        for i in 0..self.endings.len() {
            let (word, bit) = self.place(self.endings[i]);
            self.seen[word] |= bit;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Word and bit in `seen` for an ending.
    fn place(&self, ending: u64) -> (usize, u64) {
        // Multiplying by a large odd number spreads every bit into the top.
        let hash = ending.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        (
            (hash >> 6) as usize & (self.seen.len() - 1),
            1 << (hash & 63),
        )
    }

    /// Report start, end and tag of every occurrence of every pattern, until
    /// `found` returns true. Returns whether it did.
    pub fn visit(&self, text: &[u8], mut found: impl FnMut(usize, usize, T) -> bool) -> bool {
        if self.is_empty() {
            return false;
        }
        for end in MIN_LEN..=text.len() {
            let text = &text[..end];
            let ending = ending(text);
            let (word, bit) = self.place(ending);
            if self.seen[word] & bit == 0 {
                continue;
            }
            let first = self.endings.partition_point(|e| *e < ending);
            let same = self.endings[first..].iter().take_while(|e| **e == ending);
            for ((pattern, tag), _) in self.patterns[first..].iter().zip(same) {
                if text.ends_with(pattern) && found(end - pattern.len(), end, *tag) {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Every occurrence, found the slow way.
    fn naive(text: &[u8], patterns: &[(Vec<u8>, u8)]) -> Vec<(usize, usize, u8)> {
        let mut out = Vec::new();
        for start in 0..text.len() {
            for (pattern, tag) in patterns {
                if text[start..].starts_with(pattern) {
                    out.push((start, start + pattern.len(), *tag));
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    proptest! {
        // Two letters make patterns overlap, repeat and share their endings.
        #[test]
        fn finds_what_a_naive_search_finds(
            text in proptest::collection::vec(0u8..2, 0..400),
            patterns in proptest::collection::vec(
                (proptest::collection::vec(0u8..2, MIN_LEN..20), 0u8..3), 0..60),
            split in 0usize..60,
        ) {
            let mut index = PatternIndex::default();
            let split = split.min(patterns.len());
            index.add(patterns[..split].to_vec());
            index.add(patterns[split..].to_vec());
            let mut found = Vec::new();
            let stopped = index.visit(&text, |s, e, tag| {
                found.push((s, e, tag));
                false
            });
            found.sort_unstable();
            let expected = naive(&text, &patterns);
            prop_assert!(!stopped);
            prop_assert_eq!(&found, &expected);
            prop_assert_eq!(index.visit(&text, |_, _, _| true), !expected.is_empty());
        }
    }

    #[test]
    fn an_empty_index_finds_nothing() {
        let index = PatternIndex::<()>::default();
        assert!(index.is_empty());
        assert!(!index.visit(b"any text of some length", |_, _, ()| true));
        let mut index = PatternIndex::default();
        index.add([(b"exactly8".to_vec(), ())]);
        assert!(!index.visit(b"exactly", |_, _, ()| true));
        assert!(index.visit(b"exactly8", |_, _, ()| true));
    }
}
