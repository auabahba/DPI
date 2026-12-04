//! Diagnostic rules: pure functions from observations to findings.
//!
//! A detector never reads a kernel, never blocks and never talks to the model.
//! It receives the smallest observation that can justify a finding, so every
//! rule can be verified with an ordinary unit test and the evidence it cites is
//! exactly what it was given.

pub mod dns_servfail;
pub mod syn_blackhole;
pub mod udp_neighbour;
pub mod wireguard;

use crate::finding::FindingId;

/// Longest subject part of an id. Ids are capped at 96 bytes; with the hash
/// suffix below and the longest detector prefix (18 bytes), 61 always fits.
const MAX_SUBJECT_CHARS: usize = 61;

/// `~` plus eight hexadecimal digits.
const HASH_SUFFIX_LEN: usize = 9;

/// A finding id that is always valid, and never merges two distinct subjects.
///
/// Non-graphic bytes become `_`, so sanitising alone can map `"a b"` and `"a_b"`
/// onto one id; when the subject had to be altered, a short hash of the
/// original keeps the two ids distinct without making the readable ones noisy.
pub(crate) fn finding_id(detector: &str, subject: &str) -> FindingId {
    let mut sanitised = String::with_capacity(MAX_SUBJECT_CHARS);
    let mut altered = subject.chars().count() > MAX_SUBJECT_CHARS;
    for character in subject.chars().take(MAX_SUBJECT_CHARS) {
        if character.is_ascii_graphic() {
            sanitised.push(character);
        } else {
            sanitised.push('_');
            altered = true;
        }
    }

    let mut id = String::with_capacity(detector.len() + 1 + MAX_SUBJECT_CHARS + HASH_SUFFIX_LEN);
    id.push_str(detector);
    id.push(':');
    id.push_str(&sanitised);
    if altered {
        id.push('~');
        id.push_str(&format!("{:08x}", fnv1a(subject.as_bytes())));
    }
    FindingId::new(id).expect("a detector prefix plus a bounded subject is a valid id")
}

/// FNV-1a, 32-bit: only used to keep altered ids apart.
fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// A summary within the 240-character budget the UI sets.
pub(crate) fn summarise(text: String) -> String {
    if text.chars().count() <= 240 {
        return text;
    }
    let mut shortened: String = text.chars().take(239).collect();
    shortened.push('…');
    shortened
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_sanitised_and_bounded() {
        let id = finding_id("tcp.syn_blackhole", " has space\nand ünicode");
        assert!(id
            .as_str()
            .chars()
            .all(|character| character.is_ascii_graphic()));
        assert!(id.as_str().starts_with("tcp.syn_blackhole:_has_space"));

        let long = finding_id("wg.handshake_stale", &"x".repeat(200));
        assert!(long.as_str().len() <= 96);
    }

    #[test]
    fn altered_subjects_keep_distinct_ids() {
        let spaced = finding_id("tcp.syn_blackhole", "a b");
        let underscored = finding_id("tcp.syn_blackhole", "a_b");
        assert_ne!(spaced, underscored);
        assert!(spaced.as_str().starts_with("tcp.syn_blackhole:a_b~"));

        let first = finding_id("tcp.syn_blackhole", &"x".repeat(90));
        let second = finding_id("tcp.syn_blackhole", &"y".repeat(90));
        assert_ne!(first, second);
    }

    #[test]
    fn clean_subjects_are_not_decorated() {
        assert_eq!(
            finding_id("wg.handshake_stale", "wg0#0").as_str(),
            "wg.handshake_stale:wg0#0"
        );
    }

    #[test]
    fn summaries_are_truncated_to_the_budget() {
        assert_eq!(summarise("short".to_owned()), "short");
        let long = summarise("x".repeat(400));
        assert_eq!(long.chars().count(), 240);
        assert!(long.ends_with('…'));
    }
}
