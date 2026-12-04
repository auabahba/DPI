//! The redacted evidence pack: the only thing a local model ever sees.
//!
//! The pack is the boundary between observation and inference. The CLI
//! collects kernel facts, redacts them through [`crate::Redactor`] and packs
//! them as numbered lines; a model reads exactly those lines and nothing
//! else. There are no names, no host addresses beyond their network prefix,
//! no ports beyond their role, and the pack is bounded so one machine cannot
//! turn a prompt into a log dump.
//!
//! Ids are position-based (`E1`, `E2`, …) and duplicate lines are dropped,
//! so the same observations always produce the same pack — which is what
//! lets [`crate::hypothesis`] check every citation against the pack that
//! was actually given to the model.

use std::fmt;

/// Longest line the model sees; longer observations are shortened.
pub const MAX_ENTRY_CHARS: usize = 200;

/// Most entries one pack holds.
pub const MAX_ENTRIES: usize = 64;

/// Stable id of one line in the pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceId(u16);

impl EvidenceId {
    /// The id of the entry at 1-based `index`.
    pub fn from_index(index: usize) -> Option<Self> {
        if index == 0 || index > MAX_ENTRIES {
            return None;
        }
        Some(Self(index as u16))
    }

    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    /// Parses the canonical form: `E1`, not `E01` or `e1`.
    ///
    /// An id outside the pack still parses: whether it exists in a pack is
    /// [`EvidencePack::contains`]'s job, so a citation of `E99` is reported
    /// as unknown evidence rather than as a malformed id.
    pub fn parse(raw: &str) -> Option<Self> {
        let digits = raw.strip_prefix('E')?;
        if digits.is_empty() || digits.len() > 4 || digits.starts_with('0') {
            return None;
        }
        Some(Self(digits.parse().ok()?))
    }
}

impl fmt::Display for EvidenceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "E{}", self.0)
    }
}

/// One line of the pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    id: EvidenceId,
    text: String,
}

impl Entry {
    pub fn id(&self) -> EvidenceId {
        self.id
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.id, self.text)
    }
}

/// The numbered, redacted facts one model is asked about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidencePack {
    entries: Vec<Entry>,
}

impl EvidencePack {
    /// Packs `lines` in order, dropping blanks and duplicates and stopping
    /// at [`MAX_ENTRIES`].
    pub fn new(lines: impl IntoIterator<Item = String>) -> Self {
        let mut entries: Vec<Entry> = Vec::new();
        for line in lines {
            let text = normalise(&line, MAX_ENTRY_CHARS);
            if text.is_empty() || entries.iter().any(|entry| entry.text == text) {
                continue;
            }
            let Some(id) = EvidenceId::from_index(entries.len() + 1) else {
                break;
            };
            entries.push(Entry { id, text });
        }
        Self { entries }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `id` is one of the lines in this pack. A hypothesis may not
    /// cite anything else.
    pub fn contains(&self, id: EvidenceId) -> bool {
        self.entries.iter().any(|entry| entry.id == id)
    }
}

/// Collapses whitespace, drops control characters and shortens to `max_chars`.
pub(crate) fn normalise(text: &str, max_chars: usize) -> String {
    let mut collapsed = String::with_capacity(text.len());
    let mut pending_space = false;
    for character in text.chars() {
        if character.is_control() || character.is_whitespace() {
            pending_space = !collapsed.is_empty();
            continue;
        }
        if pending_space {
            collapsed.push(' ');
            pending_space = false;
        }
        collapsed.push(character);
    }
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let mut shortened: String = collapsed.chars().take(max_chars.saturating_sub(1)).collect();
    while shortened.ends_with(' ') {
        shortened.pop();
    }
    shortened.push('…');
    shortened
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_assigned_in_order_and_display_canonically() {
        let pack = EvidencePack::new(vec!["a".to_owned(), "b".to_owned()]);
        assert_eq!(pack.len(), 2);
        assert_eq!(pack.entries()[0].id().to_string(), "E1");
        assert_eq!(pack.entries()[1].id().to_string(), "E2");
        assert!(pack.contains(EvidenceId::from_index(1).unwrap()));
        assert!(!pack.contains(EvidenceId::from_index(3).unwrap()));
        assert_eq!(pack.entries()[1].to_string(), "E2: b");
    }

    #[test]
    fn blank_and_duplicate_lines_are_dropped_in_order() {
        let pack = EvidencePack::new(vec![
            "a".to_owned(),
            "   ".to_owned(),
            "a".to_owned(),
            "b".to_owned(),
        ]);
        assert_eq!(pack.len(), 2);
        assert_eq!(pack.entries()[0].text(), "a");
        assert_eq!(pack.entries()[1].text(), "b");
    }

    #[test]
    fn control_characters_and_whitespace_are_collapsed() {
        let pack = EvidencePack::new(vec!["  tcp\tSYN_SENT\n  vpn:wireguard  ".to_owned()]);
        assert_eq!(pack.entries()[0].text(), "tcp SYN_SENT vpn:wireguard");
    }

    #[test]
    fn long_lines_are_shortened_to_the_budget() {
        let pack = EvidencePack::new(vec!["x".repeat(MAX_ENTRY_CHARS + 50)]);
        let text = pack.entries()[0].text();
        assert_eq!(text.chars().count(), MAX_ENTRY_CHARS);
        assert!(text.ends_with('…'));
    }

    #[test]
    fn the_pack_is_bounded() {
        let lines: Vec<String> = (0..MAX_ENTRIES + 10)
            .map(|index| format!("line {index}"))
            .collect();
        let pack = EvidencePack::new(lines);
        assert_eq!(pack.len(), MAX_ENTRIES);
        assert!(pack.contains(EvidenceId::from_index(MAX_ENTRIES).unwrap()));
        assert!(EvidenceId::from_index(MAX_ENTRIES + 1).is_none());
    }

    #[test]
    fn ids_parse_only_the_canonical_form() {
        for bad in ["", "E", "E0", "E01", "e1", "E1x", "E10000", " E1"] {
            assert_eq!(EvidenceId::parse(bad), None, "expected {bad:?} to fail");
        }
        assert_eq!(EvidenceId::parse("E1").map(|id| id.index()), Some(1));
        assert_eq!(EvidenceId::parse("E64").map(|id| id.index()), Some(64));
        assert_eq!(EvidenceId::parse("E99").map(|id| id.index()), Some(99));
    }
}
