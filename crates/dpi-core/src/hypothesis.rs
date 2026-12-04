//! Hypotheses from the local model, which can never become findings.
//!
//! The model's reply is parsed strictly: every hypothesis must cite evidence
//! ids that exist in the pack it was given, and it carries no confidence
//! field at all — [`Hypothesis`] is always
//! [`Confidence::Speculative`]. Confirmation belongs to detectors over
//! observations, so nothing here can promote a guess, and a citation the pack
//! does not contain is rejected and shown rather than repaired. An exact
//! duplicate of an earlier line is collapsed and counted: repetition is a
//! property of the model, not new evidence, but the count keeps it visible.

use std::fmt;

use crate::confidence::Confidence;
use crate::evidence::{normalise, EvidenceId, EvidencePack};

/// The prefix the prompt asks for; prose around it is ignored.
pub const PREFIX: &str = "HYPOTHESIS:";

/// Most hypotheses one reply may contribute.
pub const MAX_HYPOTHESES: usize = 8;

/// Longest hypothesis sentence, the same budget a finding summary has.
pub const MAX_TEXT_CHARS: usize = 240;

/// Most evidence ids one hypothesis may cite.
pub const MAX_CITATIONS: usize = 8;

/// Longest refused line that is echoed back to the user.
const MAX_REJECTION_CHARS: usize = 200;

const MARKER: &str = "[evidence:";

/// One speculation from the model, tied to the pack it was told about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hypothesis {
    text: String,
    evidence: Vec<EvidenceId>,
}

impl Hypothesis {
    /// Always [`Confidence::Speculative`]: there is no constructor or setter
    /// that could make a model's sentence anything else.
    pub fn confidence(&self) -> Confidence {
        Confidence::Speculative
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn evidence(&self) -> &[EvidenceId] {
        &self.evidence
    }
}

impl fmt::Display for Hypothesis {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<String> = self.evidence.iter().map(|id| id.to_string()).collect();
        write!(formatter, "{} [{}]", self.text, ids.join(", "))
    }
}

/// Why a `HYPOTHESIS:` line was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectionReason {
    MissingText,
    MissingEvidence,
    MalformedEvidence(String),
    UnknownEvidence(String),
    TooManyCitations,
    TooManyHypotheses,
}

impl fmt::Display for RejectionReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RejectionReason::MissingText => formatter.write_str("missing text"),
            RejectionReason::MissingEvidence => formatter.write_str("missing evidence"),
            RejectionReason::MalformedEvidence(id) => {
                write!(formatter, "malformed evidence id {id:?}")
            }
            RejectionReason::UnknownEvidence(id) => {
                write!(formatter, "unknown evidence id {id:?} (not in the pack)")
            }
            RejectionReason::TooManyCitations => formatter.write_str("more than 8 citations"),
            RejectionReason::TooManyHypotheses => formatter.write_str("more than 8 hypotheses"),
        }
    }
}

/// One refused line, kept so the user can see what the model tried to claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    reason: RejectionReason,
    line: String,
}

impl Rejection {
    pub fn reason(&self) -> &RejectionReason {
        &self.reason
    }

    pub fn line(&self) -> &str {
        &self.line
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.reason, self.line)
    }
}

/// A parsed model reply: the hypotheses it earned, the exact duplicates it
/// collapsed, and the lines it lost.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    hypotheses: Vec<Hypothesis>,
    duplicates: usize,
    rejections: Vec<Rejection>,
}

impl Reply {
    pub fn hypotheses(&self) -> &[Hypothesis] {
        &self.hypotheses
    }

    pub fn rejections(&self) -> &[Rejection] {
        &self.rejections
    }

    /// Lines that repeated an earlier hypothesis word for word, citations
    /// included, and were collapsed into it.
    pub fn duplicates(&self) -> usize {
        self.duplicates
    }

    pub fn is_empty(&self) -> bool {
        self.hypotheses.is_empty() && self.rejections.is_empty()
    }

    fn reject(&mut self, reason: RejectionReason, line: &str) {
        self.rejections.push(Rejection {
            reason,
            line: normalise(line, MAX_REJECTION_CHARS),
        });
    }
}

/// Parses a model reply against the pack it was given.
///
/// Lines without the [`PREFIX`] are prose and are ignored; a prefixed line
/// that is malformed, cites unknown evidence or arrives after the budget is
/// recorded as a rejection instead of being dropped silently.
pub fn parse_reply(reply: &str, pack: &EvidencePack) -> Reply {
    let mut parsed = Reply::default();
    for raw in reply.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix(PREFIX) else {
            continue;
        };
        let rest = rest.trim();
        let Some((text, cited)) = split_evidence(rest) else {
            parsed.reject(RejectionReason::MissingEvidence, rest);
            continue;
        };
        let text = normalise(text, MAX_TEXT_CHARS);
        if text.is_empty() {
            parsed.reject(RejectionReason::MissingText, rest);
            continue;
        }
        let evidence = match citations(cited, pack) {
            Ok(evidence) => evidence,
            Err(reason) => {
                parsed.reject(reason, rest);
                continue;
            }
        };
        let hypothesis = Hypothesis { text, evidence };
        // A model that repeats a sentence word for word adds nothing a human
        // can use, so the repeat is collapsed into the line it copies and
        // counted rather than printed twice. A duplicate does not spend the
        // hypothesis budget: it contributes no new claim.
        if parsed.hypotheses.contains(&hypothesis) {
            parsed.duplicates += 1;
            continue;
        }
        if parsed.hypotheses.len() >= MAX_HYPOTHESES {
            parsed.reject(RejectionReason::TooManyHypotheses, rest);
            continue;
        }
        parsed.hypotheses.push(hypothesis);
    }
    parsed
}

/// Splits `text [evidence: E1, E3]` at the *last* marker, so a bracket in
/// the sentence cannot hide the citations.
fn split_evidence(rest: &str) -> Option<(&str, &str)> {
    let marker = rest.rfind(MARKER)?;
    let after = rest.get(marker + MARKER.len()..)?.trim();
    let cited = after.strip_suffix(']')?.trim();
    Some((rest.get(..marker)?.trim(), cited))
}

fn citations(raw: &str, pack: &EvidencePack) -> Result<Vec<EvidenceId>, RejectionReason> {
    let mut ids: Vec<EvidenceId> = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some(id) = EvidenceId::parse(part) else {
            return Err(RejectionReason::MalformedEvidence(part.to_owned()));
        };
        if !pack.contains(id) {
            return Err(RejectionReason::UnknownEvidence(part.to_owned()));
        }
        if !ids.contains(&id) {
            ids.push(id);
        }
        if ids.len() > MAX_CITATIONS {
            return Err(RejectionReason::TooManyCitations);
        }
    }
    if ids.is_empty() {
        Err(RejectionReason::MissingEvidence)
    } else {
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack() -> EvidencePack {
        EvidencePack::new(vec![
            "tcp SYN_SENT vpn:wireguard retrans=6".to_owned(),
            "udp vpn:wireguard@203.0.113.0 neighbour=incomplete".to_owned(),
        ])
    }

    fn parse(reply: &str) -> Reply {
        parse_reply(reply, &pack())
    }

    #[test]
    fn a_valid_reply_becomes_a_speculative_hypothesis() {
        let reply = parse("HYPOTHESIS: the SYN is filtered [evidence: E1]");
        assert_eq!(reply.duplicates(), 0);
        assert_eq!(reply.hypotheses().len(), 1);
        let hypothesis = &reply.hypotheses()[0];
        assert_eq!(hypothesis.confidence(), Confidence::Speculative);
        assert_eq!(hypothesis.text(), "the SYN is filtered");
        assert_eq!(hypothesis.evidence().len(), 1);
        assert_eq!(hypothesis.evidence()[0].to_string(), "E1");
        assert_eq!(
            hypothesis.to_string(),
            "the SYN is filtered [E1]"
        );
        assert!(reply.rejections().is_empty());
    }

    #[test]
    fn prose_around_the_answer_is_ignored() {
        let reply = parse(
            "Sure, here is my analysis.\n\nHYPOTHESIS: the tunnel peer is silent [evidence: E2]\nThanks!",
        );
        assert_eq!(reply.hypotheses().len(), 1);
        assert!(reply.rejections().is_empty());
    }

    #[test]
    fn a_line_without_evidence_is_rejected() {
        let reply = parse("HYPOTHESIS: something is wrong");
        assert!(reply.hypotheses().is_empty());
        assert_eq!(reply.rejections().len(), 1);
        assert!(reply.rejections()[0]
            .to_string()
            .starts_with("missing evidence"));
    }

    #[test]
    fn a_citation_outside_the_pack_is_rejected() {
        let reply = parse("HYPOTHESIS: invented [evidence: E9]");
        assert!(reply.hypotheses().is_empty());
        assert_eq!(reply.rejections().len(), 1);
        assert!(reply.rejections()[0]
            .to_string()
            .contains("unknown evidence id \"E9\""));
    }

    #[test]
    fn a_malformed_citation_is_rejected() {
        for line in [
            "HYPOTHESIS: x [evidence: E01]",
            "HYPOTHESIS: x [evidence: e1]",
            "HYPOTHESIS: x [evidence: 1]",
        ] {
            let reply = parse(line);
            assert!(reply.hypotheses().is_empty(), "expected {line:?} to fail");
            assert!(reply.rejections()[0]
                .to_string()
                .starts_with("malformed evidence id"));
        }
    }

    #[test]
    fn exact_duplicates_are_collapsed_and_counted() {
        let reply = parse(
            "HYPOTHESIS: the SYN is filtered [evidence: E1]\n\
             HYPOTHESIS: the SYN is filtered [evidence: E1]\n\
             HYPOTHESIS: the SYN is filtered [evidence: E1]",
        );
        assert_eq!(reply.hypotheses().len(), 1);
        assert_eq!(reply.duplicates(), 2);
        assert!(reply.rejections().is_empty());
    }

    #[test]
    fn the_same_sentence_with_different_citations_is_kept() {
        let reply = parse(
            "HYPOTHESIS: the path drops it [evidence: E1]\n\
             HYPOTHESIS: the path drops it [evidence: E2]",
        );
        assert_eq!(reply.hypotheses().len(), 2);
        assert_eq!(reply.duplicates(), 0);
    }

    #[test]
    fn duplicates_do_not_spend_the_hypothesis_budget() {
        let mut reply = String::new();
        for _ in 0..MAX_HYPOTHESES + 3 {
            reply.push_str("HYPOTHESIS: the same line [evidence: E1]\n");
        }
        let parsed = parse(&reply);
        assert_eq!(parsed.hypotheses().len(), 1);
        assert_eq!(parsed.duplicates(), MAX_HYPOTHESES + 2);
        assert!(parsed.rejections().is_empty());
    }

    #[test]
    fn the_hypothesis_budget_is_enforced() {
        let mut reply = String::new();
        for index in 0..MAX_HYPOTHESES + 1 {
            reply.push_str(&format!("HYPOTHESIS: x {index} [evidence: E1]\n"));
        }
        let parsed = parse(&reply);
        assert_eq!(parsed.hypotheses().len(), MAX_HYPOTHESES);
        assert_eq!(parsed.rejections().len(), 1);
        assert!(parsed.rejections()[0]
            .to_string()
            .starts_with("more than 8 hypotheses"));
    }

    #[test]
    fn citations_are_deduplicated_and_bounded() {
        let reply = parse("HYPOTHESIS: both layers [evidence: E2, E1, E2]");
        assert_eq!(reply.hypotheses[0].evidence().len(), 2);
        assert_eq!(reply.hypotheses[0].evidence()[0].to_string(), "E2");
        assert_eq!(reply.hypotheses[0].evidence()[1].to_string(), "E1");

        let wide = EvidencePack::new((0..10).map(|index| format!("line {index}")).collect::<Vec<_>>());
        let cited: Vec<String> = (1..=MAX_CITATIONS + 1).map(|index| format!("E{index}")).collect();
        let too_many = parse_reply(
            &format!("HYPOTHESIS: too broad [evidence: {}]", cited.join(", ")),
            &wide,
        );
        assert!(too_many.rejections()[0]
            .to_string()
            .starts_with("more than 8 citations"));
    }

    #[test]
    fn a_bracket_in_the_sentence_does_not_hide_the_citations() {
        let reply = parse("HYPOTHESIS: the [evidence] marker appears twice [evidence: E1]");
        assert_eq!(reply.hypotheses().len(), 1);
        assert_eq!(
            reply.hypotheses()[0].text(),
            "the [evidence] marker appears twice"
        );
        assert_eq!(reply.hypotheses()[0].evidence().len(), 1);
    }

    #[test]
    fn text_is_collapsed_and_shortened() {
        let reply = parse(&format!("HYPOTHESIS:   spaced\tout {} [evidence: E1]", "x".repeat(400)));
        let text = reply.hypotheses()[0].text();
        assert!(text.starts_with("spaced out"));
        assert_eq!(text.chars().count(), MAX_TEXT_CHARS);
    }
}
