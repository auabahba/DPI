//! Hypotheses from the local model, which can never become findings.
//!
//! The model's reply is parsed strictly: every hypothesis must cite evidence
//! ids that exist in the pack it was given, and it carries no confidence
//! field at all — [`Hypothesis`] is always
//! [`Confidence::Speculative`]. Confirmation belongs to detectors over
//! observations, so nothing here can promote a guess, and a citation the pack
//! does not contain is rejected and shown rather than repaired. A next check
//! is asked for in a second call ([`parse_checks`]), one `CHECK H<n>:` line per
//! accepted hypothesis, so the sentence never has to carry it; a `CHECK:` line
//! in the first reply is still attached to the hypothesis above it rather than
//! becoming a claim of its own. An exact duplicate of an earlier line is
//! collapsed and counted: repetition is a property of the model, not new
//! evidence, but the count keeps it visible.

use std::fmt;

use crate::confidence::Confidence;
use crate::evidence::{normalise, EvidenceId, EvidencePack};

/// The prefix the prompt asks for; prose around it is ignored.
pub const PREFIX: &str = "HYPOTHESIS:";

/// The word every check line starts with. The first reply writes `CHECK: cmd`
/// and the second `CHECK H<n>: cmd`, so what follows the word is each
/// parser's own separator and this constant carries only the shared word.
pub const CHECK_PREFIX: &str = "CHECK";

/// Most hypotheses one reply may contribute.
pub const MAX_HYPOTHESES: usize = 8;

/// Longest hypothesis sentence, the same budget a finding summary has.
pub const MAX_TEXT_CHARS: usize = 240;

/// Longest next check: a single command, rejected rather than truncated when
/// it is longer, because half a command cannot be run.
pub const MAX_CHECK_CHARS: usize = 200;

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
    check: Option<String>,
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

    /// The one command the model offered as the next check, if it offered
    /// one. It is a suggestion for a human, never something `dpi` runs.
    pub fn check(&self) -> Option<&str> {
        self.check.as_deref()
    }

    /// Whether two lines make the same claim. The check is deliberately not
    /// part of the identity: a repeated sentence is a repeated claim even
    /// when the model adds a different command under it.
    fn same_claim(&self, other: &Self) -> bool {
        self.text == other.text && self.evidence == other.evidence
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
    EmptyCheck,
    CheckTooLong,
    CheckWithoutHypothesis,
    CheckAlreadyGiven,
    MalformedCheckIndex(String),
    UnknownCheckIndex(String),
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
            RejectionReason::EmptyCheck => formatter.write_str("empty CHECK line"),
            RejectionReason::CheckTooLong => {
                write!(formatter, "CHECK longer than {MAX_CHECK_CHARS} characters")
            }
            RejectionReason::CheckWithoutHypothesis => {
                formatter.write_str("CHECK line without an accepted hypothesis above it")
            }
            RejectionReason::CheckAlreadyGiven => {
                formatter.write_str("second CHECK line for the same hypothesis")
            }
            RejectionReason::MalformedCheckIndex(label) => {
                write!(formatter, "malformed CHECK label {label:?} (expected H1, H2, ...)")
            }
            RejectionReason::UnknownCheckIndex(label) => {
                write!(formatter, "CHECK for an unknown hypothesis {label:?}")
            }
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

/// Records refused lines with the one set of echo rules, so the first reply
/// and the check answer cannot drift apart in how they show what the model
/// sent. Both keep their refusals in a [`Rejection`] list.
trait Refusals {
    fn refusals(&mut self) -> &mut Vec<Rejection>;

    fn reject(&mut self, reason: RejectionReason, line: &str) {
        self.refusals().push(Rejection {
            reason,
            line: normalise(line, MAX_REJECTION_CHARS),
        });
    }
}

/// A parsed model reply: the hypotheses it earned, the exact duplicates it
/// collapsed, and the lines it lost.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    hypotheses: Vec<Hypothesis>,
    duplicates: usize,
    rejections: Vec<Rejection>,
    checks_failed: Option<String>,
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

    /// The second call did not answer, so the hypotheses have no checks. It is
    /// reported rather than left looking like "the model offered none".
    pub fn checks_failed(&self) -> Option<&str> {
        self.checks_failed.as_deref()
    }

    pub fn set_checks_failed(&mut self, detail: String) {
        self.checks_failed = Some(detail);
    }

    /// Attaches the answer to the check prompt. A hypothesis that already
    /// carries a check from the first reply keeps it.
    pub fn attach_checks(&mut self, checks: Checks) {
        for (hypothesis, check) in self.hypotheses.iter_mut().zip(checks.checks) {
            if check.is_some() {
                hypothesis.check = check;
            }
        }
        self.rejections.extend(checks.rejections);
    }

    /// Attaches a `CHECK:` line to the hypothesis it follows, or refuses it.
    /// A check is refused whole rather than shortened: half a command cannot
    /// be run. A refusal echoes the whole line, prefix included, so a check
    /// that never attached still reads as the line the model sent rather than
    /// as a stray command.
    fn attach_check(&mut self, target: Option<usize>, check: &str, line: &str) {
        let Some(index) = target else {
            self.reject(RejectionReason::CheckWithoutHypothesis, line);
            return;
        };
        if check.is_empty() {
            self.reject(RejectionReason::EmptyCheck, line);
        } else if check.chars().count() > MAX_CHECK_CHARS {
            self.reject(RejectionReason::CheckTooLong, line);
        } else if self.hypotheses[index].check.is_some() {
            self.reject(RejectionReason::CheckAlreadyGiven, line);
        } else {
            self.hypotheses[index].check = Some(normalise(check, MAX_CHECK_CHARS));
        }
    }
}

impl Refusals for Reply {
    fn refusals(&mut self) -> &mut Vec<Rejection> {
        &mut self.rejections
    }
}

/// Parses a model reply against the pack it was given.
///
/// Lines without [`PREFIX`] or [`CHECK_PREFIX`] are prose and are ignored; a
/// prefixed line that is malformed, cites unknown evidence or arrives after
/// the budget is recorded as a rejection instead of being dropped silently.
/// A check never stands alone: it belongs to the hypothesis above it, and is
/// refused when that line was not accepted.
pub fn parse_reply(reply: &str, pack: &EvidencePack) -> Reply {
    let mut parsed = Reply::default();
    // The hypothesis a following CHECK line belongs to. Reset whenever the
    // line above was refused, collapsed or over budget, so a check can never
    // attach itself to a claim the pack did not accept.
    let mut last_accepted: Option<usize> = None;
    for raw in reply.lines() {
        let line = raw.trim();
        let check = line
            .strip_prefix(CHECK_PREFIX)
            .and_then(|rest| rest.strip_prefix(':'));
        if let Some(rest) = check {
            parsed.attach_check(last_accepted, rest.trim(), line);
            continue;
        }
        let Some(rest) = line.strip_prefix(PREFIX) else {
            continue;
        };
        let rest = rest.trim();
        let Some((text, cited)) = split_evidence(rest) else {
            parsed.reject(RejectionReason::MissingEvidence, rest);
            last_accepted = None;
            continue;
        };
        let text = normalise(text, MAX_TEXT_CHARS);
        if text.is_empty() {
            parsed.reject(RejectionReason::MissingText, rest);
            last_accepted = None;
            continue;
        }
        let evidence = match citations(cited, pack) {
            Ok(evidence) => evidence,
            Err(reason) => {
                parsed.reject(reason, rest);
                last_accepted = None;
                continue;
            }
        };
        let hypothesis = Hypothesis {
            text,
            evidence,
            check: None,
        };
        // A model that repeats a sentence word for word adds nothing a human
        // can use, so the repeat is collapsed into the line it copies and
        // counted rather than printed twice. A duplicate does not spend the
        // hypothesis budget: it contributes no new claim, and a CHECK line
        // under it is refused with it rather than merged into the earlier
        // hypothesis.
        if parsed
            .hypotheses
            .iter()
            .any(|seen| seen.same_claim(&hypothesis))
        {
            parsed.duplicates += 1;
            last_accepted = None;
            continue;
        }
        if parsed.hypotheses.len() >= MAX_HYPOTHESES {
            parsed.reject(RejectionReason::TooManyHypotheses, rest);
            last_accepted = None;
            continue;
        }
        parsed.hypotheses.push(hypothesis);
        last_accepted = Some(parsed.hypotheses.len() - 1);
    }
    parsed
}

/// The reply to the second call: one `CHECK H<n>:` line per hypothesis.
pub struct Checks {
    checks: Vec<Option<String>>,
    rejections: Vec<Rejection>,
}

impl Refusals for Checks {
    fn refusals(&mut self) -> &mut Vec<Rejection> {
        &mut self.rejections
    }
}

/// Parses the answer to the check prompt: `CHECK H1: ss -tn`, matched to the
/// hypothesis number rather than to position, so a model that skips one still
/// lands the others. Unknown, repeated, empty and oversized checks are refused
/// and echoed as the model sent them: trimmed, `CHECK ` prefix included, and
/// shortened only to fit the rejection limit, so the report shows the line the
/// model actually sent rather than a bare command. A hypothesis with no line
/// simply has no check.
pub fn parse_checks(reply: &str, hypotheses: usize) -> Checks {
    let mut parsed = Checks {
        checks: vec![None; hypotheses],
        rejections: Vec::new(),
    };
    for raw in reply.lines() {
        let line = raw.trim();
        let Some(rest) = line
            .strip_prefix(CHECK_PREFIX)
            .and_then(|rest| rest.strip_prefix(' '))
        else {
            continue;
        };
        let Some((label, command)) = rest.split_once(':') else {
            parsed.reject(RejectionReason::MalformedCheckIndex(rest.to_owned()), line);
            continue;
        };
        let label = label.trim();
        let number = label
            .strip_prefix('H')
            .and_then(|digits| digits.parse::<usize>().ok());
        let Some(number) = number else {
            parsed.reject(RejectionReason::MalformedCheckIndex(label.to_owned()), line);
            continue;
        };
        if !(1..=hypotheses).contains(&number) {
            parsed.reject(RejectionReason::UnknownCheckIndex(label.to_owned()), line);
            continue;
        }
        let index = number - 1;
        let command = command.trim();
        if command.is_empty() {
            parsed.reject(RejectionReason::EmptyCheck, line);
        } else if command.chars().count() > MAX_CHECK_CHARS {
            parsed.reject(RejectionReason::CheckTooLong, line);
        } else if parsed.checks[index].is_some() {
            parsed.reject(RejectionReason::CheckAlreadyGiven, line);
        } else {
            parsed.checks[index] = Some(normalise(command, MAX_CHECK_CHARS));
        }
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
mod tests;
