//! Findings: the only thing the UI, the history and the AI layer are allowed to
//! present as a conclusion.

use std::fmt;

use crate::confidence::Confidence;
use crate::error::Error;
use crate::model::{DetectorId, Layer, Severity, Timestamp};

/// A finding summary is shown in a list and quoted in prompts, so it is kept
/// short enough to read at a glance.
const MAX_SUMMARY_CHARS: usize = 240;

/// A finding carries a bounded amount of evidence; more than this is a sign the
/// detector should aggregate instead.
const MAX_EVIDENCE: usize = 32;

const MAX_FINDING_ID_LEN: usize = 96;

/// Stable identity of a finding within a session.
///
/// Detectors build it from the rule plus the subject it fired on (for example
/// `tcp.retransmit_storm:udp/51820`), so re-running a diagnosis produces the same
/// id and the history can tell a recurring problem from a new one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FindingId(String);

impl FindingId {
    pub fn new(raw: impl Into<String>) -> Result<Self, Error> {
        let raw = raw.into();
        let valid = !raw.is_empty()
            && raw.len() <= MAX_FINDING_ID_LEN
            && raw.bytes().all(|byte| byte.is_ascii_graphic());
        if valid {
            Ok(Self(raw))
        } else {
            Err(Error::InvalidFindingId(raw))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FindingId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A pointer to the observation that justified a finding.
///
/// Evidence references the collected data rather than copying it, so the UI can
/// show the numbers behind a conclusion and the AI layer can be handed a compact
/// summary instead of raw telemetry.
#[derive(Debug, Clone, PartialEq)]
pub enum EvidenceRef {
    /// A window of a sampled series.
    Series {
        series: String,
        start: Timestamp,
        end: Timestamp,
    },
    /// A single reading, such as one `tcp_info` field or a sysctl value.
    Reading {
        key: String,
        value: f64,
        at: Timestamp,
    },
    /// A discrete kernel event: a drop reason, a connect errno, a TCP state
    /// transition.
    KernelEvent {
        kind: String,
        value: String,
        at: Timestamp,
    },
}

/// One diagnosed fact, attributed to a layer and backed by evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    id: FindingId,
    detector: DetectorId,
    severity: Severity,
    layer: Layer,
    confidence: Confidence,
    summary: String,
    evidence: Vec<EvidenceRef>,
    observed_at: Timestamp,
}

impl Finding {
    /// Builds a finding, enforcing the model invariants.
    ///
    /// A `Confirmed` finding must carry evidence: that is the mechanism which
    /// keeps "the kernel told us" separate from "this seems plausible".
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: FindingId,
        detector: DetectorId,
        severity: Severity,
        layer: Layer,
        confidence: Confidence,
        summary: impl Into<String>,
        evidence: Vec<EvidenceRef>,
        observed_at: Timestamp,
    ) -> Result<Self, Error> {
        let summary = summary.into();
        let summary = summary.trim();
        if summary.is_empty() || summary.chars().count() > MAX_SUMMARY_CHARS {
            return Err(Error::InvalidSummary);
        }
        if evidence.len() > MAX_EVIDENCE {
            return Err(Error::TooMuchEvidence(evidence.len()));
        }
        if confidence.is_confirmed() && evidence.is_empty() {
            return Err(Error::ConfirmedWithoutEvidence);
        }

        Ok(Self {
            id,
            detector,
            severity,
            layer,
            confidence,
            summary: summary.to_owned(),
            evidence,
            observed_at,
        })
    }

    pub fn id(&self) -> &FindingId {
        &self.id
    }

    pub fn detector(&self) -> &DetectorId {
        &self.detector
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn layer(&self) -> Layer {
        self.layer
    }

    pub fn confidence(&self) -> Confidence {
        self.confidence
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    pub fn evidence(&self) -> &[EvidenceRef] {
        &self.evidence
    }

    pub fn observed_at(&self) -> Timestamp {
        self.observed_at
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "[{}/{} @{}] {}: {}",
            self.severity, self.confidence, self.layer, self.id, self.summary
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confidence::EvidenceClass;

    fn detector() -> DetectorId {
        DetectorId::new("tcp.retransmit_storm").expect("valid detector id")
    }

    fn finding_id() -> FindingId {
        FindingId::new("tcp.retransmit_storm:udp/51820").expect("valid finding id")
    }

    fn at() -> Timestamp {
        Timestamp::from_micros(1_700_000_000_000_000)
    }

    fn evidence() -> EvidenceRef {
        EvidenceRef::KernelEvent {
            kind: "skb_drop_reason".to_owned(),
            value: "NO_SOCKET".to_owned(),
            at: at(),
        }
    }

    fn build(confidence: EvidenceClass, evidence: Vec<EvidenceRef>) -> Result<Finding, Error> {
        Finding::new(
            finding_id(),
            detector(),
            Severity::Critical,
            Layer::Path,
            Confidence::from_evidence(confidence),
            "outbound handshakes are being dropped",
            evidence,
            at(),
        )
    }

    #[test]
    fn confirmed_finding_requires_evidence() {
        let error = build(EvidenceClass::Direct, Vec::new()).expect_err("must reject");
        assert_eq!(error, Error::ConfirmedWithoutEvidence);
    }

    #[test]
    fn confirmed_finding_with_evidence_is_accepted() {
        let finding = build(EvidenceClass::Direct, vec![evidence()]).expect("valid finding");
        assert!(finding.confidence().is_confirmed());
        assert_eq!(finding.evidence().len(), 1);
        assert_eq!(finding.layer(), Layer::Path);
        assert_eq!(finding.observed_at().micros(), 1_700_000_000_000_000);
    }

    #[test]
    fn inferred_findings_need_no_evidence() {
        let finding = build(EvidenceClass::Weak, Vec::new()).expect("valid finding");
        assert_eq!(finding.confidence(), Confidence::Speculative);
        assert!(finding.evidence().is_empty());
    }

    #[test]
    fn summary_is_trimmed_and_validated() {
        let finding = Finding::new(
            finding_id(),
            detector(),
            Severity::Info,
            Layer::LocalStack,
            Confidence::from_evidence(EvidenceClass::Weak),
            "   spaced out   ",
            Vec::new(),
            at(),
        )
        .expect("valid finding");
        assert_eq!(finding.summary(), "spaced out");

        let empty = Finding::new(
            finding_id(),
            detector(),
            Severity::Info,
            Layer::LocalStack,
            Confidence::from_evidence(EvidenceClass::Weak),
            "   ",
            Vec::new(),
            at(),
        );
        assert_eq!(empty.expect_err("must reject"), Error::InvalidSummary);

        let long = Finding::new(
            finding_id(),
            detector(),
            Severity::Info,
            Layer::LocalStack,
            Confidence::from_evidence(EvidenceClass::Weak),
            "x".repeat(MAX_SUMMARY_CHARS + 1),
            Vec::new(),
            at(),
        );
        assert_eq!(long.expect_err("must reject"), Error::InvalidSummary);
    }

    #[test]
    fn evidence_count_is_bounded() {
        let too_many = vec![evidence(); MAX_EVIDENCE + 1];
        let error = build(EvidenceClass::Direct, too_many).expect_err("must reject");
        assert_eq!(error, Error::TooMuchEvidence(MAX_EVIDENCE + 1));
    }

    #[test]
    fn finding_id_rejects_whitespace_and_empty() {
        assert!(FindingId::new("").is_err());
        assert!(FindingId::new("has space").is_err());
        assert!(FindingId::new("tab\there").is_err());
        assert!(FindingId::new(&"a".repeat(MAX_FINDING_ID_LEN + 1)).is_err());
        assert!(FindingId::new("dns.servfail_rate:example.org").is_ok());
    }

    #[test]
    fn display_shows_severity_confidence_layer_and_id() {
        let finding = build(EvidenceClass::Inferred, vec![evidence()]).expect("valid finding");
        assert_eq!(
            finding.to_string(),
            "[critical/likely @path] tcp.retransmit_storm:udp/51820: outbound handshakes are being dropped"
        );
    }
}
