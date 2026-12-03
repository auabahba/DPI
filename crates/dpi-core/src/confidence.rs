//! How sure a finding is, and why.
//!
//! Confidence is not a free-form number and not something a language model
//! chooses: it is a function of the *class* of evidence a detector had. That
//! keeps the UI honest (a `Confirmed` badge means something was observed, not
//! that something was guessed plausibly) and keeps the AI layer unable to
//! promote its own speculation.

use std::fmt;

/// What class of evidence a detector had when it fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceClass {
    /// Observed directly: a counter the kernel reported, an event it emitted,
    /// an errno a syscall returned.
    Direct,
    /// Follows from observation through a rule that could be wrong: thresholds,
    /// correlations, windowed rates.
    Inferred,
    /// Plausible explanation with weak or indirect support.
    Weak,
}

/// How strongly the evidence supports a finding.
///
/// Ordered `Speculative < Likely < Confirmed`, so a caller can express a
/// minimum with `confidence >= minimum` instead of matching on variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Weak or indirect support; presented as a possibility, never as a cause.
    Speculative,
    /// Follows from a rule over real observations, but the rule can be wrong.
    Likely,
    /// Observed directly at the layer the finding is attributed to.
    Confirmed,
}

impl Confidence {
    pub const ALL: [Confidence; 3] = [
        Confidence::Speculative,
        Confidence::Likely,
        Confidence::Confirmed,
    ];

    /// The only supported way to derive confidence.
    pub const fn from_evidence(class: EvidenceClass) -> Self {
        match class {
            EvidenceClass::Direct => Confidence::Confirmed,
            EvidenceClass::Inferred => Confidence::Likely,
            EvidenceClass::Weak => Confidence::Speculative,
        }
    }

    pub const fn is_confirmed(self) -> bool {
        matches!(self, Confidence::Confirmed)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Confidence::Speculative => "speculative",
            Confidence::Likely => "likely",
            Confidence::Confirmed => "confirmed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "speculative" => Some(Confidence::Speculative),
            "likely" => Some(Confidence::Likely),
            "confirmed" => Some(Confidence::Confirmed),
            _ => None,
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_is_derived_from_evidence_class() {
        assert_eq!(Confidence::from_evidence(EvidenceClass::Direct), Confidence::Confirmed);
        assert_eq!(Confidence::from_evidence(EvidenceClass::Inferred), Confidence::Likely);
        assert_eq!(Confidence::from_evidence(EvidenceClass::Weak), Confidence::Speculative);
    }

    #[test]
    fn ordering_allows_minimum_filtering() {
        assert!(Confidence::Speculative < Confidence::Likely);
        assert!(Confidence::Likely < Confidence::Confirmed);
        let found = Confidence::from_evidence(EvidenceClass::Inferred);
        assert!(found >= Confidence::Likely);
        assert!(found < Confidence::Confirmed);
    }

    #[test]
    fn round_trips_through_text() {
        for confidence in Confidence::ALL {
            assert_eq!(Confidence::parse(confidence.as_str()), Some(confidence));
        }
        assert_eq!(Confidence::parse("certain"), None);
    }

    #[test]
    fn only_direct_evidence_is_confirmed() {
        assert!(Confidence::from_evidence(EvidenceClass::Direct).is_confirmed());
        assert!(!Confidence::from_evidence(EvidenceClass::Inferred).is_confirmed());
        assert!(!Confidence::from_evidence(EvidenceClass::Weak).is_confirmed());
    }
}
