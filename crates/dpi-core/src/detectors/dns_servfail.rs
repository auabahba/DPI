//! `dns.servfail_rate`: the resolver keeps answering `SERVFAIL`.
//!
//! `SERVFAIL` is the resolver itself failing (upstream unreachable, DNSSEC
//! validation broken), as opposed to `NXDOMAIN`, which is a valid answer. A high
//! ratio over a window is what turns a single unlucky name into a resolver or
//! path problem.
//!
//! The counters come from systemd-resolved through `dpi-agent`
//! (`SubscribeQueryResults`, decoded in `dpi-sources::resolved`); the rule
//! stays a pure function of them, so it is tested against explicit counters
//! rather than against a resolver.

use crate::confidence::{Confidence, EvidenceClass};
use crate::finding::{EvidenceRef, Finding};
use crate::model::{DetectorId, Layer, Severity, Timestamp};

use super::{finding_id, summarise};

pub const DETECTOR_ID: &str = "dns.servfail_rate";

/// Queries in the window needed before a ratio means anything.
pub const MIN_QUERIES: u32 = 8;

/// SERVFAIL ratio that indicates the resolver rather than one bad name.
pub const MIN_SERVFAIL_RATIO: f64 = 0.5;

/// DNS outcomes over one window, as the resolver reports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsWindow {
    /// Redacted label of the resolver that answered, e.g. `resolver:local`.
    pub resolver: String,
    /// Every answer in the window, including the failures.
    pub queries: u32,
    pub servfail: u32,
    pub window_secs: u64,
    pub observed_at: Timestamp,
}

impl DnsWindow {
    pub fn servfail_ratio(&self) -> f64 {
        if self.queries == 0 {
            0.0
        } else {
            f64::from(self.servfail) / f64::from(self.queries)
        }
    }
}

pub fn evaluate(window: &DnsWindow) -> Vec<Finding> {
    if window.queries < MIN_QUERIES || window.servfail_ratio() < MIN_SERVFAIL_RATIO {
        return Vec::new();
    }
    vec![finding(window)]
}

fn finding(window: &DnsWindow) -> Finding {
    let start = Timestamp::from_micros(
        window
            .observed_at
            .micros()
            .saturating_sub(window.window_secs.saturating_mul(1_000_000)),
    );
    let evidence = vec![
        EvidenceRef::Series {
            series: "dns.outcomes".to_owned(),
            start,
            end: window.observed_at,
        },
        EvidenceRef::Reading {
            key: "dns.servfail".to_owned(),
            value: f64::from(window.servfail),
            at: window.observed_at,
        },
        EvidenceRef::Reading {
            key: "dns.queries".to_owned(),
            value: f64::from(window.queries),
            at: window.observed_at,
        },
    ];
    let summary = summarise(format!(
        "{}/{} DNS queries returned SERVFAIL in {}s: the resolver or the path to it is likely failing",
        window.servfail, window.queries, window.window_secs
    ));
    Finding::new(
        finding_id(DETECTOR_ID, &window.resolver),
        DetectorId::new(DETECTOR_ID).expect("valid detector id"),
        Severity::Warning,
        Layer::Resolver,
        Confidence::from_evidence(EvidenceClass::Inferred),
        summary,
        evidence,
        window.observed_at,
    )
    .expect("the detector builds a valid finding")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(queries: u32, servfail: u32) -> DnsWindow {
        DnsWindow {
            resolver: "resolver:local".to_owned(),
            queries,
            servfail,
            window_secs: 60,
            observed_at: Timestamp::from_secs(1_700_000_000),
        }
    }

    #[test]
    fn fires_when_the_ratio_crosses_the_threshold() {
        let findings = evaluate(&window(8, 5));
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.severity(), Severity::Warning);
        assert_eq!(finding.layer(), Layer::Resolver);
        assert_eq!(finding.confidence(), Confidence::Likely);
        assert_eq!(finding.id().as_str(), "dns.servfail_rate:resolver:local");
        assert!(finding.summary().starts_with("5/8 DNS queries returned SERVFAIL"));
    }

    #[test]
    fn stays_quiet_below_the_query_floor_or_the_ratio() {
        assert!(evaluate(&window(MIN_QUERIES - 1, 4)).is_empty());
        assert!(evaluate(&window(8, 3)).is_empty());
        assert_eq!(evaluate(&window(8, 4)).len(), 1);
    }

    #[test]
    fn evidence_covers_the_window() {
        let findings = evaluate(&window(10, 9));
        let evidence = findings[0].evidence();
        assert_eq!(evidence.len(), 3);
        match &evidence[0] {
            EvidenceRef::Series { start, end, .. } => {
                assert_eq!(end.micros() - start.micros(), 60_000_000);
            }
            other => panic!("expected a series, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_window_does_not_divide_by_zero() {
        assert_eq!(window(0, 0).servfail_ratio(), 0.0);
    }
}
