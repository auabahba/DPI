//! `tcp.syn_blackhole`: a connection stuck in `SYN_SENT` while a route exists.
//!
//! The rule answers one specific question: is the SYN leaving this machine at
//! all? If the kernel has a unicast route for the destination and the socket
//! keeps retransmitting with no SYN-ACK, the local stack did what it could, so
//! the SYN is being dropped before a reply. It cannot tell path filtering (a
//! filtered port, a captive portal, a middlebox) from loss on the local link,
//! which is why the summary names both and the finding is `Likely` and not
//! `Confirmed`: we observed the retransmissions, not the drop.

use crate::confidence::{Confidence, EvidenceClass};
use crate::finding::{EvidenceRef, Finding};
use crate::model::{DetectorId, Layer, Severity, Timestamp};

use super::{finding_id, summarise};

pub const DETECTOR_ID: &str = "tcp.syn_blackhole";

/// SYN retransmissions without a SYN-ACK before the rule fires. One or two
/// retransmissions happen on a merely lossy link; a filtered port keeps
/// retransmitting.
pub const MIN_RETRANSMITS: u32 = 3;

/// What is known about a connection stuck in `TCP_SYN_SENT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynSentPeer {
    /// Role-labelled, redacted endpoint (`vpn:wireguard`, `https`, …).
    pub endpoint: String,
    /// SYN retransmissions the kernel counted (`tcpi_total_retrans`).
    pub retransmits: u32,
    /// The current retransmission timeout (`tcpi_rto`), in microseconds.
    pub rto_us: u32,
    /// Whether a unicast route to the destination exists in the main table, so
    /// the SYN is not being dropped for lack of a local route.
    pub routed: bool,
    pub observed_at: Timestamp,
}

pub fn evaluate(peers: &[SynSentPeer]) -> Vec<Finding> {
    let mut strongest: Vec<&SynSentPeer> = Vec::new();
    for peer in peers
        .iter()
        .filter(|peer| peer.retransmits >= MIN_RETRANSMITS && peer.routed)
    {
        match strongest
            .iter_mut()
            .find(|seen| seen.endpoint == peer.endpoint)
        {
            Some(seen) if peer.retransmits > seen.retransmits => *seen = peer,
            Some(_) => {}
            None => strongest.push(peer),
        }
    }
    strongest.sort_by(|left, right| left.endpoint.cmp(&right.endpoint));
    strongest.into_iter().map(finding).collect()
}

fn finding(peer: &SynSentPeer) -> Finding {
    let summary = summarise(format!(
        "{} SYN retransmissions to {} with no SYN-ACK on a routed destination: the SYN is likely being dropped before a reply (path filtering or local link loss)",
        peer.retransmits, peer.endpoint
    ));
    let evidence = vec![
        EvidenceRef::KernelEvent {
            kind: "tcp.state".to_owned(),
            value: "syn_sent".to_owned(),
            at: peer.observed_at,
        },
        EvidenceRef::Reading {
            key: "tcp.tcpi_total_retrans".to_owned(),
            value: f64::from(peer.retransmits),
            at: peer.observed_at,
        },
        EvidenceRef::Reading {
            key: "tcp.tcpi_rto".to_owned(),
            value: f64::from(peer.rto_us),
            at: peer.observed_at,
        },
        EvidenceRef::KernelEvent {
            kind: "route.lookup".to_owned(),
            value: "unicast".to_owned(),
            at: peer.observed_at,
        },
    ];
    Finding::new(
        finding_id(DETECTOR_ID, &peer.endpoint),
        DetectorId::new(DETECTOR_ID).expect("valid detector id"),
        Severity::Critical,
        Layer::Path,
        Confidence::from_evidence(EvidenceClass::Inferred),
        summary,
        evidence,
        peer.observed_at,
    )
    .expect("the detector builds a valid finding")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(endpoint: &str, retransmits: u32, routed: bool) -> SynSentPeer {
        SynSentPeer {
            endpoint: endpoint.to_owned(),
            retransmits,
            rto_us: 1_000_000,
            routed,
            observed_at: Timestamp::from_secs(1_700_000_000),
        }
    }

    #[test]
    fn fires_on_repeated_retransmissions_with_a_route() {
        let findings = evaluate(&[peer("vpn:wireguard", MIN_RETRANSMITS, true)]);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.severity(), Severity::Critical);
        assert_eq!(finding.layer(), Layer::Path);
        assert_eq!(finding.confidence(), Confidence::Likely);
        assert_eq!(finding.id().as_str(), "tcp.syn_blackhole:vpn:wireguard");
        assert_eq!(finding.evidence().len(), 4);
        assert!(finding.summary().contains("likely being dropped"));
    }

    #[test]
    fn stays_quiet_below_the_threshold_or_without_a_route() {
        assert!(evaluate(&[peer("https", MIN_RETRANSMITS - 1, true)]).is_empty());
        assert!(evaluate(&[peer("https", 10, false)]).is_empty());
    }

    #[test]
    fn keeps_the_strongest_socket_per_endpoint() {
        let findings = evaluate(&[
            peer("https", 3, true),
            peer("https", 7, true),
            peer("dns", 4, true),
        ]);
        assert_eq!(findings.len(), 2);
        let https = findings
            .iter()
            .find(|finding| finding.id().as_str().ends_with(":https"))
            .expect("one https finding");
        assert!(https.summary().starts_with("7 SYN retransmissions"));
    }

    #[test]
    fn keeps_ids_valid_for_awkward_subjects() {
        let mut awkward = peer("vpn:wireguard", 3, true);
        awkward.endpoint = " has space and ünicode".to_owned();
        let findings = evaluate(&[awkward]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0]
            .id()
            .as_str()
            .chars()
            .all(|character| character.is_ascii_graphic()));
    }
}
