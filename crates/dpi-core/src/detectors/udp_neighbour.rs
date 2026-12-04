//! `udp.neighbour_unresolved`: the next hop for a VPN UDP peer never
//! resolved its link-layer address.
//!
//! UDP has no acknowledgements, so "sent but nothing came back" cannot be
//! read from a counter the way a TCP retransmission can. What *is* local and
//! decisive is neighbour resolution: when the next hop for the peer has an
//! ARP/NDP entry in `INCOMPLETE` or `FAILED`, the kernel drops every
//! datagram for it before it reaches the link. That covers WireGuard and
//! OpenVPN without reading a single packet.
//!
//! The rule is `Likely`, not `Confirmed`: it observes that datagrams are
//! being dropped before they leave, not whether the tunnel then fails.

use crate::confidence::{Confidence, EvidenceClass};
use crate::finding::{EvidenceRef, Finding};
use crate::model::{DetectorId, Layer, Severity, Timestamp};

use super::{finding_id, summarise};

pub const DETECTOR_ID: &str = "udp.neighbour_unresolved";

/// `NUD_INCOMPLETE`: resolution is in progress; the kernel drops datagrams
/// once the neighbour queue fills.
pub const NUD_INCOMPLETE: u16 = 0x01;
/// `NUD_FAILED`: resolution failed; the kernel drops datagrams silently.
pub const NUD_FAILED: u16 = 0x20;

/// One VPN-role UDP peer, with what the local stack knows about its next hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpEndpoint {
    /// Role-labelled, redacted endpoint: `vpn:wireguard@203.0.113.0`.
    pub endpoint: String,
    /// A unicast route to the peer exists in the main table.
    pub routed: bool,
    /// State of the neighbour entry for the next hop, if there is one.
    pub neighbour_state: Option<u16>,
    pub observed_at: Timestamp,
}

pub fn evaluate(endpoints: &[UdpEndpoint]) -> Vec<Finding> {
    endpoints
        .iter()
        .filter(|endpoint| endpoint.routed)
        .filter_map(|endpoint| {
            unresolved(endpoint.neighbour_state).map(|state| finding(endpoint, state))
        })
        .collect()
}

/// `incomplete` or `failed` if the flags say resolution never finished.
fn unresolved(state: Option<u16>) -> Option<&'static str> {
    let state = state?;
    if state & NUD_INCOMPLETE != 0 {
        return Some("incomplete");
    }
    if state & NUD_FAILED != 0 {
        return Some("failed");
    }
    None
}

fn finding(endpoint: &UdpEndpoint, state: &'static str) -> Finding {
    let summary = summarise(format!(
        "the next hop for {} never resolved its link-layer address (ARP/NDP {state}): UDP datagrams to the peer are likely being dropped before they leave this machine",
        endpoint.endpoint
    ));
    let evidence = vec![
        EvidenceRef::KernelEvent {
            kind: "neighbour.state".to_owned(),
            value: state.to_owned(),
            at: endpoint.observed_at,
        },
        EvidenceRef::KernelEvent {
            kind: "route.lookup".to_owned(),
            value: "unicast".to_owned(),
            at: endpoint.observed_at,
        },
        EvidenceRef::KernelEvent {
            kind: "socket.state".to_owned(),
            value: "connected".to_owned(),
            at: endpoint.observed_at,
        },
    ];
    Finding::new(
        finding_id(DETECTOR_ID, &endpoint.endpoint),
        DetectorId::new(DETECTOR_ID).expect("valid detector id"),
        Severity::Critical,
        Layer::FirstHop,
        Confidence::from_evidence(EvidenceClass::Inferred),
        summary,
        evidence,
        endpoint.observed_at,
    )
    .expect("the detector builds a valid finding")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(name: &str, routed: bool, state: Option<u16>) -> UdpEndpoint {
        UdpEndpoint {
            endpoint: name.to_owned(),
            routed,
            neighbour_state: state,
            observed_at: Timestamp::from_secs(1_700_000_000),
        }
    }

    #[test]
    fn fires_on_an_incomplete_or_failed_neighbour() {
        for (state, label) in [(NUD_INCOMPLETE, "incomplete"), (NUD_FAILED, "failed")] {
            let findings = evaluate(&[endpoint("vpn:wireguard@203.0.113.0", true, Some(state))]);
            assert_eq!(findings.len(), 1);
            let finding = &findings[0];
            assert_eq!(finding.severity(), Severity::Critical);
            assert_eq!(finding.layer(), Layer::FirstHop);
            assert_eq!(finding.confidence(), Confidence::Likely);
            assert_eq!(
                finding.id().as_str(),
                "udp.neighbour_unresolved:vpn:wireguard@203.0.113.0"
            );
            assert!(finding.summary().contains(label));
            assert!(finding.summary().contains("likely being dropped"));
            assert_eq!(finding.evidence().len(), 3);
        }
    }

    #[test]
    fn stays_quiet_without_a_route_or_a_resolution_failure() {
        assert!(evaluate(&[endpoint("vpn:wireguard", false, Some(NUD_FAILED))]).is_empty());
        assert!(evaluate(&[endpoint("vpn:wireguard", true, None)]).is_empty());
        assert!(evaluate(&[endpoint("vpn:openvpn", true, Some(0x02))]).is_empty());
        // NOARP (point-to-point) and PERMANENT never need resolution.
        assert!(evaluate(&[endpoint("vpn:openvpn", true, Some(0x40))]).is_empty());
        assert!(evaluate(&[endpoint("vpn:openvpn", true, Some(0x80))]).is_empty());
    }

    #[test]
    fn evidence_names_the_neighbour_state() {
        let findings = evaluate(&[endpoint("vpn:wireguard@10.0.0.0", true, Some(NUD_FAILED))]);
        match &findings[0].evidence()[0] {
            EvidenceRef::KernelEvent { kind, value, .. } => {
                assert_eq!(kind, "neighbour.state");
                assert_eq!(value, "failed");
            }
            other => panic!("expected a kernel event, got {other:?}"),
        }
    }
}
