//! `wg.handshake_stale`: a WireGuard peer sends but never receives.
//!
//! WireGuard only reports state on this side of the tunnel, so the finding is
//! deliberately `Likely` and attributed to the remote layer: we can see our own
//! counters and our own handshake timestamp, we cannot see whether the peer
//! received the initiation. Sending bytes with no reply and no recent handshake
//! is the signature of UDP away from this machine being dropped, which is the
//! usual school-Wi-Fi failure.

use crate::confidence::{Confidence, EvidenceClass};
use crate::finding::{EvidenceRef, Finding};
use crate::model::{DetectorId, Layer, Severity, Timestamp};

use super::{finding_id, summarise};

pub const DETECTOR_ID: &str = "wg.handshake_stale";

/// How old the last handshake may be before the tunnel counts as stale.
pub const STALE_HANDSHAKE_SECS: u64 = 180;

/// One peer, as the kernel on this side reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Local label for the peer: device name plus peer index.
    pub name: String,
    /// The last completed handshake, `None` if there never was one.
    pub last_handshake: Option<Timestamp>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub observed_at: Timestamp,
}

impl Peer {
    /// Seconds since the last handshake, or none at all when the peer has
    /// never handshaked.
    pub fn handshake_age(&self) -> Option<u64> {
        self.last_handshake.map(|at| {
            self.observed_at
                .micros()
                .saturating_sub(at.micros())
                .saturating_div(1_000_000)
        })
    }
}

pub fn evaluate(peers: &[Peer]) -> Vec<Finding> {
    peers
        .iter()
        .filter(|peer| peer.tx_bytes > 0 && peer.rx_bytes == 0)
        .filter(|peer| match peer.handshake_age() {
            Some(age) => age >= STALE_HANDSHAKE_SECS,
            None => true,
        })
        .map(finding)
        .collect()
}

fn finding(peer: &Peer) -> Finding {
    let summary = summarise(match peer.handshake_age() {
        Some(age) => format!(
            "peer {} sent {} bytes and received none; the last handshake was {}s ago: the peer is likely not answering on this network",
            peer.name, peer.tx_bytes, age
        ),
        None => format!(
            "peer {} sent {} bytes and received none; no handshake has ever completed: the peer is likely not answering on this network",
            peer.name, peer.tx_bytes
        ),
    });
    let evidence = vec![
        EvidenceRef::KernelEvent {
            kind: "wireguard.handshake".to_owned(),
            value: match peer.last_handshake {
                Some(_) => "stale".to_owned(),
                None => "never".to_owned(),
            },
            at: peer.observed_at,
        },
        EvidenceRef::Reading {
            key: "wireguard.tx_bytes".to_owned(),
            value: peer.tx_bytes as f64,
            at: peer.observed_at,
        },
        EvidenceRef::Reading {
            key: "wireguard.rx_bytes".to_owned(),
            value: peer.rx_bytes as f64,
            at: peer.observed_at,
        },
    ];
    Finding::new(
        finding_id(DETECTOR_ID, &peer.name),
        DetectorId::new(DETECTOR_ID).expect("valid detector id"),
        Severity::Critical,
        Layer::Remote,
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

    fn peer(name: &str, last_handshake: Option<u64>, tx: u64, rx: u64) -> Peer {
        Peer {
            name: name.to_owned(),
            last_handshake: last_handshake.map(Timestamp::from_secs),
            tx_bytes: tx,
            rx_bytes: rx,
            observed_at: Timestamp::from_secs(1_700_000_000),
        }
    }

    #[test]
    fn fires_on_a_peer_that_never_handshaked() {
        let findings = evaluate(&[peer("wg0#0", None, 2048, 0)]);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.severity(), Severity::Critical);
        assert_eq!(finding.layer(), Layer::Remote);
        assert_eq!(finding.confidence(), Confidence::Likely);
        assert_eq!(finding.id().as_str(), "wg.handshake_stale:wg0#0");
        assert!(finding.summary().contains("no handshake has ever completed"));
    }

    #[test]
    fn fires_on_a_stale_handshake() {
        let last = 1_700_000_000 - STALE_HANDSHAKE_SECS - 10;
        let findings = evaluate(&[peer("wg0#0", Some(last), 4096, 0)]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0]
            .summary()
            .contains(&format!("{}s ago", STALE_HANDSHAKE_SECS + 10)));
        assert!(findings[0].summary().contains("the peer is likely not answering"));
    }

    #[test]
    fn stays_quiet_on_a_fresh_handshake_or_when_receiving() {
        let fresh = 1_700_000_000 - 5;
        assert!(evaluate(&[peer("wg0#0", Some(fresh), 4096, 0)]).is_empty());
        assert!(evaluate(&[peer("wg0#0", None, 4096, 1)]).is_empty());
        assert!(evaluate(&[peer("wg0#0", None, 0, 0)]).is_empty());
    }

    #[test]
    fn evidence_names_the_handshake_state() {
        let findings = evaluate(&[peer("wg0#0", None, 2048, 0)]);
        assert_eq!(findings[0].evidence().len(), 3);
        match &findings[0].evidence()[0] {
            EvidenceRef::KernelEvent { value, .. } => assert_eq!(value, "never"),
            other => panic!("expected an event, got {other:?}"),
        }
    }
}
