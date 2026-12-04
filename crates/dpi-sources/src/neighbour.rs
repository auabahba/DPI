//! Neighbour entries over `RTM_GETNEIGH`.
//!
//! The neighbour table is the one local place that says a next hop's
//! link-layer address never resolved. For UDP that is decisive: an
//! `INCOMPLETE` or `FAILED` entry means the kernel drops every datagram for
//! that next hop before it reaches the link, which is exactly the WireGuard
//! or OpenVPN case when UDP is blocked at the first hop.

use std::fmt;
use std::io;
use std::net::IpAddr;

use crate::netlink::{self, Attributes, NLM_F_DUMP, NLM_F_REQUEST};
use crate::route::{self, decode_address};

pub const RTM_GETNEIGH: u16 = 30;
pub const RTM_NEWNEIGH: u16 = 28;

/// `NUD_INCOMPLETE`: resolution is in progress.
pub const NUD_INCOMPLETE: u16 = 0x01;
/// `NUD_FAILED`: resolution failed.
pub const NUD_FAILED: u16 = 0x20;
/// `NUD_NOARP`: the link needs no resolution (loopback, point-to-point).
pub const NUD_NOARP: u16 = 0x40;

const NDMSG_LEN: usize = 12;
const NDA_DST: u16 = 1;
const MAX_ROWS: usize = 100_000;

/// One neighbour entry, decoded from an `ndmsg` plus its `NDA_DST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighbourRow {
    pub family: u8,
    /// Device index of the interface the entry lives on.
    pub interface: u32,
    /// The next hop the entry is for.
    pub destination: IpAddr,
    /// `ndm_state`, a set of `NUD_*` flags.
    pub state: u16,
}

impl NeighbourRow {
    /// Whether the entry is still resolving or already gave up: either way
    /// the kernel is dropping datagrams for this next hop.
    pub fn unresolved(&self) -> bool {
        self.state & (NUD_INCOMPLETE | NUD_FAILED) != 0
    }
}

impl fmt::Display for NeighbourRow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} dev {} state 0x{:02x}",
            self.destination, self.interface, self.state
        )
    }
}

/// Dumps every neighbour entry for one address family.
pub fn dump(family: u8) -> io::Result<Vec<NeighbourRow>> {
    let mut ndmsg = [0u8; NDMSG_LEN];
    ndmsg[0] = family;
    let request = netlink::request(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, &ndmsg);

    let mut rows = Vec::new();
    netlink::dump(route::NETLINK_ROUTE, &request, |message| {
        if message.kind == RTM_NEWNEIGH && rows.len() < MAX_ROWS {
            if let Some(row) = parse(message.payload) {
                rows.push(row);
            }
        }
    })?;
    Ok(rows)
}

fn parse(payload: &[u8]) -> Option<NeighbourRow> {
    if payload.len() < NDMSG_LEN {
        return None;
    }
    let family = payload[0];
    let interface = netlink::ne_u32(payload, 4);
    let state = netlink::ne_u16(payload, 8);
    let mut destination = None;
    for attribute in Attributes::new(&payload[NDMSG_LEN..]) {
        if attribute.kind == NDA_DST {
            destination = decode_address(family, attribute.value);
        }
    }
    Some(NeighbourRow {
        family,
        interface,
        destination: destination?,
        state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ndmsg(family: u8, state: u16, attributes: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8; NDMSG_LEN];
        payload[0] = family;
        payload[4..8].copy_from_slice(&3u32.to_ne_bytes());
        payload[8..10].copy_from_slice(&state.to_ne_bytes());
        payload.extend_from_slice(attributes);
        payload
    }

    #[test]
    fn decodes_a_failed_entry() {
        let attributes = netlink::attribute(NDA_DST, &[203, 0, 113, 7]);
        let payload = ndmsg(route::AF_INET, NUD_FAILED, &attributes);
        let row = parse(&payload).expect("entry decodes");
        assert_eq!(row.family, route::AF_INET);
        assert_eq!(row.interface, 3);
        let expected: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(row.destination, expected);
        assert!(row.unresolved());
    }

    #[test]
    fn a_reachable_entry_is_not_unresolved() {
        let attributes = netlink::attribute(NDA_DST, &[10, 0, 0, 1]);
        let payload = ndmsg(route::AF_INET, 0x02, &attributes);
        let row = parse(&payload).expect("entry decodes");
        assert!(!row.unresolved());
        assert!(!parse(&ndmsg(route::AF_INET, 0x40, &attributes))
            .expect("entry decodes")
            .unresolved());
    }

    #[test]
    fn decodes_an_ipv6_entry() {
        let destination: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let attributes = netlink::attribute(NDA_DST, &destination.octets());
        let payload = ndmsg(route::AF_INET6, NUD_INCOMPLETE, &attributes);
        let row = parse(&payload).expect("entry decodes");
        assert_eq!(row.destination, std::net::IpAddr::V6(destination));
        assert!(row.unresolved());
    }

    #[test]
    fn rejects_a_truncated_message_or_a_missing_destination() {
        assert!(parse(&[route::AF_INET, 0, 0]).is_none());
        assert!(parse(&ndmsg(route::AF_INET, NUD_FAILED, &[])).is_none());
    }
}
