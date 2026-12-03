//! Route tables over `RTM_GETROUTE`.
//!
//! The dump is what lets a detector rule out "there is no route" before it
//! blames the path: a SYN that keeps retransmitting on a destination with a
//! unicast route is a different fault from one with no route at all.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netlink::{self, Attributes, NLM_F_DUMP, NLM_F_REQUEST};

pub const NETLINK_ROUTE: i32 = 0;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWROUTE: u16 = 24;
/// `RT_TABLE_MAIN`, the table a destination is normally looked up in.
pub const RT_TABLE_MAIN: u32 = 254;
/// `RTN_UNICAST`: the route forwards packets.
pub const RTN_UNICAST: u8 = 1;

const RTMSG_LEN: usize = 12;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const MAX_ROWS: usize = 100_000;

/// An address prefix, in the `/24` sense rather than the `SocketAddr` sense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

impl Prefix {
    /// Keeps only the network bits, so the display is `192.0.2.0/24` even
    /// when the kernel reported `192.0.2.44/24`.
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        let masked = match address {
            IpAddr::V4(v4) if length <= 32 => {
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask_v4(length)))
            }
            IpAddr::V6(v6) if length <= 128 => {
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_v6(length)))
            }
            _ => return None,
        };
        Some(Self {
            address: masked,
            length,
        })
    }

    pub fn address(self) -> IpAddr {
        self.address
    }

    pub fn length(self) -> u8 {
        self.length
    }

    /// Whether `address` of the same family falls inside this prefix.
    pub fn contains(self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(prefix), IpAddr::V4(candidate)) => {
                u32::from(prefix) & mask_v4(self.length)
                    == u32::from(candidate) & mask_v4(self.length)
            }
            (IpAddr::V6(prefix), IpAddr::V6(candidate)) => {
                u128::from(prefix) & mask_v6(self.length)
                    == u128::from(candidate) & mask_v6(self.length)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.length)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRow {
    pub family: u8,
    pub table: u32,
    pub destination: Prefix,
    pub gateway: Option<IpAddr>,
    /// Output interface index, resolved to a name by the front end.
    pub output_interface: u32,
    /// `RTA_PRIORITY`, the route metric.
    pub metric: u32,
    /// `rtm_protocol`: who installed the route.
    pub protocol: u8,
    /// `rtm_type`: unicast, local, blackhole, …
    pub kind: u8,
    /// Number of `RTA_MULTIPATH` next hops.
    pub multipath: usize,
}

/// Dumps every table for one address family.
pub fn dump(family: u8) -> io::Result<Vec<RouteRow>> {
    let mut rtmsg = [0u8; RTMSG_LEN];
    rtmsg[0] = family; // rtm_dst_len = 0, so this is a dump, not a lookup
    let request = netlink::request(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &rtmsg);

    let mut rows = Vec::new();
    netlink::dump(NETLINK_ROUTE, &request, |message| {
        if message.kind == RTM_NEWROUTE && rows.len() < MAX_ROWS {
            if let Some(row) = parse(message.payload) {
                rows.push(row);
            }
        }
    })?;
    Ok(rows)
}

fn parse(payload: &[u8]) -> Option<RouteRow> {
    if payload.len() < RTMSG_LEN {
        return None;
    }
    let family = payload[0];
    let destination_length = payload[1];
    let protocol = payload[5];
    let kind = payload[7];
    let mut table = u32::from(payload[4]);
    let mut destination = None;
    let mut gateway = None;
    let mut output_interface = 0;
    let mut metric = 0;
    let mut multipath = 0;

    for attribute in Attributes::new(&payload[RTMSG_LEN..]) {
        match attribute.kind {
            RTA_DST => destination = decode_address(family, attribute.value),
            RTA_GATEWAY => gateway = decode_address(family, attribute.value),
            RTA_OIF if attribute.value.len() >= 4 => {
                output_interface = netlink::ne_u32(attribute.value, 0);
            }
            RTA_PRIORITY if attribute.value.len() >= 4 => {
                metric = netlink::ne_u32(attribute.value, 0);
            }
            RTA_TABLE if attribute.value.len() >= 4 => {
                table = netlink::ne_u32(attribute.value, 0);
            }
            RTA_MULTIPATH => multipath = count_multipath(attribute.value),
            _ => {}
        }
    }

    Some(RouteRow {
        family,
        table,
        destination: prefix(family, destination_length, destination)?,
        gateway,
        output_interface,
        metric,
        protocol,
        kind,
        multipath,
    })
}

/// Decodes the address of a prefix attribute, which is shorter than a socket
/// address: 4 bytes for IPv4, 16 for IPv6.
pub(crate) fn decode_address(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        AF_INET if bytes.len() >= 4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        AF_INET6 if bytes.len() >= 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[..16]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn prefix(family: u8, length: u8, address: Option<IpAddr>) -> Option<Prefix> {
    let address = match address {
        Some(address) => address,
        // A zero-length prefix without an attribute is the default route.
        None if length == 0 => match family {
            AF_INET => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            AF_INET6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => return None,
        },
        None => return None,
    };
    Prefix::new(address, length)
}

fn count_multipath(mut bytes: &[u8]) -> usize {
    let mut count = 0;
    while bytes.len() >= 8 {
        let length = netlink::ne_u16(bytes, 0) as usize;
        if length < 8 || length > bytes.len() {
            break;
        }
        count += 1;
        bytes = &bytes[netlink::align4(length)..];
    }
    count
}

const fn mask_v4(length: u8) -> u32 {
    if length == 0 {
        0
    } else if length >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - length)
    }
}

const fn mask_v6(length: u8) -> u128 {
    if length == 0 {
        0
    } else if length >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtmsg(family: u8, destination_length: u8, kind: u8, table: u8, attributes: &[u8]) -> Vec<u8> {
        let mut payload = vec![family, destination_length, 0, 0, table, 4, 0, kind, 0, 0, 0, 0];
        payload.extend_from_slice(attributes);
        payload
    }

    #[test]
    fn decodes_a_default_route() {
        let mut attributes = netlink::attribute(RTA_GATEWAY, &[192, 168, 1, 1]);
        attributes.extend_from_slice(&netlink::attribute(RTA_OIF, &7u32.to_ne_bytes()));
        attributes.extend_from_slice(&netlink::attribute(RTA_PRIORITY, &100u32.to_ne_bytes()));
        let payload = rtmsg(AF_INET, 0, RTN_UNICAST, 254, &attributes);

        let decoded = parse(&payload).expect("default route decodes");
        assert_eq!(decoded.destination.to_string(), "0.0.0.0/0");
        assert_eq!(decoded.gateway, Some("192.168.1.1".parse().unwrap()));
        assert_eq!(decoded.output_interface, 7);
        assert_eq!(decoded.metric, 100);
        assert_eq!(decoded.table, 254);
        assert_eq!(decoded.protocol, 4);
    }

    #[test]
    fn decodes_an_ipv6_prefix_and_a_large_table() {
        let destination: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut attributes = netlink::attribute(RTA_DST, &destination.octets());
        attributes.extend_from_slice(&netlink::attribute(RTA_TABLE, &1000u32.to_ne_bytes()));
        let payload = rtmsg(AF_INET6, 32, RTN_UNICAST, 0, &attributes);

        let decoded = parse(&payload).expect("ipv6 route decodes");
        assert_eq!(decoded.family, AF_INET6);
        assert_eq!(decoded.destination.to_string(), "2001:db8::/32");
        assert_eq!(decoded.table, 1000);
    }

    #[test]
    fn rejects_a_truncated_message() {
        assert!(parse(&[AF_INET, 0, 0]).is_none());
    }

    #[test]
    fn counts_multipath_next_hops() {
        let mut multipath = Vec::new();
        for index in 0..2u32 {
            let mut next_hop = vec![8, 0, 0, 0];
            next_hop.extend_from_slice(&index.to_ne_bytes());
            multipath.extend_from_slice(&next_hop);
        }
        assert_eq!(count_multipath(&multipath), 2);
    }

    #[test]
    fn prefix_containment_and_length_boundaries() {
        let prefix = Prefix::new("192.0.2.44".parse().unwrap(), 24).unwrap();
        assert_eq!(prefix.to_string(), "192.0.2.0/24");
        assert!(prefix.contains("192.0.2.255".parse().unwrap()));
        assert!(!prefix.contains("192.0.3.1".parse().unwrap()));

        let host = Prefix::new("192.0.2.1".parse().unwrap(), 32).unwrap();
        assert!(host.contains("192.0.2.1".parse().unwrap()));
        assert!(!host.contains("192.0.2.2".parse().unwrap()));

        let all = Prefix::new("0.0.0.0".parse().unwrap(), 0).unwrap();
        assert!(all.contains("203.0.113.9".parse().unwrap()));

        let v6 = Prefix::new("2001:db8::1".parse().unwrap(), 32).unwrap();
        assert_eq!(v6.to_string(), "2001:db8::/32");
        assert!(v6.contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!(!v6.contains("192.0.2.1".parse().unwrap()));

        assert!(Prefix::new("192.0.2.0".parse().unwrap(), 33).is_none());
    }
}
