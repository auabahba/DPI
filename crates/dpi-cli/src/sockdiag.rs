//! TCP sockets out of `NETLINK_SOCK_DIAG`.
//!
//! `SOCK_DIAG_BY_FAMILY` requests return one `inet_diag_msg` per socket, which
//! can carry an `INET_DIAG_INFO` attribute holding a `struct tcp_info`. Reading
//! that needs no packet capture, no eBPF and no privileges for sockets the
//! caller owns — which is why it is the first data source this project uses.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use dpi_sources::netlink::{self, align4, ne_u16, ne_u32, NLM_F_DUMP, NLM_F_REQUEST};

use crate::tcpinfo::{self, TcpInfo};

pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

/// `TCP_ESTABLISHED`: for UDP this is a connected socket, which is what
/// carries a peer address.
pub const TCP_ESTABLISHED: u8 = 1;

/// `TCP_SYN_SENT`, the state of a connection waiting for its SYN-ACK.
pub const TCP_SYN_SENT: u8 = 2;

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_INFO: u16 = 2;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const IDIAG_MSG_LEN: usize = 72;
const IDIAG_REQ_LEN: usize = 56;

/// One socket row, decoded from an `inet_diag_msg` plus its attributes.
#[derive(Debug, Clone, PartialEq)]
pub struct SocketRow {
    pub family: u8,
    pub protocol: u8,
    pub state: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub ifindex: u32,
    pub uid: u32,
    pub inode: u32,
    pub rqueue: u32,
    pub wqueue: u32,
    pub tcp: Option<TcpInfo>,
}

/// Dumps the TCP sockets visible to this process for one address family.
pub fn dump_tcp(family: u8) -> io::Result<Vec<SocketRow>> {
    dump(family, IPPROTO_TCP)
}

/// Dumps the UDP sockets visible to this process for one address family.
///
/// A connected UDP socket carries its peer in `inet_diag_sockid` and reports
/// `TCP_ESTABLISHED`, which is how a VPN's datagrams are spotted without
/// reading them. UDP has no `tcp_info`, so the request asks for no
/// attributes at all.
pub fn dump_udp(family: u8) -> io::Result<Vec<SocketRow>> {
    dump(family, IPPROTO_UDP)
}

fn dump(family: u8, protocol: u8) -> io::Result<Vec<SocketRow>> {
    let request = build_request(family, protocol);
    let mut rows = Vec::new();
    netlink::dump(NETLINK_SOCK_DIAG, &request, |message| {
        if message.kind == SOCK_DIAG_BY_FAMILY {
            if let Some(row) = parse_message(message.payload, protocol) {
                rows.push(row);
            }
        }
    })?;
    Ok(rows)
}

fn build_request(family: u8, protocol: u8) -> Vec<u8> {
    let mut payload = Vec::with_capacity(IDIAG_REQ_LEN);
    payload.push(family);
    payload.push(protocol);
    payload.push(if protocol == IPPROTO_TCP {
        1u8 << (INET_DIAG_INFO - 1)
    } else {
        0
    });
    payload.push(0);
    payload.extend_from_slice(&u32::MAX.to_ne_bytes());
    payload.extend_from_slice(&[0u8; 48]); // inet_diag_sockid: all bits set means no filter

    debug_assert_eq!(payload.len(), IDIAG_REQ_LEN);
    netlink::request(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, &payload)
}

fn parse_message(message: &[u8], protocol: u8) -> Option<SocketRow> {
    if message.len() < IDIAG_MSG_LEN {
        return None;
    }

    let family = message[0];
    let state = message[1];
    let local = build_sockaddr(family, message[4], message[5], &message[8..24])?;
    let remote = build_sockaddr(family, message[6], message[7], &message[24..40])?;

    let mut tcp = None;
    let mut offset = IDIAG_MSG_LEN;
    while offset + 4 <= message.len() {
        let attribute_len = ne_u16(message, offset) as usize;
        let attribute_type = ne_u16(message, offset + 2);
        if attribute_len < 4 || offset + attribute_len > message.len() {
            break;
        }
        if attribute_type == INET_DIAG_INFO {
            tcp = tcpinfo::decode(&message[offset + 4..offset + attribute_len]).ok();
        }
        offset += align4(attribute_len);
    }

    Some(SocketRow {
        family,
        protocol,
        state,
        local,
        remote,
        ifindex: ne_u32(message, 40),
        uid: ne_u32(message, 64),
        inode: ne_u32(message, 68),
        rqueue: ne_u32(message, 56),
        wqueue: ne_u32(message, 60),
        tcp,
    })
}

/// The kernel stores the address as 16 bytes for both families; IPv4 lives in
/// the first four and the port is network byte order in both cases.
fn build_sockaddr(family: u8, port_high: u8, port_low: u8, address: &[u8]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([port_high, port_low]);
    match family {
        AF_INET => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(address[0], address[1], address[2], address[3])),
            port,
        )),
        AF_INET6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&address[..16]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dpi_sources::netlink::{DumpParser, Message, NLMSG_DONE, ParseError};

    fn netlink_message(message_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut message = netlink::request(message_type, 0, payload);
        while message.len() % 4 != 0 {
            message.push(0);
        }
        message
    }

    fn inet_diag_message(
        family: u8,
        state: u8,
        local: ([u8; 4], u16),
        remote: ([u8; 4], u16),
        tcp: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut message = vec![0u8; IDIAG_MSG_LEN];
        message[0] = family;
        message[1] = state;
        message[4..6].copy_from_slice(&local.1.to_be_bytes());
        message[6..8].copy_from_slice(&remote.1.to_be_bytes());
        message[8..12].copy_from_slice(&local.0);
        message[24..28].copy_from_slice(&remote.0);
        message[64..68].copy_from_slice(&1000u32.to_ne_bytes());
        message[68..72].copy_from_slice(&4242u32.to_ne_bytes());
        if let Some(info) = tcp {
            let attribute_len = 4 + info.len();
            message.extend_from_slice(&(attribute_len as u16).to_ne_bytes());
            message.extend_from_slice(&INET_DIAG_INFO.to_ne_bytes());
            message.extend_from_slice(info);
            while message.len() % 4 != 0 {
                message.push(0);
            }
        }
        message
    }

    fn datagram() -> Vec<u8> {
        let info = tcpinfo::fixture::buffer(tcpinfo::fixture::FULL_LEN, 12_345, 7);
        let payload = inet_diag_message(
            AF_INET,
            1,
            ([10, 0, 0, 2], 51_234),
            ([1, 1, 1, 1], 443),
            Some(&info),
        );
        let mut datagram = netlink_message(SOCK_DIAG_BY_FAMILY, &payload);
        datagram.extend_from_slice(&netlink_message(NLMSG_DONE, &[]));
        datagram
    }

    fn decode(datagram: &[u8]) -> (Vec<SocketRow>, bool, Option<i32>) {
        let mut parser = DumpParser::new();
        let mut rows = Vec::new();
        let feed = parser
            .feed(datagram, |message: Message<'_>| {
                if message.kind == SOCK_DIAG_BY_FAMILY {
                    if let Some(row) = parse_message(message.payload, IPPROTO_TCP) {
                        rows.push(row);
                    }
                }
            })
            .expect("valid datagram");
        (rows, feed.done, feed.error)
    }

    #[test]
    fn parses_a_socket_and_the_terminator() {
        let (rows, done, error) = decode(&datagram());
        assert!(done);
        assert_eq!(error, None);
        assert_eq!(rows.len(), 1);

        let row = &rows[0];
        assert_eq!(row.local, "10.0.0.2:51234".parse().unwrap());
        assert_eq!(row.remote, "1.1.1.1:443".parse().unwrap());
        assert_eq!(row.state, 1);
        assert_eq!(row.uid, 1000);
        assert_eq!(row.inode, 4242);

        let info = row.tcp.expect("INET_DIAG_INFO decoded");
        assert_eq!(info.rtt_us, 12_345);
        assert_eq!(info.total_retrans, 7);
    }

    #[test]
    fn reassembles_messages_split_across_reads() {
        let datagram = datagram();
        let mut parser = DumpParser::new();
        let mut rows = 0;
        let first = parser
            .feed(&datagram[..20], |_| rows += 1)
            .expect("partial datagram");
        assert_eq!(rows, 0);
        assert!(!first.done);

        let second = parser
            .feed(&datagram[20..], |_| rows += 1)
            .expect("remainder");
        assert_eq!(rows, 1);
        assert!(second.done);
    }

    #[test]
    fn surfaces_a_netlink_error_reply() {
        let mut payload = (-libc_eperm()).to_ne_bytes().to_vec();
        payload.extend_from_slice(&[0u8; 16]);
        let (rows, done, error) = decode(&netlink_message(2, &payload));
        assert_eq!(error, Some(-libc_eperm()));
        assert!(done);
        assert!(rows.is_empty());
    }

    #[test]
    fn udp_sockets_are_marked_as_udp() {
        let payload = inet_diag_message(
            AF_INET,
            1,
            ([10, 0, 0, 2], 40_000),
            ([203, 0, 113, 7], 51_820),
            None,
        );
        let row = parse_message(&payload, IPPROTO_UDP).expect("udp row");
        assert_eq!(row.protocol, IPPROTO_UDP);
        assert_eq!(row.remote.port(), 51_820);
        assert_eq!(row.tcp, None);

        let tcp = parse_message(&payload, IPPROTO_TCP).expect("tcp row");
        assert_eq!(tcp.protocol, IPPROTO_TCP);
    }

    #[test]
    fn decodes_ipv6_addresses() {
        let mut payload = inet_diag_message(AF_INET6, 10, ([0u8; 4], 8080), ([0u8; 4], 0), None);
        payload[8..12].copy_from_slice(&[0, 0, 0, 0]);
        payload[12..16].copy_from_slice(&[0, 0, 0, 0]);
        payload[23] = 1;
        let (rows, ..) = decode(&netlink_message(SOCK_DIAG_BY_FAMILY, &payload));
        let row = &rows[0];
        assert_eq!(row.local, "[::1]:8080".parse::<SocketAddr>().unwrap());
        assert_eq!(row.tcp, None);
    }

    #[test]
    fn rejects_a_message_length_below_the_header() {
        let mut header = vec![0u8; 16];
        header[0..4].copy_from_slice(&4u32.to_ne_bytes());
        let mut parser = DumpParser::new();
        let error = parser.feed(&header, |_| {}).expect_err("must reject");
        assert_eq!(error, ParseError::BadMessageLength(4));
    }

    /// EPERM without pulling libc into this crate for a single test.
    fn libc_eperm() -> i32 {
        1
    }
}
