//! `NETLINK_SOCK_DIAG` dumps for TCP and UDP sockets.
//!
//! The kernel answers one `inet_diag_req_v2` request with a stream of
//! messages; each message is a `inet_diag_msg` (the socket identity) that may
//! be followed by a `INET_DIAG_INFO` attribute with the `tcp_info` counters.
//! TCP gives the handshake counters, UDP the connected sockets a VPN's
//! traffic would use.

use std::io;
use std::net::{IpAddr, SocketAddr};

use dpi_sources::netlink::{self, NLM_F_DUMP, NLM_F_REQUEST};

use crate::tcpinfo::{self, TcpInfo};

pub use dpi_sources::socketdiag_consts::*;

const SOCK_DIAG_BY_FAMILY: u16 = 20;

const INET_DIAG_MSG_LEN: usize = 72;
const REQUEST_LEN: usize = 56;

const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_MAX: usize = 25;

/// One socket, decoded from one `inet_diag_msg`.
#[derive(Clone, Debug)]
pub struct SocketRow {
    pub family: u8,
    /// `IPPROTO_TCP` or `IPPROTO_UDP`.
    pub protocol: u8,
    /// `idiag_state`, as TCP state or UDP `TCP_ESTABLISHED`.
    pub state: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub ifindex: u32,
    pub uid: u32,
    pub inode: u32,
    /// Bytes queued on the receive side.
    pub rqueue: u32,
    /// Bytes queued on the send side.
    pub wqueue: u32,
    /// `tcp_info` for TCP sockets; `None` for other protocols or when the
    /// kernel did not include it.
    pub tcp: Option<TcpInfo>,
}

pub fn dump_tcp(family: u8) -> io::Result<Vec<SocketRow>> {
    dump(family, TCP_PROTOCOL)
}

pub fn dump_udp(family: u8) -> io::Result<Vec<SocketRow>> {
    dump(family, UDP_PROTOCOL)
}

/// Dumps every socket of `family` speaking `protocol`.
pub fn dump(family: u8, protocol: u8) -> io::Result<Vec<SocketRow>> {
    let mut request = [0u8; REQUEST_LEN];
    request[0] = family;
    request[1] = protocol;
    // The first four `idiag_states` bytes are the ones the kernel reads.
    request[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());

    let message = netlink::request(SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, &request);
    let mut rows = Vec::new();
    netlink::dump(NETLINK_SOCK_DIAG, &message, |message| {
        if message.kind == SOCK_DIAG_BY_FAMILY {
            if let Some(row) = parse(message.payload, protocol) {
                rows.push(row);
            }
        }
    })?;
    Ok(rows)
}

fn parse(payload: &[u8], protocol: u8) -> Option<SocketRow> {
    if payload.len() < INET_DIAG_MSG_LEN {
        return None;
    }
    let family = payload[0];
    let local_ip = decode_ip(family, payload[4..16].try_into().ok()?, family == AF_INET6);
    let remote_ip = decode_ip(family, payload[20..32].try_into().ok()?, family == AF_INET6);

    let local_port = netlink::be_u16(payload, 16);
    let remote_port = netlink::be_u16(payload, 36);

    let mut tcp = None;
    let mut offset = INET_DIAG_MSG_LEN;
    while offset + 4 <= payload.len() {
        let length = netlink::ne_u16(payload, offset);
        let kind = netlink::ne_u16(payload, offset + 2);
        if length < 4 || offset + length > payload.len() {
            break;
        }
        if kind == INET_DIAG_INFO && protocol == TCP_PROTOCOL {
            tcp = tcpinfo::parse(&payload[offset + 4..offset + length]);
        }
        offset += (length as usize + 3) & !3;
        // The attributes after `inet_diag_msg` are one `rtattr` sequence;
        // `INET_DIAG_MAX` is only a sanity bound on the count.
        if offset > INET_DIAG_MSG_LEN + INET_DIAG_MAX * 4 {
            break;
        }
    }

    Some(SocketRow {
        family,
        protocol,
        state: payload[2],
        local: SocketAddr::new(local_ip, local_port),
        remote: SocketAddr::new(remote_ip, remote_port),
        ifindex: netlink::ne_u32(payload, 40),
        uid: netlink::ne_u32(payload, 52),
        inode: netlink::ne_u32(payload, 60),
        rqueue: netlink::ne_u32(payload, 64),
        wqueue: netlink::ne_u32(payload, 68),
        tcp,
    })
}

fn decode_ip(family: u8, bytes: [u8; 16], is_v6: bool) -> IpAddr {
    if family == AF_INET || !is_v6 {
        IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        IpAddr::from(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let length = 4 + value.len();
        let mut out = Vec::with_capacity(length);
        out.extend_from_slice(&(length as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out
    }

    fn msg(family: u8, state: u8, local: [u8; 4], remote: [u8; 4], port: u16, extra: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8; INET_DIAG_MSG_LEN];
        payload[0] = family;
        payload[2] = state;
        payload[4..8].copy_from_slice(&local);
        payload[16..18].copy_from_slice(&port.to_be_bytes());
        payload[20..24].copy_from_slice(&remote);
        payload[36..38].copy_from_slice(&port.to_be_bytes());
        payload[40..44].copy_from_slice(&2u32.to_ne_bytes());
        payload[52..56].copy_from_slice(&1000u32.to_ne_bytes());
        payload.extend_from_slice(extra);
        payload
    }

    #[test]
    fn decodes_the_socket_identity() {
        let row = parse(&msg(AF_INET, 1, [10, 0, 0, 2], [1, 1, 1, 1], 443, &[]), TCP_PROTOCOL)
            .expect("message decodes");
        assert_eq!(row.family, AF_INET);
        assert_eq!(row.protocol, TCP_PROTOCOL);
        assert_eq!(row.state, 1);
        assert_eq!(row.local, "10.0.0.2:443".parse().unwrap());
        assert_eq!(row.remote, "1.1.1.1:443".parse().unwrap());
        assert_eq!(row.uid, 1000);
        assert_eq!(row.tcp, None);
    }

    #[test]
    fn decodes_ipv6_addresses() {
        let mut payload = vec![0u8; INET_DIAG_MSG_LEN];
        payload[0] = AF_INET6;
        payload[2] = 1;
        payload[4..20].copy_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        payload[36..38].copy_from_slice(&443u16.to_be_bytes());
        let row = parse(&payload, TCP_PROTOCOL).expect("message decodes");
        assert_eq!(row.local, "[2001:db8::1]:0".parse().unwrap());
    }

    #[test]
    fn decodes_tcp_info_when_present() {
        let mut info = vec![0u8; tcpinfo::LEN];
        info[0] = 1; // state
        info[4..8].copy_from_slice(&10_000u32.to_ne_bytes());
        info[24..28].copy_from_slice(&3u32.to_ne_bytes());
        let payload = msg(AF_INET, 1, [10, 0, 0, 2], [1, 1, 1, 1], 443, &attribute(INET_DIAG_INFO, &info));
        let row = parse(&payload, TCP_PROTOCOL).expect("message decodes");
        let tcp = row.tcp.expect("tcp_info decoded");
        assert_eq!(tcp.rtt_us, 10_000);
        assert_eq!(tcp.total_retrans, 3);

        let udp = parse(&msg(AF_INET, 1, [10, 0, 0, 2], [1, 1, 1, 1], 443, &attribute(INET_DIAG_INFO, &info)), UDP_PROTOCOL)
            .expect("message decodes");
        assert_eq!(udp.tcp, None);
    }

    #[test]
    fn rejects_truncated_messages() {
        assert!(parse(&[2, 1, 0], TCP_PROTOCOL).is_none());
    }
}
