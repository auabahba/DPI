//! Minimal `NETLINK_SOCK_DIAG` client for TCP sockets.
//!
//! `SOCK_DIAG_BY_FAMILY` requests return one `inet_diag_msg` per socket, which
//! can carry an `INET_DIAG_INFO` attribute holding a `struct tcp_info`. Reading
//! that needs no packet capture, no eBPF and no privileges for sockets the caller
//! owns — which is why it is the first data source this project builds on.

use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::tcpinfo::{self, TcpInfo};

pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP: u16 = 0x0300;
const INET_DIAG_INFO: u16 = 2;
const IPPROTO_TCP: u8 = 6;

const NLMSG_HDR_LEN: usize = 16;
const IDIAG_MSG_LEN: usize = 72;
const IDIAG_REQ_LEN: usize = 56;
const MAX_ROWS: usize = 200_000;

/// One socket row, decoded from an `inet_diag_msg` plus its attributes.
#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)] // family/protocol/ifindex belong to the M1 detectors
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// `nlmsg_len` was smaller than the fixed netlink header.
    BadMessageLength(usize),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::BadMessageLength(length) => {
                write!(formatter, "netlink message length {length} is below the header size")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// What one fed datagram produced.
#[derive(Debug, Default)]
pub struct Feed {
    pub rows: Vec<SocketRow>,
    pub done: bool,
    /// Negative errno from an `NLMSG_ERROR` reply, if the dump was refused.
    pub error: Option<i32>,
}

/// Incremental netlink dump parser.
///
/// A dump arrives as a stream of datagrams that does not have to align with
/// message boundaries, so partial messages are buffered until complete. Keeping
/// this separate from the socket is what makes it testable without privileges.
#[derive(Debug, Default)]
pub struct DumpParser {
    pending: Vec<u8>,
}

impl DumpParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Feed, ParseError> {
        self.pending.extend_from_slice(data);
        let mut feed = Feed::default();
        loop {
            if self.pending.len() < NLMSG_HDR_LEN {
                break;
            }
            let message_len = ne_u32(&self.pending, 0) as usize;
            if message_len < NLMSG_HDR_LEN {
                return Err(ParseError::BadMessageLength(message_len));
            }
            let aligned = align4(message_len);
            if self.pending.len() < aligned {
                break;
            }

            let message: Vec<u8> = self.pending.drain(..aligned).collect();
            let message_type = ne_u16(&message, 4);
            let payload = &message[NLMSG_HDR_LEN..message_len];

            match message_type {
                NLMSG_DONE => {
                    feed.done = true;
                    break;
                }
                NLMSG_ERROR => {
                    if payload.len() >= 4 {
                        let code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        if code != 0 {
                            feed.error = Some(code);
                        }
                    }
                    feed.done = true;
                    break;
                }
                SOCK_DIAG_BY_FAMILY => {
                    if let Some(row) = parse_message(payload) {
                        feed.rows.push(row);
                    }
                }
                _ => {}
            }
        }
        Ok(feed)
    }
}

/// Dumps the TCP sockets visible to this process for one address family.
pub fn dump_tcp(family: u8) -> io::Result<Vec<SocketRow>> {
    let request = build_request(family);
    let socket = DiagSocket::open()?;
    socket.send(&request)?;

    let mut parser = DumpParser::new();
    let mut rows = Vec::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = socket.recv(&mut buffer)?;
        let feed = parser
            .feed(&buffer[..read])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        rows.extend(feed.rows);
        if let Some(code) = feed.error {
            return Err(io::Error::from_raw_os_error(-code));
        }
        if feed.done {
            break;
        }
        if rows.len() > MAX_ROWS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sock_diag dump exceeded the row limit",
            ));
        }
    }
    Ok(rows)
}

struct DiagSocket(i32);

impl DiagSocket {
    fn open() -> io::Result<Self> {
        // SAFETY: socket(2) with constant arguments and no pointer parameters.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_SOCK_DIAG,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = DiagSocket(fd);

        // SAFETY: sockaddr_nl is a plain-old-data struct; all-zero is a valid
        // value meaning "any port, no multicast groups, let the kernel assign".
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: address is a live sockaddr_nl and the length matches its type.
        let bound = unsafe {
            libc::bind(
                fd,
                &address as *const libc::sockaddr_nl as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }

    fn send(&self, request: &[u8]) -> io::Result<()> {
        // SAFETY: zeroed sockaddr_nl; the family must be AF_NETLINK or the kernel
        // rejects the destination with EINVAL, and pid 0 addresses the kernel.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: request points to request.len() readable bytes, address is a
        // live sockaddr_nl, and both outlive the call.
        let sent = unsafe {
            libc::sendto(
                self.0,
                request.as_ptr() as *const libc::c_void,
                request.len(),
                0,
                &address as *const libc::sockaddr_nl as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != request.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short netlink send",
            ));
        }
        Ok(())
    }

    fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: buffer is valid for buffer.len() writable bytes.
            let read = unsafe {
                libc::recv(
                    self.0,
                    buffer.as_mut_ptr() as *mut libc::c_void,
                    buffer.len(),
                    0,
                )
            };
            if read > 0 {
                return Ok(read as usize);
            }
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "netlink socket closed by the kernel",
                ));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
    }
}

impl Drop for DiagSocket {
    fn drop(&mut self) {
        // SAFETY: closes a descriptor this type owns exactly once.
        unsafe {
            libc::close(self.0);
        }
    }
}

fn build_request(family: u8) -> Vec<u8> {
    let total = NLMSG_HDR_LEN + IDIAG_REQ_LEN;
    let mut request = Vec::with_capacity(total);

    // struct nlmsghdr
    request.extend_from_slice(&(total as u32).to_ne_bytes());
    request.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend_from_slice(&1u32.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());

    // struct inet_diag_req_v2
    request.push(family);
    request.push(IPPROTO_TCP);
    request.push(1u8 << (INET_DIAG_INFO - 1));
    request.push(0);
    request.extend_from_slice(&u32::MAX.to_ne_bytes());
    request.extend_from_slice(&[0u8; 48]); // inet_diag_sockid: all bits set means no filter

    debug_assert_eq!(request.len(), total);
    request
}

fn parse_message(message: &[u8]) -> Option<SocketRow> {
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
        protocol: IPPROTO_TCP,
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

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn ne_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes([bytes[offset], bytes[offset + 1]])
}

fn ne_u32(bytes: &[u8], offset: usize) -> u32 {
    let word = &bytes[offset..offset + 4];
    u32::from_ne_bytes([word[0], word[1], word[2], word[3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn netlink_message(message_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut message = Vec::new();
        let total = NLMSG_HDR_LEN + payload.len();
        message.extend_from_slice(&(total as u32).to_ne_bytes());
        message.extend_from_slice(&message_type.to_ne_bytes());
        message.extend_from_slice(&0u16.to_ne_bytes());
        message.extend_from_slice(&1u32.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(payload);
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

    #[test]
    fn parses_a_socket_and_the_terminator() {
        let mut parser = DumpParser::new();
        let feed = parser.feed(&datagram()).expect("valid datagram");
        assert!(feed.done);
        assert_eq!(feed.error, None);
        assert_eq!(feed.rows.len(), 1);

        let row = &feed.rows[0];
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
        let mut parser = DumpParser::new();
        let first = parser.feed(&datagram()[..20]).expect("partial datagram");
        assert!(first.rows.is_empty());
        assert!(!first.done);

        let second = parser.feed(&datagram()[20..]).expect("remainder");
        assert_eq!(second.rows.len(), 1);
        assert!(second.done);
    }

    #[test]
    fn surfaces_a_netlink_error_reply() {
        let mut payload = (-libc::EPERM).to_ne_bytes().to_vec();
        payload.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
        let mut parser = DumpParser::new();
        let feed = parser
            .feed(&netlink_message(NLMSG_ERROR, &payload))
            .expect("error datagram");
        assert_eq!(feed.error, Some(-libc::EPERM));
        assert!(feed.done);
        assert!(feed.rows.is_empty());
    }

    #[test]
    fn decodes_ipv6_addresses() {
        let mut payload = inet_diag_message(AF_INET6, 10, ([0u8; 4], 8080), ([0u8; 4], 0), None);
        // LISTEN socket on [::1]:8080, rewritten after construction for clarity.
        payload[8..12].copy_from_slice(&[0, 0, 0, 0]);
        payload[12..14].copy_from_slice(&[0, 0]);
        payload[14..16].copy_from_slice(&[0, 0]);
        payload[23] = 1;
        let mut parser = DumpParser::new();
        let feed = parser
            .feed(&netlink_message(SOCK_DIAG_BY_FAMILY, &payload))
            .expect("valid datagram");
        let row = &feed.rows[0];
        assert_eq!(row.local, "[::1]:8080".parse::<SocketAddr>().unwrap());
        assert_eq!(row.tcp, None);
    }

    #[test]
    fn rejects_a_message_length_below_the_header() {
        let mut parser = DumpParser::new();
        let mut header = vec![0u8; NLMSG_HDR_LEN];
        header[0..4].copy_from_slice(&4u32.to_ne_bytes());
        let error = parser
            .feed(&header)
            .expect_err("a short header must be rejected");
        assert_eq!(error, ParseError::BadMessageLength(4));
    }
}
