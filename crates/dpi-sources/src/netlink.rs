//! Minimal netlink transport shared by every kernel source.
//!
//! Route, policy-rule, WireGuard and socket dumps all use the same framing: a
//! `nlmsghdr`, an aligned payload, and a stream of datagrams whose boundaries
//! need not line up with message boundaries. This module implements that
//! framing once; the source modules only decode their own payloads.

use std::fmt;
use std::io;

use self::sys::RawSocket;

pub const NLMSG_HDR_LEN: usize = 16;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_DUMP: u16 = 0x0300;

const NLMSG_ERROR_PAYLOAD: usize = 4;
const MAX_DATAGRAM: usize = 64 * 1024;
const MAX_MESSAGES: usize = 200_000;

/// A malformed message inside a dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// `nlmsg_len` was below the 16-byte netlink header.
    BadMessageLength(usize),
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::BadMessageLength(length) => write!(
                formatter,
                "netlink message length {length} is below the header size"
            ),
        }
    }
}

impl std::error::Error for ParseError {}

/// One complete message inside a received datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    pub kind: u16,
    pub payload: &'a [u8],
}

/// What one fed datagram produced.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Feed {
    /// The kernel terminated the dump (`NLMSG_DONE` or `NLMSG_ERROR`).
    pub done: bool,
    /// Negative errno from an `NLMSG_ERROR` reply, if the dump was refused.
    pub error: Option<i32>,
    /// Messages consumed, including the terminator.
    pub messages: usize,
}

/// Incremental dump parser.
///
/// A dump arrives as datagrams that need not align with message boundaries, so
/// partial messages are buffered until complete. Keeping this separate from the
/// socket is what makes the framing testable without privileges.
#[derive(Debug, Default)]
pub struct DumpParser {
    pending: Vec<u8>,
}

impl DumpParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one datagram, handing every data message to `on_message`.
    pub fn feed<F>(&mut self, data: &[u8], mut on_message: F) -> Result<Feed, ParseError>
    where
        F: FnMut(Message<'_>),
    {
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

            let kind = ne_u16(&self.pending, 4);
            feed.messages += 1;
            match kind {
                NLMSG_DONE => {
                    self.pending.drain(..aligned);
                    feed.done = true;
                    break;
                }
                NLMSG_ERROR => {
                    if message_len >= NLMSG_HDR_LEN + NLMSG_ERROR_PAYLOAD {
                        let code = i32::from_ne_bytes([
                            self.pending[NLMSG_HDR_LEN],
                            self.pending[NLMSG_HDR_LEN + 1],
                            self.pending[NLMSG_HDR_LEN + 2],
                            self.pending[NLMSG_HDR_LEN + 3],
                        ]);
                        if code != 0 {
                            feed.error = Some(code);
                        }
                    }
                    self.pending.drain(..aligned);
                    feed.done = true;
                    break;
                }
                _ => {
                    let payload = &self.pending[NLMSG_HDR_LEN..message_len];
                    on_message(Message { kind, payload });
                    self.pending.drain(..aligned);
                }
            }
        }
        Ok(feed)
    }
}

/// Runs a request to completion, handing every data message to `on_message`.
pub fn dump<F>(protocol: i32, request: &[u8], mut on_message: F) -> io::Result<()>
where
    F: FnMut(Message<'_>),
{
    let socket = Socket::open(protocol)?;
    socket.send(request)?;

    let mut parser = DumpParser::new();
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    let mut messages = 0usize;
    loop {
        let read = socket.recv(&mut buffer)?;
        let feed = parser
            .feed(&buffer[..read], &mut on_message)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        if let Some(code) = feed.error {
            return Err(io::Error::from_raw_os_error(-code));
        }
        messages += feed.messages;
        if feed.done {
            return Ok(());
        }
        if messages > MAX_MESSAGES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "netlink dump exceeded the message limit",
            ));
        }
    }
}

/// One netlink socket, bound to a kernel-assigned port id.
#[derive(Debug)]
pub struct Socket(RawSocket);

impl Socket {
    pub fn open(protocol: i32) -> io::Result<Self> {
        Ok(Self(RawSocket::open(protocol)?))
    }

    pub fn send(&self, request: &[u8]) -> io::Result<()> {
        self.0.send(request)
    }

    pub fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buffer)
    }
}

/// Encodes a request header followed by `payload`.
pub fn request(kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
    let message_len = NLMSG_HDR_LEN + payload.len();
    let mut request = Vec::with_capacity(message_len);
    request.extend_from_slice(&(message_len as u32).to_ne_bytes());
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(&flags.to_ne_bytes());
    request.extend_from_slice(&1u32.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(payload);
    request
}

/// Encodes one `rtattr`-style attribute, including its padding.
pub fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let length = 4 + value.len();
    let mut attribute = Vec::with_capacity(align4(length));
    attribute.extend_from_slice(&(length as u16).to_ne_bytes());
    attribute.extend_from_slice(&kind.to_ne_bytes());
    attribute.extend_from_slice(value);
    while attribute.len() % 4 != 0 {
        attribute.push(0);
    }
    attribute
}

/// One `rtattr`-style attribute from a message payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute<'a> {
    pub kind: u16,
    pub value: &'a [u8],
}

/// Walks the attributes at the end of a message payload.
#[derive(Debug, Clone, Copy)]
pub struct Attributes<'a> {
    remaining: &'a [u8],
}

impl<'a> Attributes<'a> {
    pub fn new(payload: &'a [u8]) -> Self {
        Self { remaining: payload }
    }
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Attribute<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.len() < 4 {
            return None;
        }
        let length = ne_u16(self.remaining, 0) as usize;
        let kind = ne_u16(self.remaining, 2);
        if length < 4 || length > self.remaining.len() {
            return None;
        }
        let value = &self.remaining[4..length];
        let consumed = align4(length);
        self.remaining = self.remaining.get(consumed..).unwrap_or(&[]);
        Some(Attribute { kind, value })
    }
}

/// A NUL-terminated string attribute.
pub fn string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub const fn align4(value: usize) -> usize {
    (value + 3) & !3
}

pub fn ne_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes([bytes[offset], bytes[offset + 1]])
}

pub fn ne_u32(bytes: &[u8], offset: usize) -> u32 {
    let word = &bytes[offset..offset + 4];
    u32::from_ne_bytes([word[0], word[1], word[2], word[3]])
}

#[allow(unsafe_code)]
mod sys {
    use std::io;
    use std::mem::size_of;

    #[derive(Debug)]
    pub struct RawSocket(i32);

    impl RawSocket {
        pub fn open(protocol: i32) -> io::Result<Self> {
            // SAFETY: socket(2) with constant arguments and no pointer inputs.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    protocol,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let socket = Self(fd);

            // SAFETY: sockaddr_nl is plain old data; all-zero is valid and
            // means "any port, no multicast groups, let the kernel assign".
            let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            address.nl_family = libc::AF_NETLINK as u16;
            // SAFETY: address is a live sockaddr_nl and the length matches.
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

        pub fn send(&self, request: &[u8]) -> io::Result<()> {
            // SAFETY: zeroed sockaddr_nl; the family must be AF_NETLINK or the
            // kernel rejects the destination with EINVAL (pid 0 = the kernel).
            let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            address.nl_family = libc::AF_NETLINK as u16;
            // SAFETY: request is readable for request.len() bytes and address
            // is a live sockaddr_nl; both outlive the call.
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
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short netlink send"));
            }
            Ok(())
        }

        pub fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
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

    impl Drop for RawSocket {
        fn drop(&mut self) {
            // SAFETY: closes a descriptor this type owns exactly once.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut message = request(kind, 0, payload);
        while message.len() % 4 != 0 {
            message.push(0);
        }
        message
    }

    fn data_message(payload: &[u8]) -> Vec<u8> {
        message(24, payload)
    }

    #[test]
    fn parses_a_message_and_the_terminator() {
        let mut datagram = data_message(&[1, 2, 3, 4, 5]);
        datagram.extend_from_slice(&message(NLMSG_DONE, &[]));
        let mut parser = DumpParser::new();
        let mut payloads = Vec::new();
        let feed = parser
            .feed(&datagram, |message| payloads.push(message.payload.to_vec()))
            .expect("valid datagram");
        assert!(feed.done);
        assert_eq!(feed.error, None);
        assert_eq!(feed.messages, 2);
        assert_eq!(payloads, vec![vec![1, 2, 3, 4, 5]]);
    }

    #[test]
    fn reassembles_messages_split_across_datagrams() {
        let datagram = data_message(&[9; 6]);
        let mut parser = DumpParser::new();
        let mut seen = 0;
        let first = parser.feed(&datagram[..10], |_| seen += 1).expect("partial");
        assert_eq!(first.messages, 0);
        assert!(!first.done);
        let second = parser.feed(&datagram[10..], |_| seen += 1).expect("remainder");
        assert_eq!(second.messages, 1);
        assert_eq!(seen, 1);
    }

    #[test]
    fn surfaces_a_netlink_error_reply() {
        let mut payload = (-1i32).to_ne_bytes().to_vec();
        payload.extend_from_slice(&[0u8; NLMSG_HDR_LEN]);
        let mut parser = DumpParser::new();
        let feed = parser
            .feed(&message(NLMSG_ERROR, &payload), |_| {})
            .expect("error datagram");
        assert_eq!(feed.error, Some(-1));
        assert!(feed.done);
    }

    #[test]
    fn rejects_a_message_length_below_the_header() {
        let mut header = vec![0u8; NLMSG_HDR_LEN];
        header[0..4].copy_from_slice(&4u32.to_ne_bytes());
        let mut parser = DumpParser::new();
        let error = parser.feed(&header, |_| {}).expect_err("must reject");
        assert_eq!(error, ParseError::BadMessageLength(4));
    }

    #[test]
    fn walks_aligned_attributes_and_trims_strings() {
        let mut payload = attribute(1, &[1, 2, 3, 4]);
        payload.extend_from_slice(&attribute(2, b"wg0\0"));
        let attributes: Vec<Attribute<'_>> = Attributes::new(&payload).collect();
        assert_eq!(attributes.len(), 2);
        assert_eq!(attributes[0].kind, 1);
        assert_eq!(attributes[0].value, &[1, 2, 3, 4]);
        assert_eq!(attributes[1].kind, 2);
        assert_eq!(string(attributes[1].value), "wg0");
    }

    #[test]
    fn stops_at_a_truncated_attribute() {
        let mut payload = attribute(1, &[1, 2, 3, 4]);
        payload.extend_from_slice(&[8, 0, 2, 0, 0]); // declared length exceeds what is left
        assert_eq!(Attributes::new(&payload).count(), 1);
    }

    #[test]
    fn alignment_rounds_up_to_four() {
        assert_eq!(align4(4), 4);
        assert_eq!(align4(5), 8);
        assert_eq!(align4(0), 0);
    }
}
