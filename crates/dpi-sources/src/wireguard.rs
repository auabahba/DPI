//! WireGuard devices and peers over the WireGuard generic-netlink family.
//!
//! Peer state is what makes a tunnel failure explainable: a peer that sends
//! bytes but has never completed a handshake says the UDP path is blocked,
//! while a fresh handshake with no traffic says something else is wrong.
//!
//! The family has no "dump every device" command: `WG_CMD_GET_DEVICE` requires
//! exactly one of `WGDEVICE_A_IFINDEX` or `WGDEVICE_A_IFNAME`. So this source
//! first enumerates links whose kind is `wireguard` (an ordinary link dump,
//! unprivileged), then asks for one device per name. The per-device request
//! needs `CAP_NET_ADMIN`, and when no interface exists nothing privileged is
//! attempted at all.

use std::io;

use crate::netlink::{self, Attributes, DumpParser, NLM_F_REQUEST};

const NETLINK_GENERIC: i32 = 16;
const GENL_ID_CTRL: u16 = 0x10;
const GENL_HDR_LEN: usize = 4;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const WG_CMD_GET_DEVICE: u8 = 0;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const MAX_PEERS: usize = 10_000;
const MAX_REPLY: usize = 64 * 1024;

/// One WireGuard interface and its peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    pub peers: Vec<Peer>,
}

/// One peer of a device, as the kernel on this side reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Seconds since the Unix epoch of the last completed handshake, `None` if
    /// the peer has never handshaked.
    pub last_handshake_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Dumps every WireGuard device, one request per interface.
pub fn dump() -> io::Result<Vec<Device>> {
    let names = crate::link::kind_names("wireguard")?;
    if names.is_empty() {
        return Ok(Vec::new());
    }

    let family = resolve_family("wireguard")?;
    let mut devices = Vec::with_capacity(names.len());
    for name in names {
        devices.push(get_device(family, &name)?);
    }
    Ok(devices)
}

fn get_device(family: u16, name: &str) -> io::Result<Device> {
    // `NLA_NUL_STRING`: the value must carry its terminator or the kernel
    // rejects the request with EINVAL.
    let mut terminated = name.as_bytes().to_vec();
    terminated.push(0);
    let mut payload = vec![WG_CMD_GET_DEVICE, 1, 0, 0];
    payload.extend_from_slice(&netlink::attribute(WGDEVICE_A_IFNAME, &terminated));
    let request = netlink::request(family, NLM_F_REQUEST, &payload);

    let socket = netlink::Socket::open(NETLINK_GENERIC)?;
    socket.send(&request)?;

    let mut buffer = vec![0u8; MAX_REPLY];
    let read = socket.recv(&mut buffer)?;
    let mut parser = DumpParser::new();
    let mut device = None;
    let feed = parser
        .feed(&buffer[..read], |message| {
            if message.kind == family {
                device = parse_device(message.payload);
            }
        })
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    if let Some(code) = feed.error {
        return Err(io::Error::from_raw_os_error(-code));
    }
    device.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the kernel returned no WireGuard device for {name}"),
        )
    })
}

/// Resolves a generic-netlink family name to its runtime id.
fn resolve_family(name: &str) -> io::Result<u16> {
    let mut terminated = name.as_bytes().to_vec();
    terminated.push(0);
    let mut payload = vec![CTRL_CMD_GETFAMILY, 1, 0, 0];
    payload.extend_from_slice(&netlink::attribute(CTRL_ATTR_FAMILY_NAME, &terminated));
    let request = netlink::request(GENL_ID_CTRL, NLM_F_REQUEST, &payload);

    let socket = netlink::Socket::open(NETLINK_GENERIC)?;
    socket.send(&request)?;

    let mut buffer = vec![0u8; 8192];
    let read = socket.recv(&mut buffer)?;
    let mut parser = DumpParser::new();
    let mut family = None;
    let feed = parser
        .feed(&buffer[..read], |message| {
            if message.kind != GENL_ID_CTRL || message.payload.len() < GENL_HDR_LEN {
                return;
            }
            for attribute in Attributes::new(&message.payload[GENL_HDR_LEN..]) {
                if attribute.kind == CTRL_ATTR_FAMILY_ID && attribute.value.len() >= 2 {
                    family = Some(netlink::ne_u16(attribute.value, 0));
                }
            }
        })
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    if let Some(code) = feed.error {
        return Err(io::Error::from_raw_os_error(-code));
    }
    family.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("the kernel does not know a {name} generic-netlink family"),
        )
    })
}

fn parse_device(payload: &[u8]) -> Option<Device> {
    if payload.len() < GENL_HDR_LEN {
        return None;
    }
    let mut name = None;
    let mut peers = Vec::new();

    for attribute in Attributes::new(&payload[GENL_HDR_LEN..]) {
        match attribute.kind {
            WGDEVICE_A_IFNAME => name = Some(netlink::string(attribute.value)),
            WGDEVICE_A_PEERS => peers.extend(parse_peers(attribute.value)),
            _ => {}
        }
    }

    Some(Device {
        name: name.filter(|name| !name.is_empty())?,
        peers,
    })
}

fn parse_peers(nested: &[u8]) -> Vec<Peer> {
    let mut peers = Vec::new();
    for attribute in Attributes::new(nested) {
        if peers.len() >= MAX_PEERS {
            break;
        }
        if let Some(peer) = parse_peer(attribute.value) {
            peers.push(peer);
        }
    }
    peers
}

fn parse_peer(payload: &[u8]) -> Option<Peer> {
    let mut last_handshake_secs = None;
    let mut rx_bytes = 0;
    let mut tx_bytes = 0;

    for attribute in Attributes::new(payload) {
        match attribute.kind {
            WGPEER_A_LAST_HANDSHAKE_TIME if attribute.value.len() >= 16 => {
                let seconds =
                    i64::from_ne_bytes(attribute.value[0..8].try_into().expect("eight bytes"));
                let nanos =
                    i64::from_ne_bytes(attribute.value[8..16].try_into().expect("eight bytes"));
                if seconds > 0 && nanos >= 0 {
                    last_handshake_secs = Some(seconds as u64);
                }
            }
            WGPEER_A_RX_BYTES if attribute.value.len() >= 8 => {
                rx_bytes =
                    u64::from_ne_bytes(attribute.value[0..8].try_into().expect("eight bytes"));
            }
            WGPEER_A_TX_BYTES if attribute.value.len() >= 8 => {
                tx_bytes =
                    u64::from_ne_bytes(attribute.value[0..8].try_into().expect("eight bytes"));
            }
            _ => {}
        }
    }

    Some(Peer {
        last_handshake_secs,
        rx_bytes,
        tx_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn genl(attributes: &[u8]) -> Vec<u8> {
        let mut payload = vec![WG_CMD_GET_DEVICE, 1, 0, 0];
        payload.extend_from_slice(attributes);
        payload
    }

    fn peer(attributes: &[u8]) -> Vec<u8> {
        netlink::attribute(1, attributes)
    }

    #[test]
    fn decodes_a_device_and_its_peers() {
        let mut handshake = 1_700_000_000i64.to_ne_bytes().to_vec();
        handshake.extend_from_slice(&0i64.to_ne_bytes());

        let mut attributes = netlink::attribute(WGDEVICE_A_IFNAME, b"wg0\0");

        let mut peer_attributes = netlink::attribute(WGPEER_A_LAST_HANDSHAKE_TIME, &handshake);
        peer_attributes.extend_from_slice(&netlink::attribute(
            WGPEER_A_TX_BYTES,
            &2048u64.to_ne_bytes(),
        ));
        peer_attributes.extend_from_slice(&netlink::attribute(
            WGPEER_A_RX_BYTES,
            &0u64.to_ne_bytes(),
        ));

        let mut peers = peer(&peer_attributes);
        peers.extend_from_slice(&peer(&netlink::attribute(
            WGPEER_A_RX_BYTES,
            &4096u64.to_ne_bytes(),
        )));
        attributes.extend_from_slice(&netlink::attribute(WGDEVICE_A_PEERS, &peers));

        let device = parse_device(&genl(&attributes)).expect("device decodes");
        assert_eq!(device.name, "wg0");
        assert_eq!(device.peers.len(), 2);

        let first = &device.peers[0];
        assert_eq!(first.last_handshake_secs, Some(1_700_000_000));
        assert_eq!(first.tx_bytes, 2048);
        assert_eq!(first.rx_bytes, 0);

        let second = &device.peers[1];
        assert_eq!(second.last_handshake_secs, None);
        assert_eq!(second.rx_bytes, 4096);
    }

    #[test]
    fn a_zeroed_handshake_means_never() {
        let mut handshake = 0i64.to_ne_bytes().to_vec();
        handshake.extend_from_slice(&0i64.to_ne_bytes());
        let attributes = netlink::attribute(WGPEER_A_LAST_HANDSHAKE_TIME, &handshake);
        assert_eq!(parse_peer(&attributes).unwrap().last_handshake_secs, None);
        assert!(parse_peer(&[]).is_some());
    }

    #[test]
    fn a_device_without_a_name_or_header_is_rejected() {
        assert!(parse_device(&genl(&[])).is_none());
        assert!(parse_device(&[1, 0]).is_none());
    }
}
