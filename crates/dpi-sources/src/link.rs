//! Interface names over `RTM_GETLINK`.
//!
//! Route and rule dumps carry interface indices only. Resolving them through
//! netlink rather than `/sys/class/net` means the names describe the caller's
//! network namespace, which is the namespace the rest of the data came from.

use std::collections::HashMap;
use std::io;

use crate::netlink::{self, Attributes, NLM_F_DUMP, NLM_F_REQUEST};
use crate::route::NETLINK_ROUTE;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_GETLINK: u16 = 18;

const IFINFOMSG_LEN: usize = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const MAX_LINKS: usize = 10_000;

/// Maps interface indices to interface names.
pub fn names() -> io::Result<HashMap<u32, String>> {
    let mut names = HashMap::new();
    dump_links(&mut |index, name, _| {
        if names.len() < MAX_LINKS {
            names.insert(index, name);
        }
    })?;
    Ok(names)
}

/// Names of the links whose kind is `kind` (for example `wireguard`).
///
/// Enumerating links needs no privileges; it is how WireGuard devices are
/// discovered before asking the family about each one.
pub fn kind_names(kind: &str) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    dump_links(&mut |_, name, link_kind| {
        if link_kind == Some(kind) && names.len() < MAX_LINKS {
            names.push(name);
        }
    })?;
    Ok(names)
}

fn dump_links(
    on_link: &mut dyn FnMut(u32, String, Option<&str>),
) -> io::Result<()> {
    let request = netlink::request(
        RTM_GETLINK,
        NLM_F_REQUEST | NLM_F_DUMP,
        &[0u8; IFINFOMSG_LEN],
    );
    netlink::dump(NETLINK_ROUTE, &request, |message| {
        if message.kind == RTM_NEWLINK {
            if let Some((index, name, kind)) = parse(message.payload) {
                on_link(index, name, kind.as_deref());
            }
        }
    })
}

fn parse(payload: &[u8]) -> Option<(u32, String, Option<String>)> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    let index = netlink::ne_u32(payload, 4);
    let mut name = None;
    let mut kind = None;
    for attribute in Attributes::new(&payload[IFINFOMSG_LEN..]) {
        match attribute.kind {
            IFLA_IFNAME => name = Some(netlink::string(attribute.value)),
            IFLA_LINKINFO => {
                for nested in Attributes::new(attribute.value) {
                    if nested.kind == IFLA_INFO_KIND {
                        kind = Some(netlink::string(nested.value));
                    }
                }
            }
            _ => {}
        }
    }
    Some((index, name?, kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(index: u32, attributes: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8; IFINFOMSG_LEN];
        payload[4..8].copy_from_slice(&index.to_ne_bytes());
        payload.extend_from_slice(attributes);
        payload
    }

    #[test]
    fn decodes_an_index_a_name_and_a_kind() {
        let linkinfo = netlink::attribute(IFLA_INFO_KIND, b"wireguard\0");
        let mut attributes = netlink::attribute(IFLA_IFNAME, b"wg0\0");
        attributes.extend_from_slice(&netlink::attribute(IFLA_LINKINFO, &linkinfo));

        let (index, name, kind) = parse(&link(7, &attributes)).expect("link decodes");
        assert_eq!(index, 7);
        assert_eq!(name, "wg0");
        assert_eq!(kind.as_deref(), Some("wireguard"));
    }

    #[test]
    fn a_link_without_a_name_is_skipped() {
        assert!(parse(&link(7, &[])).is_none());
        assert!(parse(&[0u8; 4]).is_none());
    }
}
