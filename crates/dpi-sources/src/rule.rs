//! Policy routing rules over `RTM_GETRULE`.
//!
//! Rules are how a machine decides *which* table answers a destination, so a
//! look at them explains the case where a route exists in the main table but
//! the machine never looks at it.

use std::io;

use crate::netlink::{self, Attributes, NLM_F_DUMP, NLM_F_REQUEST};
use crate::route::{self, AF_INET, AF_INET6, Prefix};

pub const RTM_GETRULE: u16 = 34;
pub const RTM_NEWRULE: u16 = 32;

const FIB_RULE_LEN: usize = 12;
/// `FIB_RULE_INVERT`, the `not` prefix on a rule.
const FIB_RULE_INVERT: u32 = 0x0000_0004;
const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const MAX_ROWS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub family: u8,
    pub priority: u32,
    pub table: u32,
    pub source: Option<Prefix>,
    pub destination: Option<Prefix>,
    pub input_interface: String,
    pub output_interface: String,
    pub fwmark: u32,
    pub fwmask: u32,
    /// `fib_rule_hdr.action`: look up a table, goto, blackhole, …
    pub action: u8,
    /// The rule has `not` in front of it.
    pub invert: bool,
}

/// Dumps the rules for one address family.
pub fn dump(family: u8) -> io::Result<Vec<RuleRow>> {
    let mut header = [0u8; FIB_RULE_LEN];
    header[0] = family;
    let request = netlink::request(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, &header);

    let mut rows = Vec::new();
    netlink::dump(route::NETLINK_ROUTE, &request, |message| {
        if message.kind == RTM_NEWRULE && rows.len() < MAX_ROWS {
            if let Some(row) = parse(message.payload) {
                rows.push(row);
            }
        }
    })?;
    Ok(rows)
}

/// Dumps both address families.
pub fn dump_all() -> io::Result<Vec<RuleRow>> {
    let mut rows = Vec::new();
    for family in [AF_INET, AF_INET6] {
        rows.append(&mut dump(family)?);
    }
    Ok(rows)
}

fn parse(payload: &[u8]) -> Option<RuleRow> {
    if payload.len() < FIB_RULE_LEN {
        return None;
    }
    let family = payload[0];
    let destination_length = payload[1];
    let source_length = payload[2];
    let action = payload[7];
    let flags = netlink::ne_u32(payload, 8);

    let mut table = u32::from(payload[4]);
    let mut priority = 0;
    let mut source = None;
    let mut destination = None;
    let mut input_interface = String::new();
    let mut output_interface = String::new();
    let mut fwmark = 0;
    let mut fwmask = u32::MAX;

    for attribute in Attributes::new(&payload[FIB_RULE_LEN..]) {
        match attribute.kind {
            FRA_SRC => source = route::decode_address(family, attribute.value),
            FRA_DST => destination = route::decode_address(family, attribute.value),
            FRA_IIFNAME => input_interface = netlink::string(attribute.value),
            FRA_OIFNAME => output_interface = netlink::string(attribute.value),
            FRA_PRIORITY if attribute.value.len() >= 4 => {
                priority = netlink::ne_u32(attribute.value, 0);
            }
            FRA_TABLE if attribute.value.len() >= 4 => {
                table = netlink::ne_u32(attribute.value, 0);
            }
            FRA_FWMARK if attribute.value.len() >= 4 => {
                fwmark = netlink::ne_u32(attribute.value, 0);
            }
            FRA_FWMASK if attribute.value.len() >= 4 => {
                fwmask = netlink::ne_u32(attribute.value, 0);
            }
            _ => {}
        }
    }

    Some(RuleRow {
        family,
        priority,
        table,
        // For a rule, an absent prefix attribute means "match everything", so
        // an empty prefix is `None` rather than the default route.
        source: source.and_then(|address| Prefix::new(address, source_length)),
        destination: destination.and_then(|address| Prefix::new(address, destination_length)),
        input_interface,
        output_interface,
        fwmark,
        fwmask,
        action,
        invert: flags & FIB_RULE_INVERT != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(family: u8, action: u8, flags: u32, attributes: &[u8]) -> Vec<u8> {
        let mut payload = vec![family, 0, 0, 0, 0, 0, 0, action];
        payload.extend_from_slice(&flags.to_ne_bytes());
        payload.extend_from_slice(attributes);
        payload
    }

    #[test]
    fn decodes_the_preference_rules() {
        let mut attributes = netlink::attribute(FRA_PRIORITY, &32766u32.to_ne_bytes());
        attributes.extend_from_slice(&netlink::attribute(FRA_TABLE, &254u32.to_ne_bytes()));
        let decoded = parse(&rule(AF_INET, 1, 0, &attributes)).expect("rule decodes");
        assert_eq!(decoded.priority, 32766);
        assert_eq!(decoded.table, 254);
        assert_eq!(decoded.action, 1);
        assert!(!decoded.invert);
        assert_eq!(decoded.source, None);
    }

    #[test]
    fn decodes_interfaces_mark_and_invert() {
        let mut attributes = netlink::attribute(FRA_IIFNAME, b"wg0\0");
        attributes.extend_from_slice(&netlink::attribute(FRA_OIFNAME, b"eth0\0"));
        attributes.extend_from_slice(&netlink::attribute(FRA_FWMARK, &0x2u32.to_ne_bytes()));
        attributes.extend_from_slice(&netlink::attribute(FRA_FWMASK, &0x6u32.to_ne_bytes()));
        attributes.extend_from_slice(&netlink::attribute(FRA_PRIORITY, &100u32.to_ne_bytes()));
        let decoded = parse(&rule(AF_INET, 1, FIB_RULE_INVERT, &attributes)).expect("rule decodes");
        assert_eq!(decoded.input_interface, "wg0");
        assert_eq!(decoded.output_interface, "eth0");
        assert_eq!(decoded.fwmark, 2);
        assert_eq!(decoded.fwmask, 6);
        assert!(decoded.invert);
    }

    #[test]
    fn decodes_a_source_prefix() {
        let mut attributes = netlink::attribute(FRA_SRC, &[192, 168, 0, 0]);
        attributes.extend_from_slice(&netlink::attribute(FRA_PRIORITY, &0u32.to_ne_bytes()));
        let mut payload = rule(AF_INET, 1, 0, &attributes);
        payload[2] = 16; // src_len
        let decoded = parse(&payload).expect("rule decodes");
        assert_eq!(
            decoded.source.map(|prefix| prefix.to_string()),
            Some("192.168.0.0/16".to_owned())
        );
    }

    #[test]
    fn accepts_an_empty_payload() {
        assert!(parse(&[]).is_none());
    }
}
