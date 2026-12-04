//! The line protocol between `dpi` and `dpi-agent`.
//!
//! One request per line, then a response: `ok`, any number of data lines,
//! `end`. An error is a single `error` line instead, which ends the response.
//! Fields are tab-separated because no kernel interface name, host field or
//! number here can contain a tab; text from the OS (error messages) is
//! sanitised so it cannot forge a framing line.
//!
//! The protocol is versioned only by the shared crate: `dpi` and `dpi-agent`
//! are built together, so there is no negotiation to get wrong.

use dpi_sources::caps;

pub const OK: &str = "ok";
pub const END: &str = "end";

/// One request the CLI can make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// The agent's capability sets.
    Status,
    /// Every WireGuard device and peer.
    Wireguard,
    /// Count completed local DNS queries for `window_secs`.
    Dns { window_secs: u64 },
}

/// One WireGuard peer, as the line carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRow {
    pub device: String,
    pub index: u32,
    pub last_handshake_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

pub fn request_line(request: &Request) -> String {
    match request {
        Request::Status => "status\n".to_owned(),
        Request::Wireguard => "wireguard\n".to_owned(),
        Request::Dns { window_secs } => format!("dns {window_secs}\n"),
    }
}

pub fn parse_request(line: &str) -> Result<Request, String> {
    let line = line.trim();
    if line == "status" {
        return Ok(Request::Status);
    }
    if line == "wireguard" {
        return Ok(Request::Wireguard);
    }
    if let Some(rest) = line.strip_prefix("dns") {
        let window_secs = rest
            .trim()
            .parse::<u64>()
            .map_err(|_| "dns takes a window in whole seconds".to_owned())?;
        return Ok(Request::Dns { window_secs });
    }
    Err(format!("unknown request {line:?}"))
}

pub fn caps_line(capabilities: &caps::Capabilities) -> String {
    format!(
        "caps\t{:016x}\t{:016x}\n",
        capabilities.effective, capabilities.ambient
    )
}

pub fn parse_caps(line: &str) -> Option<caps::Capabilities> {
    let mut fields = line.trim_end_matches('\n').split('\t');
    if fields.next()? != "caps" {
        return None;
    }
    Some(caps::Capabilities {
        effective: u64::from_str_radix(fields.next()?, 16).ok()?,
        ambient: u64::from_str_radix(fields.next()?, 16).ok()?,
    })
}

pub fn wireguard_line(
    device: &str,
    index: u32,
    last_handshake_secs: Option<u64>,
    tx_bytes: u64,
    rx_bytes: u64,
) -> String {
    let last = match last_handshake_secs {
        Some(secs) => secs.to_string(),
        None => "-".to_owned(),
    };
    format!(
        "wg\t{}\t{index}\t{last}\t{tx_bytes}\t{rx_bytes}\n",
        sanitise(device)
    )
}

pub fn parse_wireguard(line: &str) -> Option<PeerRow> {
    let mut fields = line.trim_end_matches('\n').split('\t');
    if fields.next()? != "wg" {
        return None;
    }
    let device = fields.next()?.to_owned();
    let index = fields.next()?.parse().ok()?;
    let last_handshake_secs = match fields.next()? {
        "-" => None,
        value => Some(value.parse().ok()?),
    };
    Some(PeerRow {
        device,
        index,
        last_handshake_secs,
        tx_bytes: fields.next()?.parse().ok()?,
        rx_bytes: fields.next()?.parse().ok()?,
    })
}

pub fn dns_line(window_secs: u64, queries: u32, servfail: u32) -> String {
    format!("dns\t{window_secs}\t{queries}\t{servfail}\n")
}

pub fn parse_dns(line: &str) -> Option<(u64, u32, u32)> {
    let mut fields = line.trim_end_matches('\n').split('\t');
    if fields.next()? != "dns" {
        return None;
    }
    Some((
        fields.next()?.parse().ok()?,
        fields.next()?.parse().ok()?,
        fields.next()?.parse().ok()?,
    ))
}

pub fn statistics_line(transactions: u64, failed: u64, current: u64) -> String {
    format!("statistics\t{transactions}\t{failed}\t{current}\n")
}

pub fn parse_statistics(line: &str) -> Option<(u64, u64, u64)> {
    let mut fields = line.trim_end_matches('\n').split('\t');
    if fields.next()? != "statistics" {
        return None;
    }
    Some((
        fields.next()?.parse().ok()?,
        fields.next()?.parse().ok()?,
        fields.next()?.parse().ok()?,
    ))
}

pub fn error_line(message: &str) -> String {
    format!("error\t{}\n", sanitise(message))
}

pub fn parse_error(line: &str) -> Option<String> {
    line.strip_prefix("error\t")
        .map(|message| message.trim_end_matches('\n').to_owned())
}

/// Error text from the OS cannot contain a newline or a tab, or it could pass
/// for a framing line.
fn sanitise(text: &str) -> String {
    text.chars()
        .map(|character| {
            if matches!(character, '\n' | '\r' | '\t') {
                ' '
            } else {
                character
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip() {
        for request in [
            Request::Status,
            Request::Wireguard,
            Request::Dns { window_secs: 3 },
            Request::Dns { window_secs: 0 },
        ] {
            let line = request_line(&request);
            assert_eq!(parse_request(&line), Ok(request));
        }
        assert!(parse_request("dns").is_err());
        assert!(parse_request("dns soon").is_err());
        assert!(parse_request("").is_err());
    }

    #[test]
    fn capabilities_round_trip() {
        let capabilities = caps::Capabilities {
            effective: 0x1000,
            ambient: 0x80_0000_1000,
        };
        let line = caps_line(&capabilities);
        assert_eq!(parse_caps(&line), Some(capabilities));
        assert_eq!(parse_caps("caps\tnot-hex\t0"), None);
        assert_eq!(parse_caps("other"), None);
    }

    #[test]
    fn a_peer_round_trips_with_and_without_a_handshake() {
        let fresh = wireguard_line("wg0", 1, Some(1_700_000_000), 4096, 0);
        assert_eq!(
            parse_wireguard(&fresh),
            Some(PeerRow {
                device: "wg0".to_owned(),
                index: 1,
                last_handshake_secs: Some(1_700_000_000),
                tx_bytes: 4096,
                rx_bytes: 0,
            })
        );

        let never = wireguard_line("wg0", 0, None, 1, 2);
        assert!(never.contains("\t-\t"));
        assert_eq!(
            parse_wireguard(&never).map(|row| row.last_handshake_secs),
            Some(None)
        );
    }

    #[test]
    fn windows_and_statistics_round_trip() {
        assert_eq!(
            parse_dns(&dns_line(3, 10, 6)),
            Some((3, 10, 6))
        );
        assert_eq!(parse_statistics(&statistics_line(620, 3, 1)), Some((620, 3, 1)));
        assert_eq!(parse_dns("dns\t3\tmany\t1"), None);
    }

    #[test]
    fn error_text_cannot_forge_a_framing_line() {
        let line = error_line("wireguard: EPERM\nok\tend");
        assert_eq!(line.matches('\n').count(), 1);
        assert_eq!(parse_error(&line), Some("wireguard: EPERM ok end".to_owned()));
        assert_eq!(parse_error("wg\t0\t0\t-\t0\t0"), None);
    }
}
