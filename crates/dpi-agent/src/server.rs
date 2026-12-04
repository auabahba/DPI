//! Answering one client connection.
//!
//! The connection carries any number of requests until the client hangs up, so
//! one `dpi check` opens one connection and asks status, WireGuard state and
//! the DNS window over it. Requests are handled sequentially: the agent is a
//! diagnostic helper, not a server, and two diagnostics at once would compete
//! for the same window.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use dpi_sources::{caps, resolved, wireguard};

use crate::protocol::{self, Request};

pub struct Config {
    /// The systemd-resolved monitor socket to ask. The default is the path
    /// every systemd distribution uses; tests point it at a fake.
    pub resolved_socket: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            resolved_socket: PathBuf::from(resolved::MONITOR_SOCKET),
        }
    }
}

/// Serves every request on one client connection until the client hangs up.
pub fn serve(mut stream: UnixStream, config: &Config) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let capabilities = caps::Capabilities::read().unwrap_or_default();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let response = respond(&line, config, &capabilities);
        stream.write_all(response.as_bytes())?;
        stream.flush()?;
    }
}

/// The complete response to one request line.
pub fn respond(line: &str, config: &Config, capabilities: &caps::Capabilities) -> String {
    match protocol::parse_request(line) {
        Err(message) => protocol::error_line(&message),
        Ok(Request::Status) => format!(
            "{}\n{}end\n",
            protocol::OK,
            protocol::caps_line(capabilities)
        ),
        Ok(Request::Wireguard) => match wireguard::dump() {
            Ok(devices) => {
                let mut out = format!("{}\n", protocol::OK);
                for device in &devices {
                    for (index, peer) in device.peers.iter().enumerate() {
                        out.push_str(&protocol::wireguard_line(
                            &device.name,
                            index as u32,
                            peer.last_handshake_secs,
                            peer.tx_bytes,
                            peer.rx_bytes,
                        ));
                    }
                }
                out.push_str(&format!("{}\n", protocol::END));
                out
            }
            Err(error) => protocol::error_line(&format!("wireguard state: {}", detail(&error))),
        },
        Ok(Request::Dns { window_secs }) => match resolved::collect_window(
            &config.resolved_socket,
            Duration::from_secs(window_secs),
        ) {
            Ok(window) => {
                let mut out = format!("{}\n", protocol::OK);
                out.push_str(&protocol::dns_line(window_secs, window.queries, window.servfail));
                if let Ok(statistics) = resolved::statistics(&config.resolved_socket) {
                    out.push_str(&protocol::statistics_line(
                        statistics.transactions,
                        statistics.failed,
                        statistics.current,
                    ));
                }
                out.push_str(&format!("{}\n", protocol::END));
                out
            }
            Err(error) => protocol::error_line(&format!("systemd-resolved monitor: {error}")),
        },
    }
}

fn detail(error: &io::Error) -> String {
    let hint = match error.raw_os_error() {
        Some(1) | Some(13) => " (the agent is missing CAP_NET_ADMIN)",
        Some(2) | Some(19) => " (the wireguard module is not loaded)",
        _ => "",
    };
    format!("{error}{hint}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reports_the_capability_sets() {
        let response = respond("status", &Config::default(), &caps::Capabilities::default());
        assert!(response.starts_with("ok\n"));
        assert!(response.ends_with("end\n"));
        assert!(response
            .lines()
            .any(|line| protocol::parse_caps(line).is_some()));
    }

    #[test]
    fn unknown_requests_are_error_lines() {
        let response = respond("what", &Config::default(), &caps::Capabilities::default());
        assert!(!response.starts_with("ok"));
        assert!(protocol::parse_error(response.trim_end()).is_some());
    }

    #[test]
    fn a_missing_resolved_socket_is_an_error_not_an_empty_window() {
        let config = Config {
            resolved_socket: PathBuf::from("/nonexistent/dpi-monitor-test"),
        };
        let response = respond("dns 1", &config, &caps::Capabilities::default());
        assert!(protocol::parse_error(response.trim_end())
            .is_some_and(|message| message.starts_with("systemd-resolved monitor:")));
    }

    #[test]
    fn a_zero_window_is_answered_without_resolved() {
        let config = Config {
            resolved_socket: PathBuf::from("/nonexistent/dpi-monitor-test"),
        };
        let response = respond("dns 0", &config, &caps::Capabilities::default());
        assert!(response.starts_with("ok\n"));
        assert!(response
            .lines()
            .any(|line| protocol::parse_dns(line) == Some((0, 0, 0))));
    }

    #[test]
    fn wireguard_is_either_rows_or_a_reported_error() {
        let response = respond("wireguard", &Config::default(), &caps::Capabilities::default());
        assert!(
            response.starts_with("ok\n")
                || protocol::parse_error(response.trim_end())
                    .is_some_and(|message| message.starts_with("wireguard state: "))
        );
    }
}
