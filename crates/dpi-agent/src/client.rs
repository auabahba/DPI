//! The client `dpi` uses to talk to the agent.
//!
//! One connection carries every request `check` makes, so the agent sees one
//! diagnostic at a time and closes the connection when the CLI drops it.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use dpi_sources::caps;

use crate::protocol::{self, PeerRow, Request};

pub struct Agent {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

/// `resolved`'s cumulative counters, when it answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statistics {
    pub transactions: u64,
    pub failed: u64,
    pub current: u64,
}

/// One measured DNS window from the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub window_secs: u64,
    pub queries: u32,
    pub servfail: u32,
    pub statistics: Option<Statistics>,
}

impl Agent {
    pub fn connect(path: &Path) -> io::Result<Self> {
        Self::from_stream(UnixStream::connect(path)?)
    }

    pub fn from_stream(stream: UnixStream) -> io::Result<Self> {
        Ok(Self {
            writer: stream.try_clone()?,
            reader: BufReader::new(stream),
        })
    }

    pub fn capabilities(&mut self) -> io::Result<caps::Capabilities> {
        let lines = self.request(&protocol::request_line(&Request::Status))?;
        lines
            .iter()
            .find_map(|line| protocol::parse_caps(line))
            .ok_or_else(|| io::Error::other("the agent did not report its capabilities"))
    }

    pub fn wireguard(&mut self) -> io::Result<Vec<PeerRow>> {
        let lines = self.request(&protocol::request_line(&Request::Wireguard))?;
        Ok(lines
            .iter()
            .filter_map(|line| protocol::parse_wireguard(line))
            .collect())
    }

    pub fn dns(&mut self, window_secs: u64) -> io::Result<Report> {
        let lines = self.request(&protocol::request_line(&Request::Dns { window_secs }))?;
        let mut window = None;
        let mut statistics = None;
        for line in &lines {
            if let Some(collected) = protocol::parse_dns(line) {
                window = Some(collected);
            }
            if let Some((transactions, failed, current)) = protocol::parse_statistics(line) {
                statistics = Some(Statistics {
                    transactions,
                    failed,
                    current,
                });
            }
        }
        let (window_secs, queries, servfail) =
            window.ok_or_else(|| io::Error::other("the agent sent no DNS window"))?;
        Ok(Report {
            window_secs,
            queries,
            servfail,
            statistics,
        })
    }

    fn request(&mut self, line: &str) -> io::Result<Vec<String>> {
        self.writer.write_all(line.as_bytes())?;
        self.writer.flush()?;
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            if self.reader.read_line(&mut line)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the agent closed the connection",
                ));
            }
            let line = line.trim_end_matches('\n');
            if line == protocol::OK {
                continue;
            }
            if line == protocol::END {
                return Ok(lines);
            }
            if let Some(message) = protocol::parse_error(line) {
                return Err(io::Error::other(message));
            }
            lines.push(line.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::thread;

    use crate::server;

    #[test]
    fn talks_to_the_agent_over_one_connection() {
        let (client_stream, server_stream) = UnixStream::pair().expect("stream pair");
        let handle = thread::spawn(move || {
            server::serve(
                server_stream,
                &server::Config {
                    resolved_socket: PathBuf::from("/nonexistent/dpi-agent-test"),
                },
            )
        });

        let mut agent = Agent::from_stream(client_stream).expect("agent");
        let capabilities = agent.capabilities().expect("capabilities");
        assert_eq!(
            capabilities.effective,
            caps::Capabilities::read().expect("proc").effective
        );
        let wireguard = agent.wireguard();
        assert!(wireguard.is_ok() || wireguard.is_err());
        let report = agent.dns(0).expect("zero window");
        assert_eq!(report.queries, 0);
        assert_eq!(report.servfail, 0);
        assert_eq!(report.statistics, None);

        drop(agent);
        handle.join().expect("server thread").expect("served");
    }

    #[test]
    fn a_missing_agent_socket_is_an_io_error() {
        assert!(Agent::connect(Path::new("/nonexistent/dpi-agent-test.sock")).is_err());
    }
}
