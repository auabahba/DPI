//! systemd-resolved over Varlink: the DNS statistics collector.
//!
//! Two methods live on `/run/systemd/resolve/io.systemd.Resolve.Monitor`:
//!
//! - `DumpStatistics` reports cumulative counters since resolved started (or
//!   since the last reset). It only exposes a combined "failed responses"
//!   total, which cannot separate `SERVFAIL` (rcode 2) from `REFUSED` or an
//!   errno. It is used for context, never for the rate.
//! - `SubscribeQueryResults` streams every completed local query with its
//!   state and DNS rcode, which is the only source that can tell a `SERVFAIL`
//!   from a valid `NXDOMAIN` answer. The windowed ratio is measured here.
//!
//! Query *names* and answer records are never stored: the monitor reports
//! them, and this module drops them while decoding. Only the outcome and the
//! rcode reach the detector.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::json::Value;
use crate::varlink::{self, Error};

/// Where resolved's monitor interface lives on every systemd distribution.
pub const MONITOR_SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";

/// `SERVFAIL`, the resolver itself failing, as opposed to `NXDOMAIN`.
pub const DNS_RCODE_SERVFAIL: u64 = 2;

const SUBSCRIBE: &str = "io.systemd.Resolve.Monitor.SubscribeQueryResults";
const STATISTICS: &str = "io.systemd.Resolve.Monitor.DumpStatistics";

/// Cumulative counters, as `DumpStatistics` reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statistics {
    /// Transactions resolved has processed since it started.
    pub transactions: u64,
    /// Responses the resolver could not answer (timeouts and failures).
    pub failed: u64,
    /// Transactions in flight right now.
    pub current: u64,
}

/// Completed local queries in one window, and how many were `SERVFAIL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub queries: u32,
    pub servfail: u32,
    pub window_secs: u64,
}

/// Reads the cumulative counters. Needs polkit clearance for
/// `org.freedesktop.resolve1.dump-statistics`; the agent runs as a service,
/// so the root user passes.
pub fn statistics(socket: &Path) -> Result<Statistics, Error> {
    let mut connection = varlink::Connection::connect(socket)?;
    let reply = connection.call(STATISTICS)?;
    let parameters = reply
        .get("parameters")
        .ok_or(Error::Protocol("DumpStatistics reply has no parameters"))?;
    let transactions = parameters
        .get("transactions")
        .ok_or(Error::Protocol("DumpStatistics reply has no transactions"))?;
    Ok(Statistics {
        transactions: counter(transactions, "totalTransactions")?,
        failed: counter(transactions, "totalFailedResponses")?,
        current: counter(transactions, "currentTransactions")?,
    })
}

fn counter(object: &Value, key: &str) -> Result<u64, Error> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(Error::Protocol("a statistics counter is missing"))
}

/// Counts completed local queries for `window`, and how many returned
/// `SERVFAIL`.
///
/// The subscription is closed when the window ends, so the next call starts a
/// fresh window rather than inheriting history. A window of zero returns
/// nothing and does not connect.
pub fn collect_window(socket: &Path, window: Duration) -> Result<Window, Error> {
    let window_secs = window.as_secs();
    if window.is_zero() {
        return Ok(Window {
            queries: 0,
            servfail: 0,
            window_secs,
        });
    }

    let mut connection = varlink::Connection::connect(socket)?;
    connection.subscribe(SUBSCRIBE)?;

    let deadline = Instant::now() + window;
    let mut queries = 0u32;
    let mut servfail = 0u32;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Some(reply) = connection.next_reply(remaining)? else {
            // A timeout ends the window; an EOF means resolved went away.
            break;
        };
        if let Some(state) = reply
            .get("parameters")
            .and_then(|parameters| parameters.get("state"))
            .and_then(Value::as_str)
        {
            queries = queries.saturating_add(1);
            if is_servfail(state, &reply) {
                servfail = servfail.saturating_add(1);
            }
        }
        if !varlink::continues(&reply) {
            break;
        }
    }

    Ok(Window {
        queries,
        servfail,
        window_secs,
    })
}

/// Whether one monitor message is a `SERVFAIL`.
///
/// resolved reports the rcode only for `rcode-failure`; a timeout is `errno`,
/// and `NXDOMAIN` is a successful transaction.
fn is_servfail(state: &str, reply: &Value) -> bool {
    match state {
        "rcode-failure" => {
            reply
                .get("parameters")
                .and_then(|parameters| parameters.get("rcode"))
                .and_then(Value::as_u64)
                == Some(DNS_RCODE_SERVFAIL)
        }
        other => other.eq_ignore_ascii_case("servfail"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread::{self, JoinHandle};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn socket_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dpi-resolved-{}-{}-{name}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        path
    }

    /// Answers one request with `replies`, then waits for the client to hang
    /// up so a subscription window is measured, not cut short by an EOF.
    struct FakeResolved {
        path: PathBuf,
        handle: Option<JoinHandle<String>>,
    }

    impl FakeResolved {
        fn start(replies: Vec<&'static str>) -> Self {
            let path = socket_path("fake");
            let listener = UnixListener::bind(&path).expect("bind fake resolved");
            let handle = thread::spawn(move || {
                let Ok((stream, _)) = listener.accept() else {
                    return String::new();
                };
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                let mut request = String::new();
                let _ = reader.read_line(&mut request);
                let mut writer = stream;
                for reply in replies {
                    let _ = writer.write_all(reply.as_bytes());
                    let _ = writer.write_all(b"\n");
                }
                let _ = writer.flush();
                let mut sink = String::new();
                let _ = reader.read_line(&mut sink);
                request
            });
            Self {
                path,
                handle: Some(handle),
            }
        }
    }

    impl Drop for FakeResolved {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    const STATISTICS_REPLY: &str = r#"{"parameters":{"transactions":{"currentTransactions":1,"totalTransactions":620,"totalTimeouts":0,"totalTimeoutsServedStale":0,"totalFailedResponses":3,"totalFailedResponsesServedStale":0},"cache":{"size":7,"hits":10,"misses":4},"dnssec":{"secure":0,"insecure":0,"bogus":0,"indeterminate":0}}}"#;

    #[test]
    fn statistics_reads_the_cumulative_counters() {
        let server = FakeResolved::start(vec![STATISTICS_REPLY]);
        let statistics = statistics(&server.path).expect("statistics");
        assert_eq!(statistics.transactions, 620);
        assert_eq!(statistics.failed, 3);
        assert_eq!(statistics.current, 1);
        assert!(server
            .handle
            .as_ref()
            .map(|_| true)
            .unwrap_or(false));
    }

    #[test]
    fn a_window_counts_only_servfail() {
        let server = FakeResolved::start(vec![
            r#"{"parameters":{"ready":true},"continues":true}"#,
            r#"{"parameters":{"state":"success"},"continues":true}"#,
            r#"{"parameters":{"state":"success"},"continues":true}"#,
            r#"{"parameters":{"state":"rcode-failure","rcode":2},"continues":true}"#,
            r#"{"parameters":{"state":"rcode-failure","rcode":2},"continues":true}"#,
            r#"{"parameters":{"state":"rcode-failure","rcode":2},"continues":true}"#,
            r#"{"parameters":{"state":"rcode-failure","rcode":2},"continues":true}"#,
            r#"{"parameters":{"state":"rcode-failure","rcode":2},"continues":true}"#,
            r#"{"parameters":{"state":"rcode-failure","rcode":2},"continues":true}"#,
            r#"{"parameters":{"state":"rcode-failure","rcode":3},"continues":true}"#,
            r#"{"parameters":{"state":"errno","errno":110},"continues":true}"#,
            r#"{"parameters":{"state":"success"},"continues":true}"#,
        ]);
        let window = collect_window(&server.path, Duration::from_millis(120)).expect("window");
        assert_eq!(window.queries, 11);
        assert_eq!(window.servfail, 6);
        assert_eq!(window.window_secs, 0);
    }

    #[test]
    fn a_zero_window_returns_without_connecting() {
        let missing = socket_path("missing");
        let window = collect_window(&missing, Duration::ZERO).expect("zero window");
        assert_eq!(window.queries, 0);
        assert_eq!(window.servfail, 0);
    }

    #[test]
    fn a_missing_socket_is_reported() {
        let missing = socket_path("missing");
        assert!(statistics(&missing).is_err());
        assert!(collect_window(&missing, Duration::from_millis(50)).is_err());
    }
}
