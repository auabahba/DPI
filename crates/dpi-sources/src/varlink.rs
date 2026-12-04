//! The Varlink client for systemd's monitor socket.
//!
//! Varlink is JSON messages, one per line, over a unix stream socket. A request
//! carries a method name and parameters; `more` asks for a subscription. Every
//! reply carries parameters or an error, and `continues` says whether the
//! subscription is still live. There is no SASL here: systemd only authenticates
//! through polkit, per method.
//!
//! This module owns the framing only. What a reply *means* belongs to
//! [`crate::resolved`].

use std::fmt;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::json::{self, Value};

/// A reply line larger than this is not a monitor message; refusing it keeps a
/// broken peer from growing the buffer without bound.
pub const MAX_REPLY_LEN: usize = 1 << 20;

/// How long one reply may take when the caller does not set a window.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Parse(json::ParseError),
    Protocol(&'static str),
    Remote {
        id: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(error) => write!(formatter, "unix socket: {error}"),
            Error::Parse(error) => write!(formatter, "invalid JSON: {error}"),
            Error::Protocol(message) => write!(formatter, "varlink protocol: {message}"),
            Error::Remote { id } => write!(formatter, "systemd error: {id}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(error) => Some(error),
            Error::Parse(error) => Some(error),
            _ => None,
        }
    }
}

/// One connection to a Varlink socket.
#[derive(Debug)]
pub struct Connection {
    path: PathBuf,
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl Connection {
    pub fn connect(path: &Path) -> Result<Self, Error> {
        let stream = UnixStream::connect(path).map_err(Error::Io)?;
        let writer = stream.try_clone().map_err(Error::Io)?;
        Ok(Self {
            path: path.to_owned(),
            reader: BufReader::new(stream),
            writer,
        })
    }

    /// Calls a method once and returns the reply's parameters.
    pub fn call(&mut self, method: &str) -> Result<Value, Error> {
        self.send(method, false)?;
        match self.next_reply(DEFAULT_TIMEOUT)? {
            Some(reply) => Ok(reply),
            None => Err(Error::Protocol("no reply")),
        }
    }

    /// Subscribes to a method; replies arrive through [`Self::next_reply`].
    pub fn subscribe(&mut self, method: &str) -> Result<(), Error> {
        self.send(method, true)
    }

    /// Waits up to `timeout` for one reply.
    ///
    /// `Ok(None)` means the server did not answer in time or closed the
    /// connection: the caller decides whether that ends its window.
    pub fn next_reply(&mut self, timeout: Duration) -> Result<Option<Value>, Error> {
        self.reader
            .get_ref()
            .set_read_timeout(Some(timeout))
            .map_err(Error::Io)?;

        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None)
            }
            Err(error) => return Err(Error::Io(error)),
        }
        if line.len() > MAX_REPLY_LEN {
            return Err(Error::Protocol("reply is too large"));
        }

        let value = json::parse(line.trim_end_matches('\n')).map_err(Error::Parse)?;
        if let Some(id) = value.get("error").and_then(Value::as_str) {
            return Err(Error::Remote { id: id.to_owned() });
        }
        Ok(Some(value))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn send(&mut self, method: &str, more: bool) -> Result<(), Error> {
        let request = format!(
            "{{\"method\":\"{method}\",\"parameters\":{{\"allowInteractiveAuthentication\":false}},\"more\":{more}}}\n"
        );
        self.writer
            .write_all(request.as_bytes())
            .and_then(|()| self.writer.flush())
            .map_err(Error::Io)
    }
}

/// Whether a reply says more messages are coming. A plain call omits it.
pub fn continues(reply: &Value) -> bool {
    reply
        .get("continues")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use std::os::unix::net::UnixListener;
    use std::thread::{self, JoinHandle};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn socket_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dpi-varlink-{}-{}-{name}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        path
    }

    /// A one-shot server that answers whatever request it receives with
    /// `replies`, then keeps the connection open until the client hangs up.
    struct FakeServer {
        path: PathBuf,
        handle: Option<JoinHandle<()>>,
    }

    impl FakeServer {
        fn start(replies: Vec<&'static str>) -> Self {
            let path = socket_path("fake");
            let listener = UnixListener::bind(&path).expect("bind fake server");
            let handle = thread::spawn(move || {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                let mut request = String::new();
                let _ = reader.read_line(&mut request);
                let mut writer = stream;
                for reply in replies {
                    if writer.write_all(reply.as_bytes()).is_err()
                        || writer.write_all(b"\n").is_err()
                    {
                        return;
                    }
                }
                let _ = writer.flush();
                // Wait for the client to finish, so the subscription does
                // not end before the client's window does.
                let mut sink = String::new();
                let _ = reader.read_line(&mut sink);
            });
            Self {
                path,
                handle: Some(handle),
            }
        }
    }

    impl Drop for FakeServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn call_returns_the_reply_parameters() {
        let server = FakeServer::start(vec![r#"{"parameters":{"value":42}}"#]);
        let mut connection = Connection::connect(&server.path).expect("connect");
        let reply = connection.call("io.example.Method").expect("reply");
        assert_eq!(
            reply
                .get("parameters")
                .and_then(|value| value.get("value"))
                .and_then(Value::as_u64),
            Some(42)
        );
        assert!(!continues(&reply));
    }

    #[test]
    fn subscription_collects_messages_until_it_ends() {
        let server = FakeServer::start(vec![
            r#"{"parameters":{"ready":true},"continues":true}"#,
            r#"{"parameters":{"state":"success"},"continues":true}"#,
            r#"{"parameters":{"state":"rcode-failure","rcode":2},"continues":true}"#,
        ]);
        let mut connection = Connection::connect(&server.path).expect("connect");
        connection.subscribe("io.example.Monitor").expect("subscribe");

        let mut states = Vec::new();
        loop {
            match connection.next_reply(Duration::from_millis(50)).expect("reply") {
                Some(reply) => {
                    if let Some(state) = reply
                        .get("parameters")
                        .and_then(|parameters| parameters.get("state"))
                        .and_then(Value::as_str)
                    {
                        states.push(state.to_owned());
                    }
                    assert!(continues(&reply));
                }
                None => break,
            }
        }
        assert_eq!(states, ["success", "rcode-failure"]);
    }

    #[test]
    fn remote_errors_are_reported() {
        let server = FakeServer::start(vec![
            r#"{"error":"io.systemd.Resolve.Monitor.AccessDenied","parameters":{}}"#,
        ]);
        let mut connection = Connection::connect(&server.path).expect("connect");
        match connection.call("io.example.Method") {
            Err(Error::Remote { id }) => {
                assert_eq!(id, "io.systemd.Resolve.Monitor.AccessDenied")
            }
            other => panic!("expected a remote error, got {other:?}"),
        }
    }

    #[test]
    fn a_missing_socket_is_an_io_error() {
        let missing = socket_path("missing");
        match Connection::connect(&missing) {
            Err(Error::Io(error)) => assert_eq!(error.kind(), io::ErrorKind::NotFound),
            other => panic!("expected an I/O error, got {other:?}"),
        }
    }

    #[test]
    fn invalid_json_is_a_parse_error() {
        let server = FakeServer::start(vec!["not json"]);
        let mut connection = Connection::connect(&server.path).expect("connect");
        match connection.call("io.example.Method") {
            Err(Error::Parse(_)) => {}
            other => panic!("expected a parse error, got {other:?}"),
        }
    }
}
