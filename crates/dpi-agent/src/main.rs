//! `dpi-agent` — the socket-activated, privileged diagnostic helper.
//!
//! systemd starts this binary from `dpi-agent.socket` and passes the listening
//! socket as descriptor 3. The service unit grants ambient `CAP_NET_ADMIN` and
//! `CAP_BPF`; only `CAP_NET_ADMIN` is used today (WireGuard state), and both
//! are reported so `dpi check` can say what the agent can observe.
//!
//! `--socket` creates the socket itself, for containers and tests; `--once`
//! serves a single client and exits, which is what the fault-injection rig
//! uses.

#![deny(unsafe_code)]

mod activation;

use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;

use dpi_agent::server::{self, Config};
use dpi_sources::resolved;

const USAGE: &str = "\
dpi-agent — privileged diagnostic helper for dpi

USAGE:
    dpi-agent [--resolved-socket PATH]
    dpi-agent --socket PATH [--resolved-socket PATH] [--once]

systemd starts the agent from dpi-agent.socket and passes the listening
socket as fd 3 (LISTEN_FDS). --socket creates the socket itself, for
containers and tests. --once handles a single connection and exits.

The agent exposes WireGuard device state (CAP_NET_ADMIN) and
systemd-resolved statistics over Varlink. It never exposes other users'
sockets, and it never reads packet payload.
";

struct Options {
    socket: Option<String>,
    resolved_socket: Option<String>,
    once: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("dpi-agent: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(options) = parse_options(&args)? else {
        return Ok(());
    };

    let config = Config {
        resolved_socket: PathBuf::from(
            options
                .resolved_socket
                .unwrap_or_else(|| resolved::MONITOR_SOCKET.to_owned()),
        ),
    };

    let listener = match &options.socket {
        Some(path) => listen(path)?,
        None => activation::listener().map_err(|error| {
            format!("{error} (systemd sets LISTEN_FDS; otherwise pass --socket PATH)")
        })?,
    };
    serve(listener, &config, options.once)
}

fn parse_options(args: &[String]) -> Result<Option<Options>, String> {
    let mut options = Options {
        socket: None,
        resolved_socket: None,
        once: false,
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "--socket" => options.socket = Some(value(args, &mut index, "--socket")?),
            "--resolved-socket" => {
                options.resolved_socket = Some(value(args, &mut index, "--resolved-socket")?)
            }
            "--once" => {
                options.once = true;
                index += 1;
            }
            other => return Err(format!("unknown option {other:?} (try `dpi-agent --help`)")),
        }
    }
    Ok(Some(options))
}

fn value(args: &[String], index: &mut usize, option: &str) -> Result<String, String> {
    let value = args
        .get(*index + 1)
        .ok_or_else(|| format!("{option} needs a path"))?;
    *index += 2;
    Ok(value.clone())
}

fn listen(path: &str) -> Result<UnixListener, String> {
    if let Ok(metadata) = std::fs::metadata(path) {
        if !metadata.file_type().is_socket() {
            return Err(format!("{path} exists and is not a socket"));
        }
        std::fs::remove_file(path)
            .map_err(|error| format!("cannot remove the stale socket {path}: {error}"))?;
    }
    let listener =
        UnixListener::bind(path).map_err(|error| format!("cannot bind {path}: {error}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|error| format!("cannot set the mode of {path}: {error}"))?;
    Ok(listener)
}

fn serve(listener: UnixListener, config: &Config, once: bool) -> Result<(), String> {
    if once {
        let (stream, _) = listener.accept().map_err(|error| format!("accept: {error}"))?;
        return server::serve(stream, config).map_err(|error| format!("client: {error}"));
    }
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(error) = server::serve(stream, config) {
                    eprintln!("dpi-agent: client: {error}");
                }
            }
            Err(error) => return Err(format!("accept: {error}")),
        }
    }
}
