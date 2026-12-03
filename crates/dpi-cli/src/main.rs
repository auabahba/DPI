//! `dpi` — command line entry point for the DPI Inspector.
//!
//! M0 scope: read live TCP sockets straight out of `NETLINK_SOCK_DIAG` with
//! per-socket `tcp_info`. No packet capture, no eBPF, no shelling out to `ss`:
//! this exists to prove the netlink and decoding layers before any detector,
//! daemon or UI is built on top of them.

mod caps;
mod render;
mod sockdiag;
mod tcpinfo;

use std::process::ExitCode;

use dpi_core::{RedactionMode, Redactor};

const USAGE: &str = "\
dpi — Linux network diagnostics

USAGE:
    dpi sockets [--redact]

COMMANDS:
    sockets     List live TCP sockets with per-socket tcp_info (netlink sock_diag)

OPTIONS:
    --redact    Mask peer addresses (/24 for IPv4, /64 for IPv6) before printing,
                for pasting output into a bug report
    -h, --help  Show this help
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("dpi: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some("sockets") => cmd_sockets(&args[1..]),
        Some(other) => Err(format!("unknown command {other:?} (try `dpi --help`)")),
    }
}

fn cmd_sockets(args: &[String]) -> Result<(), String> {
    let mut redact = false;
    for arg in args {
        match arg.as_str() {
            "--redact" => redact = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown option {other:?} (try `dpi sockets --help`)")),
        }
    }

    let capabilities =
        caps::Capabilities::read().map_err(|error| format!("cannot read /proc/self/status: {error}"))?;
    let redactor = redact.then(|| Redactor::new(RedactionMode::Hashed));

    let mut rows = Vec::new();
    for family in [sockdiag::AF_INET, sockdiag::AF_INET6] {
        let mut found = sockdiag::dump_tcp(family)
            .map_err(|error| format!("sock_diag dump for address family {family} failed: {error}"))?;
        rows.append(&mut found);
    }
    // Group by state so established sockets come first, then by peer port, which
    // clusters the endpoints a VPN cares about.
    rows.sort_by_key(|row| (row.state, row.remote.port(), row.local.port()));

    println!(
        "dpi sockets · uid {} · effective capabilities: {}",
        current_uid(),
        capabilities.summary()
    );
    if !capabilities.has_effective(caps::CAP_NET_ADMIN) {
        println!("note: without CAP_NET_ADMIN the kernel only reports sockets owned by this user.");
    }
    println!();

    if rows.is_empty() {
        println!("no TCP sockets visible");
        return Ok(());
    }

    print!("{}", render::table(&rows, redactor.as_ref()));
    println!();
    println!("{}", render::summary(&rows));
    Ok(())
}

fn current_uid() -> u32 {
    // SAFETY: getuid(2) has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}
