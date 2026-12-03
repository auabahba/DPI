//! `dpi` — command line entry point for the DPI Inspector.
//!
//! M0 read live TCP sockets out of `NETLINK_SOCK_DIAG`; M1 adds the route
//! table, the policy rules and WireGuard peer state, and runs the first
//! detectors over them. No packet capture, no payload inspection, and no
//! shelling out to `ip`, `ss` or `wg`: everything is decoded from the kernel.

mod caps;
mod render;
mod sockdiag;
mod tcpinfo;

use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;
use std::process::ExitCode;

use dpi_core::detectors::{syn_blackhole, wireguard as wireguard_rules};
use dpi_core::{Finding, RedactionMode, Redactor, Timestamp};
use dpi_sources::{link, route, rule, wireguard};

const USAGE: &str = "\
dpi — Linux network diagnostics

USAGE:
    dpi sockets [--redact]
    dpi routes [--redact]
    dpi rules [--redact]
    dpi check

COMMANDS:
    sockets     Live TCP sockets with per-socket tcp_info (netlink sock_diag)
    routes      IPv4 and IPv6 route tables (rtnetlink RTM_GETROUTE)
    rules       Policy routing rules (rtnetlink RTM_GETRULE)
    check       Run the detectors over the sources available to this user

OPTIONS:
    --redact    Mask addresses (/24 for IPv4, /64 for IPv6) before printing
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
        Some("routes") => cmd_routes(&args[1..]),
        Some("rules") => cmd_rules(&args[1..]),
        Some("check") => cmd_check(&args[1..]),
        Some(other) => Err(format!("unknown command {other:?} (try `dpi --help`)")),
    }
}

fn parse_redact(args: &[String], command: &str) -> Result<bool, String> {
    let mut redact = false;
    for arg in args {
        match arg.as_str() {
            "--redact" => redact = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(false);
            }
            other => return Err(format!("unknown option {other:?} (try `dpi {command} --help`)")),
        }
    }
    Ok(redact)
}

fn cmd_sockets(args: &[String]) -> Result<(), String> {
    let redact = parse_redact(args, "sockets")?;
    let capabilities = caps::Capabilities::read()
        .map_err(|error| format!("cannot read /proc/self/status: {error}"))?;
    let redactor = redact.then(|| Redactor::new(RedactionMode::Hashed));

    let mut rows = Vec::new();
    for family in [sockdiag::AF_INET, sockdiag::AF_INET6] {
        let mut found = sockdiag::dump_tcp(family)
            .map_err(|error| format!("sock_diag dump for address family {family} failed: {error}"))?;
        rows.append(&mut found);
    }
    // Established sockets first, then grouped by peer port, which clusters the
    // endpoints a VPN cares about.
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

fn cmd_routes(args: &[String]) -> Result<(), String> {
    let redact = parse_redact(args, "routes")?;
    let redactor = redact.then(|| Redactor::new(RedactionMode::Hashed));

    let mut rows = Vec::new();
    for family in [route::AF_INET, route::AF_INET6] {
        let mut found = route::dump(family)
            .map_err(|error| format!("route dump for address family {family} failed: {error}"))?;
        rows.append(&mut found);
    }
    rows.sort_by(route_order);

    if rows.is_empty() {
        println!("no routes in this network namespace");
        return Ok(());
    }

    print!("{}", render::routes(&rows, redactor.as_ref(), &interface_names()));
    println!();
    println!("{}", render::routes_summary(&rows));
    Ok(())
}

fn cmd_rules(args: &[String]) -> Result<(), String> {
    let redact = parse_redact(args, "rules")?;
    let redactor = redact.then(|| Redactor::new(RedactionMode::Hashed));

    let mut rows =
        rule::dump_all().map_err(|error| format!("policy rule dump failed: {error}"))?;
    rows.sort_by(rule_order);

    if rows.is_empty() {
        println!("no policy rules in this network namespace");
        return Ok(());
    }

    print!("{}", render::rules(&rows, redactor.as_ref()));
    println!();
    println!("{}", render::rules_summary(&rows));
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown option {other:?} (try `dpi check --help`)")),
        }
    }

    let capabilities = caps::Capabilities::read()
        .map_err(|error| format!("cannot read /proc/self/status: {error}"))?;
    let labels = Redactor::new(RedactionMode::Hashed);
    let observed_at = Timestamp::now();

    let mut socket_rows = Vec::new();
    let mut socket_note = None;
    for family in [sockdiag::AF_INET, sockdiag::AF_INET6] {
        match sockdiag::dump_tcp(family) {
            Ok(mut rows) => socket_rows.append(&mut rows),
            Err(error) => socket_note = Some(format!("address family {family}: {error}")),
        }
    }

    let mut route_rows = Vec::new();
    let mut route_note = None;
    for family in [route::AF_INET, route::AF_INET6] {
        match route::dump(family) {
            Ok(mut rows) => route_rows.append(&mut rows),
            Err(error) => route_note = Some(format!("address family {family}: {error}")),
        }
    }

    let pending = socket_rows
        .iter()
        .filter(|row| row.state == sockdiag::TCP_SYN_SENT)
        .count();

    let mut findings: Vec<Finding> = Vec::new();

    let peers: Vec<syn_blackhole::SynSentPeer> = socket_rows
        .iter()
        .filter(|row| row.state == sockdiag::TCP_SYN_SENT)
        .filter_map(|row| {
            let info = row.tcp?;
            Some(syn_blackhole::SynSentPeer {
                endpoint: labels.endpoint("tcp", row.remote.port()),
                retransmits: info.total_retrans,
                rto_us: info.rto_us,
                routed: routed(&route_rows, row.remote.ip()),
                observed_at,
            })
        })
        .collect();
    findings.extend(syn_blackhole::evaluate(&peers));

    let wireguard_state = wireguard::dump();
    if let Ok(devices) = &wireguard_state {
        let mut peers = Vec::new();
        for device in devices {
            for (index, peer) in device.peers.iter().enumerate() {
                peers.push(wireguard_rules::Peer {
                    name: format!("{}#{}", device.name, index),
                    last_handshake: peer.last_handshake_secs.map(Timestamp::from_secs),
                    tx_bytes: peer.tx_bytes,
                    rx_bytes: peer.rx_bytes,
                    observed_at,
                });
            }
        }
        findings.extend(wireguard_rules::evaluate(&peers));
    }

    findings.sort_by(|left, right| {
        right
            .severity()
            .cmp(&left.severity())
            .then(left.layer().cmp(&right.layer()))
            .then(left.id().cmp(right.id()))
    });

    println!(
        "dpi check · uid {} · effective capabilities: {}",
        current_uid(),
        capabilities.summary()
    );
    println!();
    println!("sources");

    let state = if socket_note.is_some() {
        SourceState::Partial
    } else {
        SourceState::Ok
    };
    print_source(
        "sockets",
        state,
        &match &socket_note {
            None => format!("{} rows, {pending} in SYN_SENT", socket_rows.len()),
            Some(note) => format!("{} rows, {pending} in SYN_SENT ({note})", socket_rows.len()),
        },
    );

    let state = if route_note.is_some() {
        SourceState::Partial
    } else {
        SourceState::Ok
    };
    print_source(
        "routes",
        state,
        &match &route_note {
            None => format!("{} rows", route_rows.len()),
            Some(note) => format!("{} rows ({note})", route_rows.len()),
        },
    );

    match &wireguard_state {
        Ok(devices) => {
            let peers: usize = devices.iter().map(|device| device.peers.len()).sum();
            print_source(
                "wireguard",
                SourceState::Ok,
                &format!("{} devices, {peers} peers", devices.len()),
            );
        }
        Err(error) => print_source("wireguard", SourceState::Unavailable, &wireguard_detail(error)),
    }
    print_source(
        "dns",
        SourceState::Unavailable,
        "systemd-resolved statistics are not collected yet (planned: agent over D-Bus)",
    );

    println!();
    print!("{}", render::findings(&findings));
    Ok(())
}

fn wireguard_detail(error: &std::io::Error) -> String {
    let hint = match error.raw_os_error() {
        Some(1) | Some(13) => " (reading WireGuard state needs CAP_NET_ADMIN)",
        Some(2) | Some(19) => " (the wireguard module is not loaded)",
        _ => "",
    };
    format!("{error}{hint}")
}

/// Whether the main table tells the local stack where to send `address`.
///
/// Only a unicast route counts: a black-hole or prohibit route in the main
/// table means the packet is dropped *locally*, which is a different finding
/// from a packet that leaves and is dropped later.
fn routed(routes: &[route::RouteRow], address: IpAddr) -> bool {
    routes.iter().any(|row| {
        row.table == route::RT_TABLE_MAIN
            && row.kind == route::RTN_UNICAST
            && row.destination.contains(address)
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceState {
    Ok,
    Partial,
    Unavailable,
}

impl SourceState {
    fn label(self) -> &'static str {
        match self {
            SourceState::Ok => "ok",
            SourceState::Partial => "partial",
            SourceState::Unavailable => "unavailable",
        }
    }
}

fn print_source(name: &str, state: SourceState, detail: &str) {
    println!("  {name:<10} {:<12} {detail}", state.label());
}

fn interface_names() -> HashMap<u32, String> {
    // A failed link dump only costs the names, not the rows: fall back to
    // printing indices rather than failing the command.
    link::names().unwrap_or_default()
}

fn route_order(left: &route::RouteRow, right: &route::RouteRow) -> Ordering {
    (
        left.family,
        left.table,
        left.metric,
        std::cmp::Reverse(left.destination.length()),
        left.destination.address(),
    )
        .cmp(&(
            right.family,
            right.table,
            right.metric,
            std::cmp::Reverse(right.destination.length()),
            right.destination.address(),
        ))
}

fn rule_order(left: &rule::RuleRow, right: &rule::RuleRow) -> Ordering {
    (left.family, left.priority, left.table).cmp(&(right.family, right.priority, right.table))
}

// `dpi` takes no dependency on libc: getuid(2) is the only C function it
// needs, so one extern declaration is cheaper than adding the crate back.
extern "C" {
    #[link_name = "getuid"]
    fn libc_getuid() -> u32;
}

fn current_uid() -> u32 {
    // SAFETY: getuid(2) has no preconditions and cannot fail.
    unsafe { libc_getuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dpi_sources::route::Prefix;

    fn row(destination: &str, kind: u8, table: u32) -> route::RouteRow {
        let (address, length) = destination.split_once('/').expect("prefix");
        route::RouteRow {
            family: if address.contains(':') {
                route::AF_INET6
            } else {
                route::AF_INET
            },
            table,
            destination: Prefix::new(address.parse().unwrap(), length.parse().unwrap()).unwrap(),
            gateway: None,
            output_interface: 2,
            metric: 0,
            protocol: 4,
            kind,
            multipath: 0,
        }
    }

    #[test]
    fn only_a_unicast_route_in_the_main_table_counts() {
        let routes = vec![
            row("0.0.0.0/0", route::RTN_UNICAST, route::RT_TABLE_MAIN),
            row("192.0.2.0/24", route::RTN_UNICAST, route::RT_TABLE_MAIN),
        ];
        assert!(routed(&routes, "203.0.113.9".parse().unwrap()));
        assert!(routed(&routes, "192.0.2.44".parse().unwrap()));
        assert!(!routed(&routes, "2001:db8::1".parse().unwrap()));

        let blackhole = vec![row("0.0.0.0/0", 6, route::RT_TABLE_MAIN)];
        assert!(!routed(&blackhole, "203.0.113.9".parse().unwrap()));

        let local_only = vec![row("10.0.0.0/8", route::RTN_UNICAST, 255)];
        assert!(!routed(&local_only, "10.1.2.3".parse().unwrap()));
    }
}
