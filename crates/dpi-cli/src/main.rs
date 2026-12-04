//! `dpi` — command line entry point for the DPI Inspector.
//!
//! M0 read live TCP sockets out of `NETLINK_SOCK_DIAG`; M1 added the route
//! table, the policy rules and WireGuard peer state, and ran the first
//! detectors over them. M2 added `dpi-agent`: `check` asks the socket-activated
//! agent for the WireGuard state (`CAP_NET_ADMIN`) and a systemd-resolved
//! query window (Varlink, polkit), and falls back to in-process collection
//! when the agent is not running. M3 adds the local model: `check` reads the
//! neighbour table too, packs the redacted evidence, and a command you supply
//! (`--model-cmd`) reads that pack and answers with hypotheses, which are
//! printed apart from the findings and are always speculative. M4 adds
//! `--json`: one stable document (`dpi.check/1`) so runs can be compared by
//! diff, and `scripts/local-model.sh`, the reference llama.cpp adapter.
//!
//! No packet capture, no payload inspection, and no shelling out to `ip`, `ss`
//! or `wg`: everything is decoded from the kernel or the system's own
//! interfaces.

mod inference;
mod json;
mod render;
mod sockdiag;
mod tcpinfo;

use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use dpi_agent::client::Agent;
use dpi_agent::protocol::PeerRow;
use dpi_core::detectors::{dns_servfail, syn_blackhole, udp_neighbour, wireguard as wireguard_rules};
use dpi_core::evidence::EvidencePack;
use dpi_core::{Finding, RedactionMode, Redactor, Timestamp};
use dpi_sources::caps;
use dpi_sources::{link, neighbour, route, rule, wireguard};
use json::Inference;

const DEFAULT_AGENT_SOCKET: &str = "/run/dpi/agent.sock";
const DEFAULT_DNS_WINDOW_SECS: u64 = 2;

/// Pack lines per source: the model does not need every row.
const MAX_SOCKET_LINES: usize = 8;
const MAX_NEIGHBOUR_LINES: usize = 8;
const MAX_ROUTE_LINES: usize = 4;

const USAGE: &str = "\
dpi — Linux network diagnostics

USAGE:
    dpi sockets [--redact]
    dpi routes [--redact]
    dpi rules [--redact]
    dpi check [--agent PATH | --no-agent] [--dns-window SECS]
              [--model-cmd COMMAND] [--model-timeout SECS] [--show-evidence]
              [--json]

COMMANDS:
    sockets     Live TCP sockets with per-socket tcp_info (netlink sock_diag)
    routes      IPv4 and IPv6 route tables (rtnetlink RTM_GETROUTE)
    rules       Policy routing rules (rtnetlink RTM_GETRULE)
    check       Run the detectors over the sources available to this user

OPTIONS:
    --redact            Mask addresses (/24 for IPv4, /64 for IPv6)
    --agent PATH        dpi-agent socket (default $DPI_AGENT_SOCKET or /run/dpi/agent.sock)
    --no-agent          Use this process only, even if an agent socket exists
    --dns-window SECS   Window for resolved query results via the agent (default 2)
    --show-evidence     Print the redacted evidence pack the model sees
    --json              Print one JSON document instead of the text report
    --model-cmd CMD     Run CMD as the local model (hypotheses are speculative)
    --model-timeout S   How long the model may run (default 60)
    -h, --help          Show this help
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

/// Whether a source could be read at all.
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

/// One line of the text report's source table.
struct SourceLine {
    name: &'static str,
    state: SourceState,
    detail: String,
}

/// Everything one `dpi check` observed, before it is rendered.
struct CheckReport {
    uid: u32,
    capabilities: String,
    agent: String,
    sources: Vec<SourceLine>,
    findings: Vec<Finding>,
    pack: EvidencePack,
    inference: Inference,
}

struct CheckOptions {
    dns_window_secs: u64,
    agent: Option<PathBuf>,
    no_agent: bool,
    model_cmd: Option<String>,
    model_timeout_secs: u64,
    show_evidence: bool,
    json: bool,
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    for arg in args {
        if matches!(arg.as_str(), "-h" | "--help") {
            print!("{USAGE}");
            return Ok(());
        }
    }
    let options = parse_check_options(args)?;
    let report = collect_check(&options)?;
    if options.json {
        print!(
            "{}",
            json::report(&report.findings, &report.pack, &report.inference)
        );
    } else {
        print_human(&report, &options);
    }
    Ok(())
}

/// Collects the observations and runs the detectors and the model, without
/// printing: the same report feeds the text output and the JSON document.
fn collect_check(options: &CheckOptions) -> Result<CheckReport, String> {
    let observed_at = Timestamp::now();
    let labels = Redactor::new(RedactionMode::Hashed);
    let local_capabilities = caps::Capabilities::read()
        .map_err(|error| format!("cannot read /proc/self/status: {error}"))?;

    let mut findings: Vec<Finding> = Vec::new();

    let mut socket_rows = Vec::new();
    let mut socket_note = None;
    for family in [sockdiag::AF_INET, sockdiag::AF_INET6] {
        match sockdiag::dump_tcp(family) {
            Ok(mut rows) => socket_rows.append(&mut rows),
            Err(error) => socket_note = Some(format!("address family {family}: {error}")),
        }
    }
    socket_rows.sort_by_key(|row| (row.state, row.remote.port(), row.local.port()));

    let mut udp_rows = Vec::new();
    let mut udp_note = None;
    for family in [sockdiag::AF_INET, sockdiag::AF_INET6] {
        match sockdiag::dump_udp(family) {
            Ok(mut rows) => udp_rows.append(&mut rows),
            Err(error) => udp_note = Some(format!("address family {family}: {error}")),
        }
    }
    udp_rows.sort_by_key(|row| (row.state, row.remote.port(), row.local.port()));

    let mut route_rows = Vec::new();
    let mut route_note = None;
    for family in [route::AF_INET, route::AF_INET6] {
        match route::dump(family) {
            Ok(mut rows) => route_rows.append(&mut rows),
            Err(error) => route_note = Some(format!("address family {family}: {error}")),
        }
    }

    let mut neighbour_rows = Vec::new();
    let mut neighbour_note = None;
    for family in [route::AF_INET, route::AF_INET6] {
        match neighbour::dump(family) {
            Ok(mut rows) => neighbour_rows.append(&mut rows),
            Err(error) => neighbour_note = Some(format!("address family {family}: {error}")),
        }
    }

    let pending = socket_rows
        .iter()
        .filter(|row| row.state == sockdiag::TCP_SYN_SENT)
        .count();

    let (mut agent, agent_line) = connect_agent(options);

    let wireguard_source = match &mut agent {
        Some(agent) => match agent.wireguard() {
            Ok(peers) => WireguardSource::Agent(peers),
            Err(error) => WireguardSource::Unavailable(format!("agent: {error}")),
        },
        None => match wireguard::dump() {
            Ok(devices) => WireguardSource::Devices(devices),
            Err(error) => WireguardSource::Unavailable(wireguard_detail(&error)),
        },
    };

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

    let (wireguard_state, wireguard_detail) = match &wireguard_source {
        WireguardSource::Agent(rows) => {
            let devices: BTreeSet<&str> = rows.iter().map(|row| row.device.as_str()).collect();
            let peers: Vec<wireguard_rules::Peer> = rows
                .iter()
                .map(|row| agent_peer(row, observed_at))
                .collect();
            findings.extend(wireguard_rules::evaluate(&peers));
            (
                SourceState::Ok,
                format!("{} devices, {} peers", devices.len(), rows.len()),
            )
        }
        WireguardSource::Devices(devices) => {
            let mut peers = Vec::new();
            for device in devices {
                for (index, peer) in device.peers.iter().enumerate() {
                    peers.push(wireguard_rules::Peer {
                        name: format!("{}#{index}", device.name),
                        last_handshake: peer.last_handshake_secs.map(Timestamp::from_secs),
                        tx_bytes: peer.tx_bytes,
                        rx_bytes: peer.rx_bytes,
                        observed_at,
                    });
                }
            }
            findings.extend(wireguard_rules::evaluate(&peers));
            (
                SourceState::Ok,
                format!("{} devices, {} peers", devices.len(), peers.len()),
            )
        }
        WireguardSource::Unavailable(detail) => (SourceState::Unavailable, detail.clone()),
    };

    let endpoints = vpn_endpoints(&labels, &udp_rows, &route_rows, &neighbour_rows, observed_at);
    findings.extend(udp_neighbour::evaluate(
        &endpoints.values().cloned().collect::<Vec<_>>(),
    ));

    let dns = match &mut agent {
        Some(agent) if options.dns_window_secs > 0 => agent
            .dns(options.dns_window_secs)
            .map_err(|error| format!("agent: {error}")),
        Some(_) => Err("collection disabled (--dns-window 0)".to_owned()),
        None => Err(
            "no agent: start dpi-agent.service to collect systemd-resolved statistics".to_owned(),
        ),
    };

    let (dns_state, dns_detail) = match &dns {
        Ok(report) => {
            let mut detail = format!(
                "{} queries, {} SERVFAIL in {}s",
                report.queries, report.servfail, report.window_secs
            );
            if let Some(statistics) = report.statistics {
                detail.push_str(&format!(
                    " · resolved since start: {} transactions, {} failed responses",
                    statistics.transactions, statistics.failed
                ));
            }
            findings.extend(dns_servfail::evaluate(&dns_servfail::DnsWindow {
                resolver: "resolver:systemd-resolved".to_owned(),
                queries: report.queries,
                servfail: report.servfail,
                window_secs: report.window_secs,
                observed_at,
            }));
            (SourceState::Ok, detail)
        }
        Err(detail) => (SourceState::Unavailable, detail.clone()),
    };

    findings.sort_by(|left, right| {
        right
            .severity()
            .cmp(&left.severity())
            .then(left.layer().cmp(&right.layer()))
            .then(left.id().cmp(right.id()))
    });

    let socket_state = if socket_note.is_some() {
        SourceState::Partial
    } else {
        SourceState::Ok
    };
    let udp_state = if udp_note.is_some() {
        SourceState::Partial
    } else {
        SourceState::Ok
    };
    let route_state = if route_note.is_some() {
        SourceState::Partial
    } else {
        SourceState::Ok
    };
    let neighbours_state = if neighbour_note.is_some() {
        SourceState::Partial
    } else {
        SourceState::Ok
    };

    let mut sources = Vec::new();
    sources.push(SourceLine {
        name: "sockets",
        state: socket_state,
        detail: match &socket_note {
            None => format!("{} rows, {pending} in SYN_SENT", socket_rows.len()),
            Some(note) => format!("{} rows, {pending} in SYN_SENT ({note})", socket_rows.len()),
        },
    });

    let udp_connected = udp_rows
        .iter()
        .filter(|row| row.state == sockdiag::TCP_ESTABLISHED)
        .count();
    let udp_vpn = endpoints.len();
    sources.push(SourceLine {
        name: "udp",
        state: udp_state,
        detail: match &udp_note {
            None => format!("{udp_connected} connected, {udp_vpn} vpn"),
            Some(note) => format!("{udp_connected} connected, {udp_vpn} vpn ({note})"),
        },
    });

    sources.push(SourceLine {
        name: "routes",
        state: route_state,
        detail: match &route_note {
            None => format!("{} rows", route_rows.len()),
            Some(note) => format!("{} rows ({note})", route_rows.len()),
        },
    });

    sources.push(SourceLine {
        name: "neighbours",
        state: neighbours_state,
        detail: match &neighbour_note {
            None => format!("{} entries", neighbour_rows.len()),
            Some(note) => format!("{} entries ({note})", neighbour_rows.len()),
        },
    });

    sources.push(SourceLine {
        name: "wireguard",
        state: wireguard_state,
        detail: wireguard_detail.clone(),
    });
    sources.push(SourceLine {
        name: "dns",
        state: dns_state,
        detail: dns_detail.clone(),
    });

    let interfaces = interface_names();
    let source_summary = format!(
        "sources sockets={} udp={} routes={} neighbours={} wireguard={} dns={}",
        socket_state.label(),
        udp_state.label(),
        route_state.label(),
        neighbours_state.label(),
        wireguard_state.label(),
        dns_state.label(),
    );
    let pack = EvidencePack::new(evidence_lines(
        &labels,
        &source_summary,
        &socket_rows,
        &endpoints,
        &route_rows,
        &neighbour_rows,
        &interfaces,
        &wireguard_source,
        &dns,
    ));

    let inference = match &options.model_cmd {
        Some(command) => {
            let config = inference::Config {
                command: command.clone(),
                timeout: Duration::from_secs(options.model_timeout_secs),
            };
            match inference::run(&pack, &config) {
                Ok(reply) => Inference::Ok(reply),
                Err(detail) => Inference::Unavailable(detail),
            }
        }
        None => Inference::NotRun,
    };

    Ok(CheckReport {
        uid: current_uid(),
        capabilities: local_capabilities.summary(),
        agent: agent_line,
        sources,
        findings,
        pack,
        inference,
    })
}

fn print_human(report: &CheckReport, options: &CheckOptions) {
    println!(
        "dpi check · uid {} · local capabilities: {}",
        report.uid, report.capabilities
    );
    println!("{}", report.agent);
    println!();
    println!("sources");
    for source in &report.sources {
        print_source(source.name, source.state, &source.detail);
    }
    println!();
    print!("{}", render::findings(&report.findings));
    if options.show_evidence {
        println!();
        print!("{}", render::evidence(&report.pack));
    }
    println!();
    match &report.inference {
        Inference::Ok(reply) => print!("{}", render::hypotheses(reply)),
        Inference::Unavailable(detail) => println!("inferred · unavailable: {detail}"),
        Inference::NotRun => {
            println!("inferred · not run (pass --model-cmd to ask a local model)")
        }
    }
}

enum WireguardSource {
    /// Peers the agent read with `CAP_NET_ADMIN`.
    Agent(Vec<PeerRow>),
    /// Devices this process read itself.
    Devices(Vec<wireguard::Device>),
    Unavailable(String),
}

fn connect_agent(options: &CheckOptions) -> (Option<Agent>, String) {
    if options.no_agent {
        return (None, "agent disabled (--no-agent)".to_owned());
    }
    let path = options.agent.clone().unwrap_or_else(agent_socket);
    match Agent::connect(&path) {
        Ok(mut agent) => {
            let detail = match agent.capabilities() {
                Ok(capabilities) => format!(
                    "agent {} · effective {} · ambient {}",
                    path.display(),
                    capabilities.summary(),
                    capabilities.ambient_summary()
                ),
                Err(error) => {
                    format!("agent {} · capabilities unavailable ({error})", path.display())
                }
            };
            (Some(agent), detail)
        }
        Err(error) => (
            None,
            format!("agent not connected: {}: {error}", path.display()),
        ),
    }
}

fn agent_socket() -> PathBuf {
    std::env::var_os("DPI_AGENT_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_AGENT_SOCKET))
}

fn agent_peer(row: &PeerRow, observed_at: Timestamp) -> wireguard_rules::Peer {
    wireguard_rules::Peer {
        name: format!("{}#{}", row.device, row.index),
        last_handshake: row.last_handshake_secs.map(Timestamp::from_secs),
        tx_bytes: row.tx_bytes,
        rx_bytes: row.rx_bytes,
        observed_at,
    }
}

fn parse_check_options(args: &[String]) -> Result<CheckOptions, String> {
    let mut options = CheckOptions {
        dns_window_secs: DEFAULT_DNS_WINDOW_SECS,
        agent: None,
        no_agent: false,
        model_cmd: None,
        model_timeout_secs: inference::DEFAULT_TIMEOUT_SECS,
        show_evidence: false,
        json: false,
    };
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--dns-window" => {
                let value = args
                    .get(index + 1)
                    .ok_or("--dns-window needs a value".to_owned())?;
                options.dns_window_secs = value.parse().map_err(|_| {
                    format!("--dns-window takes whole seconds, not {value:?}")
                })?;
                index += 2;
            }
            "--agent" => {
                let value = args
                    .get(index + 1)
                    .ok_or("--agent needs a path".to_owned())?;
                options.agent = Some(PathBuf::from(value));
                index += 2;
            }
            "--no-agent" => {
                options.no_agent = true;
                index += 1;
            }
            "--model-cmd" => {
                let value = args
                    .get(index + 1)
                    .ok_or("--model-cmd needs a command".to_owned())?;
                options.model_cmd = Some(value.clone());
                index += 2;
            }
            "--model-timeout" => {
                let value = args
                    .get(index + 1)
                    .ok_or("--model-timeout needs a value".to_owned())?;
                options.model_timeout_secs = value.parse().map_err(|_| {
                    format!("--model-timeout takes whole seconds, not {value:?}")
                })?;
                index += 2;
            }
            "--show-evidence" => {
                options.show_evidence = true;
                index += 1;
            }
            "--json" => {
                options.json = true;
                index += 1;
            }
            other => return Err(format!("unknown option {other:?} (try `dpi check --help`)")),
        }
    }
    Ok(options)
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

/// The output interface and next-hop address for `address`, from the main
/// table. An on-link destination is its own next hop.
fn next_hop(routes: &[route::RouteRow], address: IpAddr) -> Option<(u32, IpAddr)> {
    let mut best: Option<&route::RouteRow> = None;
    for row in routes.iter().filter(|row| {
        row.table == route::RT_TABLE_MAIN
            && row.kind == route::RTN_UNICAST
            && row.destination.contains(address)
    }) {
        let better = match best {
            None => true,
            Some(seen) => {
                row.destination.length() > seen.destination.length()
                    || (row.destination.length() == seen.destination.length()
                        && row.metric < seen.metric)
            }
        };
        if better {
            best = Some(row);
        }
    }
    best.map(|row| (row.output_interface, row.gateway.unwrap_or(address)))
}

/// The connected VPN-role UDP peers, keyed by their redacted label so two
/// sockets to the same peer become one endpoint.
fn vpn_endpoints(
    labels: &Redactor,
    udp_rows: &[sockdiag::SocketRow],
    route_rows: &[route::RouteRow],
    neighbour_rows: &[neighbour::NeighbourRow],
    observed_at: Timestamp,
) -> BTreeMap<String, udp_neighbour::UdpEndpoint> {
    let mut endpoints: BTreeMap<String, udp_neighbour::UdpEndpoint> = BTreeMap::new();
    for row in udp_rows {
        if row.state != sockdiag::TCP_ESTABLISHED || row.remote.port() == 0 {
            continue;
        }
        let role = labels.endpoint("udp", row.remote.port());
        if !role.starts_with("vpn:") {
            continue;
        }
        let endpoint = format!("{role}@{}", labels.ip(row.remote.ip()));
        let next = next_hop(route_rows, row.remote.ip());
        let neighbour_state = next.and_then(|(interface, gateway)| {
            neighbour_rows
                .iter()
                .find(|entry| entry.interface == interface && entry.destination == gateway)
                .map(|entry| entry.state)
        });
        let candidate = udp_neighbour::UdpEndpoint {
            endpoint: endpoint.clone(),
            routed: next.is_some(),
            neighbour_state,
            observed_at,
        };
        match endpoints.entry(endpoint) {
            Entry::Occupied(mut occupied) => {
                if occupied.get().neighbour_state.is_none() && neighbour_state.is_some() {
                    occupied.insert(candidate);
                }
            }
            Entry::Vacant(vacant) => {
                vacant.insert(candidate);
            }
        }
    }
    endpoints
}

/// The pack lines, in the order the model reads them.
#[allow(clippy::too_many_arguments)]
fn evidence_lines(
    labels: &Redactor,
    source_summary: &str,
    socket_rows: &[sockdiag::SocketRow],
    endpoints: &BTreeMap<String, udp_neighbour::UdpEndpoint>,
    route_rows: &[route::RouteRow],
    neighbour_rows: &[neighbour::NeighbourRow],
    interfaces: &HashMap<u32, String>,
    wireguard_source: &WireguardSource,
    dns: &Result<dpi_agent::client::Report, String>,
) -> Vec<String> {
    let mut lines = vec![source_summary.to_owned()];

    for row in socket_rows.iter().take(MAX_SOCKET_LINES) {
        let mut line = format!(
            "tcp {} peer={} rq={} wq={}",
            render::state_name(row.state),
            labels.endpoint("tcp", row.remote.port()),
            row.rqueue,
            row.wqueue
        );
        if let Some(info) = &row.tcp {
            line.push_str(&format!(
                " rtt={:.1}ms retrans={} rto={}ms",
                info.rtt_us as f64 / 1000.0,
                info.total_retrans,
                info.rto_us / 1000
            ));
        }
        lines.push(line);
    }

    for endpoint in endpoints.values() {
        lines.push(format!(
            "udp {} routed={} neighbour={}",
            endpoint.endpoint,
            if endpoint.routed { "yes" } else { "no" },
            match endpoint.neighbour_state {
                Some(state) => render::neighbour_state_name(state),
                None => "none",
            }
        ));
    }

    let mut defaults: Vec<&route::RouteRow> = route_rows
        .iter()
        .filter(|row| row.table == route::RT_TABLE_MAIN && row.destination.length() == 0)
        .collect();
    defaults.sort_by_key(|row| row.metric);
    for row in defaults.into_iter().take(MAX_ROUTE_LINES) {
        lines.push(format!(
            "route default via={} dev={} metric={}",
            row.gateway
                .map(|gateway| labels.ip(gateway))
                .unwrap_or_else(|| "on-link".to_owned()),
            render::interface_label(row.output_interface, interfaces),
            row.metric
        ));
    }

    // Loopback and point-to-point entries never resolve anything, so they
    // are noise in a prompt. Static entries stay: they explain a next hop.
    let mut neighbours: Vec<&neighbour::NeighbourRow> = neighbour_rows
        .iter()
        .filter(|row| row.state & neighbour::NUD_NOARP == 0)
        .collect();
    neighbours.sort_by_key(|row| (row.interface, row.destination));
    for row in neighbours.into_iter().take(MAX_NEIGHBOUR_LINES) {
        lines.push(format!(
            "neighbour {} dev={} state={}",
            labels.ip(row.destination),
            render::interface_label(row.interface, interfaces),
            render::neighbour_state_name(row.state)
        ));
    }

    lines.extend(wireguard_pack_lines(wireguard_source));

    match dns {
        Ok(report) => {
            lines.push(format!(
                "dns {} queries, {} servfail in {}s",
                report.queries, report.servfail, report.window_secs
            ));
            if let Some(statistics) = report.statistics {
                lines.push(format!(
                    "resolved {} transactions, {} failed since start",
                    statistics.transactions, statistics.failed
                ));
            }
        }
        Err(detail) => lines.push(format!("dns unavailable: {detail}")),
    }

    lines
}

fn wireguard_pack_lines(source: &WireguardSource) -> Vec<String> {
    let mut lines = Vec::new();
    match source {
        WireguardSource::Agent(rows) => {
            for row in rows {
                lines.push(wireguard_pack_line(
                    &format!("{}#{}", row.device, row.index),
                    row.last_handshake_secs,
                    row.tx_bytes,
                    row.rx_bytes,
                ));
            }
        }
        WireguardSource::Devices(devices) => {
            for device in devices {
                for (index, peer) in device.peers.iter().enumerate() {
                    lines.push(wireguard_pack_line(
                        &format!("{}#{index}", device.name),
                        peer.last_handshake_secs,
                        peer.tx_bytes,
                        peer.rx_bytes,
                    ));
                }
            }
        }
        WireguardSource::Unavailable(detail) => {
            lines.push(format!("wireguard unavailable: {detail}"));
        }
    }
    lines
}

fn wireguard_pack_line(
    peer: &str,
    last_handshake_secs: Option<u64>,
    tx_bytes: u64,
    rx_bytes: u64,
) -> String {
    let last = match last_handshake_secs {
        Some(secs) => format!("{secs}s"),
        None => "never".to_owned(),
    };
    format!("wireguard {peer} tx={tx_bytes} rx={rx_bytes} last_handshake={last}")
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

fn current_uid() -> u32 {
    // SAFETY: getuid(2) has no preconditions and cannot fail.
    unsafe { libc::getuid() }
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

    fn route_row(
        destination: &str,
        gateway: Option<&str>,
        interface: u32,
        metric: u32,
    ) -> route::RouteRow {
        route::RouteRow {
            gateway: gateway.map(|gateway| gateway.parse().unwrap()),
            output_interface: interface,
            metric,
            ..row(destination, route::RTN_UNICAST, route::RT_TABLE_MAIN)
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

    #[test]
    fn next_hop_prefers_the_longest_prefix_then_the_lowest_metric() {
        let routes = vec![
            route_row("10.0.0.0/8", Some("10.1.1.1"), 2, 100),
            route_row("10.42.0.0/24", None, 3, 0),
            route_row("10.42.0.0/16", Some("10.42.0.254"), 4, 50),
            route_row("0.0.0.0/0", Some("192.168.1.1"), 2, 600),
        ];
        assert_eq!(
            next_hop(&routes, "10.42.0.44".parse().unwrap()),
            Some((3, "10.42.0.44".parse().unwrap()))
        );
        assert_eq!(
            next_hop(&routes, "10.9.9.9".parse().unwrap()),
            Some((2, "10.1.1.1".parse().unwrap()))
        );
        assert_eq!(
            next_hop(&routes, "203.0.113.9".parse().unwrap()),
            Some((2, "192.168.1.1".parse().unwrap()))
        );
        assert_eq!(next_hop(&[], "203.0.113.9".parse().unwrap()), None);

        let same_length = vec![
            route_row("10.0.0.0/8", Some("10.9.9.9"), 5, 600),
            route_row("10.0.0.0/8", Some("10.1.1.1"), 2, 100),
        ];
        assert_eq!(
            next_hop(&same_length, "10.42.0.44".parse().unwrap()),
            Some((2, "10.1.1.1".parse().unwrap()))
        );
    }

    #[test]
    fn only_a_vpn_udp_peer_becomes_an_endpoint() {
        let labels = Redactor::with_key(RedactionMode::Hashed, [5; 16]);
        let socket = |port: u16, state: u8| sockdiag::SocketRow {
            family: sockdiag::AF_INET,
            protocol: 17,
            state,
            local: "10.0.0.2:40000".parse().unwrap(),
            remote: format!("203.0.113.7:{port}").parse().unwrap(),
            ifindex: 2,
            uid: 1000,
            inode: 1,
            rqueue: 0,
            wqueue: 0,
            tcp: None,
        };
        let routes = vec![route_row("0.0.0.0/0", Some("192.168.1.1"), 2, 600)];
        let neighbours = vec![neighbour::NeighbourRow {
            family: route::AF_INET,
            interface: 2,
            destination: "192.168.1.1".parse().unwrap(),
            state: neighbour::NUD_FAILED,
        }];
        let observed_at = Timestamp::from_secs(1_700_000_000);

        let endpoints = vpn_endpoints(
            &labels,
            &[socket(51_820, sockdiag::TCP_ESTABLISHED), socket(443, sockdiag::TCP_ESTABLISHED)],
            &routes,
            &neighbours,
            observed_at,
        );
        assert_eq!(endpoints.len(), 1);
        let endpoint = endpoints.values().next().expect("one endpoint");
        assert!(endpoint.endpoint.starts_with("vpn:wireguard@203.0.113.0"));
        assert!(endpoint.routed);
        assert_eq!(endpoint.neighbour_state, Some(neighbour::NUD_FAILED));

        let unconnected = vpn_endpoints(&labels, &[socket(51_820, 7)], &routes, &neighbours, observed_at);
        assert!(unconnected.is_empty());
    }

    #[test]
    fn check_options_default_to_a_two_second_window() {
        let options = parse_check_options(&[]).expect("defaults");
        assert_eq!(options.dns_window_secs, DEFAULT_DNS_WINDOW_SECS);
        assert_eq!(options.agent, None);
        assert!(!options.no_agent);
        assert_eq!(options.model_cmd, None);
        assert_eq!(options.model_timeout_secs, inference::DEFAULT_TIMEOUT_SECS);
        assert!(!options.show_evidence);
        assert!(!options.json);
    }

    #[test]
    fn check_options_parse_agent_and_window() {
        let options = parse_check_options(&[
            "--agent".to_owned(),
            "/tmp/agent.sock".to_owned(),
            "--dns-window".to_owned(),
            "5".to_owned(),
        ])
        .expect("options");
        assert_eq!(options.agent, Some(PathBuf::from("/tmp/agent.sock")));
        assert_eq!(options.dns_window_secs, 5);

        assert!(parse_check_options(&["--dns-window".to_owned()]).is_err());
        assert!(parse_check_options(&["--dns-window".to_owned(), "soon".to_owned()]).is_err());
        assert!(parse_check_options(&["--watch".to_owned()]).is_err());
    }

    #[test]
    fn check_options_parse_the_model_and_evidence_flags() {
        let options = parse_check_options(&[
            "--model-cmd".to_owned(),
            "cat".to_owned(),
            "--model-timeout".to_owned(),
            "5".to_owned(),
            "--show-evidence".to_owned(),
            "--json".to_owned(),
        ])
        .expect("options");
        assert_eq!(options.model_cmd.as_deref(), Some("cat"));
        assert_eq!(options.model_timeout_secs, 5);
        assert!(options.show_evidence);
        assert!(options.json);

        assert!(parse_check_options(&["--model-cmd".to_owned()]).is_err());
        assert!(parse_check_options(&["--model-timeout".to_owned()]).is_err());
        assert!(parse_check_options(&["--model-timeout".to_owned(), "soon".to_owned()]).is_err());
    }
}
