//! Terminal rendering for the socket, route, rule and finding views.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use dpi_core::evidence::EvidencePack;
use dpi_core::hypothesis;
use dpi_core::{EvidenceRef, Finding, Redactor, Severity};
use dpi_sources::route::RouteRow;
use dpi_sources::rule::RuleRow;

use crate::sockdiag::SocketRow;

const HEADER: [&str; 11] = [
    "STATE", "LOCAL", "REMOTE", "RTT", "RETR", "RTO", "CWND", "MSS", "RQ", "WQ", "UID",
];

pub fn state_name(state: u8) -> &'static str {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

pub fn table(rows: &[SocketRow], redactor: Option<&Redactor>) -> String {
    let cells = rows.iter().map(|row| row_cells(row, redactor)).collect();
    grid(&HEADER, cells)
}

pub fn summary(rows: &[SocketRow]) -> String {
    let total = rows.len();
    let established = rows.iter().filter(|row| row.state == 1).count();
    let listening = rows.iter().filter(|row| row.state == 10).count();
    let retransmitting = rows
        .iter()
        .filter(|row| row.tcp.as_ref().is_some_and(|info| info.total_retrans > 0))
        .count();
    let max_rtt = rows
        .iter()
        .filter_map(|row| row.tcp.as_ref().map(|info| info.rtt_us))
        .max()
        .unwrap_or(0);

    format!(
        "{total} TCP sockets · {established} established · {listening} listening · \
         {retransmitting} retransmitting · max rtt {:.1} ms",
        max_rtt as f64 / 1000.0
    )
}

pub fn routes(
    rows: &[RouteRow],
    redactor: Option<&Redactor>,
    interfaces: &HashMap<u32, String>,
) -> String {
    let headings = [
        "FAMILY",
        "TABLE",
        "TYPE",
        "DESTINATION",
        "GATEWAY",
        "DEV",
        "METRIC",
        "PROTO",
    ];
    let cells = rows
        .iter()
        .map(|row| {
            vec![
                family_label(row.family).to_owned(),
                row.table.to_string(),
                route_type_name(row.kind).to_owned(),
                format_prefix(row.destination.address(), row.destination.length(), redactor),
                gateway(row, redactor),
                interface_label(row.output_interface, interfaces),
                row.metric.to_string(),
                route_protocol_name(row.protocol),
            ]
        })
        .collect();
    grid(&headings, cells)
}

pub fn routes_summary(rows: &[RouteRow]) -> String {
    let mut tables: Vec<u32> = rows.iter().map(|row| row.table).collect();
    tables.sort_unstable();
    tables.dedup();
    let defaults = rows
        .iter()
        .filter(|row| row.destination.length() == 0)
        .count();
    format!(
        "{} routes · {} tables · {} default routes",
        rows.len(),
        tables.len(),
        defaults
    )
}

pub fn rules(rows: &[RuleRow], redactor: Option<&Redactor>) -> String {
    let headings = [
        "FAMILY", "PRIORITY", "TABLE", "SRC", "DST", "IIF", "OIF", "FWMARK", "ACTION",
    ];
    let cells = rows
        .iter()
        .map(|row| {
            vec![
                family_label(row.family).to_owned(),
                row.priority.to_string(),
                row.table.to_string(),
                row.source
                    .map(|prefix| format_prefix(prefix.address(), prefix.length(), redactor))
                    .unwrap_or_else(|| "all".to_owned()),
                row.destination
                    .map(|prefix| format_prefix(prefix.address(), prefix.length(), redactor))
                    .unwrap_or_else(|| "all".to_owned()),
                name_or_dash(&row.input_interface),
                name_or_dash(&row.output_interface),
                if row.fwmark == 0 {
                    "-".to_owned()
                } else {
                    format!("0x{:x}/0x{:x}", row.fwmark, row.fwmask)
                },
                rule_action_name(row.action).to_owned(),
            ]
        })
        .collect();
    grid(&headings, cells)
}

pub fn rules_summary(rows: &[RuleRow]) -> String {
    let inverted = rows.iter().filter(|row| row.invert).count();
    format!("{} policy rules · {} with `not`", rows.len(), inverted)
}

pub fn findings(findings: &[Finding]) -> String {
    let critical = findings
        .iter()
        .filter(|finding| finding.severity() == Severity::Critical)
        .count();
    let warning = findings
        .iter()
        .filter(|finding| finding.severity() == Severity::Warning)
        .count();

    if findings.is_empty() {
        return "findings · none\n".to_owned();
    }

    let mut out = format!("findings · {critical} critical · {warning} warning\n");
    for finding in findings {
        out.push_str(&format!("  {finding}\n"));
        let evidence: Vec<String> = finding.evidence().iter().map(evidence_summary).collect();
        out.push_str(&format!("    evidence: {}\n", evidence.join(" · ")));
    }
    out
}

/// One evidence reference, as the text report and the JSON document show it.
pub fn evidence_summary(evidence: &EvidenceRef) -> String {
    match evidence {
        EvidenceRef::Series { series, start, end } => {
            format!("series {series} {}..{}", seconds(*start), seconds(*end))
        }
        EvidenceRef::Reading { key, value, .. } => format!("reading {key}={value}"),
        EvidenceRef::KernelEvent { kind, value, .. } => format!("kernel_event {kind}={value}"),
    }
}

fn seconds(at: dpi_core::Timestamp) -> String {
    format!("{:.1}s", at.micros() as f64 / 1_000_000.0)
}

fn row_cells(row: &SocketRow, redactor: Option<&Redactor>) -> Vec<String> {
    let tcp = row.tcp.as_ref();
    let field = |render: fn(&crate::tcpinfo::TcpInfo) -> String| match tcp {
        Some(info) => render(info),
        None => "-".to_owned(),
    };

    vec![
        state_name(row.state).to_owned(),
        format_address(row.local, redactor),
        format_address(row.remote, redactor),
        field(|info| format!("{:.1}ms", info.rtt_us as f64 / 1000.0)),
        field(|info| info.total_retrans.to_string()),
        field(|info| format!("{}ms", info.rto_us / 1000)),
        field(|info| info.snd_cwnd.to_string()),
        field(|info| info.snd_mss.to_string()),
        row.rqueue.to_string(),
        row.wqueue.to_string(),
        row.uid.to_string(),
    ]
}

fn format_address(address: SocketAddr, redactor: Option<&Redactor>) -> String {
    let host = redacted_ip(address.ip(), redactor);
    if address.is_ipv6() {
        format!("[{host}]:{}", address.port())
    } else {
        format!("{host}:{}", address.port())
    }
}

fn format_prefix(address: IpAddr, length: u8, redactor: Option<&Redactor>) -> String {
    format!("{}/{}", redacted_ip(address, redactor), length)
}

fn redacted_ip(address: IpAddr, redactor: Option<&Redactor>) -> String {
    match redactor {
        Some(redactor) => redactor.ip(address),
        None => address.to_string(),
    }
}

fn gateway(row: &RouteRow, redactor: Option<&Redactor>) -> String {
    if row.multipath > 0 {
        return format!("multipath({})", row.multipath);
    }
    match row.gateway {
        Some(gateway) => redacted_ip(gateway, redactor),
        None => "-".to_owned(),
    }
}

pub fn interface_label(index: u32, interfaces: &HashMap<u32, String>) -> String {
    interfaces
        .get(&index)
        .cloned()
        .unwrap_or_else(|| index.to_string())
}

fn name_or_dash(name: &str) -> String {
    if name.is_empty() {
        "-".to_owned()
    } else {
        name.to_owned()
    }
}

fn family_label(family: u8) -> &'static str {
    match family {
        2 => "ipv4",
        10 => "ipv6",
        _ => "?",
    }
}

fn route_type_name(kind: u8) -> &'static str {
    match kind {
        1 => "unicast",
        2 => "local",
        3 => "broadcast",
        4 => "anycast",
        5 => "multicast",
        6 => "blackhole",
        7 => "unreachable",
        8 => "prohibit",
        9 => "throw",
        _ => "other",
    }
}

fn route_protocol_name(protocol: u8) -> String {
    match protocol {
        2 => "kernel".to_owned(),
        3 => "boot".to_owned(),
        4 => "static".to_owned(),
        8 => "redirect".to_owned(),
        9 => "ra".to_owned(),
        11 => "zebra".to_owned(),
        16 => "dhcp".to_owned(),
        42 => "babel".to_owned(),
        186 => "bgp".to_owned(),
        187 => "isis".to_owned(),
        188 => "ospf".to_owned(),
        189 => "rip".to_owned(),
        192 => "eigrp".to_owned(),
        other => other.to_string(),
    }
}

/// The state flags of a neighbour entry, most severe first.
pub fn neighbour_state_name(state: u16) -> &'static str {
    if state & 0x01 != 0 {
        "incomplete"
    } else if state & 0x20 != 0 {
        "failed"
    } else if state & 0x02 != 0 {
        "reachable"
    } else if state & 0x04 != 0 {
        "stale"
    } else if state & 0x08 != 0 {
        "delay"
    } else if state & 0x10 != 0 {
        "probe"
    } else if state & 0x40 != 0 {
        "noarp"
    } else if state & 0x80 != 0 {
        "permanent"
    } else {
        "none"
    }
}

/// The redacted pack exactly as the local model receives it.
pub fn evidence(pack: &EvidencePack) -> String {
    let mut out = format!(
        "evidence pack · {} entries · what the local model sees\n",
        pack.len()
    );
    for entry in pack.entries() {
        out.push_str(&format!("  {entry}\n"));
    }
    out
}

/// Model hypotheses, kept visibly apart from the rule findings.
pub fn hypotheses(reply: &hypothesis::Reply) -> String {
    let mut out = String::new();
    if reply.hypotheses().is_empty() {
        out.push_str("inferred · the local model returned no usable hypothesis\n");
    } else {
        let noun = if reply.hypotheses().len() == 1 {
            "hypothesis"
        } else {
            "hypotheses"
        };
        out.push_str(&format!(
            "inferred · {} {noun} from the local model · speculative, not findings\n",
            reply.hypotheses().len()
        ));
        for (index, hypothesis) in reply.hypotheses().iter().enumerate() {
            out.push_str(&format!(
                "  H{} [{}] {hypothesis}\n",
                index + 1,
                hypothesis.confidence()
            ));
            if let Some(check) = hypothesis.check() {
                out.push_str(&format!("    check: {check}\n"));
            }
        }
    }
    if let Some(detail) = reply.checks_failed() {
        out.push_str(&format!("  checks unavailable: {detail}\n"));
    }
    if reply.duplicates() > 0 {
        let noun = if reply.duplicates() == 1 {
            "line"
        } else {
            "lines"
        };
        out.push_str(&format!(
            "  collapsed: {} duplicate {noun} identical to a hypothesis above\n",
            reply.duplicates()
        ));
    }
    for rejection in reply.rejections() {
        out.push_str(&format!("  rejected: {rejection}\n"));
    }
    out
}

fn rule_action_name(action: u8) -> &'static str {
    match action {
        1 => "lookup",
        2 => "goto",
        3 => "nop",
        6 => "blackhole",
        7 => "unreachable",
        8 => "prohibit",
        _ => "other",
    }
}

fn grid(headings: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut widths: Vec<usize> = headings
        .iter()
        .map(|heading| heading.chars().count())
        .collect();
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            if index < widths.len() {
                widths[index] = widths[index].max(cell.chars().count());
            }
        }
    }

    let mut out = String::new();
    let heading_cells: Vec<String> = headings
        .iter()
        .map(|heading| (*heading).to_owned())
        .collect();
    push_row(&mut out, &heading_cells, &widths);
    for row in &rows {
        push_row(&mut out, row, &widths);
    }
    out
}

fn push_row(out: &mut String, cells: &[String], widths: &[usize]) {
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            out.push_str("  ");
        }
        out.push_str(cell);
        let width = widths.get(index).copied().unwrap_or(0);
        let padding = width.saturating_sub(cell.chars().count());
        for _ in 0..padding {
            out.push(' ');
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use dpi_core::RedactionMode;

    fn row(local: &str, remote: &str, state: u8) -> SocketRow {
        SocketRow {
            family: 2,
            protocol: 6,
            state,
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            ifindex: 2,
            uid: 1000,
            inode: 4242,
            rqueue: 0,
            wqueue: 3,
            tcp: None,
        }
    }

    #[test]
    fn names_tcp_states() {
        assert_eq!(state_name(1), "ESTABLISHED");
        assert_eq!(state_name(10), "LISTEN");
        assert_eq!(state_name(42), "UNKNOWN");
    }

    #[test]
    fn table_aligns_columns_and_marks_missing_telemetry() {
        let rows = vec![
            row("10.0.0.2:51234", "1.1.1.1:443", 1),
            row("0.0.0.0:8080", "0.0.0.0:0", 10),
        ];
        let rendered = table(&rows, None);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("STATE"));
        assert!(lines[1].starts_with("ESTABLISHED"));
        assert!(lines[2].starts_with("LISTEN"));
        assert!(lines[1].contains("1.1.1.1:443"));
        assert!(lines[1].contains(" - "));
        assert_eq!(lines[1].len(), lines[2].len());
        assert_eq!(lines[0].find("REMOTE"), lines[1].find("1.1.1.1:443"));
        assert_eq!(lines[0].find("STATE"), Some(0));
    }

    #[test]
    fn redaction_masks_addresses() {
        let rows = vec![row("192.0.2.44:51234", "203.0.113.7:443", 1)];
        let redactor = Redactor::with_key(RedactionMode::Hashed, [3; 16]);
        let rendered = table(&rows, Some(&redactor));
        assert!(rendered.contains("192.0.2.0:51234"));
        assert!(rendered.contains("203.0.113.0:443"));
        assert!(!rendered.contains("192.0.2.44"));
    }

    #[test]
    fn summary_counts_states_and_retransmissions() {
        let rows = vec![
            row("10.0.0.2:1024", "1.1.1.1:443", 1),
            row("10.0.0.2:1025", "1.1.1.1:443", 1),
            row("0.0.0.0:8080", "0.0.0.0:0", 10),
        ];
        let rendered = summary(&rows);
        assert!(rendered.starts_with("3 TCP sockets · 2 established · 1 listening"));
        assert!(rendered.contains("0 retransmitting"));
    }

    #[test]
    fn neighbour_states_prefer_the_unresolved_flags() {
        assert_eq!(neighbour_state_name(0x01), "incomplete");
        assert_eq!(neighbour_state_name(0x20), "failed");
        assert_eq!(neighbour_state_name(0x02), "reachable");
        assert_eq!(neighbour_state_name(0x40), "noarp");
        assert_eq!(neighbour_state_name(0x80), "permanent");
        assert_eq!(neighbour_state_name(0x81), "incomplete");
        assert_eq!(neighbour_state_name(0), "none");
    }

    #[test]
    fn the_pack_is_rendered_with_its_ids() {
        let pack = EvidencePack::new(vec!["a".to_owned(), "b".to_owned()]);
        let rendered = evidence(&pack);
        assert!(rendered.starts_with("evidence pack · 2 entries"));
        assert!(rendered.contains("  E1: a\n"));
        assert!(rendered.contains("  E2: b\n"));
    }

    #[test]
    fn hypotheses_are_rendered_apart_and_marked_speculative() {
        let pack = EvidencePack::new(vec!["a".to_owned()]);
        let reply = hypothesis::parse_reply(
            "HYPOTHESIS: the path filters SYNs [evidence: E1]\nHYPOTHESIS: invented [evidence: E9]",
            &pack,
        );
        let rendered = hypotheses(&reply);
        assert!(rendered.starts_with("inferred · 1 hypothesis from the local model"));
        assert!(rendered.contains("H1 [speculative] the path filters SYNs [E1]"));
        assert!(rendered.contains("rejected: unknown evidence id \"E9\""));
    }

    #[test]
    fn a_next_check_is_printed_under_its_hypothesis() {
        let pack = EvidencePack::new(vec!["a".to_owned()]);
        let reply = hypothesis::parse_reply(
            "HYPOTHESIS: the path filters SYNs [evidence: E1]\nCHECK: ss -tn state syn-sent",
            &pack,
        );
        let rendered = hypotheses(&reply);
        assert!(
            rendered.contains(
                "  H1 [speculative] the path filters SYNs [E1]\n    check: ss -tn state syn-sent\n"
            ),
            "got {rendered:?}"
        );
    }

    #[test]
    fn collapsed_duplicates_are_counted_not_printed_twice() {
        let pack = EvidencePack::new(vec!["a".to_owned()]);
        let reply = hypothesis::parse_reply(
            "HYPOTHESIS: the path filters SYNs [evidence: E1]\n\
             HYPOTHESIS: the path filters SYNs [evidence: E1]",
            &pack,
        );
        let rendered = hypotheses(&reply);
        assert_eq!(rendered.matches("the path filters SYNs").count(), 1);
        assert!(
            rendered.contains("collapsed: 1 duplicate line identical to a hypothesis above"),
            "got {rendered:?}"
        );
    }
}
