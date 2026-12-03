//! Terminal rendering for the socket table.

use std::net::SocketAddr;

use dpi_core::Redactor;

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
    let cells: Vec<Vec<String>> = rows.iter().map(|row| row_cells(row, redactor)).collect();

    let mut widths: Vec<usize> = HEADER.iter().map(|heading| heading.len()).collect();
    for row in &cells {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.chars().count());
        }
    }

    let mut out = String::new();
    let headings: Vec<String> = HEADER.iter().map(|heading| (*heading).to_string()).collect();
    push_row(&mut out, &headings, &widths);
    for row in &cells {
        push_row(&mut out, row, &widths);
    }
    out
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
    let host = match redactor {
        Some(redactor) => redactor.ip(address.ip()),
        None => address.ip().to_string(),
    };
    if address.is_ipv6() {
        format!("[{host}]:{}", address.port())
    } else {
        format!("{host}:{}", address.port())
    }
}

fn push_row(out: &mut String, cells: &[String], widths: &[usize]) {
    for (index, cell) in cells.iter().enumerate() {
        if index > 0 {
            out.push_str("  ");
        }
        out.push_str(cell);
        let padding = widths[index].saturating_sub(cell.chars().count());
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
        // Every column starts at the same offset in the header and in the rows.
        // The header alone may be shorter because trailing padding is trimmed.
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
}
