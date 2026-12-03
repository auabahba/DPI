//! Reading this process's effective capabilities.
//!
//! `/proc/self/status` reports capability sets as hexadecimal bitmasks. Knowing
//! exactly which capabilities are held lets the tool say which diagnostics are
//! unavailable instead of silently returning partial data — an unprivileged
//! `sock_diag` dump, for instance, only contains sockets owned by the caller.

use std::fs;
use std::io;

pub const CAP_DAC_READ_SEARCH: u8 = 2;
pub const CAP_NET_ADMIN: u8 = 12;
pub const CAP_NET_RAW: u8 = 13;
pub const CAP_SYS_PTRACE: u8 = 19;
pub const CAP_PERFMON: u8 = 38;
pub const CAP_BPF: u8 = 39;

/// The capability bits this build knows how to report on.
const REPORTED: [(&str, u8); 6] = [
    ("net_admin", CAP_NET_ADMIN),
    ("net_raw", CAP_NET_RAW),
    ("bpf", CAP_BPF),
    ("perfmon", CAP_PERFMON),
    ("dac_read_search", CAP_DAC_READ_SEARCH),
    ("sys_ptrace", CAP_SYS_PTRACE),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities {
    pub effective: u64,
}

impl Capabilities {
    pub fn read() -> io::Result<Self> {
        let status = fs::read_to_string("/proc/self/status")?;
        parse(&status).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "no parseable CapEff line in /proc/self/status",
            )
        })
    }

    pub fn has_effective(&self, capability: u8) -> bool {
        capability < 64 && (self.effective >> capability) & 1 == 1
    }

    /// `net_admin:no net_raw:no bpf:no …`, for a one-line header.
    pub fn summary(&self) -> String {
        let mut summary = String::new();
        for (name, capability) in REPORTED {
            if !summary.is_empty() {
                summary.push(' ');
            }
            summary.push_str(name);
            summary.push(':');
            summary.push_str(if self.has_effective(capability) { "yes" } else { "no" });
        }
        summary
    }
}

fn parse(status: &str) -> Option<Capabilities> {
    let line = status.lines().find(|line| line.starts_with("CapEff:"))?;
    let value = line.split_once(':')?.1.trim();
    let effective = u64::from_str_radix(value, 16).ok()?;
    Some(Capabilities { effective })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Name:\tdpi\nUmask:\t0022\nCapInh:\t0000000000000000\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\nCapBnd:\t000001ffffffffff\n";

    #[test]
    fn parses_the_effective_mask() {
        let capabilities = parse(SAMPLE).expect("CapEff present");
        assert_eq!(capabilities.effective, 0x1000);
        assert!(capabilities.has_effective(CAP_NET_ADMIN));
        assert!(!capabilities.has_effective(CAP_NET_RAW));
        assert!(!capabilities.has_effective(CAP_BPF));
    }

    #[test]
    fn reports_each_known_capability_by_name() {
        let capabilities = parse(SAMPLE).expect("CapEff present");
        let summary = capabilities.summary();
        assert!(summary.starts_with("net_admin:yes net_raw:no bpf:no"));
        assert!(summary.contains("perfmon:no"));
    }

    #[test]
    fn missing_line_is_not_an_error_but_yields_none() {
        assert!(parse("Name:\tdpi\n").is_none());
        assert!(parse("CapEff:\tnot-hex\n").is_none());
    }

    #[test]
    fn reads_the_real_process_status() {
        // The whole point of this module: it must parse on the running kernel.
        let capabilities = Capabilities::read().expect("readable /proc/self/status");
        assert_eq!(capabilities.effective, Capabilities::read().unwrap().effective);
    }
}
