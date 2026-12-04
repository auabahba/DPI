//! Reading this process's effective and ambient capabilities.
//!
//! `/proc/self/status` reports capability sets as hexadecimal bitmasks. Knowing
//! exactly which capabilities are held lets the tool say which diagnostics are
//! unavailable instead of silently returning partial data — an unprivileged
//! `sock_diag` dump, for instance, only contains sockets owned by the caller.
//!
//! The agent is a socket-activated service with `AmbientCapabilities=CAP_NET_ADMIN
//! CAP_BPF`, so it reports both sets: what it may use now, and what systemd
//! handed to it for later (the BPF set is held for the eBPF drop-reason
//! collector and is not used yet).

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
    pub ambient: u64,
}

impl Capabilities {
    pub fn read() -> io::Result<Self> {
        let status = fs::read_to_string("/proc/self/status")?;
        let capabilities = parse(&status).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "no parseable CapEff line in /proc/self/status",
            )
        })?;
        Ok(capabilities)
    }

    pub fn has_effective(&self, capability: u8) -> bool {
        capability < 64 && (self.effective >> capability) & 1 == 1
    }

    pub fn has_ambient(&self, capability: u8) -> bool {
        capability < 64 && (self.ambient >> capability) & 1 == 1
    }

    /// `net_admin:no net_raw:no bpf:no …`, for a one-line header.
    pub fn summary(&self) -> String {
        describe(|capability| self.has_effective(capability))
    }

    /// The same summary over the ambient set.
    pub fn ambient_summary(&self) -> String {
        describe(|capability| self.has_ambient(capability))
    }
}

fn describe(has: impl Fn(u8) -> bool) -> String {
    let mut summary = String::new();
    for (name, capability) in REPORTED {
        if !summary.is_empty() {
            summary.push(' ');
        }
        summary.push_str(name);
        summary.push(':');
        summary.push_str(if has(capability) { "yes" } else { "no" });
    }
    summary
}

fn parse(status: &str) -> Option<Capabilities> {
    let effective = value(status, "CapEff:")?;
    let ambient = value(status, "CapAmb:").unwrap_or(0);
    Some(Capabilities { effective, ambient })
}

fn value(status: &str, prefix: &str) -> Option<u64> {
    let line = status.lines().find(|line| line.starts_with(prefix))?;
    let value = line.split_once(':')?.1.trim();
    u64::from_str_radix(value, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Name:\tdpi\nUmask:\t0022\nCapInh:\t0000000000000000\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000008000001000\n";

    #[test]
    fn parses_the_effective_and_ambient_masks() {
        let capabilities = parse(SAMPLE).expect("CapEff present");
        assert_eq!(capabilities.effective, 0x1000);
        assert!(capabilities.has_effective(CAP_NET_ADMIN));
        assert!(!capabilities.has_effective(CAP_NET_RAW));
        assert!(!capabilities.has_effective(CAP_BPF));

        assert_eq!(capabilities.ambient, 0x80_0000_1000);
        assert!(capabilities.has_ambient(CAP_NET_ADMIN));
        assert!(capabilities.has_ambient(CAP_BPF));
        assert!(!capabilities.has_ambient(CAP_NET_RAW));
    }

    #[test]
    fn reports_each_known_capability_by_name() {
        let capabilities = parse(SAMPLE).expect("CapEff present");
        let effective = capabilities.summary();
        assert!(effective.starts_with("net_admin:yes net_raw:no bpf:no"));
        assert!(effective.contains("perfmon:no"));

        let ambient = capabilities.ambient_summary();
        assert!(ambient.starts_with("net_admin:yes net_raw:no bpf:yes"));
        assert!(ambient.contains("perfmon:no"));
    }

    #[test]
    fn missing_line_is_not_an_error_but_yields_none() {
        assert!(parse("Name:\tdpi\n").is_none());
        assert!(parse("CapEff:\tnot-hex\n").is_none());
    }

    #[test]
    fn an_absent_ambient_line_reads_as_empty() {
        let capabilities = parse("CapEff:\t0000000000001000\n").expect("CapEff present");
        assert_eq!(capabilities.ambient, 0);
    }

    #[test]
    fn reads_the_real_process_status() {
        // The whole point of this module: it must parse on the running kernel.
        let capabilities = Capabilities::read().expect("readable /proc/self/status");
        assert_eq!(capabilities.effective, Capabilities::read().unwrap().effective);
    }
}
