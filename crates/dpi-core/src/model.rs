//! Shared value types for the diagnostic model.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::Error;

const MAX_DETECTOR_ID_LEN: usize = 64;

/// How bad a finding is.
///
/// Ordered, so callers can filter with `>=` (for example `severity >=
/// Severity::Warning`) instead of matching on variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth recording; nothing to act on.
    Info,
    /// Something is degraded or suspicious.
    Warning,
    /// A confirmed fault that is a plausible reason the connection fails.
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 3] = [Severity::Info, Severity::Warning, Severity::Critical];

    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Severity::Info),
            "warning" => Some(Severity::Warning),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Where in the stack a finding is attributed.
///
/// Ordered from the local machine outwards, which is the order diagnostics are
/// evaluated in: a layer proven healthy bounds the fault to something further
/// out, so the ordering is load-bearing rather than cosmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// Local kernel/stack: sockets, queues, routing decisions, connect errno.
    LocalStack,
    /// Local configuration: resolver config, MTU, policy rules, sysctls.
    LocalConfig,
    /// Local link: NIC, driver, Wi-Fi association, rfkill.
    LocalLink,
    /// Default gateway and first-hop reachability.
    FirstHop,
    /// Beyond the first hop: paths, filtering, path MTU.
    Path,
    /// Name resolution: the local resolver or the servers it asks.
    Resolver,
    /// The remote endpoint or the tunnel peer.
    Remote,
}

impl Layer {
    pub const ALL: [Layer; 7] = [
        Layer::LocalStack,
        Layer::LocalConfig,
        Layer::LocalLink,
        Layer::FirstHop,
        Layer::Path,
        Layer::Resolver,
        Layer::Remote,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Layer::LocalStack => "local_stack",
            Layer::LocalConfig => "local_config",
            Layer::LocalLink => "local_link",
            Layer::FirstHop => "first_hop",
            Layer::Path => "path",
            Layer::Resolver => "resolver",
            Layer::Remote => "remote",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "local_stack" => Some(Layer::LocalStack),
            "local_config" => Some(Layer::LocalConfig),
            "local_link" => Some(Layer::LocalLink),
            "first_hop" => Some(Layer::FirstHop),
            "path" => Some(Layer::Path),
            "resolver" => Some(Layer::Resolver),
            "remote" => Some(Layer::Remote),
            _ => None,
        }
    }

    /// True for the layers that belong to this machine.
    pub const fn is_local(self) -> bool {
        matches!(self, Layer::LocalStack | Layer::LocalConfig | Layer::LocalLink)
    }
}

impl fmt::Display for Layer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Stable identifier of the rule that produced a finding, e.g.
/// `tcp.retransmit_storm`.
///
/// Lowercase, namespaced and free of whitespace so ids stay comparable across
/// releases and are safe to put in a log or an AI prompt.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DetectorId(String);

impl DetectorId {
    pub fn new(raw: &str) -> Result<Self, Error> {
        let valid = !raw.is_empty()
            && raw.len() <= MAX_DETECTOR_ID_LEN
            && raw.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
            })
            && !raw.starts_with('.')
            && !raw.ends_with('.')
            && !raw.contains("..");
        if valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Error::InvalidDetectorId(raw.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DetectorId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Microseconds since the Unix epoch, UTC.
///
/// Coarse and wall-clock based: good enough to order findings and to show the
/// user when something happened, not for measuring intervals inside the kernel
/// (those use the monotonic clock at the collection layer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(u64);

impl Timestamp {
    pub const fn from_micros(micros: u64) -> Self {
        Self(micros)
    }

    pub const fn from_secs(seconds: u64) -> Self {
        Self(seconds * 1_000_000)
    }

    pub const fn micros(self) -> u64 {
        self.0
    }

    /// The current wall-clock time.
    ///
    /// This is the only clock read in the whole crate; every rule that consumes
    /// a [`Timestamp`] treats it as an opaque value.
    pub fn now() -> Self {
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_micros() as u64)
            .unwrap_or(0);
        Self(micros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detector_id_accepts_namespaced_lowercase() {
        let id = DetectorId::new("tcp.retransmit_storm").expect("valid detector id");
        assert_eq!(id.as_str(), "tcp.retransmit_storm");
        assert_eq!(id.to_string(), "tcp.retransmit_storm");
    }

    #[test]
    fn detector_id_rejects_malformed_names() {
        for bad in [
            "",
            "TCP.Retransmit",
            ".leading",
            "trailing.",
            "double..dot",
            "with space",
            "semi;colon",
        ] {
            assert!(DetectorId::new(bad).is_err(), "expected {bad:?} to be rejected");
        }
        assert!(DetectorId::new(&"a".repeat(64)).is_ok());
        assert!(DetectorId::new(&"a".repeat(65)).is_err());
    }

    #[test]
    fn severity_and_layer_ordering_is_outward() {
        assert!(Severity::Info < Severity::Warning);
        assert!(Severity::Warning < Severity::Critical);
        assert!(Layer::LocalStack < Layer::LocalConfig);
        assert!(Layer::Path < Layer::Resolver);
        assert!(Layer::Resolver < Layer::Remote);
    }

    #[test]
    fn layer_round_trips_and_classifies_locality() {
        for layer in Layer::ALL {
            assert_eq!(Layer::parse(layer.as_str()), Some(layer));
        }
        assert_eq!(Layer::ALL.len(), 7);
        assert!(Layer::LocalLink.is_local());
        assert!(!Layer::Resolver.is_local());
        assert!(!Layer::Remote.is_local());
    }

    #[test]
    fn severity_round_trips() {
        for severity in Severity::ALL {
            assert_eq!(Severity::parse(severity.as_str()), Some(severity));
        }
        assert_eq!(Severity::parse("fatal"), None);
    }

    #[test]
    fn timestamp_converts_to_micros() {
        assert_eq!(Timestamp::from_secs(2).micros(), 2_000_000);
        assert_eq!(Timestamp::from_micros(1_500_000).micros(), 1_500_000);
        assert!(Timestamp::now().micros() > 0);
    }
}
