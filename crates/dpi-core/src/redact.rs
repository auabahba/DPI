//! Redaction of identifying values.
//!
//! Everything that leaves the process boundary — an AI prompt, a shared
//! diagnostic bundle, a pasted log — goes through a [`Redactor`]. The default is
//! [`RedactionMode::Hashed`]: domain names become stable salted tokens, addresses
//! keep only enough prefix to preserve path context, and endpoints become role
//! labels (`vpn:wireguard` rather than `203.0.113.7:51820`).
//!
//! This is pseudonymisation, not encryption. The tokens are a keyed SipHash-2-4
//! of the normalised value: the same process produces the same token for the
//! same name, an observer without the key cannot recover the name except by
//! guessing it, and the key never leaves the machine. It is deliberately not
//! presented as a cryptographic guarantee.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What to do with identifying values before they leave the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedactionMode {
    /// Replace names with stable salted tokens and shorten addresses.
    #[default]
    Hashed,
    /// Emit values verbatim.
    ///
    /// Explicit opt-in only: never the default for anything that reaches the AI
    /// layer or a log that might be shared.
    Raw,
}

/// Turns identifying values into stable, non-reversible tokens.
#[derive(Debug, Clone)]
pub struct Redactor {
    mode: RedactionMode,
    key: [u8; 16],
}

impl Redactor {
    /// A redactor with a fresh per-process random key.
    ///
    /// Tokens are stable for the lifetime of the process but not across runs.
    /// Use [`Redactor::with_key`] when tokens must stay comparable with history
    /// written by an earlier session.
    pub fn new(mode: RedactionMode) -> Self {
        let random = RandomState::new();
        let mut key = [0u8; 16];
        let (low, high) = key.split_at_mut(8);
        for (index, half) in [low, high].into_iter().enumerate() {
            let mut hasher = random.build_hasher();
            hasher.write_u64(index as u64);
            half.copy_from_slice(&hasher.finish().to_le_bytes());
        }
        Self { mode, key }
    }

    /// A redactor with a fixed key, so tokens stay stable across runs.
    pub fn with_key(mode: RedactionMode, key: [u8; 16]) -> Self {
        Self { mode, key }
    }

    pub fn mode(&self) -> RedactionMode {
        self.mode
    }

    pub fn is_raw(&self) -> bool {
        self.mode == RedactionMode::Raw
    }

    /// Lowercases, strips one trailing dot, then hashes (or passes through in
    /// [`RedactionMode::Raw`]).
    ///
    /// DNS names are case-insensitive, so normalising first keeps the same host
    /// from producing two different tokens.
    pub fn domain(&self, name: &str) -> String {
        let normalised = normalise_domain(name);
        match self.mode {
            RedactionMode::Raw => normalised,
            RedactionMode::Hashed => {
                let tag = siphash24(&self.key, normalised.as_bytes());
                format!("d:{tag:016x}")
            }
        }
    }

    /// Keeps the network prefix and drops the host part: `/24` for IPv4,
    /// `/64` for IPv6.
    ///
    /// Enough to tell "local", "school transit" and "public internet" apart,
    /// not enough to identify a host.
    pub fn ip(&self, address: IpAddr) -> String {
        match (self.mode, address) {
            (RedactionMode::Raw, address) => address.to_string(),
            (RedactionMode::Hashed, IpAddr::V4(v4)) => {
                let octets = v4.octets();
                Ipv4Addr::new(octets[0], octets[1], octets[2], 0).to_string()
            }
            (RedactionMode::Hashed, IpAddr::V6(v6)) => {
                let segments = v6.segments();
                Ipv6Addr::new(segments[0], segments[1], segments[2], segments[3], 0, 0, 0, 0).to_string()
            }
        }
    }

    /// A role label for a transport endpoint.
    ///
    /// This is what an AI prompt should see instead of a raw `host:port`, because
    /// the role is what matters for diagnosis and the address is the thing worth
    /// not leaking.
    pub fn endpoint(&self, protocol: &str, port: u16) -> String {
        let protocol = protocol.to_ascii_lowercase();
        if self.mode == RedactionMode::Raw {
            return format!("{protocol}/{port}");
        }
        let role = match (protocol.as_str(), port) {
            ("udp", 500) => "vpn:ipsec-ike",
            ("udp", 4500) => "vpn:ipsec-nat-t",
            ("udp", 1194) => "vpn:openvpn",
            ("udp", 51820) => "vpn:wireguard",
            ("udp", 1701) => "vpn:l2tp",
            ("tcp", 1723) => "vpn:pptp",
            ("udp", 53) | ("tcp", 53) => "dns",
            ("tcp", 853) => "dns-over-tls",
            ("tcp", 443) => "https",
            ("tcp", 80) => "http",
            ("tcp", 22) => "ssh",
            ("udp", 123) => "ntp",
            _ => return format!("{protocol}/{port}"),
        };
        role.to_owned()
    }
}

fn normalise_domain(name: &str) -> String {
    let lowercased = name.trim().to_ascii_lowercase();
    lowercased.strip_suffix('.').unwrap_or(&lowercased).to_owned()
}

/// SipHash-2-4, the keyed PRF from Aumasson and Bernstein (2012).
///
/// Implemented here rather than pulled in as a dependency: it is ~40 lines, it is
/// used only for pseudonymisation, and the reference vectors below pin the
/// implementation down.
fn siphash24(key: &[u8; 16], message: &[u8]) -> u64 {
    let mut k0 = [0u8; 8];
    let mut k1 = [0u8; 8];
    k0.copy_from_slice(&key[0..8]);
    k1.copy_from_slice(&key[8..16]);
    let k0 = u64::from_le_bytes(k0);
    let k1 = u64::from_le_bytes(k1);

    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let blocks = message.len() / 8;
    for index in 0..blocks {
        let mut word = [0u8; 8];
        word.copy_from_slice(&message[index * 8..index * 8 + 8]);
        let block = u64::from_le_bytes(word);
        v3 ^= block;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= block;
    }

    let mut last = (message.len() as u64) << 56;
    for (offset, byte) in message[blocks * 8..].iter().enumerate() {
        last |= (*byte as u64) << (8 * offset);
    }
    v3 ^= last;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;

    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }

    v0 ^ v1 ^ v2 ^ v3
}

#[inline(always)]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hashed() -> Redactor {
        Redactor::with_key(RedactionMode::Hashed, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
    }

    #[test]
    fn siphash_matches_reference_vectors() {
        // Reference vectors from the SipHash paper: key 00 01 .. 0f, messages
        // 00 01 .. up to the given length.
        let key: [u8; 16] = core::array::from_fn(|index| index as u8);
        let message: Vec<u8> = (0..15).collect();
        assert_eq!(siphash24(&key, &[]), 0x726f_db47_dd0e_0e31);
        assert_eq!(siphash24(&key, &message[..1]), 0x74f8_39c5_93dc_67fd);
        assert_eq!(siphash24(&key, &message[..2]), 0x0d6c_8009_d9a9_4f5a);
        assert_eq!(siphash24(&key, &message[..3]), 0x8567_6696_d7fb_7e2d);
        // 8 and 9 exercise the block boundary, where ports typically break.
        assert_eq!(siphash24(&key, &message[..8]), 0x93f5_f579_9a93_2462);
        assert_eq!(siphash24(&key, &message[..9]), 0x9e00_82df_0ba9_e4b0);
        assert_eq!(siphash24(&key, &message[..15]), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn domains_are_normalised_before_hashing() {
        let redactor = hashed();
        let plain = redactor.domain("vpn.school.example");
        assert_eq!(redactor.domain("VPN.School.Example"), plain);
        assert_eq!(redactor.domain("vpn.school.example."), plain);
        assert_eq!(redactor.domain("  vpn.school.example  "), plain);
        assert!(plain.starts_with("d:"));
        assert_eq!(plain.len(), 18);
    }

    #[test]
    fn distinct_domains_get_distinct_tokens() {
        let redactor = hashed();
        assert_ne!(redactor.domain("a.example"), redactor.domain("b.example"));
    }

    #[test]
    fn raw_mode_passes_values_through() {
        let redactor = Redactor::with_key(RedactionMode::Raw, [7; 16]);
        assert_eq!(redactor.domain("VPN.Example."), "vpn.example");
        assert_eq!(redactor.ip("192.0.2.44".parse().unwrap()), "192.0.2.44");
        assert_eq!(redactor.endpoint("UDP", 51820), "udp/51820");
        assert!(redactor.is_raw());
    }

    #[test]
    fn addresses_keep_only_the_network_prefix() {
        let redactor = hashed();
        assert_eq!(redactor.ip("192.0.2.44".parse().unwrap()), "192.0.2.0");
        assert_eq!(redactor.ip("10.1.2.3".parse().unwrap()), "10.1.2.0");
        assert_eq!(
            redactor.ip("2001:db8:1234:5678:9abc:def0:1234:5678".parse().unwrap()),
            "2001:db8:1234:5678::"
        );
    }

    #[test]
    fn endpoints_become_roles() {
        let redactor = hashed();
        assert_eq!(redactor.endpoint("udp", 51820), "vpn:wireguard");
        assert_eq!(redactor.endpoint("UDP", 500), "vpn:ipsec-ike");
        assert_eq!(redactor.endpoint("udp", 4500), "vpn:ipsec-nat-t");
        assert_eq!(redactor.endpoint("udp", 1194), "vpn:openvpn");
        assert_eq!(redactor.endpoint("tcp", 443), "https");
        assert_eq!(redactor.endpoint("udp", 53), "dns");
        assert_eq!(redactor.endpoint("tcp", 853), "dns-over-tls");
        assert_eq!(redactor.endpoint("udp", 9999), "udp/9999");
    }

    #[test]
    fn tokens_are_stable_for_a_given_key_only() {
        let key = [9u8; 16];
        let first = Redactor::with_key(RedactionMode::Hashed, key);
        let second = Redactor::with_key(RedactionMode::Hashed, key);
        assert_eq!(first.domain("secret.example"), second.domain("secret.example"));

        let other = Redactor::with_key(RedactionMode::Hashed, [8u8; 16]);
        assert_ne!(first.domain("secret.example"), other.domain("secret.example"));
    }
}
