//! `tcp_info`, the per-socket TCP counters (`src/include/uapi/linux/tcp.h`).
//!
//! The kernel debugs these counters itself: a socket stuck in `SYN_SENT`
//! with growing `total_retrans` and a long `rto_us` is the signature of a
//! filtered handshake, which is a finding only these counters can prove.

pub const LEN: usize = 232;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpInfo {
    /// Current RTT estimate, microseconds.
    pub rtt_us: u32,
    /// Total retransmissions since the socket was created.
    pub total_retrans: u32,
    /// Retransmission timeout, microseconds.
    pub rto_us: u32,
    /// Congestion window, segments.
    pub snd_cwnd: u32,
    /// Maximum segment size.
    pub snd_mss: u32,
}

/// Decodes the leading fields of a `tcp_info` attribute.
pub fn parse(bytes: &[u8]) -> Option<TcpInfo> {
    if bytes.len() < LEN {
        return None;
    }
    Some(TcpInfo {
        rtt_us: ne_u32(bytes, 4),
        total_retrans: ne_u32(bytes, 24),
        rto_us: ne_u32(bytes, 32),
        snd_cwnd: ne_u32(bytes, 52),
        snd_mss: ne_u32(bytes, 56),
    })
}

fn ne_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().expect("four bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_the_counters() {
        let mut bytes = vec![0u8; LEN];
        bytes[4..8].copy_from_slice(&20_000u32.to_ne_bytes());
        bytes[24..28].copy_from_slice(&7u32.to_ne_bytes());
        bytes[52..56].copy_from_slice(&10u32.to_ne_bytes());
        let info = parse(&bytes).expect("tcp_info decodes");
        assert_eq!(info.rtt_us, 20_000);
        assert_eq!(info.total_retrans, 7);
        assert_eq!(info.snd_cwnd, 10);
    }

    #[test]
    fn rejects_a_short_attribute() {
        assert!(parse(&[0u8; 20]).is_none());
    }
}
