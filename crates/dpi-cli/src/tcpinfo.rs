//! Decoding of `struct tcp_info` as returned in the `INET_DIAG_INFO` attribute.
//!
//! Layout follows `include/uapi/linux/tcp.h`. Two properties make this safe to
//! hard-code: the kernel only ever *appends* fields to this struct, and C struct
//! alignment keeps `tcpi_rto` at offset 8 on every version (the byte at offset 7
//! is padding that later became the `app_limited` bitfield). So the offsets below
//! are stable, while the *length* of the attribute varies by kernel version —
//! which is why every read is bounded by the returned length rather than assumed.
//!
//! Decoding deliberately stops at `tcpi_delivery_rate`: the tail of the struct
//! has grown repeatedly (`tcpi_dsack_dups`, `tcpi_snd_wnd`, …) and guessing
//! offsets there would be worse than not reporting those fields.

/// Bytes needed for every required field, through `tcpi_total_retrans`.
pub const MIN_LEN: usize = 104;

const O_STATE: usize = 0;
const O_CA_STATE: usize = 1;
const O_RETRANSMITS: usize = 2;
const O_PROBES: usize = 3;
const O_BACKOFF: usize = 4;
const O_OPTIONS: usize = 5;
const O_RTO: usize = 8;
const O_ATO: usize = 12;
const O_SND_MSS: usize = 16;
const O_RCV_MSS: usize = 20;
const O_UNACKED: usize = 24;
const O_SACKED: usize = 28;
const O_LOST: usize = 32;
const O_RETRANS: usize = 36;
const O_FACKETS: usize = 40;
const O_PMTU: usize = 60;
const O_RTT: usize = 68;
const O_RTTVAR: usize = 72;
const O_SND_SSTHRESH: usize = 76;
const O_SND_CWND: usize = 80;
const O_ADVMSS: usize = 84;
const O_RCV_SPACE: usize = 96;
const O_TOTAL_RETRANS: usize = 100;
const O_PACING_RATE: usize = 104;
const O_MAX_PACING_RATE: usize = 112;
const O_BYTES_ACKED: usize = 120;
const O_BYTES_RECEIVED: usize = 128;
const O_SEGS_OUT: usize = 136;
const O_SEGS_IN: usize = 140;
const O_NOTSENT: usize = 144;
const O_MIN_RTT: usize = 148;
const O_DELIVERY_RATE: usize = 160;

/// Per-socket TCP telemetry reported by the kernel.
///
/// Fields marked optional are absent when the kernel's `tcp_info` is shorter than
/// the offset requires; `None` means "this kernel does not report it", never zero.
#[derive(Debug, Clone, Copy, PartialEq)]
#[allow(dead_code)] // kept complete so the offset tests pin the whole struct;
// the table and the detectors read a subset
pub struct TcpInfo {
    pub state: u8,
    pub ca_state: u8,
    pub retransmits: u8,
    pub probes: u8,
    pub backoff: u8,
    pub options: u8,
    pub rto_us: u32,
    pub ato_us: u32,
    pub snd_mss: u32,
    pub rcv_mss: u32,
    pub unacked: u32,
    pub sacked: u32,
    pub lost: u32,
    pub retrans: u32,
    pub fackets: u32,
    pub pmtu: u32,
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub snd_ssthresh: u32,
    pub snd_cwnd: u32,
    pub advmss: u32,
    pub rcv_space: u32,
    pub total_retrans: u32,
    pub pacing_rate: Option<u64>,
    pub max_pacing_rate: Option<u64>,
    pub bytes_acked: Option<u64>,
    pub bytes_received: Option<u64>,
    pub segs_out: Option<u32>,
    pub segs_in: Option<u32>,
    pub notsent_bytes: Option<u32>,
    pub min_rtt_us: Option<u32>,
    pub delivery_rate: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The attribute was shorter than the fields every kernel reports.
    TooShort { got: usize, need: usize },
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::TooShort { got, need } => {
                write!(formatter, "tcp_info too short: {got} bytes, need at least {need}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Decodes a `struct tcp_info`, never reading past the end of `buffer`.
pub fn decode(buffer: &[u8]) -> Result<TcpInfo, DecodeError> {
    if buffer.len() < MIN_LEN {
        return Err(DecodeError::TooShort {
            got: buffer.len(),
            need: MIN_LEN,
        });
    }

    Ok(TcpInfo {
        state: buffer[O_STATE],
        ca_state: buffer[O_CA_STATE],
        retransmits: buffer[O_RETRANSMITS],
        probes: buffer[O_PROBES],
        backoff: buffer[O_BACKOFF],
        options: buffer[O_OPTIONS],
        rto_us: ne_u32(buffer, O_RTO),
        ato_us: ne_u32(buffer, O_ATO),
        snd_mss: ne_u32(buffer, O_SND_MSS),
        rcv_mss: ne_u32(buffer, O_RCV_MSS),
        unacked: ne_u32(buffer, O_UNACKED),
        sacked: ne_u32(buffer, O_SACKED),
        lost: ne_u32(buffer, O_LOST),
        retrans: ne_u32(buffer, O_RETRANS),
        fackets: ne_u32(buffer, O_FACKETS),
        pmtu: ne_u32(buffer, O_PMTU),
        rtt_us: ne_u32(buffer, O_RTT),
        rttvar_us: ne_u32(buffer, O_RTTVAR),
        snd_ssthresh: ne_u32(buffer, O_SND_SSTHRESH),
        snd_cwnd: ne_u32(buffer, O_SND_CWND),
        advmss: ne_u32(buffer, O_ADVMSS),
        rcv_space: ne_u32(buffer, O_RCV_SPACE),
        total_retrans: ne_u32(buffer, O_TOTAL_RETRANS),
        pacing_rate: ne_u64_at(buffer, O_PACING_RATE),
        max_pacing_rate: ne_u64_at(buffer, O_MAX_PACING_RATE),
        bytes_acked: ne_u64_at(buffer, O_BYTES_ACKED),
        bytes_received: ne_u64_at(buffer, O_BYTES_RECEIVED),
        segs_out: ne_u32_at(buffer, O_SEGS_OUT),
        segs_in: ne_u32_at(buffer, O_SEGS_IN),
        notsent_bytes: ne_u32_at(buffer, O_NOTSENT),
        min_rtt_us: ne_u32_at(buffer, O_MIN_RTT),
        delivery_rate: ne_u64_at(buffer, O_DELIVERY_RATE),
    })
}

fn ne_u32(buffer: &[u8], offset: usize) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&buffer[offset..offset + 4]);
    u32::from_ne_bytes(word)
}

fn ne_u32_at(buffer: &[u8], offset: usize) -> Option<u32> {
    (buffer.len() >= offset + 4).then(|| ne_u32(buffer, offset))
}

fn ne_u64_at(buffer: &[u8], offset: usize) -> Option<u64> {
    if buffer.len() < offset + 8 {
        return None;
    }
    let mut word = [0u8; 8];
    word.copy_from_slice(&buffer[offset..offset + 8]);
    Some(u64::from_ne_bytes(word))
}

/// Builds synthetic `tcp_info` buffers for tests in this crate.
#[cfg(test)]
pub(crate) mod fixture {
    /// A realistically sized `tcp_info` (216 bytes on kernel 6.x).
    pub(crate) const FULL_LEN: usize = 216;

    pub(crate) fn buffer(len: usize, rtt_us: u32, total_retrans: u32) -> Vec<u8> {
        let mut buffer = vec![0u8; len];
        if len >= 104 {
            buffer[68..72].copy_from_slice(&rtt_us.to_ne_bytes());
            buffer[100..104].copy_from_slice(&total_retrans.to_ne_bytes());
        }
        buffer
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::buffer;
    use super::*;

    fn put_u32(target: &mut [u8], offset: usize, value: u32) {
        target[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn put_u64(target: &mut [u8], offset: usize, value: u64) {
        target[offset..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }

    #[test]
    fn decodes_a_full_struct() {
        let mut raw = vec![0u8; fixture::FULL_LEN];
        raw[O_STATE] = 1;
        raw[O_CA_STATE] = 0;
        raw[O_RETRANSMITS] = 2;
        put_u32(&mut raw, O_RTO, 200_000);
        put_u32(&mut raw, O_SND_MSS, 1_460);
        put_u32(&mut raw, O_UNACKED, 3);
        put_u32(&mut raw, O_RTT, 84_500);
        put_u32(&mut raw, O_SND_CWND, 10);
        put_u32(&mut raw, O_TOTAL_RETRANS, 4);
        put_u64(&mut raw, O_PACING_RATE, 1_000_000);
        put_u64(&mut raw, O_BYTES_ACKED, 12_345);
        put_u32(&mut raw, O_SEGS_OUT, 99);
        put_u32(&mut raw, O_MIN_RTT, 70_000);
        put_u64(&mut raw, O_DELIVERY_RATE, 500_000);

        let info = decode(&raw).expect("full struct decodes");
        assert_eq!(info.state, 1);
        assert_eq!(info.retransmits, 2);
        assert_eq!(info.rto_us, 200_000);
        assert_eq!(info.snd_mss, 1_460);
        assert_eq!(info.unacked, 3);
        assert_eq!(info.rtt_us, 84_500);
        assert_eq!(info.snd_cwnd, 10);
        assert_eq!(info.total_retrans, 4);
        assert_eq!(info.pacing_rate, Some(1_000_000));
        assert_eq!(info.bytes_acked, Some(12_345));
        assert_eq!(info.segs_out, Some(99));
        assert_eq!(info.min_rtt_us, Some(70_000));
        assert_eq!(info.delivery_rate, Some(500_000));
    }

    #[test]
    fn rejects_attributes_shorter_than_the_required_prefix() {
        let error = decode(&buffer(MIN_LEN - 1, 0, 0)).expect_err("too short");
        assert_eq!(
            error,
            DecodeError::TooShort {
                got: MIN_LEN - 1,
                need: MIN_LEN
            }
        );
    }

    #[test]
    fn absent_extended_fields_are_none_not_zero() {
        let info = decode(&buffer(MIN_LEN, 1_000, 2)).expect("minimum length decodes");
        assert_eq!(info.rtt_us, 1_000);
        assert_eq!(info.total_retrans, 2);
        assert_eq!(info.pacing_rate, None);
        assert_eq!(info.bytes_acked, None);
        assert_eq!(info.delivery_rate, None);
    }

    #[test]
    fn extended_fields_appear_at_their_own_length() {
        // 144 bytes covers segs_out and segs_in but not notsent_bytes at 144.
        let info = decode(&buffer(144, 0, 0)).expect("partial struct decodes");
        assert_eq!(info.pacing_rate, Some(0));
        assert_eq!(info.segs_out, Some(0));
        assert_eq!(info.segs_in, Some(0));
        assert_eq!(info.notsent_bytes, None);
        assert_eq!(info.delivery_rate, None);
    }
}
