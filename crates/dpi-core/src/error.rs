use std::fmt;

/// Validation errors raised by the domain model.
///
/// The core never reports IO or network conditions: everything here describes a
/// malformed *value*, so a returned error is a programming or input mistake
/// rather than a diagnostic result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A detector id was empty, too long, or contained unsupported characters.
    InvalidDetectorId(String),
    /// A finding id was empty, too long, or contained whitespace/control bytes.
    InvalidFindingId(String),
    /// A summary was empty after trimming, or exceeded the UI budget.
    InvalidSummary,
    /// A `Confirmed` finding was built without any evidence attached.
    ConfirmedWithoutEvidence,
    /// More evidence references were attached than the model allows.
    TooMuchEvidence(usize),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidDetectorId(id) => {
                write!(formatter, "invalid detector id {id:?}: expected lowercase [a-z0-9._-], 1..=64 bytes")
            }
            Error::InvalidFindingId(id) => {
                write!(formatter, "invalid finding id {id:?}: expected non-empty printable ASCII, 1..=96 bytes")
            }
            Error::InvalidSummary => formatter.write_str("finding summary must be non-empty and at most 240 characters"),
            Error::ConfirmedWithoutEvidence => {
                formatter.write_str("a confirmed finding requires at least one evidence reference")
            }
            Error::TooMuchEvidence(count) => {
                write!(formatter, "too many evidence references: {count}, maximum is 32")
            }
        }
    }
}

impl std::error::Error for Error {}
