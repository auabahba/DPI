//! Domain model for the DPI Inspector.
//!
//! This crate is deliberately free of IO, async runtimes and external
//! dependencies: everything here is a pure function of its arguments, so the
//! agent, the CLI and any future UI share exactly one behaviour and every rule
//! can be verified with an ordinary unit test.
//!
//! The central invariant lives in [`Finding`]: a [`Confidence::Confirmed`]
//! finding must carry evidence, and confidence is derived from the class of
//! evidence rather than from a model's opinion. That is what stops the local
//! LLM from ever promoting a guess into a fact.

#![forbid(unsafe_code)]

pub mod confidence;
pub mod detectors;
pub mod evidence;
pub mod finding;
pub mod hypothesis;
mod error;
pub mod model;
pub mod redact;

pub use confidence::{Confidence, EvidenceClass};
pub use error::Error;
pub use finding::{EvidenceRef, Finding, FindingId};
pub use model::{DetectorId, Layer, Severity, Timestamp};
pub use redact::{RedactionMode, Redactor};
