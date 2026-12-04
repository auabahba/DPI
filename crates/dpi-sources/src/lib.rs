//! Kernel data sources for the DPI Inspector.
//!
//! Every module here owns exactly one kernel interface and exposes it as plain,
//! decoded values: no async runtime, no state machine, no detector logic. The
//! detectors live in `dpi-core` and only ever see these values, which is what
//! keeps every rule testable without a kernel.
//!
//! The only `unsafe` code in the workspace is the socket syscall layer inside
//! [`netlink`]; everything above it decodes byte slices and returns errors
//! instead of panicking. `/proc` ([`caps`]) and Varlink ([`varlink`],
//! [`resolved`]) are plain files and unix streams, so they need none.

#![deny(unsafe_code)]

pub mod caps;
pub mod json;
pub mod link;
pub mod neighbour;
pub mod netlink;
pub mod resolved;
pub mod route;
pub mod rule;
pub mod varlink;
pub mod wireguard;
