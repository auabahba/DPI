//! The agent `dpi` talks to for observations it cannot make itself.
//!
//! systemd starts the binary from `dpi-agent.socket` and grants ambient
//! `CAP_NET_ADMIN` and `CAP_BPF`. The agent serves exactly two sources:
//!
//! - WireGuard device and peer state, which the kernel gates behind
//!   `CAP_NET_ADMIN` even for the caller's own namespace.
//! - systemd-resolved's monitor socket, which needs polkit clearance and is
//!   the only local source that can tell a `SERVFAIL` from a valid answer.
//!
//! It deliberately does **not** expose other users' sockets: the agent's
//! socket is reachable by a group, and a group member should not be able to
//! read another user's connections. Nothing here reads packet payload.
//!
//! This crate is the client (`client`) and the request handling (`server`);
//! the privileged bits stay in `dpi-sources`. It holds no `unsafe` code.

#![deny(unsafe_code)]

pub mod client;
pub mod protocol;
pub mod server;
