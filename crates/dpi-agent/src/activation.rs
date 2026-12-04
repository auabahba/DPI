//! Socket activation: the listening socket systemd passed to this process.
//!
//! `LISTEN_PID` names the process the sockets were meant for, so a child that
//! inherited the variables must not steal them; `LISTEN_FDS` is how many start
//! at descriptor 3. The variables are removed once read so nothing this
//! process starts inherits them.

use std::io;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixListener;

/// Descriptor 3, according to the `sd_listen_fds` protocol.
pub const FIRST_FD: i32 = 3;

pub fn listener() -> io::Result<UnixListener> {
    let pid = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    if pid != Some(std::process::id()) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "LISTEN_PID does not name this process",
        ));
    }
    let fds = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0);
    if fds < 1 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "LISTEN_FDS names no socket",
        ));
    }
    for name in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        std::env::remove_var(name);
    }
    take(FIRST_FD)
}

/// Takes ownership of the inherited descriptor.
#[allow(unsafe_code)]
fn take(fd: i32) -> io::Result<UnixListener> {
    // SAFETY: systemd passes exactly one already-bound listening socket at
    // `FIRST_FD` and this process owns it; `from_raw_fd` is the documented
    // way to take over such a descriptor, and it is called once per process.
    Ok(unsafe { UnixListener::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_that_does_not_name_a_socket_is_rejected() {
        std::env::set_var("LISTEN_PID", "0");
        std::env::set_var("LISTEN_FDS", "1");
        assert!(listener().is_err());

        std::env::set_var("LISTEN_PID", std::process::id().to_string());
        std::env::set_var("LISTEN_FDS", "0");
        assert!(listener().is_err());

        std::env::remove_var("LISTEN_PID");
        std::env::remove_var("LISTEN_FDS");
    }
}
