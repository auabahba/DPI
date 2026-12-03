# DPI Inspector

Linux networking diagnostics that answer one question: **why does this
connection fail?** The motivating case is a WireGuard tunnel that establishes
on a home network and never completes a handshake on a school Wi-Fi — while the
tool stays a diagnostic instrument, not a way around a network operator's
policy.

The name is historical. This is not deep packet inspection: **no packet payload
is ever read**. Every source reads metadata the kernel already keeps.

## What it observes

| Source | Kernel interface | Needs |
| --- | --- | --- |
| TCP sockets and `tcp_info` | `NETLINK_SOCK_DIAG` | nothing for your own sockets; `CAP_NET_ADMIN` to see other users' sockets |
| Route tables (IPv4 and IPv6) | `RTM_GETROUTE` over `NETLINK_ROUTE` | nothing |
| Policy rules | `RTM_GETRULE` over `NETLINK_ROUTE` | nothing |
| WireGuard device and peer state | generic netlink family `wireguard`: interfaces from a link dump, then one `GET_DEVICE` per name | `CAP_NET_ADMIN` (enumerating interfaces is unprivileged) |

Not implemented yet: systemd-resolved statistics (D-Bus), a privileged agent,
eBPF drop reasons, active probes and packet capture (the last two will be
opt-in per session).

## Diagnostics

`dpi check` runs the detectors that the current user can actually feed:

- `tcp.syn_blackhole` — a socket is stuck in `SYN_SENT` after repeated SYN
  retransmissions while a unicast route exists. The SYN leaves the machine, so
  the likely drop is on the path: `critical`, `likely`.
- `dns.servfail_rate` — the `SERVFAIL` ratio crosses a threshold in a window.
  The detector is complete and unit-tested; its collector (systemd-resolved
  over D-Bus) is still missing, so `check` reports the source as unavailable.
- `wg.handshake_stale` — a peer has sent bytes but received none and has no
  recent handshake, so the peer is not answering: `critical`, `likely`.

`tcp.syn_blackhole` covers TCP only. WireGuard and OpenVPN are UDP, where
"sent but nothing came back" needs the peer state above; a UDP rule for that
arrives with the agent.

Confidence is derived from the class of evidence, never chosen by a caller or
by a model: direct observation is `confirmed`, a rule over observations is
`likely`, weak support is `speculative`. Every finding carries its own evidence
references, so each sentence can be traced back to the numbers behind it.

## Build

Rust 1.75 or newer. The workspace has exactly one external dependency
(`libc`) and no async runtime:

```sh
scripts/setup-toolchain.sh   # installs stable rustup if cargo is missing
cargo build
cargo test
```

## Run

```sh
cargo run -- sockets    # live TCP sockets with per-socket tcp_info
cargo run -- routes     # IPv4 and IPv6 route tables
cargo run -- rules      # policy routing rules
cargo run -- check      # run the detectors over the available sources
```

`--redact` (on `sockets`, `routes` and `rules`) masks addresses to `/24`
(IPv4) and `/64` (IPv6), so the output can be pasted into a report.

`dpi check` needs no privileges. Without `CAP_NET_ADMIN` the kernel only
reports sockets owned by the caller, and `check` says so instead of pretending
the view is complete.

## Fault injection

`scripts/netem-rig.sh` creates a throwaway user and network namespace with a
veth pair, black-holes SYNs with `tc netem`, and verifies that
`tcp.syn_blackhole` fires on the impaired path and stays quiet on a clean one.
It needs `unshare`, `ip` and `tc` (iproute2), touches no host configuration,
and leaves nothing behind (the namespace disappears with the process).

```sh
cargo build
bash scripts/netem-rig.sh
```

## Layout

```
crates/dpi-core     pure model, confidence rules, redaction, detectors
crates/dpi-sources  netlink transport; routes, rules and WireGuard decoding
crates/dpi-cli      the `dpi` binary and terminal rendering
scripts             toolchain bootstrap and the netem test rig
```

`dpi-core` has no IO, no async runtime and no dependencies, so every rule is a
pure function that can be verified with an ordinary unit test. `dpi-sources`
owns the only `unsafe` code in the workspace: the socket and netlink syscalls,
with the wire format decoded above them.

## Privacy

Diagnostic data stays on the machine that produced it. There is no network
code in this repository, no cloud API and no telemetry. When the AI layer
arrives it will run a local model against an evidence pack that has already
been through `dpi_core::Redactor` (salted domain tokens, `/24` and `/64`
address prefixes, endpoint roles such as `vpn:wireguard`).
