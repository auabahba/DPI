# DPI Inspector

Linux networking diagnostics that answer one question: **why does this
connection fail?** The motivating case is a WireGuard tunnel that establishes
on a home network and never completes a handshake on a school Wi-Fi — while the
tool stays a diagnostic instrument, not a way around a network operator's
policy.

The name is historical. This is not deep packet inspection: **no packet payload
is ever read**. Every source reads metadata the kernel or the system's own
interfaces already keep.

## What it observes

| Source | Interface | Needs |
| --- | --- | --- |
| TCP sockets and `tcp_info` | `NETLINK_SOCK_DIAG` | nothing for your own sockets; `CAP_NET_ADMIN` to see other users' sockets |
| Route tables (IPv4 and IPv6) | `RTM_GETROUTE` over `NETLINK_ROUTE` | nothing |
| Policy rules | `RTM_GETRULE` over `NETLINK_ROUTE` | nothing |
| WireGuard device and peer state | generic netlink family `wireguard`: interfaces from a link dump, then one `GET_DEVICE` per name | `CAP_NET_ADMIN` (through `dpi-agent`) |
| systemd-resolved query results | Varlink `io.systemd.Resolve.Monitor`: `DumpStatistics` and `SubscribeQueryResults` | `dpi-agent`, with polkit clearance |

Not implemented yet: eBPF drop reasons (the agent already holds `CAP_BPF` for
it, but nothing uses it), active probes and packet capture (the last two will
be opt-in per session).

## The agent

WireGuard state is gated behind `CAP_NET_ADMIN`, and resolved's monitor socket
is gated behind polkit, so `dpi` cannot read either as an ordinary user. The
agent is a socket-activated service that does exactly those two reads:

- systemd starts it from `dpi-agent.socket` and passes the listening socket as
  descriptor 3. The unit grants `AmbientCapabilities=CAP_NET_ADMIN CAP_BPF` and
  narrows `CapabilityBoundingSet` to those two, so the agent holds no other
  capability. `CAP_BPF` is reserved for the eBPF collector.
- It deliberately does **not** expose other users' sockets: the agent socket is
  reachable by the `dpi` group, and a group member must not be able to read
  another user's connections.
- It handles one diagnostic at a time: a second `dpi check` waits, so two
  windows cannot mix.
- `dpi check` uses it when the socket exists (`--agent PATH`, `DPI_AGENT_SOCKET`
  or `/run/dpi/agent.sock`), and stays in-process otherwise
  (`--no-agent` forces that). Without the agent, WireGuard needs
  `CAP_NET_ADMIN` in your own process and `dns` reports `unavailable`.

Install (as root):

```sh
cargo build --release
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin dpi
sudo usermod -aG dpi "$USER"          # so your user may open the socket
sudo install -m755 target/release/dpi /usr/local/bin/dpi
sudo install -m755 target/release/dpi-agent /usr/local/bin/dpi-agent
sudo install -m644 packaging/systemd/dpi-agent.socket packaging/systemd/dpi-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dpi-agent.socket
```

The socket is created at `/run/dpi/agent.sock`, mode `0660`, group `dpi`.
For containers and tests the agent can create it itself:
`dpi-agent --socket PATH [--once]`.

## Diagnostics

`dpi check` runs the detectors that the available sources can actually feed:

- `tcp.syn_blackhole` — a socket is stuck in `SYN_SENT` after repeated SYN
  retransmissions while a unicast route exists. The SYN leaves the machine, so
  the likely drop is on the path: `critical`, `likely`.
- `dns.servfail_rate` — the `SERVFAIL` ratio crosses a threshold in a window.
  The window is measured from resolved's `SubscribeQueryResults` stream through
  the agent: only the outcome and the rcode are counted, and the query names
  and answer records the monitor also reports are dropped while decoding.
- `wg.handshake_stale` — a peer has sent bytes but received none and has no
  recent handshake, so the peer is not answering: `critical`, `likely`.

`tcp.syn_blackhole` covers TCP only. WireGuard and OpenVPN are UDP, where
"sent but nothing came back" needs the peer state above; a UDP rule for that
is still planned.

`--dns-window SECS` sets the resolved window (default 2); `--dns-window 0`
skips it. `dpi check` without the agent reports `dns` as unavailable rather
than an empty window: "no queries" and "not measured" are different facts.

Confidence is derived from the class of evidence, never chosen by a caller or
by a model: direct observation is `confirmed`, a rule over observations is
`likely`, weak support is `speculative`. Every finding carries its own evidence
references, so each sentence can be traced back to the numbers behind it.

## Build

Rust 1.75 or newer. Exactly one external dependency (`libc`) and no async
runtime:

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
cargo run -- check --dns-window 5   # longer resolved window, through the agent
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
It then starts `dpi-agent` on a private socket and verifies that `dpi check`
talks to it, reports the WireGuard view, and reports a missing resolved socket
as unavailable. It needs `unshare`, `ip` and `tc` (iproute2), touches no host
configuration, and leaves nothing behind (the namespace disappears with the
process).

```sh
cargo build
bash scripts/netem-rig.sh
```

## Layout

```
crates/dpi-core     pure model, confidence rules, redaction, detectors
crates/dpi-sources  netlink transport; routes, rules, WireGuard, Varlink, resolved
crates/dpi-agent    the socket-activated agent and its client
crates/dpi-cli      the `dpi` binary and terminal rendering
packaging/systemd   dpi-agent.socket and dpi-agent.service
scripts             toolchain bootstrap and the netem test rig
```

`dpi-core` has no IO, no async runtime and no dependencies, so every rule is a
pure function that can be verified with an ordinary unit test. `dpi-sources`
owns the only `unsafe` code in the workspace: the socket and netlink syscalls,
with the wire format, `/proc` and Varlink decoded above them without `unsafe`.
The agent binary owns a single `unsafe` call to take the socket systemd passed
it.

## Privacy

Diagnostic data stays on the machine that produced it. There is no network code
in this repository, no cloud API and no telemetry: the agent is a unix socket.
When the AI layer arrives it will run a local model against an evidence pack
that has already been through `dpi_core::Redactor` (salted domain tokens,
`/24` and `/64` address prefixes, endpoint roles such as `vpn:wireguard`).
Resolved's monitor also reports query names and answer records; this tool keeps
only the outcome and the rcode, and drops the rest while decoding.
