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
| Neighbours (ARP/NDP) | `RTM_GETNEIGH` over `NETLINK_ROUTE` | nothing |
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

## Install

One command does all of it:

```sh
git clone https://github.com/auabahba/DPI.git
cd DPI
bash scripts/install.sh
```

`scripts/install.sh` installs a C linker and the Rust toolchain if either is
missing, builds the release binaries, creates the `dpi` system user and group,
installs `dpi` and `dpi-agent` under `/usr/local/bin`, and installs, enables and
starts `dpi-agent.socket`. It is idempotent, so re-running it after a `git pull`
rebuilds and reinstalls in place, and it calls sudo itself: run it as your own
user, not as root.

`--with-window` adds the window as an optional last step: `crates/dpi-gui` is
built, its binary installed under `/usr/local/bin` and its desktop entry put in
`/usr/share/applications`. The window needs Rust 1.95, so on an older `rustc`
that step is skipped with a note and everything else is installed as usual —
the collectors' 1.75 build is untouched either way.

### From a release

Pushing a tag builds three binaries and attaches them, with the window's
launcher entry and the agent's two systemd units, to that tag's release
(`.github/workflows/release.yml`), so nothing on the machine needs Rust or the
checkout — the window included:

```sh
sudo install -m755 dpi dpi-agent dpi-gui /usr/local/bin/
sudo install -m644 dpi-gui.desktop /usr/share/applications/
sudo install -m644 dpi-agent.socket dpi-agent.service /etc/systemd/system/

sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin dpi
sudo usermod -aG dpi "$USER"          # so your user may open the socket
sudo systemctl daemon-reload
sudo systemctl enable --now dpi-agent.socket
sudo update-desktop-database /usr/share/applications
```

That is the same order `scripts/install.sh` uses; skip the `useradd` when the
`dpi` user already exists. The socket is then at `/run/dpi/agent.sock`, mode
`0660`, group `dpi`, and `dpi check` picks it up on its own.

A `SHA256SUMS` file is attached too. Put it beside the downloads and run
`sha256sum -c SHA256SUMS`, which covers the three binaries, the launcher entry
and the two units:

```sh
sha256sum -c SHA256SUMS        # six OKs
```

The assets are built on Ubuntu 24.04 and link only glibc, `libm` and
`libgcc_s`: they want glibc 2.39 or newer, so Ubuntu 24.04, Fedora 40, Debian 13
and later. An older distribution should build from source with
`scripts/install.sh` instead.

The same steps by hand, as root:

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
- `udp.neighbour_unresolved` — a VPN-role UDP socket whose next hop has an
  ARP/NDP entry in `incomplete` or `failed`. UDP has no acknowledgements, so
  this is the local half of "sent but nothing came back": the kernel drops
  every datagram for that next hop before it reaches the link. `critical`,
  `likely`.
- `dns.servfail_rate` — the `SERVFAIL` ratio crosses a threshold in a window.
  The window is measured from resolved's `SubscribeQueryResults` stream through
  the agent: only the outcome and the rcode are counted, and the query names
  and answer records the monitor also reports are dropped while decoding.
- `wg.handshake_stale` — a peer has sent bytes but received none and has no
  recent handshake, so the peer is not answering: `critical`, `likely`.

`tcp.syn_blackhole` covers TCP only. WireGuard and OpenVPN are UDP, where a
sent datagram earns no acknowledgement: `udp.neighbour_unresolved` covers the
local half (the next hop never resolved) and `wg.handshake_stale` covers the
tunnel half from the peer's counters.

`--dns-window SECS` sets the resolved window (default 2); `--dns-window 0`
skips it. `dpi check` without the agent reports `dns` as unavailable rather
than an empty window: "no queries" and "not measured" are different facts.

Confidence is derived from the class of evidence, never chosen by a caller or
by a model: direct observation is `confirmed`, a rule over observations is
`likely`, weak support is `speculative`. Every finding carries its own evidence
references, so each sentence can be traced back to the numbers behind it.

`--json` prints the same run as one document (`schema: dpi.check/1`) instead
of the text report: the findings, the pack their citations refer to, and the
model's hypotheses (each with its next check, or `null`), the count of exact
duplicates it collapsed, and its rejections. Timestamps, capabilities and the
source table are left out, so two runs are compared by diffing the document
and what differs is the diagnosis rather than the clock.

## Inference

`dpi check` can also ask a **local** model about the observations, as one
more input for a human — never as a replacement for a finding. The model is a
command you supply (`--model-cmd`), so the runtime (llama.cpp, a local server
wrapper, a script) is yours; `dpi` itself contains no network code and never
contacts an API.

The command runs **twice**. The first call asks only for the hypotheses, and a
second, separate call asks for one check per accepted hypothesis: the check is
cheap once the sentences exist, and asking for it in the same reply cost the
smaller model its citations. Each call gets its own `--model-timeout`.

The model sees exactly one thing: the **evidence pack**, printed by
`--show-evidence`. It is built from the kernel observations after
`dpi_core::Redactor`: salted domain tokens (`d:`…), addresses shortened to
`/24` and `/64`, ports replaced by roles (`vpn:wireguard`), and it holds no
query names or payloads. Each line gets a stable id (`E1`, `E2`, …), the pack
is deduplicated and bounded, and the first line summarises the sources, so a
pack is never empty.

The reply is parsed strictly. A line must be

    HYPOTHESIS: <one sentence> [evidence: E1, E3]

Every cited id must exist in the pack the model was shown; a citation outside
it is rejected and printed, not repaired. The second call answers with one
numbered line per hypothesis, and sees only those sentences — never the pack,
so it cannot introduce a citation the first reply did not earn:

    CHECK H1: <one command a human could run next>

A check cites nothing and belongs to the accepted hypothesis its number names.
It is refused as a whole — never shortened or repaired — when that number
names no accepted hypothesis, when the hypothesis already has one, or when it
is empty or longer than 200 characters. A `CHECK:` line in the first reply is
still attached to the hypothesis above it, for a model that offers one anyway.
The check is printed as `check:` under its hypothesis, and as that hypothesis'
`check` field in `--json` (`null` when there is none); a second call that
fails keeps the hypotheses and is reported as `checks unavailable:` (and
`checks_unavailable` in `--json`) instead of looking like "none offered". An
exact duplicate of an earlier line — same sentence, same citations — is
collapsed into it and counted instead of printed twice: `duplicates` in
`--json`, and a `collapsed:` line in the text report. A CHECK line under a
collapsed repeat is refused with it, not merged into the earlier hypothesis.
`Hypothesis` has no confidence field that could make it anything but
`speculative`, so a model's sentence can never become a `Finding`: confirmed
findings still come only from detectors over evidence.
`--model-timeout SECS` bounds the run (default 60) and the whole process group
is killed when it fires.

`scripts/local-model.sh` is the reference adapter: it hands the prompt to
llama.cpp's `llama-cli` and a small instruct GGUF on stdin, and contains no
network code of its own.

```sh
DPI_MODEL=$HOME/models/qwen2.5-1.5b-instruct-q4_k_m.gguf \
  cargo run -p dpi-cli -- check --model-cmd 'sh scripts/local-model.sh' --model-timeout 120
```

Flag names drift between llama.cpp builds, so `llama-cli --help` is the
authority; `DPI_MODEL` and `LLAMA_CLI` select the model file and the binary.
The wrapper passes the prompt with `-p` because `llama-cli` cannot read it
from stdin.

## Build

Rust 1.75 or newer. The collectors depend on exactly one external crate
(`libc`) and no async runtime, and the window is kept out of this workspace so
that stays true: `cargo build` here builds the CLI and the agent only.

```sh
scripts/setup-toolchain.sh   # installs stable rustup if cargo is missing
cargo build
cargo test
```

## Run

```sh
cargo run -p dpi-cli -- sockets    # live TCP sockets with per-socket tcp_info
cargo run -p dpi-cli -- routes     # IPv4 and IPv6 route tables
cargo run -p dpi-cli -- rules      # policy routing rules
cargo run -p dpi-cli -- check      # run the detectors over the available sources
cargo run -p dpi-cli -- check --dns-window 5   # longer resolved window, through the agent
cargo run -p dpi-cli -- check --show-evidence  # print the redacted pack a model sees
cargo run -p dpi-cli -- check --json           # one stable document for comparing runs
```

`--redact` (on `sockets`, `routes` and `rules`) masks addresses to `/24`
(IPv4) and `/64` (IPv6), so the output can be pasted into a report.

`dpi check` needs no privileges. Without `CAP_NET_ADMIN` the kernel only
reports sockets owned by the caller, and `check` says so instead of pretending
the view is complete.

## The window

`crates/dpi-gui` is one window over one `dpi check --json` document: findings
on the left, the local model's hypotheses in their own narrower panel, the
redacted evidence pack behind a single toggle, and one source line taken from
the pack's own summary. There is no watch loop — a run is a snapshot, and
**Run check** is what asks for the next one.

It is a renderer, not a second collector: it runs the `dpi` binary beside it
(`$DPI_BIN`, else `dpi` on `PATH`) and draws what comes back, so it cannot show
anything the command line could not print. Arguments are passed through to
`dpi check`, which is where `--model-cmd`, `--agent`, `--redact` and the rest
still live — the window deliberately offers no controls for them.

```sh
cd crates/dpi-gui
cargo run --release -- --model-cmd 'sh scripts/local-model.sh'

# or install it with the rest of the tool, and start it from the desktop menu
cd ../..
bash scripts/install.sh --with-window
```

The window is its own workspace (the root manifest `exclude`s it), so it needs
Rust 1.95 — the floor its framework declares — and its lockfile and target
directory stay out of this repository. `packaging/desktop/dpi-gui.desktop` is
the launcher entry. Linux on x86-64 only, enforced at compile time, drawing
through X11 or Wayland: no webview, no browser, no network code.

## Fault injection

`scripts/netem-rig.sh` creates a throwaway user and network namespace with a
veth pair and runs six scenarios there, 25 checks in all. It black-holes SYNs
with `tc netem` and verifies that `tcp.syn_blackhole` fires on the impaired
path and stays quiet on a clean one. It then starts `dpi-agent` on a private
socket and verifies that `dpi check` talks to it, reports the WireGuard view,
and reports a missing resolved socket as unavailable. It also gives a VPN UDP
peer a failed neighbour entry and checks `udp.neighbour_unresolved`. Two model
scenarios run `dpi check --model-cmd` against a fake model: the two-call path
must keep the inferred hypotheses separate from the findings, print the
accepted check, and refuse a citation and a check that name things outside the
pack, echoing each refused line with its prefix; a first reply that is nothing
but a bare `CHECK` line must be refused and echoed the same way. It needs
`unshare`, `ip` and `tc` (iproute2), touches no host configuration, and leaves
nothing behind (the namespace disappears with the process).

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
crates/dpi-gui      the window over one check document (own workspace; Linux, x86-64)
packaging/systemd   dpi-agent.socket and dpi-agent.service
packaging/desktop   the window's launcher entry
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
in this repository, no cloud API and no telemetry: the agent is a unix socket,
and the only model is the local command you pass to `--model-cmd`. That model
reads the evidence pack, which has already been through
`dpi_core::Redactor` (salted domain tokens, `/24` and `/64` address prefixes,
endpoint roles such as `vpn:wireguard`). Resolved's monitor also reports query
names and answer records; this tool keeps only the outcome and the rcode, and
drops the rest while decoding.
