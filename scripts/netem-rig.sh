#!/usr/bin/env bash
# Fault injection for the detectors.
#
# Creates a throwaway user + network namespace with a veth pair and runs six
# scenarios in it, 25 checks in all:
#
#   1. every SYN leaving the host side is dropped with `tc netem`, so
#      `tcp.syn_blackhole` has to fire and stay labelled likely;
#   2. the same connect with nothing impaired has to report no findings;
#   3. `dpi-agent` on a private socket, which `dpi check` has to reach, with a
#      missing systemd-resolved reported as unavailable rather than invented;
#   4. a VPN UDP peer whose next hop never resolved, for
#      `udp.neighbour_unresolved`;
#   5. a fake local model over the evidence pack, answering both calls: the
#      hypotheses must stay apart from the findings, the accepted check must
#      print, and a citation or a check naming anything outside the pack must
#      be refused, echoed with the prefix it was sent with;
#   6. a first reply that is nothing but a bare CHECK line, which has no
#      accepted hypothesis to attach to and must be refused and echoed the
#      same way.
#
# Nothing outside the namespace is touched: no root, no host interfaces, no
# host routes.
#
#   bash scripts/netem-rig.sh
#
# Needs `unshare`, `ip`, `tc` (iproute2) and bash's /dev/tcp support.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin=${DPI_BIN:-$root/target/debug/dpi}
agent_bin=${DPI_AGENT_BIN:-$root/target/debug/dpi-agent}

if [ ! -x "$bin" ]; then
  echo "rig: $bin is missing; run 'cargo build' first (or set DPI_BIN)" >&2
  exit 1
fi
bin=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")
agent_bin=$(cd "$(dirname "$agent_bin")" && pwd)/$(basename "$agent_bin")

exec unshare -rn bash -euo pipefail -c '
  bin=$1
  agent_bin=$2
  passed=0
  failed=0

  pass() { passed=$((passed + 1)); echo "  PASS  $1"; }
  fail() { failed=$((failed + 1)); echo "  FAIL  $1"; }
  contains() {
    case "$1" in
      *"$2"*) pass "$3" ;;
      *) fail "$3" ;;
    esac
  }
  lacks() {
    case "$1" in
      *"$2"*) fail "$3" ;;
      *) pass "$3" ;;
    esac
  }

  ip link add dpi-host type veth peer name dpi-net
  ip addr add 10.42.0.1/24 dev dpi-host
  ip addr add 10.42.0.2/24 dev dpi-net
  ip link set dpi-host up
  ip link set dpi-net up

  echo "routes in the throwaway namespace:"
  routes=$("$bin" routes)
  echo "$routes"
  contains "$routes" "10.42.0.0/24" "the namespace route table is readable"
  contains "$routes" "unicast" "routes are labelled by type"

  echo
  echo "policy rules in the throwaway namespace:"
  rules=$("$bin" rules)
  echo "$rules"
  contains "$rules" "lookup" "the default policy rules are readable"

  echo
  echo "scenario 1: every SYN leaving the host side is dropped before the peer"
  # 10.42.0.2 is a local address (assigned to dpi-net), so a connect there
  # goes over loopback and tc never sees the SYN. A pinned neighbour makes
  # the SYN really leave through dpi-host, where netem drops it.
  tc qdisc add dev dpi-host root netem loss 100%
  ip neigh replace 10.42.0.99 dev dpi-host lladdr 02:00:00:00:00:03 nud permanent
  ( exec 3<>/dev/tcp/10.42.0.99/51820 ) 2>/dev/null &
  connecting=$!
  sleep 18
  checked=$("$bin" check --show-evidence)
  echo "$checked"
  contains "$checked" "tcp.syn_blackhole" "a SYN dropped on the netem path is reported as tcp.syn_blackhole"
  contains "$checked" "retrans=" "the SYN was retransmitted after it left the host"
  contains "$checked" "likely" "the finding is labelled likely, not confirmed"
  kill "$connecting" 2>/dev/null || true
  wait "$connecting" 2>/dev/null || true
  ip neigh del 10.42.0.99 dev dpi-host 2>/dev/null || true
  tc qdisc del dev dpi-host root

  echo
  echo "scenario 2: no impairment, no listener, so the SYN is reset"
  ( exec 3<>/dev/tcp/10.42.0.2/51820 ) 2>/dev/null || true
  sleep 1
  checked=$("$bin" check)
  echo "$checked"
  lacks "$checked" "tcp.syn_blackhole" "a reachable destination produces no SYN finding"
  contains "$checked" "findings · none" "a clean run reports no findings"

  echo
  echo "scenario 3: check over the agent socket"
  if [ -x "$agent_bin" ]; then
    sock=/tmp/dpi-rig-agent-$$.sock
    "$agent_bin" --socket "$sock" --resolved-socket /tmp/dpi-rig-no-resolved --once &
    agent_pid=$!
    for _ in $(seq 1 50); do
      [ -S "$sock" ] && break
      sleep 0.1
    done
    checked=$("$bin" check --agent "$sock" --dns-window 1)
    echo "$checked"
    wait "$agent_pid"
    agent_status=$?
    rm -f "$sock"
    contains "$checked" "agent $sock" "check talks to the agent over its socket"
    contains "$checked" "wireguard  ok" "the agent reports the WireGuard view"
    contains "$checked" "dns        unavailable" "a missing resolved socket is reported, not invented"
    contains "$checked" "findings · none" "a clean run over the agent reports no findings"
    [ "$agent_status" -eq 0 ] && pass "the agent exits after its single client" || fail "the agent exits after its single client"
  else
    fail "$agent_bin is missing; run cargo build first"
  fi

  echo
  echo "scenario 4: a VPN UDP peer whose next hop never resolved"
  ip addr add 10.43.0.1/24 dev dpi-host
  ip neigh replace 10.43.0.99 dev dpi-host lladdr 02:00:00:00:00:01 nud failed
  ( exec 3<>/dev/udp/10.43.0.99/51820; sleep 10 ) 2>/dev/null &
  udp_pid=$!
  sleep 1
  checked=$("$bin" check)
  echo "$checked"
  contains "$checked" "udp.neighbour_unresolved:vpn:wireguard@10.43.0.0" "a failed neighbour entry is reported for a VPN UDP peer"
  contains "$checked" "udp        ok" "the UDP source is listed"
  kill "$udp_pid" 2>/dev/null || true
  wait "$udp_pid" 2>/dev/null || true
  ip neigh del 10.43.0.99 dev dpi-host 2>/dev/null || true
  ip addr del 10.43.0.1/24 dev dpi-host 2>/dev/null || true

  echo
  echo "scenario 5: the local model over the evidence pack"
  # The fake model answers both calls: hypotheses when it sees the pack, and a
  # numbered check when it sees the second prompt. `CHECK H3` names a
  # hypothesis that was never accepted, so the refusal is exercised too.
  checked=$("$bin" check --show-evidence --model-cmd "grep -q \"CHECK H1\" && printf \"CHECK H1: ip neigh show\\nCHECK H3: wg show\\n\" || printf \"HYPOTHESIS: the path filters SYNs [evidence: E1]\\nHYPOTHESIS: invented [evidence: E99]\\n\"")
  echo "$checked"
  contains "$checked" "evidence pack" "the redacted pack is printed"
  contains "$checked" "E1:" "the pack is numbered for citations"
  contains "$checked" "inferred · 1 hypothesis" "the model hypothesis stays apart from the findings"
  contains "$checked" "speculative" "the model sentence is labelled speculative, never confirmed"
  contains "$checked" "unknown evidence id \"E99\"" "a citation outside the pack is rejected"
  contains "$checked" "check: ip neigh show" "the second call prints its check under the hypothesis"
  contains "$checked" "CHECK for an unknown hypothesis \"H3\"" "a check naming no accepted hypothesis is refused"
  contains "$checked" "\"H3\": CHECK H3: wg show" "the refused check is echoed with its CHECK prefix"

  echo
  echo "scenario 6: a CHECK line in the first reply, with no hypothesis above it"
  # The only line of the first reply is a bare CHECK, so there is no accepted
  # hypothesis for it to attach to and it must be refused. The refusal has to
  # echo the whole line, prefix included, rather than the bare command: this
  # site is reached from the first call, which no earlier scenario exercises.
  # No second call is made, since no hypothesis survived the first.
  bare=$("$bin" check --model-cmd "printf \"CHECK: ip neigh show\n\"")
  echo "$bare"
  contains "$bare" "inferred · the local model returned no usable hypothesis" "a first reply with only a CHECK line yields no hypothesis"
  contains "$bare" "CHECK line without an accepted hypothesis above it: CHECK: ip neigh show" "the first-reply check is refused and echoed with its CHECK prefix"

  echo
  echo "rig: $passed passed, $failed failed"
  [ "$failed" -eq 0 ]
' rig "$bin" "$agent_bin"
