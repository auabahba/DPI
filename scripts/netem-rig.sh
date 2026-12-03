#!/usr/bin/env bash
# Fault injection for the detectors.
#
# Creates a throwaway user + network namespace with a veth pair, black-holes
# SYNs with `tc netem`, and checks that `tcp.syn_blackhole` fires on the
# impaired path and stays quiet on a clean one. Nothing outside the namespace
# is touched: no root, no host interfaces, no host routes.
#
#   bash scripts/netem-rig.sh
#
# Needs `unshare`, `ip`, `tc` (iproute2) and bash's /dev/tcp support.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin=${DPI_BIN:-$root/target/debug/dpi}

if [ ! -x "$bin" ]; then
  echo "rig: $bin is missing; run 'cargo build' first (or set DPI_BIN)" >&2
  exit 1
fi
bin=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")

exec unshare -rn bash -euo pipefail -c '
  bin=$1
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
  echo "scenario 1: every packet leaving the host side is dropped"
  tc qdisc add dev dpi-host root netem loss 100%
  ( exec 3<>/dev/tcp/10.42.0.2/51820 ) 2>/dev/null &
  connecting=$!
  sleep 13
  checked=$("$bin" check)
  echo "$checked"
  contains "$checked" "tcp.syn_blackhole" "a black-holed SYN is reported as tcp.syn_blackhole"
  contains "$checked" "likely" "the finding is labelled likely, not confirmed"
  kill "$connecting" 2>/dev/null || true
  wait "$connecting" 2>/dev/null || true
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
  echo "rig: $passed passed, $failed failed"
  [ "$failed" -eq 0 ]
' rig "$bin"
