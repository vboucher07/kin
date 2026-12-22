#!/usr/bin/env bash
# Runs `kin` nodes of two builds against each other (docs/spec/README.md §3: the frozen parts).
#
#   sudo tools/interop/run.sh OLD_KIN NEW_KIN
#
# Four network namespaces, A and B joined only through two relays:
#
#   A ── r1 ── B        each link a veth pair; A and B can't reach each other directly
#   A ── r2 ── B
#
# For each mix of versions it checks, between A and B: `ping` (handshake and request-reply),
# `ping early` (early data), `msg`, and `send` of a file. It repeats with `pq-auth off` (suites 1/3
# instead of 5/7) and with `address-v2 off` (version-1 addresses). Last, a `send` keeps going while the
# relay it uses is stopped: the session must move to the other relay (a re-route) and finish.
#
# Needs root (namespaces), iproute2 and coreutils. Exits non-zero on the first failure, with the logs.
set -euo pipefail

OLD=$(realpath "$1")
NEW=$(realpath "$2")
[ -x "$OLD" ] && [ -x "$NEW" ] || { echo "usage: $0 OLD_KIN NEW_KIN" >&2; exit 2; }
W=$(mktemp -d)
NS=(ia ib ir1 ir2)
PIDS=()

cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  for n in "${NS[@]}"; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$W"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  for f in "$W"/*.log; do echo "--- $f" >&2; tail -"${INTEROP_TAIL:-20}" "$f" >&2; done
  exit 1
}

# --- topology ---------------------------------------------------------------------------------------
for n in "${NS[@]}"; do ip netns add "$n"; ip -n "$n" link set lo up; done
# link <ns1> <ip1> <ns2> <ip2>
link() {
  local a=v$RANDOM$RANDOM b=v$RANDOM$RANDOM
  ip link add "$a" netns "$1" type veth peer name "$b" netns "$3"
  ip -n "$1" addr add "$2/24" dev "$a"; ip -n "$1" link set "$a" up
  ip -n "$3" addr add "$4/24" dev "$b"; ip -n "$3" link set "$b" up
}
link ia 10.71.1.1 ir1 10.71.1.2
link ir1 10.71.2.2 ib 10.71.2.1
link ia 10.71.3.1 ir2 10.71.3.2
link ir2 10.71.4.2 ib 10.71.4.1

# conf <file> <extra directives> <iface lines...>
conf() {
  local f=$1 extra=$2; shift 2
  {
    printf '%s\n' "$extra"
    for l in "$@"; do printf '%s\n' "$l"; done
  } > "$f"
}
# The relays' links are rate-limited so that a large `send` lasts long enough to stop a relay
# during it.
u() { echo "iface $1 udp bind=$2:4243 broadcast=off discover=off peer=$3:4243 rate=${4:-1G}"; }

# start <name> <bin> <ns> <args...>: runs `kin` in the background, logging to $W/<name>.log.
start() {
  local name=$1 bin=$2 ns=$3; shift 3
  ip netns exec "$ns" "$bin" "$@" > "$W/$name.log" 2>&1 &
  PIDS+=($!)
  eval "PID_$name=$!"
}

# run <bin> <ns> <args...>: a foreground `kin` command (60 s at most).
run() {
  local bin=$1 ns=$2; shift 2
  timeout 60 ip netns exec "$ns" "$bin" "$@"
}

# One round: A runs $1, B runs $2, r1 runs $3, r2 runs $4; $5 extra directives for A and B.
round() {
  local a=$1 b=$2 r1=$3 r2=$4 extra=${5:-} tag
  tag="A=$(basename "$a") B=$(basename "$b") r1=$(basename "$r1") r2=$(basename "$r2") ${extra:-defaults}"
  echo "== $tag"
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  PIDS=()
  rm -rf "$W/in" && mkdir -p "$W/in"

  conf "$W/r1.conf" "identity $W/r1.id
relay on" "$(u a 10.71.1.2 10.71.1.1 20M)" "$(u b 10.71.2.2 10.71.2.1 20M)"
  conf "$W/r2.conf" "identity $W/r2.id
relay on" "$(u a 10.71.3.2 10.71.3.1 20M)" "$(u b 10.71.4.2 10.71.4.1 20M)"
  conf "$W/a.conf" "identity $W/a.id
$extra" "$(u r1 10.71.1.1 10.71.1.2)" "$(u r2 10.71.3.1 10.71.3.2)"
  conf "$W/b.conf" "identity $W/b.id
$extra" "$(u r1 10.71.2.1 10.71.2.2)" "$(u r2 10.71.4.1 10.71.4.2)"
  for n in a b r1 r2; do [ -f "$W/$n.id" ] || "$NEW" --identity "$W/$n.id" id new > /dev/null; done

  start r1 "$r1" ir1 --no-daemon daemon --config "$W/r1.conf" --socket "$W/r1.sock"
  start r2 "$r2" ir2 --no-daemon daemon --config "$W/r2.conf" --socket "$W/r2.sock"
  start b "$b" ib --no-daemon --config "$W/b.conf" listen --dir "$W/in"
  local addr
  addr=$("$b" --identity "$W/b.id" --config "$W/b.conf" id show | awk '$1 == "kin.files" { print $2 }')
  [ -n "$addr" ] || fail "no kin.files address for B ($tag)"
  sleep 2

  run "$a" ia --no-daemon --config "$W/a.conf" ping "$addr" --count 3 > "$W/ping.log" 2>&1 \
    || fail "ping ($tag)"
  run "$a" ia --no-daemon --config "$W/a.conf" ping "$addr" early > "$W/early.log" 2>&1 \
    || fail "ping early ($tag)"
  run "$a" ia --no-daemon --config "$W/a.conf" msg "$addr" "hello from A" > "$W/msg.log" 2>&1 \
    || fail "msg ($tag)"
  grep -q "hello from A" "$W/b.log" || fail "B didn't print the message ($tag)"
  head -c 2000000 /dev/urandom > "$W/small"
  run "$a" ia --no-daemon --config "$W/a.conf" send "$addr" "$W/small" > "$W/send.log" 2>&1 \
    || fail "send ($tag)"
  cmp -s "$W/small" "$W/in/small" || fail "the file B got differs ($tag)"
}

# The relay a session uses is stopped while it runs: the session re-routes through the other one.
reroute() {
  local a=$1 b=$2 r1=$3 r2=$4
  round "$a" "$b" "$r1" "$r2" "${INTEROP_EXTRA:-}"
  echo "== re-route"
  local addr
  addr=$("$b" --identity "$W/b.id" --config "$W/b.conf" id show | awk '$1 == "kin.files" { print $2 }')
  # 60 MB at 20 Mbit/s: about 25 s.
  head -c 60000000 /dev/urandom > "$W/big"
  timeout 120 ip netns exec ia "$a" --no-daemon --config "$W/a.conf" send "$addr" "$W/big" \
    > "$W/big.log" 2>&1 &
  local send=$!
  sleep 6
  # Stop the relay that carries the transfer: the one whose link to B has moved the most bytes.
  local n1 n2
  n1=$(ip -n ir1 -s link | awk '/TX:/ { getline; s += $1 } END { print s + 0 }')
  n2=$(ip -n ir2 -s link | awk '/TX:/ { getline; s += $1 } END { print s + 0 }')
  if [ "$n1" -ge "$n2" ]; then kill "$PID_r1"; else kill "$PID_r2"; fi
  wait "$send" || fail "send while a relay stopped"
  cmp -s "$W/big" "$W/in/big" || fail "the file B got after the re-route differs"
}

O=$OLD N=$NEW
# INTEROP_ONLY=reroute runs only the re-route checks (when looking into one).
if [ "${INTEROP_ONLY:-}" = reroute ]; then
  reroute "$O" "$N" "$O" "$N"
  echo "all passed"
  exit 0
fi
# Each pair of endpoints, through relays of both versions.
round "$O" "$N" "$O" "$N"
round "$N" "$O" "$N" "$O"
round "$N" "$N" "$O" "$O"
round "$O" "$O" "$N" "$N"
# Other suites and addresses, old and new endpoints both ways.
round "$O" "$N" "$N" "$O" "pq-auth off"
round "$N" "$O" "$O" "$N" "pq-auth off"
round "$O" "$N" "$O" "$N" "address-v2 off"
round "$N" "$O" "$N" "$O" "address-v2 off"
# Re-routes, with the new build on each side.
reroute "$O" "$N" "$O" "$N"
reroute "$N" "$O" "$N" "$O"
echo "all passed"
