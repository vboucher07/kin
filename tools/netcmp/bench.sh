#!/usr/bin/env bash
# bench.sh: the comparison bench, run as root on one Linux host. Two network namespaces,
# nsA (client, 10.9.0.1) and nsB (servers, 10.9.0.2), joined by one veth pair whose netem profile
# each run sets; a kernel WireGuard tunnel (10.10.0.x) runs over the same veth. A second veth pair
# (10.9.1.x) is a second path for the multipath profiles.
#
#   bench.sh setup <kin binary> <netcmp binary>    namespaces, WireGuard, every server
#   bench.sh profile <name>                         local | lan | wan | wan1 | wan5 | wan10 | jitter | radio
#                                                   | mp (two 100 Mbit/s links, kin on both)
#                                                   | mp1 (the same links, kin on the first)
#                                                   | jumbo (local with a 9 000-byte veth MTU; kin mtu=8900)
#   bench.sh overlay <proto> <profile> [seconds] [runs]  iperf3 through yggdrasil, nebula, wg-go,
#                                                         wg-tcp (kernel) or kin-tun
#   bench.sh run <proto> <bytes>                    one client run; prints one result line
#                                                   (VERBOSE=1: also kin's loss and retransmissions)
#   bench.sh cpu [runs] [proto...]                  CPU s/GB at the current profile (1 GB less 1 B,
#                                                   median of <runs>, default 3). With no protos,
#                                                   runs both kin-mem (transport only) and kin
#                                                   (file transfer).
#   bench.sh wire <proto>                           bytes on the wire: connect + one exchange
#   bench.sh rr [early]                              kin: one cold request-reply (ms), early data or not
#   bench.sh threads <proto> <bytes>                one run; CPU and wake-ups of each server thread
#   bench.sh teardown
#
# proto: kin kin-mem tcp tls-aes tls-chacha quic-aes quic-chacha quic-bbr wg-tcp reticulum
# run/cpu also accept kin-tun, wg-go, nebula and yggdrasil after setup and profile.
# (quic-bbr: quinn's BBR on the sender; the host kernel has no tcp_bbr module for TCP)
set -euo pipefail
W=/root/cmp
A="ip netns exec nsA"
B="ip netns exec nsB"
# The kin binary for listener and client (KIN_BIN overrides, to compare builds).
R="${KIN_BIN:-$W/kin}"

# kin paces to its interface's configured rate (`rate=`, docs: set it to what the link
# delivers): each profile sets it on both ends; KIN_RATE overrides it for the client.
kin_cfg() { # <ns side ip> <peer ip> <rate> [port]
    local port="${4:-4243}"
    local out="$W/kin-$1${port:+-$port}.conf"
    printf 'iface bench udp bind=%s:%s broadcast=off peer=%s:%s rate=%s%s\n' "$1" "$port" "$2" "$port" "$3" \
        "$([ -s $W/kin-mtu ] && echo " mtu=$(cat $W/kin-mtu)")" > "$out"
    if [ "$(cat $W/paths 2>/dev/null)" = 2 ]; then
        printf 'iface bench2 udp bind=%s:%s broadcast=off peer=%s:%s rate=%s\n' \
            "${1/10.9.0./10.9.1.}" "$port" "${2/10.9.0./10.9.1.}" "$port" "$3" >> "$out"
    fi
    echo "$out"
}
# PID of the process listening on <port> in nsB (UDP or TCP). Found by port, not by name: kin's
# main thread renames itself (kin-ep), so its process name isn't always "kin".
server_pid() { $B ss -Hlntup "sport = :$1" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2; }
kin_listen() {
    for port in 4243 4245; do
        for pid in $($B ss -Hlnup "sport = :$port" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do kill "$pid" 2>/dev/null || true; done
    done
    sleep 0.3
    $B $R --identity $W/b.id --no-daemon --config "$(kin_cfg 10.9.0.2 10.9.0.1 "$(cat $W/rate)" 4243)" \
        listen --dir /dev/shm/cmp-in > $W/kin-listen.log 2>&1 &
    $B $R --identity $W/b.id --no-daemon --config "$(kin_cfg 10.9.0.2 10.9.0.1 "$(cat $W/rate)" 4245)" \
        --name kin.bench bench listen > $W/kin-mem-listen.log 2>&1 &
    sleep 1.5
}

link_profile() {
    local p="$1"
    paths=1; args2=""; mtu=1500
    case "$p" in
        local) args=""; rate=40G ;;
        jumbo) args=""; rate=40G; mtu=9000 ;;
        lan) args="delay 125us rate 1gbit limit 10000"; rate=1G ;;
        wan) args="delay 20ms rate 100mbit limit 10000"; rate=100M ;;
        wan1) args="delay 20ms loss 1% rate 100mbit limit 10000"; rate=100M ;;
        wan5) args="delay 20ms loss 5% rate 100mbit limit 10000"; rate=100M ;;
        wan10) args="delay 20ms loss 10% rate 100mbit limit 10000"; rate=100M ;;
        jitter) args="delay 5ms 5ms limit 100000"; rate=1G ;;
        radio) args="delay 50ms loss 2% rate 1mbit limit 200"; rate=1M ;;
        mp|mp1) args="delay 5ms rate 100mbit limit 10000"; args2="delay 10ms rate 100mbit limit 10000"
            rate=100M; if [ "$p" = mp ]; then paths=2; fi ;;
        *) echo "unknown profile $p"; exit 1 ;;
    esac
}

# No changes to nsA/nsB: the other WireGuard implementation needs the same
# endpoints. Keep profile selection local, including when called by compare.sh.
overlay() (
    link_profile "$2"
    exec python3 "$(dirname "$0")/overlay.py" "$1" "$2" "$3" "$4" \
        "$mtu" "$rate" "$args" "$R" "$W" "${@:5}"
)

case "$1" in
overlay)
    overlay "$2" "$3" "${4:-10}" "${5:-3}"
    ;;
setup)
    kin="$2"; netcmp="$3"
    "$0" teardown >/dev/null 2>&1 || true
    mkdir -p $W /dev/shm/cmp-in
    cp "$kin" $W/kin; cp "$netcmp" $W/netcmp
    ip netns add nsA; ip netns add nsB
    ip link add vA netns nsA type veth peer name vB netns nsB
    $A ip addr add 10.9.0.1/24 dev vA; $B ip addr add 10.9.0.2/24 dev vB
    for n in nsA nsB; do ip -n $n link set lo up; done
    $A ip link set vA up; $B ip link set vB up
    ip link add vA2 netns nsA type veth peer name vB2 netns nsB
    $A ip addr add 10.9.1.1/24 dev vA2; $B ip addr add 10.9.1.2/24 dev vB2
    $A ip link set vA2 up; $B ip link set vB2 up
    # WireGuard (ChaCha20-Poly1305), the kernel module.
    for s in a b; do wg genkey | tee $W/wg-$s.key | wg pubkey > $W/wg-$s.pub; done
    $A ip link add wg0 type wireguard; $B ip link add wg0 type wireguard
    $A wg set wg0 listen-port 51820 private-key $W/wg-a.key peer "$(cat $W/wg-b.pub)" \
        allowed-ips 10.10.0.2/32 endpoint 10.9.0.2:51820
    $B wg set wg0 listen-port 51820 private-key $W/wg-b.key peer "$(cat $W/wg-a.pub)" \
        allowed-ips 10.10.0.1/32 endpoint 10.9.0.1:51820
    $A ip addr add 10.10.0.1/24 dev wg0; $B ip addr add 10.10.0.2/24 dev wg0
    $A ip link set wg0 up; $B ip link set wg0 up
    # Servers, all in nsB.
    $B $W/netcmp server --proto tcp --listen 0.0.0.0:5001 >/dev/null 2>&1 &
    $B $W/netcmp server --proto tls --listen 0.0.0.0:5002 >/dev/null 2>&1 &
    $B $W/netcmp server --proto tls --cipher chacha --listen 0.0.0.0:5003 >/dev/null 2>&1 &
    $B $W/netcmp server --proto quic --listen 0.0.0.0:5004 >/dev/null 2>&1 &
    $B $W/netcmp server --proto quic --cipher chacha --listen 0.0.0.0:5005 >/dev/null 2>&1 &
    $W/kin --identity $W/b.id id new >/dev/null 2>&1 || true
    $W/kin --identity $W/a.id id new >/dev/null 2>&1 || true
    echo local > $W/profile
    echo 40G > $W/rate
    kin_listen
    # Reticulum: a receiver on a UDP interface in nsB.
    if [ -x /root/rnsvenv/bin/python ]; then
        $B /root/rnsvenv/bin/python $W/rns_bench.py serve 10.9.0.2 10.9.0.1 > $W/rns-serve.log 2>&1 &
    fi
    sleep 2
    grep -o 'kin.files [0-9a-f]\{32\}' $W/kin-listen.log | awk '{print $2}' > $W/kin-addr
    grep -o 'kin.bench [0-9a-f]\{32\}' $W/kin-mem-listen.log | awk '{print $2}' > $W/kin-mem-addr
    echo "setup ok; kin listener $(cat $W/kin-addr) (mem $(cat $W/kin-mem-addr))"
    ;;
profile)
    # Netem on both veth ends (half the delay each way); loss on each direction.
    p="${2:-local}"
    tc -n nsA qdisc del dev vA root 2>/dev/null || true
    tc -n nsB qdisc del dev vB root 2>/dev/null || true
    tc -n nsA qdisc del dev vA2 root 2>/dev/null || true
    tc -n nsB qdisc del dev vB2 root 2>/dev/null || true
    link_profile "$p"
    echo $rate > $W/rate
    echo $paths > $W/paths
    $A ip link set vA mtu $mtu; $B ip link set vB mtu $mtu
    # kin's packets fill the jumbo frame (UDP payload 8 972 bytes, less a margin).
    if [ $mtu = 9000 ]; then echo 8900 > $W/kin-mtu; else rm -f $W/kin-mtu; fi
    kin_listen
    if [ -n "$args" ]; then
        tc -n nsA qdisc add dev vA root netem $args
        tc -n nsB qdisc add dev vB root netem $args
    fi
    if [ -n "$args2" ]; then
        tc -n nsA qdisc add dev vA2 root netem $args2
        tc -n nsB qdisc add dev vB2 root netem $args2
    fi
    echo "$p" > $W/profile
    echo "profile $p: ${args:-none}${args2:+ | second link: $args2}"
    ;;
run)
    proto="$2"; bytes="$3"
    case "$proto" in
        kin-tun|wg-go|nebula|yggdrasil)
            overlay "$proto" "$(cat "$W/profile")" 10 1 --bytes "$bytes" ;;
        tcp) $A $W/netcmp client --proto tcp --to 10.9.0.2:5001 --pings ${PINGS:-50} --ping-gap-ms 200 --bytes "$bytes" ;;
        tls-aes) $A $W/netcmp client --proto tls --to 10.9.0.2:5002 --pings ${PINGS:-50} --ping-gap-ms 200 --bytes "$bytes" ;;
        tls-chacha) $A $W/netcmp client --proto tls --cipher chacha --to 10.9.0.2:5003 --pings ${PINGS:-50} --ping-gap-ms 200 --bytes "$bytes" ;;
        quic-aes) $A $W/netcmp client --proto quic --to 10.9.0.2:5004 --pings ${PINGS:-50} --ping-gap-ms 200 --bytes "$bytes" ;;
        quic-chacha) $A $W/netcmp client --proto quic --cipher chacha --to 10.9.0.2:5005 --pings ${PINGS:-50} --ping-gap-ms 200 --bytes "$bytes" ;;
        quic-bbr) $A $W/netcmp client --proto quic --cc bbr --to 10.9.0.2:5004 --pings ${PINGS:-50} --ping-gap-ms 200 --bytes "$bytes" ;;
        wg-tcp) $A $W/netcmp client --proto tcp --to 10.10.0.2:5001 --pings ${PINGS:-50} --ping-gap-ms 200 --bytes "$bytes" ;;
        kin)
            f=/dev/shm/cmp-blob-$bytes
            [ -f $f ] || head -c "$bytes" /dev/urandom > $f
            rm -f /dev/shm/cmp-in/*
            addr=$(cat $W/kin-addr)
            cfg=$(kin_cfg 10.9.0.1 10.9.0.2 "${KIN_RATE:-$(cat $W/rate)}")
            out=$($A $R --identity $W/a.id --no-daemon --config "$cfg" send "$addr" $f 2>&1)
            ping=""
            if [ "${PINGS:-50}" != 0 ]; then
                ping=$($A $R --identity $W/a.id --no-daemon --config "$cfg" ping "$addr" --count "${PINGS:-50}" 2>&1 | tail -1)
            fi
            c=$(echo "$out" | grep -o 'connected in [0-9.]*' | awk '{print $3}' || true)
            secs=$(echo "$out" | grep -o 'bytes in [0-9.]* s' | awk '{print $3}' || true)
            mb=$([ -n "$secs" ] && python3 -c "print(round($bytes / 1e6 / max($secs, 1e-9), 4))" || true)
            avg=$(echo "$ping" | grep -o "= [0-9.]*/[0-9.]*" | cut -d/ -f2 || true)
            echo "connect_ms=$c ping_avg_ms=$avg bulk_mb_s=$mb"
            # VERBOSE=1: the sender's transport summary too (loss, retransmissions, cwnd).
            if [ -n "${VERBOSE:-}" ]; then
                echo "$out" | tr '\r' '\n' | grep -E 'packets [0-9]+ lost' | tail -1
            fi
            ;;
        kin-mem)
            addr=$(cat $W/kin-mem-addr)
            cfg=$(kin_cfg 10.9.0.1 10.9.0.2 "${KIN_RATE:-$(cat $W/rate)}" 4245)
            out=$($A $R --identity $W/a.id --no-daemon --config "$cfg" bench send "$addr" "$bytes" 2>&1)
            ping=""
            if [ "${PINGS:-50}" != 0 ]; then
                ping=$($A $R --identity $W/a.id --no-daemon --config "$cfg" ping "$addr" --count "${PINGS:-50}" 2>&1 | tail -1)
            fi
            c=$(echo "$out" | grep -o 'connected in [0-9.]*' | awk '{print $3}' || true)
            secs=$(echo "$out" | grep -o 'bytes in [0-9.]* s' | awk '{print $3}' || true)
            mb=$([ -n "$secs" ] && python3 -c "print(round($bytes / 1e6 / max($secs, 1e-9), 4))" || true)
            avg=$(echo "$ping" | grep -o "= [0-9.]*/[0-9.]*" | cut -d/ -f2 || true)
            echo "connect_ms=$c ping_avg_ms=$avg bulk_mb_s=$mb"
            if [ -n "${VERBOSE:-}" ]; then
                echo "$out" | tr '\r' '\n' | grep -E 'packets [0-9]+ lost' | tail -1
            fi
            ;;
        reticulum)
            $A /root/rnsvenv/bin/python $W/rns_bench.py send 10.9.0.1 10.9.0.2 "$bytes" "$(cat $W/rns-addr 2>/dev/null)" ;;
        *) echo "unknown proto $proto"; exit 1 ;;
    esac
    ;;
threads)
    # Per-thread CPU seconds and voluntary context switches (≈ wake-ups) of the server for one
    # run: shows whether a stack handles packets one per wake or in batches.
    proto="$2"; bytes="$3"
    case "$proto" in
        kin) port=4243 ;; kin-mem) port=4245 ;; tcp|wg-tcp) port=5001 ;; tls-aes) port=5002 ;; tls-chacha) port=5003 ;;
        quic-aes|quic-bbr) port=5004 ;; quic-chacha) port=5005 ;; *) echo "no server for $proto"; exit 1 ;;
    esac
    pid=$(server_pid $port)
    snap() { for t in /proc/$pid/task/*; do
        echo "$(basename $t) $(cat $t/comm) $(awk '{print $14+$15}' $t/stat) $(awk '/^voluntary/{print $2}' $t/status)"
    done | sort; }
    s0=$(snap)
    PINGS=0 "$0" run "$proto" "$bytes"
    join <(echo "$s0") <(snap) | awk '{c=$6-$3; v=$7-$4; if (c>0 || v>100) printf "thread %s cpu_s=%.2f wakes=%d\n", $2, c/100, v}'
    ;;
cpu)
    # CPU seconds per GB (both ends, user + system): 1 GB run less 1-byte run, median of <runs>.
    # With no protocol arguments, reports both transport-only (`kin-mem`, same work as netcmp's
    # other stacks) and file transfer (`kin`: `kin send` to `kin listen`, includes file I/O).
    runs="${2:-3}"
    shift $(( $# >= 2 ? 2 : $# ))
    if [ "$#" -eq 0 ]; then
        set -- kin-mem kin
    fi
    hz=$(getconf CLK_TCK)
    # Only the file-transfer mode needs the blobs, outside the timed window.
    if [[ " $* " == *" kin "* ]]; then
        [ -f /dev/shm/cmp-blob-1000000000 ] || head -c 1000000000 /dev/urandom > /dev/shm/cmp-blob-1000000000
        [ -f /dev/shm/cmp-blob-1 ] || head -c 1 /dev/urandom > /dev/shm/cmp-blob-1
    fi
    proto_port() {
        case "$1" in
            kin) echo 4243 ;; kin-mem) echo 4245 ;; tcp|wg-tcp) echo 5001 ;;
            tls-aes) echo 5002 ;; tls-chacha) echo 5003 ;;
            quic-aes|quic-bbr) echo 5004 ;; quic-chacha) echo 5005 ;;
            *) echo "no server for $1" >&2; exit 1 ;;
        esac
    }
    proto_label() {
        case "$1" in
            kin-mem) echo "transport only (kin-mem, same work as other stacks)" ;;
            kin) echo "file transfer (kin send -> kin listen, includes file I/O)" ;;
            *) echo "$1" ;;
        esac
    }
    measure_mode() {
        local proto="$1" port label pid s0 out big small cs=() rs=() ts=()
        case "$proto" in
            kin-tun|wg-go|nebula|yggdrasil)
                overlay "$proto" "$(cat "$W/profile")" 10 "$runs" --cpu
                return ;;
        esac
        port=$(proto_port "$proto")
        label=$(proto_label "$proto")
        pid=$(server_pid "$port")
        # Warm announce-chain cache before timed runs.
        PINGS=0 "$0" run "$proto" 1 >/dev/null 2>&1
        for _ in $(seq "$runs"); do
            # Remove any prior received file BEFORE timing so unlinking 1 GB on tmpfs is not
            # charged to the 1-byte baseline run.
            rm -f /dev/shm/cmp-in/*
            s0=$(awk '{print $14+$15}' "/proc/$pid/stat")
            TIMEFORMAT='%U %S'
            out=$( { time PINGS=0 "$0" run "$proto" 1000000000 >/dev/null 2>&1; } 2>&1 )
            big=$(echo "$out $s0 $(awk '{print $14+$15}' "/proc/$pid/stat")" | awk -v hz="$hz" '{print $1+$2, ($4-$3)/hz}')
            rm -f /dev/shm/cmp-in/*
            s0=$(awk '{print $14+$15}' "/proc/$pid/stat")
            out=$( { time PINGS=0 "$0" run "$proto" 1 >/dev/null 2>&1; } 2>&1 )
            small=$(echo "$out $s0 $(awk '{print $14+$15}' "/proc/$pid/stat")" | awk -v hz="$hz" '{print $1+$2, ($4-$3)/hz}')
            read -r c r t < <(echo "$big $small" | awk '{c=$1-$3; r=$2-$4; printf "%.3f %.3f %.3f\n", c, r, c+r}')
            cs+=("$c"); rs+=("$r"); ts+=("$t")
        done
        rm -f /dev/shm/cmp-in/*
        python3 - "$label" "$runs" "${cs[@]}" "${rs[@]}" "${ts[@]}" <<'PY'
import statistics, sys
label, n = sys.argv[1], int(sys.argv[2])
vals = [float(x) for x in sys.argv[3:]]
cs, rs, ts = vals[:n], vals[n:2*n], vals[2*n:3*n]
print(f"{label}: sender {statistics.median(cs):.2f} s/GB  receiver {statistics.median(rs):.2f} s/GB  total {statistics.median(ts):.2f} s/GB  (totals: {', '.join(f'{x:.2f}' for x in ts)})")
PY
    }
    for p in "$@"; do
        measure_mode "$p"
    done
    ;;
rr)
    # One cold request-reply with kin (connect, a 9-byte datagram, its answer), in ms:
    # `rr early` puts the request in the first packet.
    cfg=$(kin_cfg 10.9.0.1 10.9.0.2 "$(cat $W/rate)")
    $A $R --identity $W/a.id --no-daemon --config "$cfg" ping "$(cat $W/kin-addr)" ${2:-} --count 1 2>&1 \
        | grep -o 'cold request-reply [0-9.]*' | awk '{print "rr_ms=" $3}'
    ;;
wire)
    # Bytes and packets both ways on the veth (Ethernet frames) for one cold connect plus one
    # 64-byte request/response. WireGuard's peers are re-added first so its handshake is counted.
    proto="$2"
    cnt() { ip -n nsA -s -j link show vA | python3 -c 'import json,sys;s=json.load(sys.stdin)[0]["stats64"];print(s["rx"]["bytes"]+s["tx"]["bytes"],s["rx"]["packets"]+s["tx"]["packets"])'; }
    if [ "$proto" = wg-tcp ]; then
        pa=$(cat $W/wg-a.pub); pb=$(cat $W/wg-b.pub)
        $A wg set wg0 peer "$pb" remove; $B wg set wg0 peer "$pa" remove
        $A wg set wg0 peer "$pb" allowed-ips 10.10.0.2/32 endpoint 10.9.0.2:51820
        $B wg set wg0 peer "$pa" allowed-ips 10.10.0.1/32 endpoint 10.9.0.1:51820
    fi
    read b0 p0 < <(cnt)
    case "$proto" in
        tcp) $A $W/netcmp client --proto tcp --to 10.9.0.2:5001 --pings 1 --bytes 0 ;;
        tls-aes) $A $W/netcmp client --proto tls --to 10.9.0.2:5002 --pings 1 --bytes 0 ;;
        quic-aes) $A $W/netcmp client --proto quic --to 10.9.0.2:5004 --pings 1 --bytes 0 ;;
        wg-tcp) $A $W/netcmp client --proto tcp --to 10.10.0.2:5001 --pings 1 --bytes 0 ;;
        kin)
            cfg=$(kin_cfg 10.9.0.1 10.9.0.2 "$(cat $W/rate)")
            $A $R --identity $W/a.id --no-daemon --config "$cfg" ping "$(cat $W/kin-addr)" --count 1 ;;
        reticulum)
            $A /root/rnsvenv/bin/python $W/rns_bench.py send 10.9.0.1 10.9.0.2 64 "$(cat $W/rns-addr)" ;;
    esac >/dev/null 2>&1
    sleep 0.3
    read b1 p1 < <(cnt)
    echo "wire_bytes=$((b1 - b0)) wire_packets=$((p1 - p0))"
    ;;
teardown)
    for port in 4243 4245; do
        for pid in $($B ss -Hlnup "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do kill "$pid" 2>/dev/null || true; done
    done
    pkill -x netcmp || true; pkill -x kin || true
    pkill -f rns_bench.py || true
    ip netns del nsA 2>/dev/null || true; ip netns del nsB 2>/dev/null || true
    rm -rf /dev/shm/cmp-in /dev/shm/cmp-blob-*
    ;;
esac
