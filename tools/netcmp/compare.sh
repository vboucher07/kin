#!/usr/bin/env bash
# compare.sh <profile> <bytes> <runs> <kin A> <kin B> [proto...]: alternates two kin builds (and
# optionally other protocols) on one profile, <runs> times each, and prints each one's MB/s runs
# and median. By default each kin build runs both transport-only (`kin-mem`, same work as other
# stacks) and file transfer (`kin send` to `kin listen`, includes reading and writing the file);
# set KIN_PROTO=kin-mem or KIN_PROTO=kin to run only one.
#
# compare.sh cpu <profile> <runs> <kin A> <kin B> [proto...]: alternates two kin builds and
# reports CPU s/GB (1 GB less 1 B, median of <runs>) for both transport-only and file transfer.
#
# Alternating spreads background noise over both builds. Run as root after `bench.sh setup`.
set -euo pipefail
D=$(dirname "$0")

if [ "${1:-}" = cpu ]; then
    shift
    prof=$1; runs=$2; a=$3; b=$4; shift 4
    modes=("${KIN_PROTO:-}")
    if [ -z "${KIN_PROTO:-}" ]; then
        modes=(kin-mem kin)
    fi
    declare -A c_res r_res t_res
    keys=()
    for who in A B; do
        for m in "${modes[@]}"; do keys+=("$who:$m"); done
    done
    for p in "$@"; do keys+=("$p:$p"); done
    for _ in $(seq "$runs"); do
        for who in A B; do
            bin=$a; [ "$who" = B ] && bin=$b
            KIN_BIN=$bin "$D/bench.sh" profile "$prof" >/dev/null
            for m in "${modes[@]}"; do
                line=$(KIN_BIN=$bin "$D/bench.sh" cpu 1 "$m")
                read -r c r t < <(echo "$line" | sed -n 's/.*sender \([0-9.-]*\) s\/GB  receiver \([0-9.-]*\) s\/GB  total \([0-9.-]*\) s\/GB.*/\1 \2 \3/p')
                c_res["$who:$m"]="${c_res["$who:$m"]:-} $c"
                r_res["$who:$m"]="${r_res["$who:$m"]:-} $r"
                t_res["$who:$m"]="${t_res["$who:$m"]:-} $t"
            done
        done
        for p in "$@"; do
            line=$(KIN_BIN=$a "$D/bench.sh" cpu 1 "$p")
            read -r c r t < <(echo "$line" | sed -n 's/.*sender \([0-9.-]*\) s\/GB  receiver \([0-9.-]*\) s\/GB  total \([0-9.-]*\) s\/GB.*/\1 \2 \3/p')
            c_res["$p:$p"]="${c_res["$p:$p"]:-} $c"
            r_res["$p:$p"]="${r_res["$p:$p"]:-} $r"
            t_res["$p:$p"]="${t_res["$p:$p"]:-} $t"
        done
    done
    label_for() {
        case "$1" in
            A:kin-mem) echo "A transport only (kin-mem)" ;;
            B:kin-mem) echo "B transport only (kin-mem)" ;;
            A:kin) echo "A file transfer (kin send -> kin listen)" ;;
            B:kin) echo "B file transfer (kin send -> kin listen)" ;;
            *) echo "${1%%:*}" ;;
        esac
    }
    for k in "${keys[@]}"; do
        lbl=$(label_for "$k")
        python3 - "$lbl" "${c_res[$k]}" "${r_res[$k]}" "${t_res[$k]}" <<'PY'
import statistics, sys
lbl = sys.argv[1]
cs = [float(x) for x in sys.argv[2].split()]
rs = [float(x) for x in sys.argv[3].split()]
ts = [float(x) for x in sys.argv[4].split()]
print(f"{lbl:<42} sender {statistics.median(cs):5.2f}  receiver {statistics.median(rs):5.2f}  total {statistics.median(ts):5.2f} s/GB  (totals: {', '.join(f'{x:.2f}' for x in ts)})")
PY
    done
    exit 0
fi

prof=$1; bytes=$2; runs=$3; a=$4; b=$5; shift 5
if [ -n "${KIN_PROTO:-}" ]; then
    modes=("$KIN_PROTO")
else
    modes=(kin-mem kin)
fi
declare -A res
keys=()
for who in A B; do
    for m in "${modes[@]}"; do keys+=("$who:$m"); done
done
for p in "$@"; do keys+=("$p:$p"); done
for _ in $(seq "$runs"); do
    for who in A B; do
        bin=$a; [ "$who" = B ] && bin=$b
        KIN_BIN=$bin "$D/bench.sh" profile "$prof" >/dev/null
        for m in "${modes[@]}"; do
            mb=$(KIN_BIN=$bin PINGS=0 "$D/bench.sh" run "$m" "$bytes" | grep -o "bulk_mb_s=[0-9.]*" | cut -d= -f2 || true)
            res["$who:$m"]="${res["$who:$m"]:-} ${mb:-0}"
        done
    done
    for p in "$@"; do
        mb=$(KIN_BIN=$a PINGS=0 "$D/bench.sh" run "$p" "$bytes" | grep -o "bulk_mb_s=[0-9.]*" | cut -d= -f2 || true)
        res["$p:$p"]="${res["$p:$p"]:-} ${mb:-0}"
    done
done
label_for() {
    case "$1" in
        A:kin-mem) echo "A transport only" ;;
        B:kin-mem) echo "B transport only" ;;
        A:kin) echo "A file transfer" ;;
        B:kin) echo "B file transfer" ;;
        *) echo "${1%%:*}" ;;
    esac
}
for k in "${keys[@]}"; do
    lbl=$(label_for "$k")
    python3 -c "import statistics,sys; v=[float(x) for x in sys.argv[2:]]; print(f'{sys.argv[1]:<18} median {statistics.median(v):8.3f} MB/s  runs', ' '.join(f'{x:g}' for x in v))" \
        "$lbl" ${res[$k]}
done
