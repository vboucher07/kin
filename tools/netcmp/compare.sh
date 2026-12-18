#!/usr/bin/env bash
# compare.sh <profile> <bytes> <runs> <kin A> <kin B> [proto...]: alternates two kin builds (and
# optionally other protocols) on one profile, <runs> times each, and prints each one's MB/s runs
# and median. Alternating spreads background noise over both builds. Run as root after
# `bench.sh setup`, like bench.sh.
set -euo pipefail
D=$(dirname "$0")
prof=$1; bytes=$2; runs=$3; a=$4; b=$5; shift 5
declare -A res
for i in $(seq "$runs"); do
    for who in A B "$@"; do
        case "$who" in
            A) bin=$a; proto=kin ;;
            B) bin=$b; proto=kin ;;
            *) bin=$a; proto=$who ;;
        esac
        KIN_BIN=$bin "$D/bench.sh" profile "$prof" >/dev/null
        mb=$(KIN_BIN=$bin PINGS=0 "$D/bench.sh" run "$proto" "$bytes" | grep -o "bulk_mb_s=[0-9.]*" | cut -d= -f2 || true)
        res[$who]="${res[$who]:-} ${mb:-0}"
    done
done
for who in A B "$@"; do
    python3 -c "import statistics,sys; v=[float(x) for x in sys.argv[2:]]; print(f'{sys.argv[1]:<12} median {statistics.median(v):8.3f} MB/s  runs', ' '.join(f'{x:g}' for x in v))" \
        "$who" ${res[$who]}
done
