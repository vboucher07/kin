#!/bin/bash
# CPU seconds per thread of the *sending* kin for one unpaced transfer (bench.sh setup and
# `profile local` first): `send-threads.sh <bytes>`. Samples /proc every 20 ms; the last sample
# before the process exits is reported. docs/milestone-5.5.md §3.1.
set -e
W=/root/cmp; R="${KIN_BIN:-$W/kin}"; bytes="${1:-1000000000}"
f=/dev/shm/cmp-blob-$bytes; [ -f $f ] || head -c "$bytes" /dev/urandom > $f
rm -f /dev/shm/cmp-in/*  # the listener writes there: keep memory for the next run
printf 'iface bench udp bind=10.9.0.1:4243 broadcast=off peer=10.9.0.2:4243 rate=%s\n' "$(cat $W/rate)" > $W/kin-st.conf
ip netns exec nsA $R --identity $W/a.id --no-daemon --config $W/kin-st.conf send "$(cat $W/kin-addr)" $f \
    > /dev/shm/st.out 2>&1 &
pid=$!
# Each thread's last values (threads that exit early, e.g. the sender thread, keep theirs).
declare -A U S
while kill -0 $pid 2>/dev/null; do
    for t in /proc/$pid/task/*; do
        read -r c u k < <(echo "$(cat $t/comm 2>/dev/null) $(awk '{print $14, $15}' $t/stat 2>/dev/null)")
        [ -n "$k" ] && U["$c ${t##*/}"]=$u && S["$c ${t##*/}"]=$k
    done 2>/dev/null
    sleep 0.02
done
grep -o 'bytes in [0-9.]* s' /dev/shm/st.out | tail -1
for key in "${!U[@]}"; do echo "${key%% *} ${U[$key]} ${S[$key]}"; done |
    awk '{u[$1]+=$2; s[$1]+=$3} END {for (k in u) printf "thread %-14s user_s=%.2f sys_s=%.2f\n", k, u[k]/100, s[k]/100}' | sort
