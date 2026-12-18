#!/bin/sh
# Proves every lemma of a theory, one Tamarin run per lemma, and logs each result and its time.
# Usage: ./run.sh <theory.spthy> [-D=FLAG] [lemma...]   (all lemmas when none are named)
# Per lemma: at most $TIMEOUT seconds (default 1800) and $MEM of heap (default 4g), on 2 cores.
set -u
thy=$1; shift
flag=""
case "${1:-}" in -D=*) flag=$1; shift;; esac
lemmas=${*:-$(grep -E '^lemma ' "$thy" | sed -E 's/^lemma ([A-Za-z0-9_]+).*/\1/')}
for l in $lemmas; do
  start=$(date +%s)
  out=$(timeout "${TIMEOUT:-1800}" tamarin-prover "$thy" $flag --derivcheck-timeout=0 --prove="$l" \
        +RTS -N2 -M"${MEM:-4g}" -RTS 2>&1)
  code=$?
  t=$(( $(date +%s) - start ))
  res=$(printf '%s\n' "$out" | grep -E "^  $l " | sed -E 's/^ +//')
  # A lemma inside an #ifdef this variant leaves out: nothing to report.
  [ -z "$res" ] && [ $code = 0 ] && ! printf '%s' "$out" | grep -q "^lemma $l" && continue
  [ -z "$res" ] && res="$l: no result (exit $code: $( [ $code = 124 ] && echo timeout || printf '%s' "$out" | tail -1))"
  printf '%s %s  [%ss]\n' "${flag:-default}" "$res" "$t"
done
