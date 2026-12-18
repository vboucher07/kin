#!/usr/bin/env bash
# Regenerates the Lean translation of the proved Rust (docs/proofs/lean/KinNet/Code.lean) from
# the current source with Charon + Aeneas, then checks every proof with `lake build`. Fails if
# the tools are missing or don't match the pinned Aeneas commit, if the translation fails, or if
# a proof no longer goes through. See docs/proofs/README.md ("Lean").
#
# Needs `charon` and `aeneas` (built from the Aeneas commit pinned in
# docs/proofs/lean/lakefile.lean) and Lean via elan. The first `lake build` fetches Mathlib's
# cache (`lake exe cache get`) and builds the Aeneas library: about 10 minutes; later runs take
# about a minute.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
lean_dir=$root/docs/proofs/lean

# The items translated (and everything they call). Add new ones here.
items=(
  'kin_net::session::ReplayWindow::new'
  'kin_net::session::ReplayWindow::check'
  'kin_net::session::ReplayWindow::mark'
  'kin_net::wire::packet::decode_packet_number'
  'kin_net::node::arq::SeqWindow::new'
  'kin_net::node::arq::SeqWindow::receive'
  'kin_net::node::arq::SeqWindow::seen'
  'kin_net::node::arq::SeqWindow::acked'
)

for tool in charon aeneas lake; do
  command -v "$tool" >/dev/null || { echo "lean-proofs: $tool not found on PATH" >&2; exit 1; }
done

# The `aeneas` binary must come from the same commit as the Lean library the proofs build on.
pinned=$(sed -n 's/.*aeneas.git" @ "\([0-9a-f]*\)".*/\1/p' "$lean_dir/lakefile.lean")
have=$(aeneas -version | awk '{print $2}')
if [[ -z $pinned || $pinned != "$have"* ]]; then
  echo "lean-proofs: aeneas is $have, the lakefile pins ${pinned:-nothing}; rebuild one to match" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

args=()
for item in "${items[@]}"; do args+=(--start-from "$item"); done
(cd crates/kin-net && charon cargo --preset=aeneas "${args[@]}" --dest-file "$tmp/kin_net.llbc") \
  >"$tmp/charon.log" 2>&1 || { cat "$tmp/charon.log" >&2; echo "lean-proofs: charon failed" >&2; exit 1; }

mkdir "$tmp/out"
aeneas -backend lean -abort-on-error -warnings-as-errors -no-progress-bar \
  -dest "$tmp/out" "$tmp/kin_net.llbc" >"$tmp/aeneas.log" 2>&1 \
  || { cat "$tmp/aeneas.log" >&2; echo "lean-proofs: aeneas failed" >&2; exit 1; }

cp "$tmp/out/KinNet.lean" "$lean_dir/KinNet/Code.lean"

cd "$lean_dir"
if [[ ! -d .lake/packages/mathlib/.lake/build ]]; then
  lake exe cache get
fi
lake build

if grep -rqwE 'sorry|admit' --include='*.lean' KinNet KinNet.lean; then
  echo "lean-proofs: a proof uses sorry/admit" >&2
  exit 1
fi
if ! git -C "$lean_dir" diff --quiet -- KinNet/Code.lean 2>/dev/null; then
  echo "lean-proofs: ok, but KinNet/Code.lean changed: commit the new translation"
else
  echo "lean-proofs: ok"
fi
