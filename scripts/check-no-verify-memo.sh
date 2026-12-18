#!/usr/bin/env bash
# Fails if the dev-only `verify-memo` feature is enabled in the release `kin` build
# (docs/milestone-5.md §6). `cargo tree` lists normal dependency features only; dev-dependencies
# (which turn it on for tests) are excluded.
set -euo pipefail
cd "$(dirname "$0")/.."
if cargo tree -e features,normal -p kin-cli | grep -q 'verify-memo'; then
  echo "verify-memo is enabled in the kin build" >&2
  exit 1
fi
echo "ok: kin does not enable verify-memo"
