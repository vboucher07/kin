#!/usr/bin/env bash
# changelog-section.sh <version>: print the body of CHANGELOG.md's "## [<version>]" section (the
# release notes). Fails if there is no such section or it is empty.
set -euo pipefail
v=${1:?usage: $0 <version>}
cd "$(dirname "$0")/.."
body=$(awk -v h="## [$v]" '
  index($0, h) == 1 { on = 1; next }
  on && /^## \[/    { exit }
  on                { print }
' CHANGELOG.md | sed -e '/./,$!d')
[ -n "$body" ] || { echo "CHANGELOG.md has no section for $v" >&2; exit 1; }
printf '%s\n' "$body"
