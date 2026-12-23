#!/usr/bin/env bash
# release.sh <major|minor|patch|X.Y.Z> [--dry-run] [--yes]
#
# Makes a Kin release in one command, with your own `gh` login (see RELEASING.md):
#   1. opens a "Release X.Y.Z" issue;
#   2. opens a pull request that sets the workspace version, updates Cargo.lock and turns the
#      CHANGELOG's [Unreleased] section into [X.Y.Z], and sets it to merge once CI passes;
#   3. waits for it to merge, tags the merge commit vX.Y.Z and pushes the tag, which starts
#      .github/workflows/release.yml (GitHub release, binaries, crates.io);
#   4. follows the release run until it ends.
#
# --dry-run prints the changes and the steps without creating anything. --yes skips the prompt.
# Interrupted? Run it again with the same version: it reuses the open release pull request, or
# only tags if the release commit is already on main.
set -euo pipefail

die() { echo "release: $*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }

bump="" dry=0 yes=0
for a in "$@"; do
  case $a in
    --dry-run) dry=1 ;;
    --yes|-y) yes=1 ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $a" ;;
    *) [ -z "$bump" ] || die "one version only"; bump=$a ;;
  esac
done
[ -n "$bump" ] || die "usage: scripts/release.sh <major|minor|patch|X.Y.Z> [--dry-run] [--yes]"

cd "$(git rev-parse --show-toplevel)"
[ -f crates/kin-net/Cargo.toml ] || die "run this inside a clone of the kin repository"
command -v gh >/dev/null || die "needs the GitHub CLI (gh)"
gh auth status >/dev/null 2>&1 || die "gh is not logged in: run 'gh auth login'"
repo=$(gh repo view --json nameWithOwner -q .nameWithOwner)

git fetch -q origin main --tags
ws_version() { git show "$1:Cargo.toml" | awk '/^\[workspace.package\]/{p=1;next} /^\[/{p=0} p && /^version *=/{gsub(/[" ]/,"",$0); sub(/version=/,""); print; exit}'; }
cur=$(ws_version origin/main)
[[ $cur =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-.+)?$ ]] || die "workspace version on main is '$cur', expected X.Y.Z"
maj=${BASH_REMATCH[1]} min=${BASH_REMATCH[2]} pat=${BASH_REMATCH[3]} cur_pre=${BASH_REMATCH[4]}
last_tag=$(git tag -l 'v[0-9]*' --sort=-v:refname | head -1)

case $bump in
  major|minor|patch) [ -z "$cur_pre" ] || die "main is at the pre-release $cur: give the version, e.g. ${cur%%-*}" ;;
esac
case $bump in
  major) new="$((maj + 1)).0.0" ;;
  minor) new="$maj.$((min + 1)).0" ;;
  patch) new="$maj.$min.$((pat + 1))" ;;
  *) new=$bump ;;
esac
[[ $new =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "'$new' is not a version (X.Y.Z or X.Y.Z-pre)"
tag=v$new
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "$tag already exists"

# Already merged (an earlier run stopped before tagging)?
merged=0
if [ "$cur" = "$new" ]; then
  [ -z "$last_tag" ] || [ "$last_tag" != "$tag" ] || die "$tag already exists"
  git show origin/main:CHANGELOG.md | grep -q "^## \[$new\]" || die "main is at $new but CHANGELOG.md has no [$new] section"
  merged=1
else
  # SemVer order: compare X.Y.Z first; for equal X.Y.Z, a pre-release comes before the release.
  newer() { # newer A B: is A > B
    local a=${1%%-*} b=${2%%-*}
    if [ "$a" != "$b" ]; then [ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | tail -1)" = "$a" ]; return; fi
    case $1,$2 in
      *-*,*-*) [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ] ;;
      *-*,*) false ;;
      *,*-*) true ;;
      *) false ;;
    esac
  }
  newer "$new" "$cur" || die "$new is not newer than $cur"
  notes=$(git show origin/main:CHANGELOG.md | awk '/^## \[Unreleased\]/{p=1;next} p && /^## \[/{exit} p' | sed -e '/./,$!d')
  [ -n "$notes" ] || die "CHANGELOG.md's [Unreleased] section is empty: nothing to release"
fi

me=$(gh api user -q '"\(.id)+\(.login)@users.noreply.github.com"')
login=$(gh api user -q .login)
branch=release-$new

echo "Repository:  $repo"
echo "Version:     $cur -> $new  (tag $tag)"
[ -n "$last_tag" ] && echo "Last tag:    $last_tag" || echo "Last tag:    none (first release)"
echo "Commits as:  $login <$me>"
if [ $merged = 1 ]; then
  echo "Main already has the $new release commit: only the tag is left."
else
  echo
  echo "Release notes ([Unreleased] in CHANGELOG.md):"
  printf '%s\n' "$notes" | sed 's/^/  | /'
fi

# The release commit, built in a temporary worktree so your checkout is untouched.
wt=""
cleanup() { [ -z "$wt" ] || git worktree remove --force "$wt" >/dev/null 2>&1 || true; }
trap cleanup EXIT

if [ $merged = 0 ]; then
  wt=$(mktemp -d "${TMPDIR:-/tmp}/kin-release.XXXXXX")
  rmdir "$wt"
  git worktree add -q --detach "$wt" origin/main
  (
    cd "$wt"
    # [workspace.package] version, and every internal crate in [workspace.dependencies].
    awk -v old="$cur" -v new="$new" '
      /^\[/ { sect = $0 }
      sect == "[workspace.package]" && $0 == "version = \"" old "\"" { $0 = "version = \"" new "\"" }
      sect == "[workspace.dependencies]" && /^kin-[a-z]+ = \{ version = "/ { sub("version = \"" old "\"", "version = \"" new "\"") }
      { print }
    ' Cargo.toml > Cargo.toml.new && mv Cargo.toml.new Cargo.toml
    cargo update -q --workspace
    # Each firmware and tool folder is its own workspace with its own Cargo.lock, which pins
    # the path dependencies' versions too: CI builds the firmware with --locked. Update the
    # published Kin crates each one lists (kinboot-core has kin-crypto but not kin-net).
    for lock in firmware/*/Cargo.lock tools/*/Cargo.lock; do
      pkgs=$(sed -n 's/^name = "\(kin-[a-z0-9]*\)"$/\1/p' "$lock" | while read -r p; do
        [ -f "crates/$p/Cargo.toml" ] && printf -- ' -p %s' "$p"; done) || true
      [ -z "$pkgs" ] || (cd "$(dirname "$lock")" && cargo update -q --offline $pkgs)
    done
    today=$(date -u +%Y-%m-%d)
    url=https://github.com/$repo
    if [ -n "$last_tag" ]; then new_link="$url/compare/$last_tag...$tag"; else new_link="$url/releases/tag/$tag"; fi
    awk -v new="$new" -v day="$today" -v ulink="$url/compare/$tag...HEAD" -v nlink="$new_link" '
      $0 == "## [Unreleased]" { print; print ""; print "## [" new "] - " day; next }
      /^\[Unreleased\]: / { print "[Unreleased]: " ulink; print "[" new "]: " nlink; next }
      { print }
    ' CHANGELOG.md > CHANGELOG.md.new && mv CHANGELOG.md.new CHANGELOG.md
    # Every published crate (no `publish = false`) must now be at the new version.
    v=$(cargo metadata -q --format-version 1 --no-deps | python3 -c 'import json,sys; print(" ".join(sorted({p["version"] for p in json.load(sys.stdin)["packages"] if p["publish"] is None})))')
    [ "$v" = "$new" ] || { echo "release: published crates are at '$v' after the bump, expected $new" >&2; exit 1; }
    scripts/changelog-section.sh "$new" >/dev/null
  )
  step "Changes"
  git -C "$wt" --no-pager diff --stat
  git -C "$wt" --no-pager diff -- Cargo.toml CHANGELOG.md
fi

if [ $dry = 1 ]; then
  step "Dry run: nothing was created"
  [ $merged = 1 ] || echo "Would open issue 'Release $new', pull request '$branch', wait for CI and the merge,"
  echo "then tag the merge commit $tag, push it, and follow the release workflow."
  exit 0
fi

if [ $yes = 0 ]; then
  printf '\nRelease %s? [y/N] ' "$new"
  read -r ok
  [ "$ok" = y ] || [ "$ok" = Y ] || die "cancelled"
fi

if [ $merged = 0 ]; then
  pr=$(gh pr list -R "$repo" --head "$branch" --state open --json number -q '.[0].number')
  if [ -z "$pr" ]; then
    step "Issue and pull request"
    issue=$(gh issue list -R "$repo" --state open --search "\"Release $new\" in:title" --json number,title \
      -q ".[] | select(.title == \"Release $new\") | .number" | head -1)
    if [ -z "$issue" ]; then
      issue=$(gh issue create -R "$repo" --title "Release $new" --label task \
        --body "Release $new: version bump, CHANGELOG section, tag $tag. Made with scripts/release.sh." | sed 's#.*/##')
    fi
    echo "issue #$issue"
    git -C "$wt" switch -q -C "$branch"
    git -C "$wt" add Cargo.toml Cargo.lock firmware/*/Cargo.lock CHANGELOG.md
    git -C "$wt" -c user.name="$login" -c user.email="$me" commit -q -m "Release $new" -m "Closes #$issue"
    git -C "$wt" push -q --force-with-lease origin "$branch"
    gh pr create -R "$repo" --base main --head "$branch" --title "Release $new" \
      --body "$(printf 'Closes #%s\n\nSets the workspace version to %s and moves the CHANGELOG'"'"'s [Unreleased] section to [%s]. Once this merges, `scripts/release.sh` tags the merge commit %s, which starts the release workflow.\n' "$issue" "$new" "$new" "$tag")" >/dev/null
    pr=$(gh pr list -R "$repo" --head "$branch" --state open --json number -q '.[0].number')
  fi
  echo "pull request #$pr: https://github.com/$repo/pull/$pr"
  gh pr merge "$pr" -R "$repo" --squash --auto >/dev/null 2>&1 || true

  step "Waiting for CI and the merge of #$pr"
  while :; do
    state=$(gh pr view "$pr" -R "$repo" --json state -q .state)
    case $state in
      MERGED) break ;;
      CLOSED) die "pull request #$pr was closed without merging" ;;
    esac
    failed=$(gh pr checks "$pr" -R "$repo" --json name,bucket -q '[.[] | select(.bucket == "fail") | .name] | join(", ")' 2>/dev/null || true)
    [ -z "$failed" ] || die "checks failed on #$pr: $failed. Fix them on branch $branch and run this again."
    # Auto-merge can be refused while checks are still being created; ask again until it takes, or merge.
    if [ "$(gh pr view "$pr" -R "$repo" --json mergeStateStatus -q .mergeStateStatus)" = CLEAN ]; then
      gh pr merge "$pr" -R "$repo" --squash >/dev/null 2>&1 || true
    else
      gh pr merge "$pr" -R "$repo" --squash --auto >/dev/null 2>&1 || true
    fi
    printf '.'
    sleep 20
  done
  echo " merged"
  sha=$(gh pr view "$pr" -R "$repo" --json mergeCommit -q .mergeCommit.oid)
  git fetch -q origin main
else
  sha=$(git rev-parse origin/main)
  git log -1 --format=%s "$sha" | grep -q "^Release $new" || \
    die "main's last commit is not the $new release commit; tag the right commit by hand (RELEASING.md)"
fi

[ "$(ws_version "$sha")" = "$new" ] || die "commit $sha is not at version $new"

step "Tag $tag on ${sha:0:10}"
git -c user.name="$login" -c user.email="$me" tag -a "$tag" "$sha" -m "Kin $new"
git push -q origin "$tag"

step "Release workflow"
run=""
for _ in $(seq 30); do
  run=$(gh run list -R "$repo" --workflow release.yml --branch "$tag" --limit 1 --json databaseId -q '.[0].databaseId')
  [ -n "$run" ] && break
  sleep 5
done
[ -n "$run" ] || die "the tag is pushed, but no release run started: see https://github.com/$repo/actions"
echo "https://github.com/$repo/actions/runs/$run"
if gh run watch "$run" -R "$repo" --exit-status >/dev/null; then
  echo "Released: https://github.com/$repo/releases/tag/$tag"
else
  die "the release run failed: https://github.com/$repo/actions/runs/$run (re-run the failed job once fixed)"
fi
