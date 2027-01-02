#!/usr/bin/env bash
# Maintainer gate before a release tag. A tag build rejects every HIGH or CRITICAL finding that a
# main build only warns about, and a rejected tag is never deleted or moved: the version is lost.
# This check reads the log of the main build and no registry. It never creates the tag.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "release-tag-check: $*" >&2; exit 1; }

version="${1:-}"
version="${version#v}"
log="${2:-}"
if [[ $# -ne 2 || ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'Usage: release-tag-check.sh X.Y.Z BUILD_LOG' >&2
  exit 2
fi
[[ -f "$log" && -r "$log" ]] || fail "cannot read the build log $log"

chart=charts/tailnet-operator/Chart.yaml
head=$(git rev-parse --verify 'HEAD^{commit}')
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || fail 'tracked files have changes'
[[ "$head" == "$(git rev-parse --quiet --verify refs/remotes/rad/main)" ]] ||
  fail 'HEAD is not rad/main; fetch rad and fast-forward first'
! git rev-parse --quiet --verify "refs/tags/v$version" >/dev/null || fail "tag v$version exists"
grep -qxF "version: $version" "$chart" || fail "$chart has another version than $version"
grep -qxF "appVersion: v$version" "$chart" || fail "$chart has another appVersion than v$version"
grep -qF "## [$version] - " CHANGELOG.md || fail "CHANGELOG.md has no section for $version"
bash hack/docs-version.sh "$version" || fail "the docs name another version than $version"

# The log must belong to this commit: another build's accepted audit proves nothing here.
grep -qF "$head" "$log" || fail "the build log does not name $head"
grep -q '^image audit: accepted' "$log" || fail 'the build log has no "image audit: accepted" line'
# Anchor both patterns at the start of a line: the log also shows the diff of the commit, and a
# diff line that quotes the audit output must not count.
! grep -q '^image audit: warning (' "$log" || fail 'the build log has an "image audit: warning" line'

echo "v$version may be tagged at $head"
