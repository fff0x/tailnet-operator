#!/usr/bin/env bash
# Prepare the release commit: set the version, date the changelog section and regenerate the
# files that name the version. Changes nothing unless every precondition holds. Never commits.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "release-prepare: $*" >&2; exit 1; }

version="${1:-}"
version="${version#v}"
if [[ $# -ne 1 || ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'Usage: release-prepare.sh X.Y.Z' >&2
  exit 2
fi
for tool in task helm helm-docs; do
  command -v "$tool" >/dev/null || fail "missing $tool (the shell of shell.nix supplies it)"
done

chart=charts/tailnet-operator/Chart.yaml
notes=docs/reference/compatibility.md
current=$(sed -n 's/^version: //p' "$chart")
[[ "$current" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "cannot read the version from $chart"
[[ "$version" != "$current" && "$(printf '%s\n' "$current" "$version" | sort -V | tail -n 1)" == "$version" ]] ||
  fail "$version is not greater than $current"
! git rev-parse --quiet --verify "refs/tags/v$version" >/dev/null || fail "tag v$version exists"
# The two hand-written release texts may be uncommitted. Every other change would join the
# release commit unseen.
dirty=$(git status --porcelain --untracked-files=no | cut -c4- | grep -vxF -e CHANGELOG.md -e "$notes" || true)
[[ -z "$dirty" ]] || fail "commit or restore these files first: ${dirty//$'\n'/ }"
awk '/^## \[Unreleased\]$/ { open = 1; next }
     open && /^## \[/ { exit }
     open && NF { found = 1 }
     END { exit !found }' CHANGELOG.md || fail 'CHANGELOG.md has no entry under "## [Unreleased]"'

trap 'echo "release-prepare: failed after the first change; see git status" >&2' ERR
sed -i "s/^version: .*/version: $version/; s/^appVersion: .*/appVersion: v$version/" "$chart"
sed -i "s/^## \[Unreleased\]$/&\n\n## [$version] - $(date +%F)/" CHANGELOG.md
bash hack/deploy-gen.sh
task chart
docs=$(bash hack/docs-version.sh --set "$version")
trap - ERR

expected=$(printf '%s\n' CHANGELOG.md "$chart" charts/tailnet-operator/README.md deploy/operator.yaml \
  docs/reference/values.md ${docs:+"$docs"} | sort -u)
changed=$(git status --porcelain --untracked-files=no | cut -c4- | grep -vxF "$notes" | sort)
[[ "$changed" == "$expected" ]] || fail "unexpected set of changed files: ${changed//$'\n'/ }"

echo "prepared v$version; changed: ${changed//$'\n'/ }"
grep -qF "(v$version)" "$notes" ||
  echo "note: $notes has no section for v$version; write one if the upgrade needs a step"
echo "commit subject: chore(release): prepare v$version"
