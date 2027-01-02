#!/usr/bin/env bash
# The hand-written docs name the release in install commands, image references, the pinned image
# tag and the release record. Without --set, fail when one of them names another version than
# X.Y.Z. With --set, rewrite them to X.Y.Z and print the files that carry such a reference.
set -euo pipefail
cd "$(dirname "$0")/.."

set_mode=
if [[ "${1:-}" == --set ]]; then set_mode=1; shift; fi
version="${1:-}"
version="${version#v}"
if [[ $# -ne 1 || ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'Usage: docs-version.sh [--set] X.Y.Z' >&2
  exit 2
fi

v='[0-9]+\.[0-9]+\.[0-9]+'
inline="(--version v?|tailnet-operator:v?|rad-artifact show v)"
# compatibility.md names past releases on purpose.
mapfile -t files < <(git ls-files README.md 'docs/*.md' | grep -vxF docs/reference/compatibility.md)

refs() {
  grep -HnoE "$inline$v" "${files[@]}" || true
  local f
  for f in "${files[@]}"; do
    grep -nA1 -xF 'image:' "$f" | grep -oE "^[0-9]+-  tag: v$v\$" | sed "s|^|$f:|" || true
  done
}

if [[ -n "$set_mode" ]]; then
  sed -i -E "s/$inline$v/\\1$version/g; /^image:\$/{n;s/^(  tag: v)$v\$/\\1$version/}" "${files[@]}"
  refs | cut -d: -f1 | sort -u
  exit 0
fi

stale=$(refs | grep -vE "[:v ]${version//./\\.}\$" || true)
if [[ -n "$stale" ]]; then
  echo "docs-version: these references do not name $version (run docs-version.sh --set $version):" >&2
  echo "$stale" >&2
  exit 1
fi
