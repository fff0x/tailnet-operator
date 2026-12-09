#!/usr/bin/env bash
# Run the packet filter tests of the flow enforcer in a private network namespace and print one
# result line: "enforce nft: both", "apply-only" or "not-run". TestForwardedConnections needs the
# ip command and a writable /proc/sys in the namespace; rootless containers usually lack both.
# ENFORCE_NFT_REQUIRE=both turns every other result into a failure.
set -euo pipefail
cd "$(dirname "$0")/.."
require="${ENFORCE_NFT_REQUIRE:-}"
if [[ -n "$require" && "$require" != both ]]; then
  echo 'ENFORCE_NFT_REQUIRE must be empty or "both"' >&2
  exit 2
fi

if ! unshare -Urn true 2>/dev/null; then
  result=not-run
elif command -v ip >/dev/null && unshare -Urn sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward' 2>/dev/null; then
  result=both
  skip='^$'
else
  result=apply-only
  skip='^TestForwardedConnections$'
fi

if [[ "$result" != not-run ]]; then
  ENFORCE_NFT_TEST=1 unshare -Urn go test ./internal/enforce -skip "$skip" -count=1 -cover -v
fi
echo "enforce nft: $result"
if [[ "$require" == both && "$result" != both ]]; then
  echo 'ENFORCE_NFT_REQUIRE=both: TestForwardedConnections did not run' >&2
  exit 1
fi
