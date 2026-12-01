#!/usr/bin/env bash
# Build the pinned open-source tailscaled and tailscale CLI for the bundled node.
set -euo pipefail
cd "$(dirname "$0")/.."
ver="${TAILSCALE_VERSION:-v1.104.7}"
out="resources/tailscale"

built_version() {
  go version -m "$1" 2>/dev/null | awk '$1 == "mod" && $2 == "tailscale.com" { print $3 }'
}

if [[ "$(built_version "$out/tailscaled")" == "$ver" && "$(built_version "$out/tailscale")" == "$ver" ]]; then
  echo "tailscale $ver already in $out"
  exit 0
fi

mkdir -p "$out"
# The module's go directive selects the toolchain; GOTOOLCHAIN=auto fetches it if needed.
# Stamp the release version as build_dist.sh does; module builds otherwise report -ERR-BuildInfo.
GOBIN="$PWD/$out" GOOS=darwin GOARCH=arm64 go install -trimpath \
  -ldflags "-X tailscale.com/version.longStamp=${ver#v} -X tailscale.com/version.shortStamp=${ver#v}" \
  "tailscale.com/cmd/tailscaled@${ver}" \
  "tailscale.com/cmd/tailscale@${ver}"
echo "installed tailscale $ver → $out"
