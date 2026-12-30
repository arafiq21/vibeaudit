#!/usr/bin/env bash
set -euo pipefail
export CGO_ENABLED=0
for platform in linux/amd64 darwin/arm64 darwin/amd64 windows/amd64 linux/arm64 windows/arm64; do
  export GOOS=${platform%/*} GOARCH=${platform#*/}
  dir=dist/audit-$GOOS-$GOARCH
  mkdir -p "$dir"
  name=audit
  if [[ $GOOS == windows ]]; then name=audit.exe; fi
  go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=${VERSION:-0.1.0}" -o "$dir/$name" ./cmd/audit
  echo "Built $platform"
done
