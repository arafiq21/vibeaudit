#!/usr/bin/env bash
set -euo pipefail
mkdir -p release
for dir in dist/audit-*; do
  cp README.md LICENSE "$dir/"
  cp "$(go env GOROOT)/LICENSE" "$dir/GO-LICENSE"
  (cd "$dir" && zip -q "../../release/${dir##*/}.zip" audit* LICENSE GO-LICENSE README.md)
done
(cd release && sha256sum audit-*.zip > SHA256SUMS)
