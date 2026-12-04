#!/usr/bin/env bash
# Builds PQC Checker binaries into dist/ (pure Go, no CGO).
#
#   scripts/build.sh 0.3.0                          # every supported target
#   scripts/build.sh 0.3.0 windows/amd64 linux/arm64
#
# Windows builds embed a manifest (asInvoker: never asks for admin; long-path
# aware), version information and the icon, generated with go-winres from
# cmd/pqc-checker/winres/. The generated .syso files are removed afterwards.
# macOS release binaries are built (and made universal/ad-hoc signed) by the
# release workflow on a macOS runner.
set -euo pipefail

VERSION="${1:?usage: scripts/build.sh VERSION [os/arch ...]}"
shift
TARGETS=("$@")
if [ ${#TARGETS[@]} -eq 0 ]; then
  TARGETS=(darwin/arm64 darwin/amd64 windows/amd64 windows/arm64 linux/amd64 linux/arm64)
fi

cd "$(dirname "$0")/.."
WINRES="github.com/tc-hib/go-winres@v0.3.3"
LDFLAGS="-s -w -X main.version=${VERSION}"
mkdir -p dist

win_archs=""
for t in "${TARGETS[@]}"; do
  case "$t" in windows/*) win_archs="${win_archs:+$win_archs,}${t#windows/}" ;; esac
done
if [ -n "$win_archs" ]; then
  numver="${VERSION%%-*}" # Windows version resources are numeric (0.2.0-rc.1 -> 0.2.0)
  trap 'rm -f cmd/pqc-checker/rsrc_windows_*.syso' EXIT
  (cd cmd/pqc-checker && go run "$WINRES" make --in winres/winres.json --out rsrc \
    --arch "$win_archs" --product-version "$numver" --file-version "$numver")
fi

for t in "${TARGETS[@]}"; do
  os="${t%/*}"
  arch="${t#*/}"
  label="$os"
  [ "$os" = darwin ] && label=macos
  out="dist/pqc-checker-${label}-${arch}"
  [ "$os" = windows ] && out="${out}.exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "$LDFLAGS" -o "$out" ./cmd/pqc-checker
  echo "built $out"
done
