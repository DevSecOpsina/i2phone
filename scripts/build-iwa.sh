#!/usr/bin/env bash
# Build the Chromium Isolated Web App (.swbn) that enables i2phone to use the
# Direct Sockets API (`transport: "raw"`) with no forwarder/bridge.
#
# The Web App Manifest already declares
#   permissions_policy.direct-sockets = ["self"]
#   permissions_policy.cross-origin-isolated = ["self"]
# (ui/manifest.webmanifest). Direct Sockets is only exposed to an installed IWA,
# so a regular GitHub Pages page cannot use `raw`; ship this signed bundle.
#
# Requirements (run on a machine with `go`):
#   go install github.com/WICG/webpackage/go/bundle/cmd/gen-bundle@latest
#   go install github.com/WICG/webpackage/go/bundle/cmd/sign-bundle@latest
# and an Ed25519 private key (PKCS#8 PEM) for IWA signing, e.g.:
#   openssl genpkey -algorithm ed25519 -out iwa-key.pem
#
# Usage:
#   bash scripts/build-iwa.sh [out-dir] [signing-key.pem]
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${1:-"$repo/iwa"}
key=${2:-""}

cd "$repo"
npm ci --prefix ui
npm run build --prefix ui

command -v go >/dev/null 2>&1 || { echo "go is required to bundle/sign an IWA" >&2; exit 1; }
GOPATH_BIN="$(go env GOPATH)/bin"
[ -x "$GOPATH_BIN/gen-bundle" ] || go install github.com/WICG/webpackage/go/bundle/cmd/gen-bundle@latest
[ -x "$GOPATH_BIN/sign-bundle" ] || go install github.com/WICG/webpackage/go/bundle/cmd/sign-bundle@latest

mkdir -p "$out"
"$GOPATH_BIN/gen-bundle" \
  -dir "$repo/ui/dist" \
  -baseURL "isolated-app://i2phone" \
  -primaryURL "isolated-app://i2phone/index.html" \
  -o "$out/i2phone.wbn"

if [ -n "$key" ]; then
  "$GOPATH_BIN/sign-bundle" \
    -privateKey "$key" \
    -bundle "$out/i2phone.wbn" \
    -o "$out/i2phone.swbn"
  echo "Signed IWA: $out/i2phone.swbn"
else
  echo "Unsigned bundle: $out/i2phone.wbn (pass a signing key to produce i2phone.swbn)"
fi
