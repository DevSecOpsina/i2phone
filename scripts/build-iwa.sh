#!/usr/bin/env bash
# Package a previously built ui/dist as an IWA. Keep the signing key private:
# the same key is needed for subsequent updates to the same installed app.
# Usage: scripts/build-iwa.sh SIGNING-KEY.pem VERSION [OUTPUT-DIRECTORY]
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
key=${1:?Pass the path to the Ed25519 or P-256 signing key}
version=${2:?Pass a numeric version such as 1.0.0}
out=${3:-"$repo/iwa"}
[[ "$version" =~ ^[0-9]+(\.[0-9]+)*$ ]] || { echo "Invalid IWA version" >&2; exit 1; }
[[ -f "$key" ]] || { echo "Signing key not found" >&2; exit 1; }
for file in index.html manifest.webmanifest router-pkg/i2phone_router_bg.wasm wasm-pkg/i2phone_wasm_bg.wasm voice-mask.wasm raw-socket.js; do
  [[ -s "$repo/ui/dist/$file" ]] || { echo "Missing $repo/ui/dist/$file; build all WASM packages and ui/dist first" >&2; exit 1; }
done
tools="$repo/scripts/iwa-tools/node_modules/.bin"
[[ -x "$tools/wbn" && -x "$tools/wbn-sign" ]] || { echo "Run npm ci --prefix scripts/iwa-tools first" >&2; exit 1; }
mkdir -p "$out"
out=$(cd "$out" && pwd)
key=$(realpath "$key")
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp -a "$repo/ui/dist/." "$stage/"
mkdir -p "$stage/.well-known"
node --input-type=module - "$stage" "$version" <<'NODE'
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
const [stage, version] = process.argv.slice(2);
const manifest = JSON.parse(await readFile(join(stage, 'manifest.webmanifest'), 'utf8'));
manifest.version = version;
manifest.id = '/';
manifest.start_url = '/';
manifest.scope = '/';
manifest.icons = manifest.icons.map(icon => ({ ...icon, src: new URL(icon.src, 'https://example.invalid/').pathname }));
await writeFile(join(stage, '.well-known/manifest.webmanifest'), JSON.stringify(manifest, null, 2) + '\n');
NODE
"$tools/wbn" --dir "$stage" --output "$out/i2phone.wbn"
"$tools/wbn-sign" sign "$out/i2phone.wbn" "$key" --output "$out/i2phone.swbn"
"$tools/wbn-sign" info "$out/i2phone.swbn"
