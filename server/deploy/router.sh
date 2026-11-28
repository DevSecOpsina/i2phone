#!/usr/bin/env bash
# Run on the PBX as root. Resolve the newest upstream Rocky 9 RPM and verify its release digest.
set -euo pipefail
cd /opt/i2phone
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 https://api.github.com/repos/PurpleI2P/i2pd/releases/latest -o "$work/release.json"
python3 - "$work" <<'PY'
import hashlib, json, pathlib, sys, urllib.request
work = pathlib.Path(sys.argv[1])
data = json.loads((work / 'release.json').read_bytes())
asset, = (a for a in data['assets'] if a['name'].endswith('.el9.x86_64.rpm'))
with urllib.request.urlopen(asset['browser_download_url'],timeout=90) as response:
    package = response.read()
if asset['digest'] != 'sha256:' + hashlib.sha256(package).hexdigest():
    raise SystemExit('i2pd package digest mismatch')
(work / 'i2pd.rpm').write_bytes(package)
PY
dnf -qy install "$work/i2pd.rpm"
install -d -o i2pd -g i2pd -m 700 /opt/i2phone/router
ln -sfn /usr/share/i2pd/certificates /opt/i2phone/router/certificates
install -m 644 deploy/i2phone-i2pd.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now i2phone-i2pd
