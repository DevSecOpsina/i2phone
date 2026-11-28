#!/usr/bin/env bash
set -euo pipefail
: "${PBX_IP:?PBX_IP must be set to the gateway public IPv4 address}"
DOMAIN="${PBX_DOMAIN:-${PBX_IP//./-}.sslip.io}"
export PBX_IP PBX_DOMAIN="$DOMAIN"

cd /opt/i2phone
bash deploy/router.sh
getent group i2phone >/dev/null || useradd --system --no-create-home --shell /sbin/nologin i2phone
install -d -m 750 -o root -g i2phone /etc/i2phone
dnf -qy install python3.12 python3.12-pip
test -e venv/bin/python || python3.12 -m venv venv
venv/bin/pip -q install -U cryptography websockets argon2-cffi
for ((i=0; i<30; i++)); do
    test -s router/i2phone-destination.dat && break
    sleep 1
done
python3 deploy/open_ports.py
venv/bin/python deploy/configure_pbx.py
venv/bin/python deploy/configure_nginx.py
if [[ -f i2phone-forwarder.new ]]; then mv -f i2phone-forwarder.new i2phone-forwarder; fi
install -m644 deploy/{i2phone-server,i2phone-forwarder}.service /etc/systemd/system/
cat > /etc/i2phone/forwarder.env <<CONFIG
FORWARDER_HOST=$DOMAIN
ALLOWED_ORIGINS="--origin https://gluckdev.github.io --origin https://$DOMAIN --origin http://localhost:8000 --origin http://127.0.0.1:8000"
CONFIG
systemctl daemon-reload
systemctl enable i2phone-server i2phone-forwarder nginx
systemctl restart i2phone-server i2phone-forwarder
systemctl is-active freeswitch i2phone-i2pd i2phone-server i2phone-forwarder nginx
curl -fsS --retry 20 --retry-delay 3 --retry-all-errors "https://$DOMAIN/snapshot.tar.gz" | sha256sum
