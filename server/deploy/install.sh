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
install -m644 deploy/{i2phone-server,i2phone-forwarder,i2phone-netdb}.service deploy/i2phone-netdb.timer /etc/systemd/system/
systemctl daemon-reload
if [[ -f /etc/i2phone/receive-only ]]; then
    systemctl disable --now i2phone-netdb.timer i2phone-forwarder.service
    systemctl stop i2phone-netdb.service
    # Retire routes from an earlier full install before provisioning the receiver.
    venv/bin/python deploy/configure_nginx.py
fi
python3 deploy/open_ports.py
venv/bin/python deploy/configure_pbx.py
health_units=(freeswitch i2phone-i2pd i2phone-server)
if [[ -f /etc/i2phone/receive-only ]]; then
    systemctl enable i2phone-server
    systemctl restart i2phone-server
else
    venv/bin/python deploy/configure_nginx.py
    # The unit runs as the i2phone user: the binary must be world-executable.
    # Separate commands: a failed install must abort the deployment, not be skipped.
    if [[ -f i2phone-forwarder.new ]]; then
        install -m 755 -o root -g root i2phone-forwarder.new i2phone-forwarder
        rm -f i2phone-forwarder.new
    fi
    if [[ -f i2phone-forwarder ]]; then chmod 755 i2phone-forwarder; fi
    cat > /etc/i2phone/forwarder.env <<CONFIG
FORWARDER_HOST=$DOMAIN
ALLOWED_ORIGINS="--origin https://devsecopsina.github.io --origin https://gluckdev.github.io --origin https://$DOMAIN --origin http://localhost:8000 --origin http://127.0.0.1:8000"
CONFIG
    systemctl start i2phone-netdb.service
    systemctl enable --now i2phone-netdb.timer
    systemctl enable i2phone-server i2phone-forwarder nginx
    systemctl reset-failed i2phone-forwarder 2>/dev/null || true
    systemctl restart i2phone-server i2phone-forwarder
    health_units+=(i2phone-forwarder nginx)
fi
# A unit that cannot exec fails a few milliseconds after the restart returns.
sleep 1
# Every unit is checked on its own, so one inactive unit cannot hide behind the others.
for unit in "${health_units[@]}"; do
    systemctl is-active --quiet "$unit" || { echo "service not active: $unit" >&2; exit 1; }
done
if [[ ! -f /etc/i2phone/receive-only ]]; then
    curl -fsS --retry 20 --retry-delay 3 --retry-all-errors "https://$DOMAIN/snapshot.tar.gz" | sha256sum
fi
