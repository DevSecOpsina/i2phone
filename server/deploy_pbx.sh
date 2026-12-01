#!/usr/bin/env bash
# Usage: deploy_pbx.sh <ssh-host> <pbx-ip> [pbx-domain]
# Optionally set PBX_DEFAULT_CALLER_ID in the environment.
set -euo pipefail
umask 077

if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "Usage: $0 <ssh-host> <pbx-ip> [pbx-domain]" >&2
    exit 2
fi

host=$1
pbx_ip=$2
pbx_domain=${3:-${pbx_ip//./-}.sslip.io}
caller_id=${PBX_DEFAULT_CALLER_ID:-}

base=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$base")
ssh_opts=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o LogLevel=ERROR)
target=x86_64-unknown-linux-musl
rustup target add "$target"
cargo build --locked --release --target "$target" --manifest-path "$repo/forwarder/Cargo.toml"
artifact="$repo/forwarder/target/$target/release/i2phone-forwarder"
ssh "${ssh_opts[@]}" "$host" 'install -d -m 755 /opt/i2phone/deploy'
tar -C "$base" --exclude='__pycache__' -cf - cardgen.py trial.py i2phone_server.py sip_bridge.py free_sms.py billing.py deploy |
    ssh "${ssh_opts[@]}" "$host" 'umask 022; tar --no-same-owner --no-same-permissions -xf - -C /opt/i2phone; cd /opt/i2phone && chown -R root:root deploy *.py && chmod -R go-w deploy *.py'
local_hash=$(sha256sum "$artifact" | cut -d' ' -f1)
remote_hash=$(ssh "${ssh_opts[@]}" "$host" 'if test -f /opt/i2phone/i2phone-forwarder; then sha256sum /opt/i2phone/i2phone-forwarder | cut -d" " -f1; fi')
if [[ "$local_hash" != "$remote_hash" ]]; then
    scp -q "${ssh_opts[@]}" "$artifact" "$host:/opt/i2phone/i2phone-forwarder.new"
fi
remote_env="PBX_IP=$(printf '%q' "$pbx_ip") PBX_DOMAIN=$(printf '%q' "$pbx_domain")"
if [[ -n "${I2PHONE_UNITS_PER_MINUTE:-}" ]]; then
    remote_env+=" I2PHONE_UNITS_PER_MINUTE=$(printf '%q' "$I2PHONE_UNITS_PER_MINUTE")"
fi
if [[ -n "$caller_id" ]]; then
    remote_env="$remote_env PBX_DEFAULT_CALLER_ID=$(printf '%q' "$caller_id")"
fi
ssh "${ssh_opts[@]}" "$host" "$remote_env bash /opt/i2phone/deploy/install.sh"
install -d -m 700 "$base/sample-cards"
staging=$(mktemp -d "$base/sample-cards/.receive-XXXXXXXX")
trap 'rm -rf "$staging"' EXIT
for extension in 1001 1002; do
    cardfile="usercard-$extension.txt"
    scp -q "${ssh_opts[@]}" "$host:/etc/i2phone/cards/$cardfile" "$staging/$cardfile"
    # Sealed cards open without a PIN: the file is the whole credential.
    python3 "$base/cardgen.py" inspect "$staging/$cardfile"
    install -m 600 "$staging/$cardfile" "$base/sample-cards/$cardfile"
    # The PIN file of an earlier deployment of this extension is obsolete.
    # Files of extensions this script does not manage are left alone.
    rm -f "$base/sample-cards/usercard-$extension.pin"
done
for extension in {1002..1010}; do
    name="trial-$extension.txt"
    scp -q "${ssh_opts[@]}" "$host:/etc/i2phone/cards/$name" "$staging/$name"
    install -m 600 "$staging/$name" "$base/sample-cards/$name"
done
