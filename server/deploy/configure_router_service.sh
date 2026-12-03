#!/usr/bin/env bash
set -euo pipefail
cd /opt/i2phone
option_file=/etc/i2phone/i2pd-receive-only.env
receive_only=false
if [[ -f /etc/i2phone/receive-only ]]; then
    receive_only=true
    install -m 600 /dev/stdin "$option_file" <<'OPTIONS'
I2PHONE_NTCP2_OPTION=--ntcp2.published=false
OPTIONS
else
    rm -f "$option_file"
fi
install -m 644 deploy/i2phone-i2pd.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now i2phone-i2pd
# Starting an active unit keeps its old arguments. Restart only on a mode change.
pid=$(systemctl show --value -p MainPID i2phone-i2pd)
test -r "/proc/$pid/cmdline"
running_receive_only=false
if grep -Fxzq -- '--ntcp2.published=false' "/proc/$pid/cmdline"; then
    running_receive_only=true
fi
if [[ $running_receive_only != "$receive_only" ]]; then
    # The receive-only firewall rule takes effect live. An occupied receiver
    # picks up the unpublished RouterInfo on its next start.
    if [[ $receive_only == true ]]; then
        connections=$(ss -Hnt state established '( sport = :15060 or sport = :15061 )')
        if [[ -n $connections ]]; then exit 0; fi
    fi
    systemctl restart i2phone-i2pd
fi
