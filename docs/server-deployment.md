# Server deployment

> In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.

This guide deploys the self-hosted side of `i2phone`: the I2P router, the NTCP2 entry forwarder, `i2phone-server`, nginx with Let's Encrypt TLS, and FreeSWITCH on the PBX host.

## Target topology

```text
Browser -> I2P tunnels -> NTCP2 entry forwarder -> i2phone-server -> FreeSWITCH -> SIP provider
```

All internal services bind to loopback. Only the I2P router's NTCP2 port and the owner-controlled TLS edge are exposed publicly.

## Prerequisites

- Rocky Linux 9.9 host with Python 3.14 and a current stable Rust toolchain.
- FreeSWITCH listening on `127.0.0.1:5060` with a working provider gateway.
- A current I2P router and the upstream Emissary components prepared with `scripts/prepare_emissary.py`.
- Outbound SIP access to the provider gateway used by your FreeSWITCH dialplan.

## 1. Prepare the host

```sh
python3 scripts/prepare_emissary.py
python3 -m pip install -r server/requirements.txt
cargo build --release --manifest-path forwarder/Cargo.toml
```

Run the documented bootstrap script for the distribution and review the generated configuration before starting services:

```sh
python3 server/deploy/bootstrap.py --help
python3 server/deploy/configure_pbx.py --help
```

The repository also contains example systemd units, an I2P tunnel configuration, a certbot/nginx TLS setup, and port rules under `server/deploy/`. `configure_nginx.py` provisions nginx with Let's Encrypt ACME certificates via `certbot` bound to an IP-encoded hostname `<ip-dashes>.sslip.io` on ports `80` and `443`, so browsers trust the WSS endpoint with no custom CA import. The gateway IP and domain are supplied at deploy time via `PBX_IP` / `PBX_DOMAIN` and exist on the client only encrypted inside `usercard.txt`.

## 2. Generate the server identity and operator card

`server/cardgen.py` creates the server Destination, derives the `.b32.i2p` address, generates the operator Ed25519 keypair, and emits an encrypted `I2PHONE-CARD-V2` `usercard.txt` plus an `I2CARD2-...` code.

`server/deploy/configure_pbx.py` issues operator cards as **sealed** envelopes (`mode=0x00`, `encryption = sealed-xchacha20poly1305`) in `/etc/i2phone/cards/usercard-<extension>.txt`. Operators need only that file, or the `I2CARD2-...` code inside it; no PIN is generated and none is asked for in the softphone. The gateway address, Destination, capability, SIP password, and Ed25519 seed are inside the encrypted code and never in plaintext in the file. Because the file alone opens the account, deliver it over a channel you trust and reissue it if it is lost.

Upgrading from a release that issued PIN-encrypted cards is automatic: if `usercard-<extension>.pin` exists, the card is opened once with that PIN, rewritten sealed with the same Ed25519 key and SIP password (so `authorized-cards.json` and the FreeSWITCH user stay valid), and the `.pin` file is deleted. `server/deploy_pbx.sh` then fetches only the card files, checks them with `cardgen.py inspect`, and removes local `.pin` copies.

```sh
python3 server/cardgen.py --help
```

Store private card material with restrictive file permissions. Copy the generated public key into `/etc/i2phone/authorized-cards.json` under the operator extension before connecting a client. See [usercard-spec.md](usercard-spec.md) for field semantics.

## 3. Configure the NTCP2 entry forwarder

The forwarder accepts I2P tunnel streams and relays them to the loopback server. Review `server/deploy/tunnels.conf` and `server/deploy/i2phone-forwarder.service`. The forwarder must not be reachable directly from the public Internet except through the I2P router's NTCP2 listener.

Keep the capability token from the card in the forwarder configuration. Rotate it when issuing a new card generation.

The forwarder relays both directions of a lane independently, so a browser that stops reading cannot hold back the audio it is sending, and it sets `TCP_NODELAY` on every accepted connection. `server/deploy/configure_nginx.py` matches that in `location = /stream` with `proxy_buffering off`, `proxy_request_buffering off`, and `tcp_nodelay on`: voice lanes are small periodic frames that must never wait for a buffer to fill.

`i2phone-server` waits up to 450 ms for a missing audio frame before skipping it (`--reorder-window-ms`).

## 4. Configure FreeSWITCH caller ID routing

`i2phone-server` sanitizes `verified_caller_id` from the `INVITE` and passes it to FreeSWITCH as `X-Verified-Caller-ID` plus `effective_caller_id_number` and `outbound_caller_id_number`.

Install the outbound dialplan from `server/deploy/configure_pbx.py` or create `/usr/local/freeswitch/conf/dialplan/default/01_outbound_provider.xml` with this behavior:

1. Read `${sip_h_X-Verified-Caller-ID}`.
2. Fall back to the operator's verified number when the header is empty.
3. Set `effective_caller_id_number` and `effective_caller_id_name` to the digits of the header. The condition `^\+?([0-9]{1,20})$` drops an optional leading `+`, so the provider always receives the bare number (for example `15550100000`).
4. Bridge the call to the provider gateway.

Never allow an arbitrary caller-provided value to bypass the verified number fallback.

### Log hygiene

The stock FreeSWITCH dialplan compares `${default_password}` with `1234` in its `global` extension, and FreeSWITCH traces every condition with the expanded value, which writes the directory password into `freeswitch.log` on each call. `server/deploy/configure_pbx.py` removes only that condition from `dialplan/default.xml`, keeps the original as `default.xml.original` in the gateway configuration directory, runs `reloadxml`, verifies that the provider gateway is still `REGED` / `UP` (restoring the file otherwise), and sets `freeswitch.log` to mode `0640`. It never edits the provider gateway or the bridge in `01_outbound_provider.xml`. Rotate a log that already contains the value, and change `default_password` or delete the stock demo users if they are not needed.

## 5. Start and verify

```sh
systemctl enable --now i2phone-i2pd
systemctl enable --now i2phone-forwarder
systemctl enable --now i2phone-server
systemctl enable --now nginx
systemctl status i2phone-i2pd i2phone-forwarder i2phone-server nginx
```

Import the generated card into the browser softphone and confirm:

- The derived server `.b32.i2p` matches the server log output.
- All 16 lanes authenticate with `AUTH_OK`.
- The lane matrix shows increasing packet counters during a call.
- The provider receives the verified Caller ID in the SIP `INVITE`.

## 6. Operational checks

- Run `python3 -m pytest server/tests/ -q` after configuration changes; the suite includes the 16-lane, 2400-frame voice benchmark.
- Review authentication failures for unknown public keys or replayed nonces.
- Keep FreeSWITCH, I2P, Emissary, Rust crates, and Python packages current.
- Rotate SIP passwords and reissue cards when an operator loses a device.

Security boundaries are documented in [SECURITY.md](../SECURITY.md), and the wire protocol is in [protocol/spec.md](../protocol/spec.md).
