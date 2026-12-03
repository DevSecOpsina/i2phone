# Server deployment

> In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.

This guide deploys the self-hosted side of `i2phone`: the gateway I2P router (i2pd), the NTCP2 bridge (`i2phone-forwarder`), the signed bootstrap publisher, `i2phone-server`, nginx with Let's Encrypt TLS, and FreeSWITCH on the PBX host. The browser router is built and shipped with the PWA, not on the gateway; see [build-and-ci.md](build-and-ci.md).

## Target topology

```text
Browser (WASM router) -> WSS 443 /stream -> NTCP2 bridge -> allowlisted public NTCP2 peer -> I2P tunnels
  -> gateway i2pd (server tunnel, inport 0) -> i2phone-server 127.0.0.1:15060 -> FreeSWITCH 127.0.0.1:5060 -> SIP provider
```

The calls reach `i2phone-server` only through I2P, as 16 Streaming connections to port `0` of the gateway Destination. The bridge relays the browser router's NTCP2 bytes to a public NTCP2 peer and has no route to `i2phone-server`.

Public listeners: nginx on `80` and `443` (ACME, the snapshot and its sidecar, and the WSS `/stream` endpoint) and the gateway i2pd on `27769` (TCP and UDP rules, from `server/deploy/open_ports.py`). Everything else binds to loopback: the bridge on `127.0.0.1:18767` behind nginx, `i2phone-server` on `127.0.0.1:15060`, and FreeSWITCH on `127.0.0.1:5060`.

Section 5 describes verification after a deployment, including the internal echo call.

## Prerequisites

- Rocky Linux 9.9 host. `server/deploy/install.sh` installs Python 3.12 into `/opt/i2phone/venv` and installs i2pd from the latest upstream release RPM after verifying its digest (`router.sh`). A current stable Rust toolchain is needed on the machine that builds the bridge.
- FreeSWITCH listening on `127.0.0.1:5060` with a working provider gateway.
- Outbound SIP access to the provider gateway used by your FreeSWITCH dialplan.
- A public IPv4 address with ports `80`, `443`, and `27769` reachable. The gateway needs no Emissary: the Emissary-based router runs in the browser.

## 1. Prepare the host

```sh
python3 -m pip install -r server/requirements.txt
cargo build --release --manifest-path forwarder/Cargo.toml
```

`server/deploy_pbx.sh <ssh-host> <pbx-ip> [pbx-domain]` builds the bridge, copies the server files to the host, and runs `server/deploy/install.sh`, which applies the host role described below. Review the generated configuration before relying on the services. The scripts read `PBX_IP` and optionally `PBX_DOMAIN`. Do not run `configure_pbx.py` or `bootstrap.py` with `--help`: neither parses arguments, and `configure_pbx.py` starts the full deployment whatever it is given. Read `server/deploy/install.sh`, `configure_pbx.py`, and `configure_nginx.py` instead. The snapshot publisher does have a help text:

```sh
python3 server/deploy/refresh_netdb.py --help
```

The repository also contains example systemd units, an I2P tunnel configuration, a certbot/nginx TLS setup, and port rules under `server/deploy/`. `configure_nginx.py` provisions nginx with Let's Encrypt ACME certificates via `certbot` bound to an IP-encoded hostname `<ip-dashes>.sslip.io` on ports `80` and `443`, so browsers trust the WSS endpoint with no custom CA import. The gateway IP and domain are supplied at deploy time via `PBX_IP` / `PBX_DOMAIN` and exist on the client only encrypted inside `usercard.txt`.

### Receive-only PBX

For a host that receives i2phone calls through its I2P Destination, create the following marker as root before running the usual deployment. The marker lives outside the application tree and persists across subsequent deployments.

```sh
install -d -m 0750 /etc/i2phone
install -o root -g root -m 0600 /dev/null /etc/i2phone/receive-only
```

The installer provisions the I2P receiver, gateway, and operator identities. It skips the forwarder build and disables the forwarder and local netDb publication. On an existing i2phone nginx vhost, it removes the managed `/stream`, snapshot and trial routes and preserves ACME and the default denial. A fresh receiver can run without nginx, a TLS certificate, or a local bootstrap archive. Browser clients obtain their peers and signed bootstrap data independently. Distribute the exported public-bootstrap cards. Updating an existing host preserves its operator credentials and previously issued cards.

For receiver health, check `systemctl is-active i2phone-i2pd i2phone-server freeswitch` and confirm all 16 lanes register from a public-bootstrap handset. The bridge, snapshot renewal and HTTPS health checks later in this guide apply to full deployments. To restore that role, remove the marker as root and rerun `server/deploy_pbx.sh`.

## 2. Generate the server identity and operator card

`server/cardgen.py` creates the server Destination, derives the `.b32.i2p` address, generates the operator Ed25519 keypair, and emits an encrypted `I2PHONE-CARD-V2` `usercard.txt` plus an `I2CARD2-...` code.

`server/deploy/configure_pbx.py` issues operator cards as **sealed** envelopes (`mode=0x00`, `encryption = sealed-xchacha20poly1305`) in `/etc/i2phone/cards/usercard-<extension>.txt`. Operators need only that file, or the `I2CARD2-...` code inside it; no PIN is generated and none is asked for in the softphone. The gateway address, Destination, capability, SIP password, and Ed25519 seed are inside the encrypted code and never in plaintext in the file. Because the file alone opens the account, deliver it over a channel you trust and reissue it if it is lost.

Upgrading from a release that issued PIN-encrypted cards is automatic: if `usercard-<extension>.pin` exists, the card is opened once with that PIN, rewritten sealed with the same Ed25519 key and SIP password (so `authorized-cards.json` and the FreeSWITCH user stay valid), and the `.pin` file is deleted. `server/deploy_pbx.sh` then fetches only the card files, checks them with `cardgen.py inspect`, and removes local `.pin` copies.

```sh
python3 server/cardgen.py --help
```

Store private card material with restrictive file permissions. Copy the generated public key into `/etc/i2phone/authorized-cards.json` under the operator extension before connecting a client. See [usercard-spec.md](usercard-spec.md) for field semantics.

## 3. Configure the I2P server tunnel and the NTCP2 bridge

### The server tunnel (gateway i2pd)

Calls arrive through the gateway's own i2pd, not through the bridge. `server/deploy/tunnels.conf` defines one `type = server` tunnel: it forwards streams that arrive on the card Destination with destination port `0` (`inport = 0`) to `127.0.0.1:15060`, where `i2phone-server` listens. It uses the Ed25519 Destination in `i2phone-destination.dat` (`signaturetype = 7`), 16 inbound and 16 outbound tunnels of 1 hop, and a streaming window of 256. Those values are the ones the card's `i2p_*` fields record. `server/deploy/i2pd.conf` sets the router port `27769`, disables IPv6, sets `notransit = true` so the gateway router does not relay transit traffic for others, uses 1-hop exploratory tunnels, and disables the HTTP, HTTP proxy, SOCKS proxy, SAM, UPnP, and address book services.

The 16 lanes of a call are 16 streams to that one tunnel. They are unrelated to the tunnel counts above.

On a receive-only host, the IPv4 firewall rejects new TCP connections to the router's public port. A browser cannot choose the PBX as its first NTCP2 peer. Existing router connections can drain while the Destination continues to receive streams through I2P. The router starts with `--ntcp2.published=false` to omit its public TCP address from its RouterInfo. Changing this role on a busy receiver applies the firewall immediately and updates the advertised address at the next router start. [i2pd transport settings](https://docs.i2pd.website/en/latest/user-guide/configuration/#ntcp2)

### Independent entry for public-bootstrap cards

Configure the browser build (or the Pages repository variable) with `I2PHONE_PUBLIC_BOOTSTRAP_JSON`. Supply `forwarder_url` (WSS), `snapshot_url` (HTTPS), a 43-character base64url public `capability`, and one snapshot trust anchor. Use `snapshot_signing_key` for the raw Ed25519 public key in unpadded base64url, or `snapshot_sha256` for a deployment-pinned archive digest. Refresh a fixed pin when replacing the snapshot. Treat the build configuration as public.

Use a bridge and snapshot service hosted independently of the PBX. Check both resolved addresses, verify the TLS certificates and allow the handset origin on the bridge and snapshot. Keep the PBX bridge capability and Destination signing secrets off that host. Verify tunnel readiness on the first page, then import a public card and check all 16 streams register. Without a configured public entry the handset opens and saves a valid public-bootstrap card, shows its extension offline and explains why calls are unavailable. Once the bridge configuration is deployed, reloading the site restores the saved card and starts registration.

### The NTCP2 bridge (`i2phone-forwarder`)

The bridge lets the browser router, which cannot open raw TCP, reach public NTCP2 peers. It relays WebSocket bytes to one TCP peer and holds no I2P keys. It does not accept I2P streams and does not connect to `i2phone-server`; `tunnels.conf` belongs to i2pd, not to the bridge. Review `server/deploy/i2phone-forwarder.service`, which starts it as `i2phone-forwarder --host ${FORWARDER_HOST} $ALLOWED_ORIGINS --capability-file /etc/i2phone/forwarder-capability --targets-file /etc/i2phone/ntcp2-targets`.

The bridge listens on `127.0.0.1:18767` and refuses a non-loopback `--listen`. Only nginx reaches it, through `location = /stream` on `443`. It upgrades a request only when all of these hold:

- `Host` equals `--host` (the deployment domain) and `Origin` equals one of the `--origin` values. `install.sh` allows the current Pages origin `https://devsecopsina.github.io`, the previous origin `https://gluckdev.github.io`, `https://<domain>`, `http://localhost:8000`, and `http://127.0.0.1:8000`. A softphone served from any other origin is refused until you add it to `ALLOWED_ORIGINS` in `install.sh`, which rewrites `/etc/i2phone/forwarder.env` on every run.
- The WebSocket subprotocol is `gipny.ntcp2.v1.<capability>` or `i2phone.ntcp2.v1.<capability>`. The old `i2phone.v1` name is rejected.
- `?target=<ip:port>` is present and is a line of the allowlist `/etc/i2phone/ntcp2-targets`. There is no default target.

Keep the capability token from the card in `/etc/i2phone/forwarder-capability`. Rotate it when issuing a new card generation.

Limits: 128 concurrent relays (`--max-connections`, then `429`), a 5 s TCP connect to the peer, WebSocket frames and messages of at most 64 KiB, a 10 s write timeout, and a 120 s idle timeout with no payload in either direction. The bridge relays both directions independently, so a browser that stops reading cannot hold back what it is sending, and it sets `TCP_NODELAY` on every peer connection and on every connection it accepts. `server/deploy/configure_nginx.py` matches that in `location = /stream` with `proxy_buffering off`, `proxy_request_buffering off`, and `tcp_nodelay on`: NTCP2 records for small periodic voice frames must never wait for a buffer to fill.

The allowlist is not a free list of hosts. It is generated from the signed snapshot (below): public IPv4 NTCP2 endpoints with ports from 16384 to 65535, excluding 27017, 31000, and 32000, taken from RouterInfos whose signature verifies and that were published at most 36 hours ago. The bridge re-reads the file every 30 s, so a new allowlist applies to new connections without a restart; an unreadable or empty file keeps the previous list, and relays that are already open keep their sockets.

### Signed bootstrap renewal

A card pins `snapshot_sha256`, and public RouterInfos age out, so a pinned snapshot goes stale while the card stays valid. `i2phone-netdb.service` (a oneshot, run as root) runs `server/deploy/refresh_netdb.py`, and `i2phone-netdb.timer` starts it at 00:00, 06:00, 12:00, and 18:00 (`Persistent=true`). `install.sh` installs both units, runs the service once, and enables the timer. Each run:

1. Builds `snapshot.tar.gz` from the router's `router.info` and its netDb, keeping at most 2048 verified peers and failing unless at least 16 fresh signed NTCP2 peers are found.
2. Computes the archive's SHA-256 and signs `I2PHONE-NETDB-V1\n<issued>\n<sha256>\n` with the Ed25519 signing key of the server Destination (`i2phone-destination.dat`, which the service reads as root). It refuses a Destination that is not an Ed25519 one.
3. Writes the matching allowlist to `/etc/i2phone/ntcp2-targets`, replaces `snapshot.tar.gz`, and then writes the sidecar `snapshot.tar.gz.json` with `sha256`, `issued`, and `signature`, all in `/opt/i2phone/public`.

nginx serves both files under the same domain with CORS `*` and `no-store`. The browser fetches the sidecar next to `snapshot_url`, verifies the signature with the key inside the card's Destination, and, if it is no more than 24 hours old, uses its digest instead of the card's pin; otherwise it keeps the pin. Because the sidecar must be fresh, a stopped timer lets it expire after 24 hours. Clients then fall back to the card's pin, which no longer matches the archive being served, and their router cannot start. Check `systemctl list-timers i2phone-netdb.timer` and the service log. The format is specified in [protocol/spec.md](../protocol/spec.md), section 2.3.

`i2phone-server` waits up to 450 ms for a missing audio frame before skipping it (`--reorder-window-ms`).

## 4. Configure FreeSWITCH caller ID routing

`i2phone-server` sanitizes `verified_caller_id` from the `INVITE` and passes it to FreeSWITCH in the SIP header `X-Verified-Caller-ID`.

When issuing or refreshing cards, the PBX deployment reads the configured `effective_caller_id_number` from the outbound dialplan. Set `PBX_DEFAULT_CALLER_ID` to override it with a number authorized by the SIP provider. Existing cards keep their authentication keys. Distribute the replacement sealed handset file for each extension. Users reimport it to pick up the new default.

Install the outbound dialplan from `server/deploy/configure_pbx.py` or create `/usr/local/freeswitch/conf/dialplan/default/01_outbound_provider.xml` with this behavior:

1. Read `${sip_h_X-Verified-Caller-ID}`.
2. Fall back to the operator's verified number when the header is empty.
3. Set `effective_caller_id_number` and `effective_caller_id_name` to the digits of the header. The condition `^\+?([0-9]{1,20})$` drops an optional leading `+`, so the outbound leg uses digits for both variables.
4. Bridge the call to the provider gateway.

Only the configured PBX source and authenticated i2phone SIP accounts may override the route default. The provider determines which numbers the account may present.

### Log hygiene

The stock FreeSWITCH dialplan compares `${default_password}` with `1234` in its `global` extension, and FreeSWITCH traces every condition with the expanded value, which writes the directory password into `freeswitch.log` on each call. `server/deploy/configure_pbx.py` removes only that condition from `dialplan/default.xml`, keeps the original as `default.xml.original` in the gateway configuration directory, runs `reloadxml`, verifies that the provider gateway is still `REGED` / `UP` (restoring the file otherwise), and sets `freeswitch.log` to mode `0640`. It never edits the provider gateway or the bridge in `01_outbound_provider.xml`. Rotate a log that already contains the value, and change `default_password` or delete the stock demo users if they are not needed.

## 5. Start and verify

```sh
systemctl enable --now i2phone-i2pd
systemctl start i2phone-netdb.service
systemctl enable --now i2phone-netdb.timer
systemctl enable --now i2phone-forwarder
systemctl enable --now i2phone-server
systemctl enable --now nginx
systemctl status i2phone-i2pd i2phone-forwarder i2phone-server nginx
systemctl list-timers i2phone-netdb.timer
```

The bridge will not start without a readable, non-empty `/etc/i2phone/ntcp2-targets`, so the snapshot service must have run once first. `refresh_netdb.py` does not wait: it fails when i2pd knows fewer than 16 fresh public NTCP2 peers, which is common on a new router. During installation `configure_pbx.py` waits up to 240 s for that and writes the first allowlist; rerun the service later if the timer's run failed.

Import a provisioned card and verify the deployed client and gateway together. The echo probe in [build-and-ci.md](build-and-ci.md) exercises registration, audio and hangup without calling a subscriber.

- `https://<domain>/snapshot.tar.gz.json` returns a `sha256` equal to the SHA-256 of `https://<domain>/snapshot.tar.gz`, with a recent `issued`.
- The derived server `.b32.i2p` matches the server log output.
- The router mode under **connection details** changes from **Starting I2P** to **Emissary (WebAssembly)**. A cold start can take minutes. **Offline preview** on a regular card means live registration is unavailable. Check whether the handset identifies an offline demo and use the exact file distributed to the caller for the echo probe.
- All 16 lanes authenticate with `AUTH_OK`.
- The lane matrix shows increasing packet counters during a call.
- The provider receives the verified Caller ID in the SIP `INVITE`.

Two scripted checks exist, and neither runs in CI. `python3 server/tests/live_smoke.py <card> --tcp <ip:port>` opens 16 lanes through a local i2pd client tunnel that you set up to the gateway's `.b32.i2p` address and dials only the built-in echo. `node scripts/test-i2p-echo.cjs <site-url> <card-file>` opens the card in a fresh Chromium profile (it needs `playwright-core` and Chrome, `CHROME_BIN` or `/usr/bin/google-chrome`), waits up to nine minutes for the live transport with 16 lanes, dials the echo test, and exits non-zero on failure.

If a PSTN call fails, compare the inbound call record with the outbound FreeSWITCH SIP leg for the same attempt. A provider-leg `403` with `CALL_REJECTED` identifies a refusal on that leg. The provider's response detail or outbound call record is needed to distinguish Caller ID restrictions from destination policy. The inbound leg can show `NORMAL_CLEARING` after the outbound refusal.

## 6. Operational checks

- Run `python3 -m pytest server/tests/ -q` after configuration changes; the suite includes the 16-lane, 2400-frame voice benchmark.
- Review authentication failures for unknown public keys or replayed nonces.
- Keep FreeSWITCH, i2pd, Rust crates, and Python packages current. Rebuild the PWA with a newer pinned browser router deliberately: the router revision is pinned in `scripts/build_browser_router.py`.
- Watch `i2phone-netdb.service` for failures. When the sidecar stops renewing, clients fall back to their cards' pinned digests within a day, and cold starts fail wherever a pin no longer matches the served archive.
- Keep the bridge `Origin` list limited to the origins you serve the softphone from.
- Rotate SIP passwords and reissue cards when an operator loses a device.

Security boundaries are documented in [SECURITY.md](../SECURITY.md), and the wire protocol is in [protocol/spec.md](../protocol/spec.md).

## Account usage and free SMS

On the PBX, the billing worker imports completed FreeSWITCH A-leg records into
SQLite. Only calls that reached the configured provider route accrue units,
using the authenticated SIP username and answered seconds. The default is
60 units/minute, so a 61-second conversation moves the balance from 0 to −61.
Set `I2PHONE_UNITS_PER_MINUTE` to an integer when running `deploy_pbx.sh` to
change the rate for future calls. The dialplan stamps it on each channel.
Choose the unit consistently (for example, kopecks) before enabling billing.
Unanswered calls, internal calls and SMS cost zero. Negative balances do not
prevent calls. The report lists accounts with charges. All others are at zero.

For the standard PBX, run the installer as root after deploying the gateway:

```sh
/opt/i2phone/venv/bin/python /opt/i2phone/deploy/enable_billing.py
```

It checks the running FreeSWITCH identity and SIP provider, backs up configuration
under `/etc/i2phone/`, loads JSON CDR, runs the importer and enables its timer.
It stops before replacing an active or enabled JSON CDR configuration used by a
different consumer. Confirm the first real debit after an answered outbound call.

For a custom deployment, enable the CDR importer manually. The
example assumes the FreeSWITCH service runs as the user and group
`freeswitch`. Use the actual service identity for the directory and worker.
The importer consumes files from a **dedicated spool** after each successful
database commit. Keep existing archives separate. If another service already
uses mod_json_cdr, preserve its configuration and direct a separate copy of the
i2phone A-leg CDRs into this spool.

```sh
cd /opt/i2phone
install -d -m 700 -o freeswitch -g freeswitch /var/lib/i2phone-billing{,/cdr}
install -m 644 deploy/i2phone-billing.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now i2phone-billing.timer
```

For a PBX with no existing JSON CDR consumer, install the supplied
`deploy/json_cdr.conf.xml` in the FreeSWITCH `conf/autoload_configs/` directory,
add `<load module="mod_json_cdr"/>` to the modules list in `modules.conf.xml`
and load the module with `fs_cli -x 'load mod_json_cdr'` (reload it if already
loaded). After an answered provider call, check the result:

```sh
systemctl start i2phone-billing.service
sudo -u freeswitch python3 /opt/i2phone/billing.py
```

Back up the ledger. If the importer reports a malformed record, it leaves
the file in the spool for inspection and subsequent retry. The call UUID
prevents a duplicate charge.

The SMS tab displays **UNDER CONSTRUCTION**. Each submission goes to the registered gateway. The handset shows provider acceptance separately from delivery, which the current gateway does not track. The wire protocol allows the gateway to choose its provider. The shipped adapter uses Textbelt's public free key and needs outbound HTTPS access to textbelt.com. The selected provider receives the recipient's number and message. Quota and destination coverage affect availability.
