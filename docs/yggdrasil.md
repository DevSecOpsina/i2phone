# I2P over Yggdrasil in a browser tab

The tab runs a Yggdrasil node and a TCP/IPv6 stack in WebAssembly. A public Yggdrasil peer accepts its WebSocket connection and routes encrypted mesh packets. Inside the mesh the phone opens NTCP2 directly to an I2P router that advertises a Yggdrasil address. Existing phone cards continue to identify the gateway by its I2P Destination.

## Implementation and acceptance plan

1. **Reach a public peer.** From the actual HTTPS site, negotiate the `ygg-ws` subprotocol with an operator-published WSS endpoint and complete Yggdrasil peering. Record the browser and the result. An HTTP upgrade or a locally generated IPv6 address alone is insufficient.
2. **Authenticate an I2P peer.** Load a fresh, verified RouterInfo advertising NTCP2 in `0200::/7`, dial it through the in-tab TCP stack, and observe the successful NTCP2 handshake in Emissary. Check that the Yggdrasil mode can only dial mesh addresses.
   Bind a temporary incoming NTCP2 listener inside the tab's Yggdrasil stack. Publish its actual mesh address, port and transport keys. Verify that a second node can authenticate this listener and that stopping the tab closes it. This accommodates i2pd's check for a mesh address in SessionConfirmed. [i2pd implementation](https://github.com/PurpleI2P/i2pd/blob/3.0.0/libi2pd/NTCP2.cpp#L1090)
3. **Verify the phone.** From an ordinary tab, open a provisioned card, authenticate all 16 I2P Streaming lanes, call echo extension 9196, receive audio and hang up. Disconnect one lane and observe it reauthenticate while the others stay up.
4. **Qualify across browsers.** Repeat from fresh Chromium, Firefox and WebKit sessions. Record boot time and call results, including the result after a page reload. Enable the public site configuration after the public path passes.

## Public deployment configuration

Set `transport` to `ygg` in the public bootstrap. Keep the existing `snapshot_url` and `snapshot_signing_key` (or pinned `snapshot_sha256`). An explicit `ygg_peers` array selects the operator's public WebSocket peers. Omitting that field uses the [catalog of browser candidates](../ui/ygg-peers.json) at build time. At least one peer must accept the site's browser Origin and complete Yggdrasil peering. The overlay peer and the I2P router may be different nodes. The direct peer sees the browser's network address and Yggdrasil peering traffic.

The universal Pages build starts Yggdrasil and a dedicated Tor worker concurrently. One browser I2P router verifies the public directory and uses the first available carrier to start building tunnels. It can connect to mesh IPv6 NTCP2 peers through Yggdrasil and public IPv4 NTCP2 peers through Tor at the same time. A carrier that becomes ready later joins the running router. Both paths share its I2P Destination and its gateway registration. With Tor, the browser opens a public Snowflake bridge and Arti establishes streams through Tor exits. The installed Chrome IWA uses native Direct Sockets when available.

The handset shows how many of the two paths have an authenticated NTCP2 connection. The Yggdrasil path also needs a connected overlay neighbour, and the Tor path needs a running Tor client. For example, `1/2 paths · Ygg active` means the phone has an authenticated I2P session over Yggdrasil. A silent network failure can leave a session counted until the transport detects the loss. Below it, the phone shows its Yggdrasil neighbour count and the NTCP2 connections through each path. The startup log counts the inbound leases the client advertises through each carrier. A new path can authenticate before its first return tunnel is advertised. Losing one carrier leaves the other available to the same I2P router. The gateway confirms phone registration after all 16 application streams authenticate.

The [directory snapshot](yggdrasil-public-peers.csv) contains all 423 distinct URIs in the [upstream directory at b267a17](https://github.com/yggdrasil-network/public-peers/tree/b267a17b958d792fb9aa1a62b8815ea2dc4576fc). Seven advertise WSS. The [expanded WSS inventory](yggdrasil-wss.csv) records those seven plus six candidates from browser clients, operator sites and published configurations. It also preserves eight retired or retracted entries, including the [operator's WSS correction](https://github.com/yggdrasil-network/public-peers/pull/661). Each row supplies the full URI, its source and its test or archival status.

### WebSocket inventory and parallel peering, December 3, 2026

The [complete WS/WSS inventory](yggdrasil-websocket-peers.csv) combines current and historical listings with operator-published browser endpoints. Rows preserve key pins and paths. The HTTP column records a successful upgrade from either Cambodia or France. The native France probe used Yggdrasil 0.5.14 and up to four simultaneous candidates for 40 seconds per group. Of 38 URIs, 25 exchanged traffic with 23 distinct peer identities. The public key column records the observed identity.

The default pool contains nine WSS and 22 WS URLs. Each WS entry previously completed native peering from France. Aliases with the same observed WS peer key are represented once. The browser chooses transports automatically. The ordinary HTTPS Pages app selects public WSS endpoints. A copy served from an HTTP loopback address such as `http://localhost:8764/` can use WS and WSS in parallel while retaining access to Web Crypto. To run the published build locally, serve its extracted site directory with `python3 -m http.server 8764 --bind 127.0.0.1`. The local server serves application files. The local page opens the configured WS sockets under its own Origin and passes binary frames to the dedicated router worker. Yggdrasil peering, encryption and I2P streams stay in the worker. WSS is opened directly by that worker.

**Startup log** shows eligible candidates by scheme and how many public WS addresses were skipped. Each device displays its own count from zero onward, both before opening a card and on the dialpad. The number counts distinct remote Yggdrasil identities after successful peering. Yggdrasil selects overlay routes; the 16 application streams are separate and can share a physical link.

On December 3, Cromite on an HONOR KOZ-AL00 rejected a public WS attempt from Pages with `SecurityError`. From HTTP localhost, none of 30 published WS candidates tested completed a WebSocket upgrade on this network. Four sampled endpoints returned HTTP 403 with the real browser Origin. Singapore's WSS endpoint accepted the browser. A Chromium integration test with independent WS and WSS Yggdrasil nodes established both handshakes and echoed 98,321 bytes over each at the same time. In a local device test, HONOR KOZ-AL00 (Cromite) and realme RMX2063 (Chrome) each reached three simultaneous peer identities: two independent local WS fixtures and Singapore over public WSS. Both devices exchanged echo data with the two WS fixtures.

### Browser results on December 1, 2026

Chromium tried all 13 candidates from the Pages origin `https://devsecopsina.github.io` using the `ygg-ws` subprotocol and normal certificate validation. One peer completed Yggdrasil peering from the test network, `wss://asia.deinfra.org/yws` in Singapore. The local build lists it first among the nine WSS defaults. The operator publishes the WSS path in a [browser chat client](https://github.com/cleverfox/yggdrasil-lite/blob/383c9b67cc53685f3bc228697ce0609be136a8e8/examples/wasm-chat/www/app.js#L9) and identifies the node in the [Singapore directory](https://github.com/yggdrasil-network/public-peers/blob/b267a17b958d792fb9aa1a62b8815ea2dc4576fc/asia/singapore.md).

Fresh browser sessions loaded the local release build at the Pages origin. Each connected to the public Singapore peer, verified the signed I2P snapshot, authenticated an NTCP2 session and built inbound and outbound I2P tunnels. Times are elapsed from startup, measured once per browser. The public-path test ended at application destination readiness, before opening a phone card.

| Browser on Linux | NTCP2 authenticated | Application destination ready |
| --- | --- | --- |
| Chrome 157 | 7 s | 8 s |
| Firefox 159 | 7 s | 8 s |
| WebKit 27.2 | 7 s | 9 s |

Run `node scripts/test-ygg-peers.cjs` with Playwright Core and Chromium to repeat the checks from another network. A successful WebSocket upgrade qualifies a peer for the subsequent Yggdrasil and NTCP2 handshake tests.

| Published host | Listed location | Chromium result |
| --- | --- | --- |
| asia.deinfra.org | Singapore | Yggdrasil peering and I2P tunnels ready |
| ygg.cleverfox.org | Unspecified | Certificate date invalid |
| ru.servers.sayori.dev | Irkutsk, Russia | TLS protocol error |
| nx01.flokli.de | Unspecified | HTTP 403 |
| home.flokli.io | Unspecified | TLS version or cipher mismatch |
| ygg-evn-1.wgos.org | Armenia | HTTP 403 |
| donotclickthis.link | Russia | HTTP 403 |
| assets.route172.de | Russia | Timed out |
| ygg.mvault.ru.net | Russia | DNS lookup failed |
| ygg.fi.mvault.ru.net | Finland | DNS lookup failed |
| ygg.ch.mvault.ru.net | Switzerland | DNS lookup failed |
| leo.node.3dt.net | United States | Connection refused |
| ygg.being.pet | Upstream example, location unspecified | Timed out |

The signed snapshot inspected on December 1, 2026 contained four RouterInfos with Yggdrasil NTCP2 addresses out of 70. [Snapshot used for inspection](https://github.com/DevSecOpsina/i2phone/blob/546e01d4872eb03abbcbec69b03c6777481ca7d6/snapshot.tar.gz)

Each handset reports its own active connections. The installed IWA displays accepted NTCP2 connections. A regular tab in the universal build shows both counts, for example `1 Ygg peer · NTCP2 4 Ygg / 2 Tor` when four mesh NTCP2 connections use one WebSocket neighbour alongside two connections through Tor. After the last neighbour disconnects, the handset asks Yggdrasil to retry and continues to display any remaining Tor connections. Returning to a visible tab or regaining connectivity can also wake a pending reconnect. The startup log records these requests.

The IWA uses eight inbound and eight outbound exploratory tunnels for router traffic. The phone destination sizes its call tunnel pool from the eligible routers in its verified bootstrap snapshot, targeting three to 16 tunnels per direction. The 16 phone streams authenticate concurrently. New routes use each healthy local outbound tunnel before reusing one. Tunnels may share a next hop. Each initial stream retries individually if its gateway authentication response times out.

## Local verification

Build the two WebAssembly packages and the native test peer. The test peer uses a checkout of the same `asciimoth/ygg` commit pinned in `scripts/ygg-build.py`.

```sh
python3 scripts/ygg-build.py --out target/ygg-pkg
python3 scripts/build_browser_router.py
python3 scripts/test-ygg-build-fixture.py --source /path/to/pinned/ygg
node scripts/ygg-test-inbound.cjs
YGG_TEST_PEERS=16 YGG_BROWSERS=chromium,firefox,webkit node scripts/test-ygg-browser.cjs
export YGG_BOOTSTRAP_SNAPSHOT=/path/to/fresh/snapshot.tar.gz
YGG_BROWSERS=chromium,firefox,webkit node scripts/test-ygg-browser.cjs --ntcp2
python3 scripts/test-ygg-build-router.py
node scripts/test-ygg-router-inbound.cjs
python3 scripts/test-ygg-mesh.py --snapshot "$YGG_BOOTSTRAP_SNAPSHOT"
```

The tests use Playwright Core, its browser engines, Python with `cryptography` and the `i2pd` executable. They start isolated browser profiles and independent loopback WS and WSS peers. The WSS fixture uses a temporary test certificate.

- The carrier test compares 98,321 bytes between two browser workers over a temporary mesh listener and checks shutdown and restart.
- The three-browser native test runs `start_phone_network` from the production WASM package. The browser verifies the native responder's identity and completes its side of the handshake. A second worker supplies a damaged RouterInfo signature and checks that no connection attempt occurs. The fixture forwards its virtual TCP service to i2pd on loopback IPv4.
- The two-router test uses a separate observer build. It starts two browser I2P routers with their own signed RouterInfos, asks the second to establish a direct NTCP2 session with the first and checks data-phase activity. Both routers retain their normal client-only capabilities.
- The Linux mesh test uses the production browser package and a native i2pd in a temporary Docker container with an isolated network namespace. A TUN interface delivers IPv6 packets to i2pd with the browser's actual Yggdrasil source address. The test checks the native responder's acceptance of SessionConfirmed, encrypted I2NP traffic, browser tunnel readiness and shutdown. It requires Docker, the local Ubuntu 24.04 image, and compatible host Python and i2pd binaries.

On December 1, the local carrier and native responder tests passed in Chromium, Firefox and WebKit. Two Chromium workers exchanged authenticated I2NP messages and closed their NTCP2 connection. In the separate Linux mesh test the native i2pd accepted the browser's advertised address, decrypted incoming messages, and the browser completed both I2P tunnel directions. Registration of all 16 phone lanes, lane recovery and the echo call to 9196 remain to be verified with a provisioned card on the public path.
