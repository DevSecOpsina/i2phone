# Browser Yggdrasil carrier

`python3 scripts/ygg-build.py --out target/ygg-pkg` fetches the exact upstream
commit in `scripts/ygg-build.py` and builds `ygg.wasm`, its matching Go
`wasm_exec.js`, and `licenses/`. Go 1.25.5 or newer, Git, and network access
to the Go module proxy are required. Use `--source /path/to/ygg.git` for a
local mirror of the pinned commit. Use the same Go toolchain for both files.

The pinned upstream `web` app supplies the Yggdrasil core, the userspace IPv6
TCP stack, and native browser WebSocket peer transport. The build replaces the
demo entry point, disables its automatic peer catalog, applies its constructor
cleanup fix, and compiles `phone.go` in the temporary checkout. The upstream
source license, Go license and the licenses of the modules actually compiled
are included with the artifacts. Review their terms before distribution.
The build also adds `bounded_listener.go` to a disposable copy of the pinned
VTun module: this keeps the incoming TCP backlog at 16 instead of the upstream
default of 4096.

`ui/ygg-wasm.js` exports `startYggCarrier(peers, {signal})`; it starts one
ephemeral browser-worker node and returns once a configured peer is up. The page selects WSS on HTTPS and both WS and WSS on HTTP localhost. All selected peers remain registered with the same node.
Its `socket('[IPv6]:port')` returns a WebSocket-shaped binary TCP adapter for a
Yggdrasil address. `endpoint` exposes this ephemeral node's real Ygg IPv6 and
random high VTun TCP port; `listen((socket, peer) => ...)` starts accepting
incoming connections and returns an asynchronous unsubscribe function.
An accepted socket does not start reading until its `onmessage` handler is
installed. The listener exists only inside VTun, not on an operating-system
port. `close()` stops the node, listener and its sockets. Closing while a
connection is being dialled cancels that dial. A configured public peer must
accept the page's actual browser Origin; the carrier does not bypass Origin,
TLS verification, or mixed-content restrictions. A peer that does not accept
the connection eventually produces `YGG_PEER_UNAVAILABLE`.

The WASM byte stream is a transport, not a phone or I2P router. Reaching I2P
still requires a compatible I2P peer advertising an NTCP2 address inside
Yggdrasil and separate integration with the I2P router. Neither the build nor
the module deploys or configures any remote node.

For an isolated loopback-only test, build the fixture and run:

```sh
python3 scripts/test-ygg-build-fixture.py --source /path/to/pinned/ygg --out /tmp/i2phone-ygg-fixture
YGG_FIXTURE=/tmp/i2phone-ygg-fixture node scripts/ygg-test-inbound.cjs
node --test ui/tests/ygg-wasm.test.mjs
```

The browser test needs `playwright-core` and Chromium. It starts two independent
worker nodes through a test-only local WSS peer, checks immediate inbound binary
data, closes a pending accept, aborts a start and restarts the carrier.
