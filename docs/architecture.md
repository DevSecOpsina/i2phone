# Architecture

> In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.

`i2phone` is a browser-first softphone. All card parsing, cryptography, audio framing, and telemetry run locally; the remote server exists only to bridge authenticated I2P streams into FreeSWITCH.

## Component map

| Layer | Files | Responsibility |
| --- | --- | --- |
| Rust core | `wasm-core/` | Authoritative card parser, vault, Ed25519 lane authentication, G.711 codecs, and the 16-lane `SoftphoneEngine` (WebAssembly) |
| Onboarding and console | `ui/index.html`, `ui/app.js`, `ui/styles.css` | Card import from the file or its code, softphone console with verified Caller ID field and dialpad, collapsed connection details |
| Protocol core | `ui/protocol.js`, `ui/encoding.js`, `ui/hash.js` | Card parsing, `.b32.i2p` derivation, control and audio frames, jitter buffer |
| Cryptography | `ui/crypto.js` | Argon2id, BLAKE2b, ChaCha20, HChaCha20, Poly1305, XChaCha20-Poly1305 |
| Device storage | `ui/vault.js`, `ui/session.js` | OPFS ciphertext under a non-extractable WebCrypto key in IndexedDB; per-card profile names and recent calls |
| Media worker | `ui/worker.js` | Drives the live transport, or simulates lanes in the loopback preview; telemetry |
| Live transport | `ui/live-transport.js` | 16 I2P Streaming lanes to the card Destination, per-lane frame reassembly, and the `SoftphoneEngine` calls; no WebSocket carries call data |
| Browser router adapter | `ui/browser-router.js`, `ui/router-bootstrap.js` | Boots the in-worker WASM I2P router from the card's snapshot and bridge endpoint (NTCP2 over WSS only), renews the snapshot digest from the signed sidecar, and opens Streaming lanes through the router |
| Browser router package | `scripts/build_browser_router.py` | Builds the pinned gipny browser router with its patched Emissary, the two i2phone patches (1-hop tunnels, idle lanes), and the i2phone `start_phone_network` entry point; `ui/build.mjs` ships it as `dist/router-pkg/` |
| Audio thread | `ui/audio-worklet.js` | 8 kHz μ-law capture and playback ring buffer |
| Core loader | `ui/wasm-loader.js`, `ui/build.mjs` | Loads the Rust/WASM softphone core (`i2phone_wasm`), otherwise the deterministic JS shim, which serves card derivation and the offline preview only. It never stands in for the router, and without the real core there is no live mode |
| Server | `server/i2phone_server.py`, `server/sip_bridge.py` | Lane authentication, call state, FreeSWITCH bridge, reached through the gateway's I2P server tunnel |
| NTCP2 bridge | `forwarder/` (`i2phone-forwarder`) | WebSocket to TCP relay for the browser router's NTCP2 bytes, restricted to an allowlist of public NTCP2 peers; it is not an I2P endpoint |
| Bootstrap publisher | `server/deploy/refresh_netdb.py`, `server/deploy/bootstrap.py` | Builds the public RouterInfo snapshot, the signed digest sidecar, and the bridge allowlist on a timer |

## Overview diagram

```mermaid
flowchart LR
    subgraph Browser["Local browser origin"]
        UI["Softphone UI<br/>index.html + app.js"]
        Vault["Device storage<br/>OPFS ciphertext, non-extractable AES-GCM key"]
        Worker["Dedicated Worker<br/>SoftphoneEngine, 16-lane striping, signaling"]
        Audio["AudioWorklet<br/>8 kHz PCMU, 160-byte frames"]
        Router["Browser I2P router<br/>Rust/WASM Emissary, fresh memory-only Destination"]
    end

    subgraph Edge["Gateway HTTPS edge: nginx on 80 and 443"]
        Snap["/snapshot.tar.gz and<br/>/snapshot.tar.gz.json"]
        Bridge["NTCP2 bridge /stream<br/>i2phone-forwarder, loopback only"]
    end

    Peers["Allowlisted public<br/>NTCP2 peers"]

    subgraph I2P["I2P network"]
        Tunnels["Router tunnels<br/>sized by the router, not by the 16 lanes"]
    end

    subgraph Gateway["Gateway host"]
        I2pd["i2pd, public port 27769<br/>server tunnel inport 0"]
        App["i2phone-server<br/>I2PHONE/1 on 127.0.0.1:15060"]
        FS["FreeSWITCH 127.0.0.1:5060"]
        Provider["SIP provider gateway"]
    end

    UI <--> Vault
    UI <--> Worker
    Audio <--> Worker
    Worker <-->|"16 Streaming lanes to server.b32.i2p port 0"| Router
    Router -->|"HTTPS snapshot fetch"| Snap
    Router <-->|"NTCP2 bytes over WSS"| Bridge
    Bridge <-->|"NTCP2 over TCP"| Peers
    Peers <--> Tunnels
    Tunnels <--> I2pd
    I2pd <--> App
    App <--> FS
    FS <--> Provider
```

The browser has no other route to the gateway: the worker never opens a WebSocket for call data, the bridge has no gateway endpoint of its own, and the deployed allowlist holds only public peers from the signed snapshot. Call data reaches the gateway only through I2P, with the router's own NTCP2 bytes to the first peer relayed by the bridge. The gateway's own i2pd is one possible peer when its public NTCP2 address is in the signed snapshot, so the first hop is not necessarily the gateway.

The complete wire format, card fields, and frame layouts are specified in [protocol/spec.md](../protocol/spec.md). A deeper component walkthrough is in [docs/architecture.md](architecture.md).

The crate table and the feature list are in the [documentation index](README.md).

## Using a virtual phone card

Insert your virtual phone card (`usercard.txt`) or enter card code. A card contains the server Destination bytes, your Ed25519 credentials, the operator extension, the fixed lane settings, the NTCP2 bridge and snapshot endpoints with the bridge capability and snapshot digest, and a default verified Caller ID. See [docs/usercard-spec.md](usercard-spec.md) for every field.

1. Open the built UI or the deployed Pages site.
2. Drop `usercard.txt` onto the card area, choose it with the file picker, or paste the entire card text or its code to open the phone immediately.
3. That is all. The softphone asks for no passphrase and no PIN: the card file, or the code inside it, is the whole credential. Live cards are sealed `I2PHONE-CARD-V2` envelopes (`mode=0x00`), so the gateway address and the keys never appear in plaintext in the file.
4. On later visits the saved card opens the console directly.

### Console layout

After a successful file import or paste, **Card accepted** appears with a checkmark and slides up to reveal the handset. Connection setup starts immediately. Restoring a saved card or enabling reduced motion skips the animation.

The header switches between day and night themes and remembers the choice on this device. The handset stacks the number field, expanded Caller ID selector, keypad and call controls on small screens. Wider screens place the keypad beside the number field. During I2P setup the controls fade to grey while the progress strip shows the current operation and percentage. Opening **Connection details** expands the handset to show the router, tunnel settings, 16 lanes and jitter counters.

After a card opens, browsers that offer web app installation show **Install web app** in the handset toolbar. Chromium uses its native install prompt when available. On iOS the button explains how to add the handset to the Home Screen from the Share menu.

The card parser verifies `server_b32` when present and rejects non-canonical card codes, so a modified destination cannot silently reroute your calls.

## Your verified phone number

The required **Your verified phone number** selector opens with the Caller ID supplied by the card. Choosing or adding a number saves it in the encrypted device profile for subsequent visits. Operators issuing replacement cards can distribute a new default. Use **Change card** and import the replacement to open it on an existing device.

Every outbound `INVITE` includes the exact field value as `verified_caller_id`:

```json
{
  "type": "INVITE",
  "call_id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
  "target_number": "+15550199999",
  "verified_caller_id": "+15550100000",
  "codec": "PCMU",
  "ptime_ms": 20,
  "lanes": 16
}
```

`i2phone-server` sanitizes that value for SIP (digits with an optional leading `+`) and forwards it to FreeSWITCH in the SIP header `X-Verified-Caller-ID`. The FreeSWITCH outbound dialplan uses its digits for `effective_caller_id_number` and `effective_caller_id_name` before bridging to the provider. An empty or malformed field blocks the call in the browser before any control frame is created.

## 16-lane parallel I2P streaming

A lane is one I2P Streaming connection from the browser router to the card's `server_b32`, destination port `0` (the gateway's server tunnel has `inport = 0`). The 16 lanes are 16 application streams over one router. They are not 16 tunnels: the router builds and sizes its own tunnel pool, and the card's `i2p_*` fields only describe the gateway's server tunnel (16 in, 16 out, 1 hop, window 256). Each session opens lanes `0..15` with an Ed25519-signed `AUTH` frame. Control messages use lane 0; audio frames are binary frames containing the lane id, sequence number, timestamp, codec id, and a 160-byte μ-law payload. Primary frames rotate over writable lanes. With redundancy enabled, the browser sends a second copy over another lane. The receiver plays each sequence once and waits up to 450 ms for a missing frame. The matrix in the console shows each lane's state, packet counter, byte counter, RTT, and jitter-buffer occupancy.

## Onboarding flow

1. The user supplies a `usercard.txt` file, an `I2CARD2-...` code (or a legacy `I2CARD1-...` code), or the built-in demo card. Nothing else is asked: there is no passphrase or PIN prompt.
2. `parseUserCard()` opens the sealed envelope, normalizes fields, and verifies `server_b32` against SHA-256 of the raw Destination bytes. When the WebAssembly core is loaded, `parse_usercard` repeats the check, including the Ed25519 keypair.
3. The card and the verified Caller ID are sealed with AES-256-GCM under a non-extractable WebCrypto device key held in IndexedDB and written as ciphertext to the browser's origin-private storage (OPFS), so the next visit needs no new import. Nothing about the card is stored in `localStorage`; **Change card** deletes the saved profile and that card's recent calls.
4. The console opens with the verified Caller ID pre-filled, and the worker starts the transport.

## Signaling flow

Control frames are length-prefixed JSON with `frame_kind = 0x01`. Lane 0 carries:

1. `AUTH` on every lane `0..15`, signed over `I2PHONE/1|session_id|lane_id|operator_extension|timestamp_ms|nonce_hex`.
2. `AUTH_OK` from the server with the computed server `.b32.i2p`.
3. `REGISTER` / `REGISTERED` for operator presence.
4. `INVITE` with `verified_caller_id`, `target_number`, `codec`, `ptime_ms`, and `lanes`.
5. `RINGING`, `ANSWER`, `DTMF`, `BYE`, `PING`, `PONG`, and `ERROR`.

The browser gate in `ui/call-controller.js` refuses to build an `INVITE` when **Your verified phone number*** is empty. The worker repeats the check before emitting a control frame. The server validates the number again before constructing the SIP header.

## Media frame layout

```text
[u32_be frame_len][u8 0x02][u8 lane_id][u32_be seq]
[u32_be timestamp_samples][u8 codec_id][audio_payload]
```

- `codec_id = 0` is G.711 μ-law (`PCMU`), 8000 Hz mono.
- `codec_id = 1` is G.711 A-law (`PCMA`), 8000 Hz mono.
- A 20 ms frame contains 160 payload bytes.
- Outbound sequence numbers increase from zero; lane assignment is `seq % active_lanes`.
- The receiver reorders frames by sequence number inside a 450 ms window (64 frames in the browser, 128 at the gateway) before feeding the AudioWorklet playback ring, which holds 32 frames and drops whole oldest frames on overflow.
- Live calls negotiate `redundant_lanes`. The usual mirror is halfway around the writable pool. If that lane stalls or its measured RTT is substantially higher, the browser rotates the copy across faster available lanes. A frame is encoded only when a lane is open and has at most 16 KiB queued.

## 16-lane telemetry

The worker keeps one statistics record per lane:

- `frames` and `bytes` striped through the lane.
- `lastSeq`, the most recently assigned sequence number.
- `rttMs`, the initial authentication round trip updated by staggered probes during microphone transmission, or simulated loopback timing.
- `jitterFill`, the occupancy of the reorder buffer (450 ms and 64 frames in live mode, 150 ms in the loopback preview).
- In live mode the jitter line reports the engine counters unchanged: `reordered` (recovered out-of-order arrivals), `lost` (holes that playout skipped), and `dropped` (stale, conflicting, or overflowing frames). Redundant copies count as none of these.
- `state`, one of `idle`, `healthy`, `busy`, or `degraded`.

The console renders these values in a 16-cell matrix. Under **connection details** it shows the card's server tunnel pool and length (`16 in / 16 out`, `1 hop`), labeled as card values. They are not measurements of the browser router's own tunnels, which the console does not report. The router mode reads **Starting I2P**, **Emissary (WebAssembly)**, or **Offline preview**.

## Audio pipeline

Before an outgoing call, the handset asks whether to mask the microphone. Remembering either choice stores a device-local preference. Audio settings can restore the prompt. Masked calls use a separate Rust/WebAssembly eight-band noise vocoder on the AudioWorklet thread at 8 kHz. The microphone feeds the outgoing encoder and the local recording through that processor. Speaker playback stays independent. A failed mask initialization blocks the call before microphone capture. Rhythm, vocabulary and accent can still identify a speaker.

The browser opens its AudioContext at the device rate. The audio worklet converts microphone input to 8 kHz and emits one 160-sample G.711 audio frame every 20 ms. Live playout takes ordered PCM frames from the engine. The worker sends contiguous frames to the speaker on arrival and releases bursts in batches of up to four frames per 20 ms. With regular arrivals, the worklet starts playback after two frames. It uses three after an underrun or an irregular start, and releases a partial batch after 40 to 60 ms. The worklet resamples the audio for the speaker and keeps up to 32 frames to absorb bursts. A 3 ms blend suppresses clicks at the start of playback, when the queue empties, overflows, or the engine detects a gap in the sequence or RTP sample clock. It consumes the incoming samples in place. The local Startup log reports changed totals for underruns, discarded buffered frames and media gaps at most once every three seconds. Ringback audio from the network and answered calls share this queue. After the volume control and compressor, a symmetric soft limiter reduces peaks above 90% of full scale at the speaker and remote-audio recording tap. It uses no lookahead.

## Transport and offline preview

Opening the page starts the phone worker and initializes the packaged I2P WebAssembly module while the card form is visible. Importing a card reuses that worker and module. A deployment with a public bootstrap configuration builds the I2P tunnels before import, then opens the 16 streams to the I2P Destination from the card. Without that configuration the worker preloads the router package. The browser keeps legacy cards offline when the site has no configured network entry. It never follows an HTTPS trial invitation or uses a card-supplied bridge as a fallback. Public-only cards require the public configuration. The handset shows the current operation and the percentage of completed milestones: router initialization, client identity, inbound and outbound paths, the application destination, 16 authenticated streams, and the final registration reply. The percentage represents completed steps and does not estimate the remaining time. The worker first boots the browser-hosted I2P router (Emissary compiled to WebAssembly, loaded from `router-pkg/i2phone_router.js` by `ui/browser-router.js`) with a fresh, memory-only I2P Destination. For a legacy card using its own bootstrap, the adapter asks the gateway for the signed sidecar `snapshot_url` + `.json` and, if its Ed25519 signature by the card's Destination verifies, uses the digest it carries instead of the card's `snapshot_sha256` (otherwise it keeps the card's pin; see [usercard-spec.md](usercard-spec.md)). The router then verifies the snapshot archive against that digest, checks the signature and freshness of each RouterInfo, and builds its tunnels with client-only NTCP2 over WSS through the card's `forwarder_url`, using the subprotocol `gipny.ntcp2.v1.<forwarder_capability>` or `i2phone.ntcp2.v1.<forwarder_capability>` (the bridge accepts either name). That WebSocket is created inside the router and carries only the router's NTCP2 bytes to a peer from the bridge's allowlist. The worker never opens a WebSocket for call data and has no direct path to the gateway. The router stays up across lane reconnects; a router that reports a fatal failure is replaced by a new one.

Through the router the worker opens one I2P Streaming connection per lane to the Destination on the card (`server_b32`), sends the Ed25519-signed `AUTH` frame produced by `SoftphoneEngine.auth_frame(lane)`, and passes each `AUTH_OK` to `accept_auth_ok`. When all 16 lanes are authenticated it sends `REGISTER` on lane 0 and reports **live 16-lane I2P streaming** once the gateway answers `REGISTERED`. `INVITE` (with `verified_caller_id`), `DTMF`, and `BYE` then travel on lane 0, and `0x02` audio frames are striped over the lane streams and reordered by the engine's jitter buffer. The router exchanges one length-prefixed frame per read and write; the adapter restores the prefix so the client reassembles the same I2PHONE/1 byte stream per lane.

A lane stream that fails before `AUTH_OK` is closed and reopened with backoff (three attempts, 250 ms doubling) before the transport gives up. A dead lane is always closed before its replacement opens, so the transport never holds more than 16 streams at the router. `RINGING` with `early_media: true` starts feeding the playout queue for ringback and announcements; the microphone path and the DTMF pad open on `ANSWER`, which keeps the running jitter buffer.

A missing router package, rejected snapshot, unavailable peer or incomplete registration can leave a regular card in **Offline preview**. Calls in that mode run locally. Trial cards require a live registration to dial. Temporary failures retry with backoff, while a rejected credential stops automatic retries. The bundled demo has reserved `.invalid` endpoints. When it opens, the handset directs the user to **Change card** to import a live credential.

`ui/wasm-loader.js` tries the generated `wasm-pack` module (`wasm-pkg/i2phone_wasm.js`) first. If the package is missing or initialization fails, it imports the pure-JavaScript shim that `ui/build.mjs` always writes into `dist/wasm-pkg/`. The shim replaces only the softphone core for card derivation and the offline preview; it contains no router and cannot place a call. This keeps offline preview, unit tests, and Pages deployments functional even before the Rust package is built.

### Limits and timeouts

| Item | Value | Source |
| --- | --- | --- |
| Application lanes | exactly 16 I2P Streaming connections, destination port `0`; all 16 must authenticate before `REGISTER` | `ui/live-transport.js` |
| Router startup | the router's own deadline is 300 s and the adapter guards at 330 s; a cold start takes minutes | `ui/browser-router.js` |
| Lane connect | 90 s per stream | `ui/browser-router.js` |
| Whole lane open | 180 s, three attempts per lane | `ui/live-transport.js` |
| Idle lanes | No scheduled phone frames. A partial frame must finish within 120 s. An incoming `PING` receives a `PONG`. | `ui/live-transport.js` |
| Inbound frame | at most 16 KiB; a lane with more than 16 KiB queued is skipped for audio | `ui/live-transport.js` |
| Snapshot sidecar | at most 1024 bytes, 8 s fetch timeout, no redirects, `issued` within the last 24 h | `ui/router-bootstrap.js` |
| Bridge | 128 concurrent relays, 5 s connect, 64 KiB WebSocket frames, 120 s idle, 10 s write | `forwarder/src/lib.rs` |

The browser and gateway each use one remote hop for inbound and outbound application tunnels and exploratory tunnels: the browser router through `scripts/router/one-hop.patch`, the gateway through `server/deploy/tunnels.conf` and `server/deploy/i2pd.conf`. The patch is applied at build time and its effect on a running router has not been verified here; the console does not report router tunnels. The browser stays connected between calls so it still exchanges the I2P traffic needed to maintain peer connections, tunnels, and its destination. Idle phone lanes send no periodic application traffic. If a second session authenticates all 16 lanes for the same extension, the gateway checks the existing idle session with a single nonce-bearing PING. A matching PONG within 15 seconds preserves it. A stale session can be replaced. A call in progress keeps its existing registration.

## Topology and exposure

```text
Browser (WASM router) -> WSS 443 /stream -> NTCP2 bridge -> allowlisted public NTCP2 peer -> I2P tunnels
  -> gateway i2pd (27769, server tunnel inport 0) -> i2phone-server 127.0.0.1:15060 -> FreeSWITCH 127.0.0.1:5060 -> SIP provider
```

| Listener | Exposure | Purpose |
| --- | --- | --- |
| nginx `80`, `443` | public | ACME, `/snapshot.tar.gz`, `/snapshot.tar.gz.json` (CORS `*`, `no-store`), and WSS `/stream` to the bridge |
| `i2phone-forwarder` `127.0.0.1:18767` | loopback, behind nginx | NTCP2 bridge; refuses a non-loopback `--listen` |
| i2pd `27769` | public (TCP and UDP rules) | Gateway I2P router and its server tunnel |
| `i2phone-server` `127.0.0.1:15060` | loopback | `I2PHONE/1`, reached only from the server tunnel |
| FreeSWITCH `127.0.0.1:5060` | loopback | SIP to the provider |

The only way a browser reaches `i2phone-server` is through I2P.

## What each party learns

- **The NTCP2 bridge** (nginx and `i2phone-forwarder`): the browser's IP address and TLS metadata, the `Origin`, that the client holds the capability, which allowlisted peer it asked for, and byte volume and timing. It relays the router's NTCP2 bytes without keys, so it sees no `I2PHONE/1` frame, no call data, and neither the card Destination nor the client's I2P Destination.
- **The snapshot host** (the same nginx): the IP address and time of each snapshot and sidecar fetch.
- **The NTCP2 peer** the router connects to: the bridge host's IP address as the connecting address (not the browser's), and ordinary I2P router traffic. It does not see call content.
- **The terminating gateway** (i2pd and `i2phone-server`): the client's fresh, memory-only I2P Destination, and in `I2PHONE/1` the operator extension, the card's Ed25519 public key, the dialed number, the verified Caller ID, and the audio, as well as per-lane timing. The gateway does not learn the browser's IP address from the I2P path. `i2phone-server` itself sees only loopback connections from its own i2pd.
- **Correlation limit:** the gateway operator normally runs the bridge, the snapshot host, and the terminating gateway. That operator can see a browser's IP on the bridge and a call on the gateway at the same time and can match them by timing and volume. The design does not hide a user from the operator of their own gateway.

A third-party peer that the bridge relays to is not under the gateway operator's control, and the first hop of a connection is not necessarily the gateway's own router.

## Bootstrap renewal

The card pins one snapshot digest, and public RouterInfos expire, so the pin goes stale. The gateway runs `server/deploy/refresh_netdb.py` every six hours (`i2phone-netdb.timer`, plus once at install). It builds a fresh snapshot of at least 16 signed, fresh public NTCP2 RouterInfos, rewrites the bridge allowlist from those same peers, and publishes `snapshot.tar.gz` and the sidecar `snapshot.tar.gz.json`. The sidecar carries the new SHA-256, an issue time, and an Ed25519 signature made with the server Destination's key, so the browser can trust a new digest without a new card. The bridge reloads its allowlist every 30 s.

Deployment steps are in [server-deployment.md](server-deployment.md) and trust boundaries are in [SECURITY.md](../SECURITY.md).
