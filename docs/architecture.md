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
| Live transport | `ui/live-transport.js` | 16 forwarder WebSockets, per-lane frame reassembly, and the `SoftphoneEngine` calls |
| Audio thread | `ui/audio-worklet.js` | 8 kHz μ-law capture and playback ring buffer |
| Router loader | `ui/wasm-loader.js`, `ui/build.mjs` | Loads the Rust/WASM router, otherwise the deterministic JS shim |
| Server | `server/i2phone_server.py`, `server/sip_bridge.py` | Lane authentication, call state, FreeSWITCH bridge |
| Entry forwarder | `forwarder/` | Public NTCP2 entry point and loopback stream relay |

## Overview diagram

```mermaid
flowchart LR
    subgraph Browser["Local browser origin"]
        UI["Softphone UI<br/>index.html + app.js"]
        Vault["Device storage<br/>OPFS ciphertext, non-extractable AES-GCM key"]
        Worker["Dedicated Worker<br/>16-lane striping and signaling"]
        Audio["AudioWorklet<br/>8 kHz PCMU, 160-byte frames"]
        Router["I2P router<br/>Rust/WASM Emissary + JS fallback"]
    end

    subgraph I2P["I2P network"]
        Pool["16 inbound / 16 outbound tunnels<br/>server.b32.i2p"]
    end

    subgraph Server["Self-hosted PBX gateway"]
        Entry["NTCP2 entry forwarder"]
        App["i2phone-server<br/>I2PHONE/1 bridge"]
        FS["FreeSWITCH 127.0.0.1:5060"]
        Provider["SIP provider gateway"]
    end

    UI <--> Vault
    UI <--> Worker
    Audio <--> Worker
    Worker <--> Router
    Router <--> Pool
    Pool <--> Entry
    Entry <--> App
    App <--> FS
    FS <--> Provider
```

The complete wire format, card fields, and frame layouts are specified in [protocol/spec.md](../protocol/spec.md). A deeper component walkthrough is in [docs/architecture.md](architecture.md).

The crate table and the feature list are in the [documentation index](README.md).

## Using a virtual phone card

Insert your virtual phone card (`usercard.txt`) or enter card code. A card contains the server Destination bytes, your Ed25519 credentials, the operator extension, lane settings, and a default verified Caller ID. See [docs/usercard-spec.md](usercard-spec.md) for every field.

1. Open the built UI or the deployed Pages site.
2. Drop `usercard.txt` onto the card area, choose it with the file picker, paste the `I2CARD2-...` (or legacy `I2CARD1-...`) code, or choose **Load built-in demo card**.
3. That is all. The softphone asks for no passphrase and no PIN: the card file, or the code inside it, is the whole credential. Live cards are sealed `I2PHONE-CARD-V2` envelopes (`mode=0x00`), so the gateway address and the keys never appear in plaintext in the file.
4. On later visits the saved card opens the console directly.

### Console layout

The console follows the plain layout of a desktop softphone such as Zoiper 5: the number field and dialpad, the call, hangup, and mute buttons, the call status line, and the required **Your verified phone number*** field. Everything a caller does not need while dialing (the derived `.b32.i2p` address, tunnel pool and length, router and transport mode, the 16-lane matrix, and the jitter counters) is collapsed under **connection details** and can be opened for diagnostics.

The card parser verifies `server_b32` when present and rejects non-canonical card codes, so a modified destination cannot silently reroute your calls.

## Your verified phone number

The softphone console contains the required field **Your verified phone number*** (`#verified-caller-id`). It is pre-filled from `default_verified_caller_id` in the card (for example `+15550100000`), is saved into the encrypted profile whenever changed, and is mandatory before dialing.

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

`i2phone-server` sanitizes that value for SIP (digits with an optional leading `+`) and forwards it to FreeSWITCH in `X-Verified-Caller-ID` and the `effective_caller_id_number` / `outbound_caller_id_number` origination variables. FreeSWITCH reads `${sip_h_X-Verified-Caller-ID}` in its outbound dialplan before bridging to the provider. An empty or malformed field blocks the call in the browser before any control frame is created.

## 16-lane parallel I2P streaming

Each session opens lanes `0..15` with an Ed25519-signed `AUTH` frame. Control messages use lane 0; audio frames are binary frames containing the lane id, sequence number, timestamp, codec id, and a 160-byte μ-law payload. Sequence `n` is striped to lane `n % 16` and, with `redundant_lanes`, mirrored on the lane half the pool away; the receiver reorders frames inside a 450 ms jitter window and plays each sequence once. The matrix in the console shows each lane's state, packet counter, byte counter, RTT, and jitter-buffer occupancy.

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

The browser gate in `ui/call-controller.js` refuses to build an `INVITE` when **Your verified phone number*** is empty. The worker repeats the check before emitting a control frame. The server sanitizes the value for SIP and sets `X-Verified-Caller-ID` plus FreeSWITCH caller ID variables.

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
- Live calls negotiate `redundant_lanes`: every frame is also sent on the writable lane half the pool away, so one stalled lane does not create a hole. A frame is encoded only when a lane is open and has at most 16 KiB queued.

## 16-lane telemetry

The worker keeps one statistics record per lane:

- `frames` and `bytes` striped through the lane.
- `lastSeq`, the most recently assigned sequence number.
- `rttMs`, the `AUTH` to `AUTH_OK` round trip of the lane in live mode, or simulated loopback timing.
- `jitterFill`, the occupancy of the reorder buffer (450 ms and 64 frames in live mode, 150 ms in the loopback preview).
- In live mode the jitter line reports the engine counters unchanged: `reordered` (recovered out-of-order arrivals), `lost` (holes that playout skipped), and `dropped` (stale, conflicting, or overflowing frames). Redundant copies count as none of these.
- `state`, one of `idle`, `healthy`, `busy`, or `degraded`.

The console renders these values in a 16-cell matrix and reports the active tunnel pool as `16 in / 16 out`.

## Audio pipeline

The browser creates an `AudioContext` at 8000 Hz and loads the `i2phone-audio` processor. Capture converts each 160-sample Float32 block into a μ-law byte frame and posts it to the worker. Playback pulls decoded μ-law bytes from a bounded queue and writes Float32 samples to the output channel. Microphone access is requested only when a call starts; demo mode can run with silence.

## Transport and router fallback

After a profile is unlocked the worker tries the live transport: it opens one binary WebSocket per lane to the card's `forwarder_url` with the subprotocol `i2phone.v1.<forwarder_capability>`, sends the Ed25519-signed `AUTH` frame produced by `SoftphoneEngine.auth_frame(lane)`, and passes each `AUTH_OK` to `accept_auth_ok`. When all 16 lanes are authenticated it sends `REGISTER` on lane 0 and reports **live 16-lane I2P gateway** once the gateway answers `REGISTERED`. `INVITE` (with `verified_caller_id`), `DTMF`, and `BYE` then travel on lane 0, and `0x02` audio frames are striped over the lane sockets and reordered by the engine's jitter buffer. The forwarder relays raw bytes, so the client reassembles length-prefixed frames per lane.

A lane socket that fails before `AUTH_OK` is reopened with backoff (three attempts) before the transport gives up. `RINGING` with `early_media: true` starts playout immediately so ringback and announcements are audible; the microphone path and the DTMF pad open on `ANSWER`, which keeps the running jitter buffer.

If the WebAssembly package is missing, a socket fails (offline preview, the demo card's `.invalid` endpoint, an origin the forwarder does not allow, or an untrusted certificate), the gateway rejects a lane, or registration does not complete in time, the worker reports **loopback fallback** with the reason and keeps the console usable as a local preview. Loopback frames never leave the browser.

`ui/wasm-loader.js` tries the generated `wasm-pack` module (`wasm-pkg/i2phone_wasm.js`) first. If the package is missing or initialization fails, it imports the pure-JavaScript shim that `ui/build.mjs` always writes into `dist/wasm-pkg/`. This keeps offline preview, unit tests, and Pages deployments functional even before the Rust package is built.

The NTCP2 entry forwarder is the only public listener. It relays authenticated lane streams to the loopback server process; see [server-deployment.md](server-deployment.md) and [SECURITY.md](../SECURITY.md).
