# i2phone Shared Wire & Card Protocol Specification (v1)

## 1. Overview
`i2phone` is a 100% open-source, English-only browser softphone that carries calls over I2P with a 16-lane parallel streaming engine.
It connects a browser client (running a Rust/Emissary WebAssembly I2P router in its worker, the Rust `SoftphoneEngine`, and an encrypted OPFS vault) to a self-hosted FreeSWITCH gateway over I2P.

"16 lanes" counts I2PHONE/1 application streams: 16 I2P Streaming connections that the client opens to one Destination. It is not a count of I2P tunnels. The tunnel pool of the browser router is independent of the lane count: the build patches the router to use 1-hop exploratory and default application tunnels (`scripts/router/one-hop.patch`), and leaves the tunnel counts at the router's defaults. The `i2p_*` card fields below describe the gateway's server tunnel and are protocol constants (section 2.1), not router settings.

### 1.1 Transport layers

```text
I2PHONE/1 frames (this document)            16 Streaming connections to server_b32, port 0
I2P Streaming, garlic routing, tunnels      browser router  <->  I2P network  <->  gateway i2pd
NTCP2 over WSS (section 4)                  browser router  <->  NTCP2 bridge  <->  allowlisted public NTCP2 peer
```

- Every lane is an I2P Streaming connection to the card's `server_b32` with destination port `0`. The gateway's server tunnel listens on `inport = 0` and hands the stream to `i2phone-server` on `127.0.0.1:15060`.
- The WebSocket in the third layer is created inside the browser router. It carries only the router's own NTCP2 bytes to a public I2P peer. It never carries I2PHONE/1 frames, and the softphone has no direct, WebSocket, or other fallback path to the gateway.
- If the router package is absent or the router cannot start or build its streams, the client may open a local offline preview. The preview sends nothing.
- The client's own I2P Destination is generated fresh in memory for each router start. It is not part of the card and is not persisted.

## 2. Virtual Phone Card (`usercard.txt`) & Card Code (`I2CARD2-...` / `I2CARD1-...`)

A user imports `usercard.txt` (or pastes its single-line encrypted `I2CARD2-<base64url>` code, or legacy `I2CARD1-...` code) once to initialize their local profile. The file or its code is the only thing a user provides: clients MUST NOT prompt for a passphrase or PIN to open a sealed card. For `I2PHONE-CARD-V2`, the gateway address, I2P Destination, forwarder capability, SIP password, and Ed25519 key material are encrypted with XChaCha20-Poly1305 inside `card_code` and never appear in plaintext in the file. The 49-byte header is `"I2PHNC2\0"` (8 bytes), `mode` (1 byte), salt (16 bytes), and nonce (24 bytes); it is authenticated as associated data. Operator cards issued by the gateway and the offline demo card use **`mode=0x00` (sealed)**: the key is derived from the envelope's own salt, so the card opens with the file alone. `mode=0x01` (Argon2id key from a PIN distributed out of band) remains defined for deployments that want a second factor; the default deployment does not issue it and migrates such cards to `mode=0x00` keeping their keys. A sealed card hides endpoints and credentials from plaintext exposure; possession of the file is the credential.

### 2.1 Text Format (`usercard.txt`)
```ini
# i2phone Virtual Phone Card (v2, encrypted)
format = I2PHONE-CARD-V2
card_id = card-1001
operator_extension = 1001
encryption = sealed-xchacha20poly1305
card_code = I2CARD2-<unpadded base64url of 49-byte header + XChaCha20-Poly1305 ciphertext>
```

Decrypted JSON payload (same schema as legacy `I2PHONE-CARD-V1`):
```ini
format = I2PHONE-CARD-V1
card_id = card-1001
operator_extension = 1001
default_verified_caller_id = +15550100000
server_dest_pubkey_b64 = <base64 of raw I2P server Destination bytes (387+ bytes, Ed25519 cert)>
client_ed25519_seed_hex = <64 hex chars (32-byte Ed25519 private seed)>
client_ed25519_pubkey_hex = <64 hex chars (32-byte Ed25519 public key)>
sip_password = <per-operator SIP password on the PBX FreeSWITCH>
i2p_lanes = 16
i2p_inbound_quantity = 16
i2p_outbound_quantity = 16
i2p_tunnel_length = 1
i2p_window_size = 256
forwarder_url = wss://<ip-dashes>.sslip.io/stream
forwarder_capability = <43-char base64url token>
snapshot_url = https://<ip-dashes>.sslip.io/snapshot.tar.gz
snapshot_sha256 = <64 hex chars>
```

For `bootstrap_mode = public` the handset credential omits `forwarder_url`, `forwarder_capability`, `snapshot_url`, and `snapshot_sha256`. The service address is derived from the I2P Destination. The deployment supplies the public network entry independently and the client uses the same router before and after import.


The `i2p_*` values are fixed protocol constants: `wasm-core` rejects a card whose lanes, inbound quantity, outbound quantity, tunnel length, or window size differ from `16`, `16`, `16`, `1`, `256`. They match the gateway's server tunnel (`server/deploy/tunnels.conf`). The browser adapter does not pass them to the router.

`forwarder_url` is the NTCP2 bridge endpoint used by the browser router (`wss:`, or `ws:` on loopback). `snapshot_url` is `https:` (or `http:` on loopback). `snapshot_sha256` pins the snapshot (section 2.3). The capability token is held by the worker and the router only.

### 2.2 Deterministic `.b32.i2p` Derivation Rule
Both `wasm-core` (`src/usercard.rs`) and `server` (`server/cardgen.py`) MUST compute the server's `.b32.i2p` address deterministically from `server_dest_pubkey_b64`:
1. Decode `raw_dest_bytes = base64_decode(server_dest_pubkey_b64)`.
2. Compute `digest = SHA256(raw_dest_bytes)` (32 bytes).
3. Encode `digest` using RFC 4648 Base32 lowercase without padding (`a-z2-7`, 52 characters).
4. Append `.b32.i2p` -> `<52 chars>.b32.i2p`.
5. If `server_b32` is also present in the JSON/card, the parser MUST verify that the computed `.b32.i2p` matches `server_b32` and reject tampered cards.

### 2.3 Bootstrap Snapshot and Signed Renewal
The browser router starts cold from a snapshot of public, signed RouterInfos (`snapshot_url`, a `tar.gz`). The router verifies the SHA-256 of the downloaded archive against a digest before using it, and then verifies every RouterInfo signature and its freshness. The default digest is the card's `snapshot_sha256`.

Public RouterInfos age out, so a digest pinned in a card goes stale. The gateway therefore publishes a sidecar at `snapshot_url` + `.json` (for example `https://<ip-dashes>.sslip.io/snapshot.tar.gz.json`):

```json
{"sha256": "<64 lowercase hex chars of the current snapshot.tar.gz>", "issued": 1764288000, "signature": "<86 chars unpadded base64url Ed25519 signature>"}
```

- `signature` is an Ed25519 signature by the server Destination's signing key over the UTF-8 bytes `I2PHONE-NETDB-V1\n<issued>\n<sha256>\n`, where `issued` is Unix seconds. The client verifies it against the signing public key inside the card's Destination bytes (offset 352, 32 bytes), so only a card whose Destination is an Ed25519 Destination (signature type 7) can use renewal.
- The client accepts the sidecar only when it is at most 1024 bytes, is fetched without redirects, credentials, or referrer, `issued` is within the last 24 hours and no more than 300 seconds in the future, and the signature verifies. Otherwise it uses the card's own `snapshot_sha256`.
- A sidecar authenticates a new snapshot digest; it never replaces the card's trust anchor. The Destination bytes in the card remain the only root of trust.
- The router is given exactly one digest: the verified sidecar digest, or else the card's pin. If it does not match the archive that `snapshot_url` serves, the router does not start and the client stays in the offline preview.

## 3. 16-Lane Parallel I2P Streaming Protocol (`I2PHONE/1`)

The client opens exactly `N = 16` parallel I2P Streaming connections (`lane_id = 0..15`) to the server's `.b32.i2p` destination, each with destination port `0`. All 16 lanes must answer `AUTH_OK` before the client sends `REGISTER`. On a lane the byte stream is exactly the length-prefixed frames defined below; the client rejects an inbound frame larger than 16 KiB.

### 3.1 Lane Authentication Handshake (All Lanes `0..15`)
1. Client sends a length-prefixed JSON or binary frame (`[u32_be len][payload]`):
   ```json
   {
     "type": "AUTH",
     "protocol": "I2PHONE/1",
     "session_id": "<32-char hex session id>",
     "lane_id": 0,
     "total_lanes": 16,
     "operator_extension": "1001",
     "client_pubkey_hex": "<64 hex chars>",
     "timestamp_ms": 1764288000000,
     "nonce_hex": "<32 hex chars>",
     "signature_hex": "<128 hex chars Ed25519 signature over canonical string: I2PHONE/1|session_id|lane_id|operator_extension|timestamp_ms|nonce_hex>"
   }
   ```
2. Server verifies `client_pubkey_hex` against `/etc/i2phone/authorized-cards.json` for `operator_extension` and verifies `signature_hex`.
3. Server replies:
   ```json
   {
     "type": "AUTH_OK",
     "session_id": "<session_id>",
     "lane_id": 0,
     "server_b32": "<computed .b32.i2p>"
   }
   ```

#### Resuming a call after the loss of lane 0

The client can include `"control_resume_v1": true` in `REGISTER`. A supporting server returns a random, 64-character lowercase hexadecimal token in the `control_resume_v1` field of `REGISTERED`. The client holds it in memory for this session. Peers that omit this negotiation retain the original lane lifecycle.

During a call the server can probe the control stream with `PING` carrying `purpose: "control_resume_v1"` and a fresh nonce. A matching `PONG` acknowledges the probe. When the control stream disconnects or times out, the server retains the call and its SIP dialog for up to 30 seconds. Available media lanes can continue carrying audio.

The client opens a replacement stream and sends a fresh, signed `AUTH` for the same session and lane. It includes `resume_token` and appends the ASCII string `|RESUME1|` followed by that token to the original signing transcript. The gateway verifies the token, signature, timestamp, nonce and lane ownership. For a successful control-lane resume, lane 0 receives `AUTH_OK` with `control_resumed: true` and the current `call_state` (null, or the call ID and its answer and early-media flags). The client reconciles its state with this reply. The existing registration and SIP dialog stay in place. Commands such as `INVITE` and `DTMF` are never replayed automatically. When the grace period expires the gateway releases the session and ends the call.

With `control_resume_v1` alone, an open tab can deliver a pending `BYE` when it recovers the same call ID. Closing the tab discards the pending command. The gateway may then hold the SIP dialog until it detects the interruption and its grace period expires.

#### Call control on an authenticated media lane

A client can additionally set `call_control_v1: true` in `REGISTER`. The gateway must confirm this option in `REGISTERED` alongside the resume credential. It generates a fresh 32-character lowercase hexadecimal `call_token` for each call, including a new call that reuses an earlier `call_id`. Before starting an outgoing call it sends the negotiated caller `CALL_CREATED` with the call ID and token on lane 0. This binds the call identity even when cancellation or rejection precedes ringing. It signals neither ringing nor answer. Negotiated clients also receive the token with incoming `INVITE`, `RINGING`, `ANSWER` and the resumed `call_state`.

An authenticated participant can send `{"type":"BYE","call_id":"…","call_token":"…"}` on any current lane of that session. The gateway ends that exact call once and acknowledges each request on the lane where it arrived. The `BYE_ACK` echoes both fields. Its `status` is `ended` if the request ended the call, or `inactive` if that call incarnation was already absent. This confirms the gateway's local decision. The downstream SIP exchange may still be in progress. A call that ends remotely also produces a scoped `BYE` on the authenticated media lanes, so a participant can observe the end while lane 0 is unavailable. Clients discard events for other call tokens. Other commands, including `INVITE` and `DTMF`, still require lane 0.

During a negotiated `call_control_v1` call, senders use the available nonzero lanes for audio, including redundant copies when enabled. If lane 0 is the only usable stream, it carries a single copy. Receivers continue to accept audio on any authenticated lane for compatibility.

When lane 0 detaches during a negotiated call, the gateway probes the remaining lanes with `PING` containing `purpose: "call_control_v1"`, the call ID, its token and a server-generated nonce. It accepts a matching `PONG` only on the same authenticated lane before the challenge and the current 30-second grace period expire. Each nonce can be accepted once. The gateway replies on that lane with `CALL_PATH_OK` carrying the same call ID, token and nonce. Each fresh confirmed round trip keeps the original call available for another 30 seconds. The gateway checks at 10-second intervals, prefers a recently confirmed lane and can retry the remaining lanes if it falls silent. A lane holds at most one outstanding challenge. Audio, unconfirmed probes and replayed replies cannot renew the call. Restoring lane 0 or ending the call stops these probes.

### 3.2 Call Signaling Messages (Control Frames on Lane 0)
All frames are prefixed with `[u32_be length][u8 frame_kind]`:
- `frame_kind = 0x01`: JSON Control Message (`REGISTER`, `REGISTERED`, `INVITE`, `RINGING`, `ANSWER`, `DTMF`, `BYE`, `PING`, `PONG`, `ERROR`).
  - **`INVITE` payload MUST include `verified_caller_id`** (from the UI field **"Your verified phone number\*"**):
    ```json
    {
      "type": "INVITE",
      "call_id": "<uuid>",
      "target_number": "+15550199999",
      "verified_caller_id": "+15550100000",
      "codec": "PCMU",
      "ptime_ms": 20,
      "lanes": 16,
      "redundant_lanes": true
    }
    ```
  - **`redundant_lanes`** is optional and defaults to `false`. When `true`, both sides send every audio frame twice: the primary copy on lane `p = seq % n` of the `n` usable lanes (sorted ascending) and an identical copy on lane `(p + floor(n / 2)) % n`. Each copy carries the `lane_id` of the socket it travels on. Receivers deliver a `seq` once and discard the identical copy silently, whether it arrives before or after playout. A stalled lane then costs nothing unless both copies stall. The value MUST be a JSON boolean.
  - **`RINGING`** carries **`early_media`** (boolean, default `false`). `{"type":"RINGING","call_id":"<uuid>","early_media":true}` means the far end is already sending audio (a SIP `183 Session Progress` or `180` with SDP): the gateway relays it and the browser starts playout at once. Early media is one-way. Audio from the browser and `DTMF` are accepted only after `ANSWER`, and `ANSWER` continues the running audio stream without restarting sequence numbers or jitter state. `RINGING` may be repeated when `early_media` changes from `false` to `true`.
  - When `i2phone-server` bridges an outbound call to FreeSWITCH (`127.0.0.1:5060`), it sanitizes `verified_caller_id` (digits and optional leading `+`, e.g. `15550100000`) and passes it in the SIP `INVITE` header `X-Verified-Caller-ID`.
  - FreeSWITCH's `/usr/local/freeswitch/conf/dialplan/default/01_outbound_provider.xml` reads `${sip_h_X-Verified-Caller-ID}` (falling back to the operator's default verified number if empty), strips an optional leading `+`, and sets `effective_caller_id_number` and `effective_caller_id_name` before bridging to `sofia/gateway/provider/$1`.

### 3.3 Striped Voice Audio Frames (Lanes `0..15`)
- `frame_kind = 0x02`: Binary Audio Frame:
  `[u32_be frame_len][0x02][u8 lane_id][u32_be seq][u32_be timestamp_samples][u8 codec_id][audio_payload]`
  - `codec_id = 0`: G.711 μ-law (`PCMU`), 8000 Hz mono, 20 ms frame = 160 bytes payload.
  - `codec_id = 1`: G.711 A-law (`PCMA`), 8000 Hz mono, 20 ms frame = 160 bytes payload.
  - Outbound scheduler stripes consecutive frames `seq = 0, 1, 2, ...` across healthy lanes `seq % active_lanes` (or lowest-RTT lane selection).
  - Receiver reorder buffer reassembles frames by `seq` within a **450 ms WAN jitter window** before feeding RTP to FreeSWITCH (server) or `AudioWorklet` playback ring buffer (browser). Frames in order are released immediately; the window only bounds how long a missing `seq` is awaited. It is sized so that one lane stalled behind a TCP retransmission is recovered instead of skipped. The gateway buffers at most 128 frames and the browser 64; at the cap the frame farthest in the future is discarded and the frame that fills the hole is always admitted.
  - A sender MUST NOT consume a `seq` for a frame it cannot write: when no lane is writable the frame is skipped, `seq` stays, and `timestamp_samples` still advances by 160 per captured frame.

A gateway that supports free outbound SMS advertises `free_sms: true` in
`REGISTERED`. A registered client may send one control on lane 0 with
`{"type":"SMS_SEND","phone":"+12025550123","body":"Hello"}`. The gateway
responds with `SMS_RESULT`, a boolean `accepted` and human-readable `detail`.
A true `accepted` means the gateway reports acceptance by its SMS provider.
Delivery to the handset is unconfirmed. Provider selection belongs to the gateway.
Submit one message at a time. A disconnect after submission leaves the result
unknown. Clients must not replay the message on reconnect.

## 4. NTCP2 Bridge WebSocket (`i2phone-forwarder`)

The bridge is not part of `I2PHONE/1`. It is the transport the browser router uses to reach public NTCP2 peers, because a browser cannot open raw TCP. The router opens a binary WebSocket, and the bridge relays its bytes to one TCP peer. The bytes are the router's NTCP2 handshake and ciphertext; the bridge holds none of the keys.

```text
GET wss://<ip-dashes>.sslip.io/stream?target=<ipv4:port>
Origin: <an allowed origin>
Sec-WebSocket-Protocol: gipny.ntcp2.v1.<43-char capability>   (or i2phone.ntcp2.v1.<43-char capability>)
```

The bridge upgrades the connection only if all of these hold, and answers `403` otherwise:

- Exactly one `Host` header, equal to a configured host, and exactly one `Origin` header, equal to a configured origin.
- Exactly one subprotocol, named `gipny.ntcp2.v1` or `i2phone.ntcp2.v1`, followed by `.` and the capability token (compared in constant time). The former `i2phone.v1` name is rejected.
- A `target` query parameter (no other parameters) that equals one `IP:port` line of the peer allowlist (`/etc/i2phone/ntcp2-targets`). There is no default target, and the bridge has no gateway endpoint of its own. The deployed allowlist is generated from the signed snapshot (public IPv4 NTCP2 peers only; see [server deployment](../docs/server-deployment.md)).

Limits and behavior:

| Item | Value |
| --- | --- |
| Concurrent relays | 128 by default (`--max-connections`); beyond that `429` |
| TCP connect to the peer | 5 s (`504` on timeout, `502` on failure) |
| WebSocket frame and message size | 64 KiB, binary messages only |
| Write to either side | 10 s |
| Idle (no payload in either direction) | 120 s closes the pair |
| Directions | Relayed independently; `TCP_NODELAY` on the peer socket |
| Allowlist reload | Every 30 s from the file; an empty or unreadable file keeps the previous list, and open relays keep their sockets |

Frames sent through the bridge are NTCP2 bytes of the browser router, so the 16 lanes of section 3 do not map to bridge connections. How many WebSockets the router opens, and to which peers, is decided by the router.

A conflicting authenticated registration may prompt a single control-lane `PING` on the existing idle session. Echo its `nonce` in `PONG` within 15 seconds to keep that registration. The gateway preserves active calls. Idle lanes send no periodic application heartbeat.
