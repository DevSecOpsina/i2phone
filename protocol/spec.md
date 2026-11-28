# i2phone Shared Wire & Card Protocol Specification (v1)

## 1. Overview
`i2phone` is a 100% open-source, English-only browser softphone powered by I2P garlic routing and a 16-lane parallel tunnel streaming engine.
It connects a browser client (running a JavaScript + Rust/Emissary WebAssembly I2P router and encrypted OPFS vault) to a self-hosted FreeSWITCH gateway over I2P.

## 2. Virtual Phone Card (`usercard.txt`) & Card Code (`I2CARD2-...` / `I2CARD1-...`)

A user imports `usercard.txt` (or pastes its single-line encrypted `I2CARD2-<base64url>` code, or legacy `I2CARD1-...` code) once to initialize their local encrypted OPFS profile. For `I2PHONE-CARD-V2`, the gateway address, I2P Destination, forwarder capability, SIP password, and Ed25519 key material are encrypted with XChaCha20-Poly1305 inside `card_code` (`mode=0x01` Argon2id PIN-derived key for operator cards, `mode=0x00` sealed key for self-contained offline demo cards) and never appear in plaintext in the file.

### 2.1 Text Format (`usercard.txt`)
```ini
# i2phone Virtual Phone Card (v2, encrypted)
format = I2PHONE-CARD-V2
card_id = card-1001
operator_extension = 1001
encryption = argon2id-xchacha20poly1305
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

### 2.2 Deterministic `.b32.i2p` Derivation Rule
Both `wasm-core` (`src/usercard.rs`) and `server` (`server/cardgen.py`) MUST compute the server's `.b32.i2p` address deterministically from `server_dest_pubkey_b64`:
1. Decode `raw_dest_bytes = base64_decode(server_dest_pubkey_b64)`.
2. Compute `digest = SHA256(raw_dest_bytes)` (32 bytes).
3. Encode `digest` using RFC 4648 Base32 lowercase without padding (`a-z2-7`, 52 characters).
4. Append `.b32.i2p` -> `<52 chars>.b32.i2p`.
5. If `server_b32` is also present in the JSON/card, the parser MUST verify that the computed `.b32.i2p` matches `server_b32` and reject tampered cards.

## 3. 16-Lane Parallel I2P Streaming Protocol (`I2PHONE/1`)

The client opens up to `N = 16` parallel I2P streams (`lane_id = 0..15`) to the server's `.b32.i2p` destination.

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
      "lanes": 16
    }
    ```
  - When `i2phone-server` bridges an outbound call to FreeSWITCH (`127.0.0.1:5060`), it sanitizes `verified_caller_id` (digits and optional leading `+`, e.g. `15550100000`) and passes it in the SIP `INVITE` header `X-Verified-Caller-ID` (and/or FreeSWITCH origination variable `effective_caller_id_number` / `outbound_caller_id_number`).
  - FreeSWITCH's `/usr/local/freeswitch/conf/dialplan/default/01_outbound_provider.xml` reads `${sip_h_X-Verified-Caller-ID}` (falling back to the operator's default verified number if empty), strips an optional leading `+`, and sets `effective_caller_id_number` and `effective_caller_id_name` before bridging to `sofia/gateway/provider/$1`.

### 3.3 Striped Voice Audio Frames (Lanes `0..15`)
- `frame_kind = 0x02`: Binary Audio Frame:
  `[u32_be frame_len][0x02][u8 lane_id][u32_be seq][u32_be timestamp_samples][u8 codec_id][audio_payload]`
  - `codec_id = 0`: G.711 μ-law (`PCMU`), 8000 Hz mono, 20 ms frame = 160 bytes payload.
  - `codec_id = 1`: G.711 A-law (`PCMA`), 8000 Hz mono, 20 ms frame = 160 bytes payload.
  - Outbound scheduler stripes consecutive frames `seq = 0, 1, 2, ...` across healthy lanes `seq % active_lanes` (or lowest-RTT lane selection).
  - Receiver reorder buffer reassembles frames by `seq` within a 150 ms jitter window before feeding RTP to FreeSWITCH (server) or `AudioWorklet` playback ring buffer (browser).
