# Virtual phone card specification

> In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.

A virtual phone card is the only enrollment artifact a softphone user needs. New encrypted `usercard.txt` files contain just the single-line `I2CARD2-` code. Older multi-line envelopes and legacy `I2CARD1-` cards are also accepted.

In `I2PHONE-CARD-V2`, all endpoint URLs, gateway Destination bytes, SIP credentials, and Ed25519 keys are stored exclusively inside the XChaCha20-Poly1305 encrypted `card_code`. Plaintext `usercard.txt` never contains the server address or credentials.

The file, or the `I2CARD2-...` code inside it, is everything a user needs: onboarding asks for no passphrase and no PIN. Operator cards issued by the gateway are **sealed** envelopes (`mode=0x00`).

## Envelope modes

`card_code` is `I2CARD2-` followed by the unpadded base64url of a 49-byte header and the ciphertext:

```text
magic "I2PHNC2\0" (8 bytes) | mode (1 byte) | salt (16 bytes) | nonce (24 bytes) | XChaCha20-Poly1305 ciphertext and tag
```

The header is authenticated as associated data, so the mode cannot be changed without failing decryption.

| Mode | `encryption` line | Key | Use |
| --- | --- | --- | --- |
| `0x00` sealed | `sealed-xchacha20poly1305` | Derived from the envelope's own salt | Operator cards issued by `server/deploy/configure_pbx.py`, and the built-in demo card. Opens with the file alone. |
| `0x01` PIN | `argon2id-xchacha20poly1305` | Argon2id over a PIN or passphrase and the salt | Optional, for operators who distribute a PIN out of band with `cardgen.py --pin`. Not used by the default deployment. |

A sealed card keeps the gateway address, Destination, capability, SIP password, and Ed25519 seed out of plaintext, so they do not show up in a file listing, a search index, a screenshot, or a casual read of the file. It is not protection against someone who has the file: the file is the credential. Hand it over like a key, and reissue the card if it is lost.

## Text format

Choose the file or paste its entire contents to open the phone. Older files wrap the same code as follows.

```ini
# i2phone Virtual Phone Card (v2, encrypted)
format = I2PHONE-CARD-V2
card_id = card-1001
operator_extension = 1001
encryption = sealed-xchacha20poly1305
card_code = I2CARD2-<unpadded base64url of 49-byte header + XChaCha20-Poly1305 ciphertext>
```

Decrypted JSON payload (same fields as legacy `I2PHONE-CARD-V1`):

```ini
# i2phone Virtual Phone Card (v1)
format = I2PHONE-CARD-V1
card_id = card-1001
operator_extension = 1001
default_verified_caller_id = +15550100000
server_dest_pubkey_b64 = <base64 of raw I2P server Destination bytes>
server_b32 = <52-character .b32.i2p address>
client_ed25519_seed_hex = <64 hex characters>
client_ed25519_pubkey_hex = <64 hex characters>
sip_password = <per-operator SIP password on FreeSWITCH>
i2p_lanes = 16
i2p_inbound_quantity = 16
i2p_outbound_quantity = 16
i2p_tunnel_length = 1
i2p_window_size = 256
forwarder_url = wss://<ip-dashes>.sslip.io/stream
forwarder_capability = <43-character base64url token>
snapshot_url = https://<ip-dashes>.sslip.io/snapshot.tar.gz
snapshot_sha256 = <64 hex characters>
card_code = I2CARD1-<unpadded base64url canonical JSON payload>
```

Blank lines and lines starting with `#` are ignored. Values are trimmed. A card that contains `card_code` must agree with the plain fields; mismatches are rejected.

## Public-bootstrap cards

A public configuration with `"transport": "ygg"` runs a Yggdrasil node in the browser tab. It reaches I2P through signed RouterInfos advertising mesh NTCP2 addresses. The handset uses the existing card Destination and credentials. [Configuration and browser verification](yggdrasil.md)

Distributed handset files contain one sealed `I2CARD2-` line. Their payload sets `bootstrap_mode` to `public`, identifies the service by its I2P Destination and omits all four legacy bootstrap fields. The handset supplies the public bootstrap configuration. A public `snapshot_url` and `snapshot_sha256` select Direct Sockets, optionally with an explicit `"transport": "raw"`. A configuration with a forwarder uses WSS. The deployment script exports all ten handset files on the PBX and downloads the exports. SIP authentication remains on the gateway.

## Field reference

| Field | Required | Meaning |
| --- | --- | --- |
| `format` | Yes | Must be `I2PHONE-CARD-V1` |
| `card_id` | No | Stable identifier used for the OPFS profile name |
| `operator_extension` | No | FreeSWITCH extension, typically `1001` |
| `default_verified_caller_id` | No | Pre-fills the required verified Caller ID field |
| `server_dest_pubkey_b64` | Yes | Raw server Destination bytes, base64 encoded |
| `server_b32` | No | If present, must equal the computed `.b32.i2p` value |
| `client_ed25519_seed_hex` | Yes | 32-byte private seed in hex |
| `client_ed25519_pubkey_hex` | Yes | 32-byte public key in hex |
| `sip_password` | No | Operator password used by the server bridge |
| `i2p_lanes` | No | Application streams, fixed at `16`: the number of I2P Streaming connections opened to the card Destination, each to port `0`. This is not a tunnel count |
| `i2p_inbound_quantity` | No | Inbound tunnels of the gateway's server tunnel, fixed at `16` |
| `i2p_outbound_quantity` | No | Outbound tunnels of the gateway's server tunnel, fixed at `16` |
| `i2p_tunnel_length` | No | Hops of the gateway's server tunnel, fixed at `1` |
| `i2p_window_size` | No | I2P stream window of the gateway's server tunnel, fixed at `256` |
| `forwarder_url` | WSS only | WebSocket URL of the NTCP2 bridge (`wss:`, or `ws:` on loopback). Omit for Direct Sockets |
| `forwarder_capability` | WSS only | 43-character base64url capability token for the NTCP2 bridge. Omit for Direct Sockets |
| `snapshot_url` | Yes | Bootstrap snapshot download URL (`https:`, or `http:` on loopback) |
| `snapshot_sha256` | Yes (core) | Hex SHA-256 of the bootstrap snapshot, the router's default pin. A signed renewal may supersede it (see below) |

The `i2p_*` rows are protocol constants. `wasm-core` rejects a card whose values differ from `16`, `16`, `16`, `1`, `256`, and the browser adapter does not hand them to the router. The tunnel pool and tunnel length of the browser router are not card settings: the router build fixes the length at 1 hop (`scripts/router/one-hop.patch`) and keeps the router's default tunnel counts. The console shows these card values under **Server tunnel pool (card)** and **Server tunnel length (card)**; they are not router measurements.

For a card with its own bootstrap, the browser router needs the derived `server_b32`, `snapshot_url`, and `snapshot_sha256`. When `forwarder_url` is absent, it selects `raw` and connects directly to NTCP2 peers through Direct Sockets. A card that supplies a forwarder URL must also supply its capability to start the router.

The JavaScript card parser accepts raw cards. During import, handsets with the compiled `wasm-core` parser still require both forwarder fields on cards that carry their own bootstrap. These handsets can use Direct Sockets with a public-bootstrap card and a raw deployment configuration. The built-in demo card uses reserved `.invalid` endpoints and stays in offline preview. The browser router generates a fresh, memory-only client Destination on every start.

## Canonical card code

A card code has this form:

```text
I2CARD1-<base64url(utf8(canonical_json(fields)))>
```

Canonical JSON uses snake_case keys, lexicographically sorted object keys, no insignificant whitespace, and no padding in the Base64url payload. The parser verifies that re-encoding the decoded object produces exactly the original string; non-canonical codes are rejected.

## Deterministic `.b32.i2p` derivation

1. Decode `server_dest_pubkey_b64` into raw Destination bytes.
2. Compute `digest = SHA-256(raw_dest_bytes)`.
3. Encode the 32-byte digest with RFC 4648 Base32 using the lowercase `a-z2-7` alphabet and no padding (52 characters).
4. Append `.b32.i2p`.
5. If `server_b32` is present, compare it with the computed value and reject tampered cards.

The browser implementation lives in `ui/protocol.js`; the server generator lives in `server/cardgen.py`. Both must produce identical output for the same card.

## Snapshot pin and signed renewal

The router starts from a snapshot of public RouterInfos and checks the archive's SHA-256 before using it. Public RouterInfos expire, so the digest in an old card goes stale while the card itself stays valid. For that reason the gateway also publishes a sidecar next to the snapshot, `snapshot.tar.gz.json`, with a new digest, an issue time, and an Ed25519 signature made with the server Destination's key. The browser verifies it with the key inside the card's Destination bytes and then uses the new digest. If the sidecar is missing, too old, malformed, or fails verification, the browser uses the card's `snapshot_sha256`. The exact format is in [protocol/spec.md](../protocol/spec.md), section 2.3.

## Demo card

`ui/demo-card.js` embeds the sealed credential generated by `server/cardgen.py` for [the offline fixture](../server/sample-cards/demo/usercard-1001.txt). Its endpoints use the reserved `.invalid` domain. A provisioned card can have the same filename. If a saved handset opens in demo mode, choose **Change card** and import the operator-issued file. Replacing the downloaded file alone leaves the browser's encrypted copy in place.

## Issuing a card

Use the server tooling described in [server-deployment.md](server-deployment.md) to generate Destination bytes, an Ed25519 keypair, and the matching sealed card file. A deployment that finds a PIN-encrypted card from an earlier release opens it once with the stored PIN, rewrites it sealed with the same Ed25519 key and SIP password, and deletes the PIN file. Add the public key to `/etc/i2phone/authorized-cards.json` for the operator extension before the first `AUTH` handshake.

## Trial invitations

Older deployments issued a trial invitation as one copyable line, `T1-<gateway-host>:<secret>`. The 22 base64url characters encode a random 128-bit AES key. Current handsets reject these invitations before making a request. Earlier handset versions fetched an encrypted card over HTTPS from the gateway at `/trial/<hex SHA-256("i2phone/trial/v1/" || secret)>`. The key stays on the device. The blob consists of a 12-byte random nonce and an AES-GCM ciphertext with a 128-bit tag and the UTF-8 additional data `i2phone/trial/v1/`. The decrypted I2CARD2 card enters the ordinary parser and encrypted device vault. After import a saved profile can reopen offline. The invitation reveals the gateway hostname and must be kept private.

The gateway provisions extensions 1002 through 1010 as trials. Each extension has three answered calls, incoming or outgoing, each limited to 30 seconds after answer. Ringing and unsuccessful attempts do not count. The third hangup closes the session. When the gateway reports the trial has finished, the handset disables dialing and releases its I2P router. The SQLite ledger in the gateway's persistent StateDirectory follows the extension across copies, restarts, and reissues. Provider-side SIP credentials for these accounts stay on the PBX.
