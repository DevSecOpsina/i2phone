# Virtual phone card specification

> In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.

A virtual phone card is the only enrollment artifact a softphone user needs. It exists as an encrypted `usercard.txt` envelope (`I2PHONE-CARD-V2`) and as a single-line code beginning with `I2CARD2-` (or legacy plaintext `I2CARD1-`).

In `I2PHONE-CARD-V2`, all endpoint URLs, gateway Destination bytes, SIP credentials, and Ed25519 keys are stored exclusively inside the XChaCha20-Poly1305 encrypted `card_code` (`mode=0x01` Argon2id PIN key or `mode=0x00` sealed demo envelope). Plaintext `usercard.txt` never contains the server IP address or credentials.

## Text format

```ini
# i2phone Virtual Phone Card (v2, encrypted)
format = I2PHONE-CARD-V2
card_id = card-1001
operator_extension = 1001
encryption = argon2id-xchacha20poly1305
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
| `i2p_lanes` | No | Active parallel lanes, default `16` |
| `i2p_inbound_quantity` | No | Inbound tunnel count, default `16` |
| `i2p_outbound_quantity` | No | Outbound tunnel count, default `16` |
| `i2p_tunnel_length` | No | Tunnel hops, default `1` |
| `i2p_window_size` | No | I2P stream window, default `256` |
| `forwarder_url` | No | WebSocket URL of the NTCP2 entry forwarder |
| `forwarder_capability` | No | 43-character base64url capability token |
| `snapshot_url` | No | Router snapshot download URL |
| `snapshot_sha256` | No | Hex SHA-256 of the router snapshot |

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

## Demo card

`ui/demo-card.js` builds a stable offline card from fixed SHA-256 labels. It is useful for layout previews, CI, and documentation screenshots. It is not an enrollment credential and must never be used for live calls.

## Issuing a card

Use the server tooling described in [server-deployment.md](server-deployment.md) to generate Destination bytes, an Ed25519 keypair, and the matching card file. Add the public key to `/etc/i2phone/authorized-cards.json` for the operator extension before the first `AUTH` handshake.
