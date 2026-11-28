# Security Policy

This document describes the security model of `i2phone`, its cryptographic boundaries, and the trust assumptions for self-hosted infrastructure.

## Supported versions

Security fixes are applied to the latest tagged release and the `main` branch. Report a vulnerability through a private repository security advisory rather than a public issue.

## Threat model

### Assets

- The virtual phone card (`usercard.txt`, `I2CARD2-...`, or legacy `I2CARD1-...`), including Ed25519 credentials and the per-operator SIP password.
- The verified outbound Caller ID and saved profile settings in the browser vault.
- Voice frames and signaling frames crossing the 16 I2P lanes.
- The availability and integrity of the self-hosted PBX gateway.

### Adversaries

- A passive observer on the local network or the public Internet who can see the NTCP2 entry point.
- An active attacker who can tamper with I2P streams, inject frames, or replay authentication messages.
- A malicious or compromised browser extension or script running in the same origin.
- An operator with host-level access to the server who can read configuration files.

### Assumptions

- The browser origin serving the PWA is trusted and delivered over a secure context.
- The user chooses a passphrase with at least 8 characters; longer unique passphrases materially raise offline attack cost.
- The server host, I2P router, and FreeSWITCH installation are administered by the owner.
- The server Destination bytes in a card came from a trusted enrollment channel.

## Browser profile vault

The browser stores only an encrypted envelope in the Origin Private File System. The envelope format is `I2PHONE-OPFS-VAULT-V1`.

| Property | Implementation |
| --- | --- |
| Key derivation | Argon2id version 1.3, SHA-256/BLAKE2b based, 8192 KiB memory, 2 iterations, 1 lane, 32-byte tag |
| Salt | 16 random bytes per profile from `crypto.getRandomValues` |
| Encryption | XChaCha20-Poly1305 with a 24-byte random nonce per save |
| Associated data | Vault format, version, and KDF parameters are authenticated |
| Storage | `vaults/<profile>.i2vault` and an index in OPFS |
| Export | The same envelope is downloadable as `.i2vault` |

Boundaries:

- The passphrase is held in memory only while the profile is unlocked and is never persisted or transmitted.
- A wrong passphrase or a modified ciphertext fails Poly1305 verification before any plaintext is parsed.
- Changing KDF parameters changes the authenticated associated data, so downgraded envelopes cannot be decrypted with the old profile key.
- OPFS is origin-scoped browser storage; it is not a secret store against malicious code executing in the same origin. Do not paste card codes into untrusted sites or install untrusted extensions.
- The `.i2vault` backup remains encrypted and can be imported on another device with the same passphrase.

Cryptographic implementations are pure JavaScript in `ui/crypto.js` and are pinned by published test vectors: RFC 9106 Argon2id, RFC 8439 ChaCha20, and the XChaCha20-Poly1305 draft vectors.

## Ed25519 card authentication

Every lane opens with an `AUTH` control frame containing the operator extension, client public key, timestamp, nonce, and an Ed25519 signature over the canonical string:

```text
I2PHONE/1|<session_id>|<lane_id>|<operator_extension>|<timestamp_ms>|<nonce_hex>
```

The server verifies the signature against the public key authorized for that extension in `/etc/i2phone/authorized-cards.json`. Replay protection uses nonces and short timestamp windows. All 16 lanes are authenticated independently, so an injected lane cannot join a session without the card key.

Card integrity has two layers:

- The `.b32.i2p` address is recomputed as Base32(SHA-256(raw Destination bytes)) plus `.b32.i2p`; a mismatched `server_b32` rejects the card.
- Card codes must be canonical JSON; trailing junk and non-canonical encodings are rejected.

## NTCP2 entry forwarder trust boundary

The NTCP2 entry forwarder is the only public network listener. It terminates I2P tunnels from the client and forwards stream payloads to `i2phone-server` on the loopback interface.

- The forwarder does not hold card seeds, SIP passwords, or vault passphrases.
- It authenticates streams by lane handshake material before relay and enforces the 16-lane session contract.
- Only loopback connections from the I2P router and the server process are accepted for internal services.
- TLS is terminated at the owner-controlled edge; certificate material stays on the server host.
- The forwarder is a trust boundary, not a cryptographic endpoint: end-to-end frame authentication is verified by `i2phone-server`.

## Caller ID handling

The required field **Your verified phone number*** is validated in the browser before an `INVITE` can be created. The server sanitizes it to digits with an optional leading plus and forwards it to FreeSWITCH via `X-Verified-Caller-ID` and origination variables. The dialplan must fall back to the operator's verified number when the header is absent. Never accept an unverified caller-supplied number as a trusted identity outside this controlled bridge.

## Operational hardening

- Keep the host firewall limited to the I2P NTCP2 port, the HTTPS edge, and administrative access from trusted networks.
- Run the forwarder, router, server, and TLS terminator as separate systemd units with least-privilege users.
- Rotate operator SIP passwords when a card is lost; issue a new card and remove the old public key from the authorization list.
- Keep upstream Emissary, I2P, Rust crates, Node.js, Python packages, and FreeSWITCH on current releases.
- Monitor authentication failures and lane degradation telemetry.

## Vulnerability reporting

Open a private GitHub security advisory with reproduction steps, affected component, and impact. Expect a response once the maintainers can verify the report against the current release.
