# i2phone documentation

> In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.

This directory contains the technical guides for the `i2phone` browser softphone and its self-hosted gateway. All documentation is written in English.

- [Architecture](architecture.md): browser components, I2P transport, frame formats, and call flow.
- [Virtual phone card specification](usercard-spec.md): card fields, canonical card codes, and `.b32.i2p` derivation.
- [Server deployment](server-deployment.md): PBX gateway, FreeSWITCH, I2P router, NTCP2 entry forwarder, nginx TLS, and dialplan setup.
- [Build and CI](build-and-ci.md): local builds, test suites, GitHub Actions pipelines, and release artifacts.

The authoritative wire-level reference is [protocol/spec.md](../protocol/spec.md). The [project README](../README.md) is intentionally short; this page is the overview. Read [SECURITY.md](../SECURITY.md) before deploying the gateway.

## What i2phone is

Next-generation open-source softphone powered by cutting-edge I2P garlic routing and 16-lane parallel tunnel streaming. Runs 100% locally in your browser.

`i2phone` pairs an English-only browser softphone with a self-hosted FreeSWITCH gateway reachable only through I2P. The browser opens your sealed virtual phone card without any password, keeps it encrypted under a device-only key, derives the server `.b32.i2p` destination deterministically, authenticates all 16 I2P lanes with Ed25519, and strips G.711 audio frames across those lanes. Outbound calls carry your verified Caller ID all the way to the SIP provider.

## Features

- Virtual phone card onboarding from encrypted `usercard.txt` (`I2PHONE-CARD-V2`), drag and drop, or pasted card text (including a single `I2CARD2-...` or legacy `I2CARD1-...` code).
- Password-free: the card file or its code is all a user needs. Operator cards are sealed `I2PHONE-CARD-V2` envelopes (`mode=0x00`) that keep the gateway address and every credential out of plaintext.
- The opened card is kept as AES-256-GCM ciphertext in OPFS under a non-extractable WebCrypto key held in IndexedDB (`i2phone-keystore`); nothing about it is written to `localStorage`. Recent calls are kept per card and removed with it.
- Offline shell with a content-hashed cache: a reload after an update always runs the new build.
- Deterministic `.b32.i2p` server derivation from the card destination (SHA-256, lowercase Base32, no padding).
- Live transport: 16 binary WebSocket lanes to the entry forwarder driven by the Rust `SoftphoneEngine`, with an automatic loopback fallback when the gateway cannot be reached.
- 16 parallel I2P streams with authenticated handshakes on lanes `0..15`, per-lane packet striping counters, RTT, and jitter buffer health telemetry.
- Real WebAudio capture at 8 kHz mono, G.711 μ-law encoding into 160-byte 20 ms frames, and reorder-buffered playback.
- Required verified outbound Caller ID that is checked before dialing and sent in every `INVITE` to the server and FreeSWITCH bridge.
- Fully English-only interface, documentation, comments, and CI checks.

## Rust first

The project's own logic lives in Rust. Everything else is a thin shell around the crates or an upstream that is used exactly as shipped.

| Crate | Path | Role |
| --- | --- | --- |
| `i2phone-wasm` | [`wasm-core/`](../wasm-core/) | Card parser with `.b32.i2p` derivation, Argon2id + XChaCha20-Poly1305 vault, Ed25519 lane authentication, G.711 codecs, and the 16-lane `SoftphoneEngine`. Compiled to WebAssembly with `wasm-pack`. |
| `i2phone-forwarder` | [`forwarder/`](../forwarder/) | Native entry forwarder: capability-checked WebSocket to TCP relay in front of the gateway and the I2P router. |

The browser worker drives `SoftphoneEngine` for every live call: it signs the 16 `AUTH` frames, builds `REGISTER` / `INVITE` / `DTMF` / `BYE`, and stripes and reorders the audio. JavaScript only moves bytes between the engine, the WebSockets, and WebAudio, and provides an offline preview when the WebAssembly package or the gateway is unreachable.

Upstream projects are never rewritten or patched: i2pd, FreeSWITCH, and Emissary are installed or fetched unmodified (`scripts/prepare_emissary.py` checks out a clean upstream revision and refuses a modified tree), and are configured only through their own configuration files.

## Build, run, and deploy

- Local build, test suites, and CI pipelines: [build-and-ci.md](build-and-ci.md).
- Deploying the forwarder, I2P router, and FreeSWITCH bridge on your own PBX host, including NTCP2 entry forwarder trust boundaries, card generation, dialplan changes, nginx TLS, and systemd units: [server-deployment.md](server-deployment.md).
- Vault boundaries, Ed25519 card authentication, and the NTCP2 trust boundary: [SECURITY.md](../SECURITY.md).
- License: [GPL-3.0-only](../LICENSE). The project notice is in [NOTICE](../NOTICE).

## Documentation conventions

- Paths are relative to the document that contains them; the `scripts/check_doc_paths.py` checker verifies every local Markdown link on push and pull request.
- Configuration examples use placeholder values where credentials are required. Generate real credentials with the server tooling instead of copying examples verbatim.
- Commands assume a POSIX shell, Python 3.14, Node.js 24, and a current stable Rust toolchain.
