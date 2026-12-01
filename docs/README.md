# i2phone documentation

> In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.

This directory contains the technical guides for the `i2phone` browser softphone and its self-hosted gateway. All documentation is written in English.

- [Architecture](architecture.md): browser components, the browser-hosted I2P router, topology and exposure, what each party learns, frame formats, and call flow.
- [Virtual phone card specification](usercard-spec.md): card fields, canonical card codes, `.b32.i2p` derivation, and the snapshot pin with its signed renewal.
- [Server deployment](server-deployment.md): PBX gateway, FreeSWITCH, I2P router, NTCP2 bridge, signed bootstrap renewal, nginx TLS, and dialplan setup.
- [Build and CI](build-and-ci.md): local builds including the browser router package, test suites, GitHub Actions pipelines, and release artifacts.

The authoritative wire-level reference is [protocol/spec.md](../protocol/spec.md). The [project README](../README.md) is intentionally short; this page is the overview. Read [SECURITY.md](../SECURITY.md) before deploying the gateway.

## What i2phone is

Next-generation open-source softphone powered by an I2P router that runs inside your browser and 16 parallel I2P streams. Runs 100% locally in your browser.

`i2phone` pairs an English-only browser softphone with a self-hosted FreeSWITCH gateway reachable only through I2P. The browser opens your sealed virtual phone card without any password, keeps it encrypted under a device-only key, derives the server `.b32.i2p` destination deterministically, authenticates all 16 I2P lanes with Ed25519, and stripes G.711 audio frames across those lanes. Outbound calls carry your verified Caller ID all the way to the SIP provider.

The 16 lanes are 16 application streams to the card's I2P address (port `0`), not 16 tunnels; the tunnel pool belongs to the router. A WebSocket bridge carries only the router's NTCP2 bytes to allowlisted public NTCP2 peers. If the router cannot start, regular cards offer a local offline preview and trial cards wait for registration. A saved card connects on page load. The progress strip reaches 100% when the gateway confirms registration.

Open the [published handset](https://devsecopsina.github.io/i2phone/) and import your card. The browser keeps each site’s encrypted profile under its own origin, so the new Pages address needs a fresh import.

## Features

- Virtual phone card onboarding from encrypted `usercard.txt` (`I2PHONE-CARD-V2`), drag and drop, or pasted card text (including a single `I2CARD2-...` or legacy `I2CARD1-...` code).
- Password-free: the card file or its code is all a user needs. Operator cards are sealed `I2PHONE-CARD-V2` envelopes (`mode=0x00`) that keep the gateway address and every credential out of plaintext.
- The opened card is kept as AES-256-GCM ciphertext in OPFS under a non-extractable WebCrypto key held in IndexedDB (`i2phone-keystore`); nothing about it is written to `localStorage`. Recent calls are kept per card and removed with it.
- A responsive handset with an expanded Caller ID selector and a connection progress strip. **Connection details** opens the diagnostics inside the handset. Supported browsers offer **Install web app** after a card opens.
- Offline shell with a content-hashed cache: a reload after an update always runs the new build.
- Deterministic `.b32.i2p` server derivation from the card destination (SHA-256, lowercase Base32, no padding).
- Live transport: a browser-hosted Rust/WASM I2P router (Emissary) opens 16 I2P Streaming lanes to the card Destination, port `0`, driven by the Rust `SoftphoneEngine`. No WebSocket carries call data. The only WebSocket is the router's NTCP2 link through the bridge. Ordinary cards support local preview calls while the live transport is unavailable.
- Signed bootstrap renewal: the gateway republishes a signed snapshot digest, so a card's pinned digest can be superseded without issuing a new card.
- 16 parallel I2P streams with authenticated handshakes on lanes `0..15`, per-lane packet striping counters, RTT, and jitter buffer health telemetry. The count is application streams, not tunnels.
- Real WebAudio capture at 8 kHz mono, G.711 μ-law encoding into 160-byte 20 ms frames, and reorder-buffered playback.
- Required verified outbound Caller ID that is checked before dialing and sent in every `INVITE` to the server and FreeSWITCH bridge.
- Fully English-only interface, documentation, comments, and CI checks.

## Rust first

The project's own logic lives in Rust. Everything else is a thin shell around the crates or an upstream (i2pd and FreeSWITCH as shipped; the browser router as pinned and patched, below).

| Crate | Path | Role |
| --- | --- | --- |
| `i2phone-wasm` | [`wasm-core/`](../wasm-core/) | Card parser with `.b32.i2p` derivation, Argon2id + XChaCha20-Poly1305 vault, Ed25519 lane authentication, G.711 codecs, and the 16-lane `SoftphoneEngine`. Compiled to WebAssembly with `wasm-pack`. |
| `i2phone-forwarder` | [`forwarder/`](../forwarder/) | Native NTCP2 bridge: Host, Origin, and capability checked WebSocket to TCP relay for the browser router, limited to an allowlist of public NTCP2 peers. It is not an I2P endpoint and has no route to the gateway server. |

The browser worker drives `SoftphoneEngine` for every live call: it signs the 16 `AUTH` frames, builds `REGISTER` / `INVITE` / `DTMF` / `BYE`, and stripes and reorders the audio. JavaScript only moves bytes between the engine, the browser router's lane streams, and WebAudio, and provides an offline preview when the WebAssembly core or the router package is missing or the router cannot start.

i2pd and FreeSWITCH are installed unmodified and configured only through their own configuration files. The browser router is not unmodified: `scripts/build_browser_router.py` fetches one pinned revision of the gipny browser router, which applies its own client-only NTCP2 patch to a pinned Emissary, applies two i2phone patches (`scripts/router/one-hop.patch` for 1-hop tunnels and `scripts/router/idle-streams.patch` for idle lanes without an application heartbeat), and appends an i2phone entry point (`start_phone_network`, from `scripts/router/phone-network.rs`) that starts a client-only router with a fresh, memory-only Destination. The router build is labeled experimental by its package.

## Build, run, and deploy

- Local build, test suites, and CI pipelines: [build-and-ci.md](build-and-ci.md).
- Deploying the NTCP2 bridge, I2P router, signed bootstrap renewal, and FreeSWITCH bridge on your own PBX host, including bridge trust boundaries, card generation, dialplan changes, nginx TLS, and systemd units: [server-deployment.md](server-deployment.md).
- Vault boundaries, Ed25519 card authentication, and the NTCP2 bridge trust boundary: [SECURITY.md](../SECURITY.md).
- License: [GPL-3.0-only](../LICENSE). The project notice is in [NOTICE](../NOTICE).

## Documentation conventions

- Paths are relative to the document that contains them; the `scripts/check_doc_paths.py` checker verifies every local Markdown link on push and pull request.
- Configuration examples use placeholder values where credentials are required. Generate real credentials with the server tooling instead of copying examples verbatim.
- Commands assume a POSIX shell, Python 3.14, Node.js 24, and a current stable Rust toolchain.
