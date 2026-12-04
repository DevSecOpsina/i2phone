# Build and CI

> In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.

This guide covers local builds, test suites, GitHub Actions pipelines, and release artifacts. Versions track current upstreams: Node.js 24, Python 3.14, stable Rust, and the latest action majors.

## Prerequisites

```sh
rustup toolchain install stable --target wasm32-unknown-unknown
cargo install wasm-pack
python3 -m pip install --upgrade pip
python3 -m pip install -r server/requirements.txt pytest
```

Node.js 24 is required by `ui/package.json`. No npm dependencies are installed by the UI build: the browser app uses native ES modules and a dependency-free Node build script.

The browser router build also needs `git`, the `patch` utility, and network access to GitHub: it fetches one pinned commit of the gipny browser router and, through that router's own preparation script, a pinned Emissary. `wasm-pack` and the `wasm32-unknown-unknown` target are required, as for the softphone core.

The Yggdrasil package uses Go 1.26.8 in CI and requires access to the pinned source and Go modules.

## Local build

```sh
python3 scripts/ygg-build.py --out target/ygg-pkg
python3 scripts/build_browser_router.py
cargo fmt --all -- --check
cargo tree --manifest-path wasm-core/Cargo.toml --target wasm32-unknown-unknown --edges normal
cargo build --locked --release --target wasm32-unknown-unknown -p i2phone-voice-mask
wasm-pack build --target web --release wasm-core
cargo test --manifest-path wasm-core/Cargo.toml
npm test --prefix ui
npm run build --prefix ui
cargo test --manifest-path forwarder/Cargo.toml
cargo build --release --manifest-path forwarder/Cargo.toml
python3 -m pytest server/tests/ -q
python3 scripts/check_doc_paths.py
```

The browser router build fetches the pinned gipny and Emissary sources into a temporary checkout. It applies the tunnel length, idle stream, backpressure and Yggdrasil patches with `--fuzz=0`, incorporates the phone entry point and runs `wasm-pack build --target web --release --locked`. The resulting module and JavaScript bindings are under `target/browser-router-pkg/`. The separate Go build writes the in-tab Yggdrasil carrier and its notices to `target/ygg-pkg/`. Build both packages before assembling the site for Yggdrasil. [Transport configuration and integration tests](yggdrasil.md)

Without that package the build still succeeds, but the PWA contains no router, and a card can only open the offline preview. This repository's own `scripts/prepare_emissary.py` is no longer part of the browser build or of CI.

## UI test suite

The suites in `ui/tests/` run with `node --test` and verify:

- Zero Cyrillic characters across `ui/`, `docs/`, `protocol/`, workflows, and owned root documents.
- Deterministic `.b32.i2p` derivation from `usercard.txt` and `I2CARD1-...` codes, including tamper rejection.
- The required `Your verified phone number*` field (`#verified-caller-id`) and blocked `INVITE` when it is empty.
- Exact transmission of the verified Caller ID in the `INVITE` payload and control frame.
- 16-lane packet striping over 2400 frames, lane counters, and jitter reordering.
- RFC 9106 Argon2id, RFC 8439 ChaCha20, and XChaCha20-Poly1305 vectors.
- Deterministic `ui/dist/` generation, file hashes, and the pure-JavaScript fallback shim.
- The router adapter: configuration built from the card, whole length-prefixed frames per stream lane, capability redaction, bounded waits, release of late streams, replacement of a router that reports a fatal failure, and acceptance of a fresh snapshot digest only when it is signed by the card Destination.
- The live transport over 16 Streaming lanes: signed `AUTH` on every lane, `REGISTER`, striping and mirroring, lane retries, idle lanes without scheduled phone frames, and degradation to the offline preview when the router cannot boot or a card has no router endpoints.

These UI suites drive the adapter through injected router modules and lane streams. They do not run the real Emissary router and do not reach a real gateway, so they do not show that a call works end to end. Two manual scripts exist for a provisioned gateway, and neither runs in CI or has a recorded result in this repository. `python3 server/tests/live_smoke.py <card> --tcp <ip:port>` needs a local i2pd client tunnel to the gateway's `.b32.i2p` address and dials only the built-in echo extension. `node scripts/test-i2p-echo.cjs <site-url> <card-file>` drives the built PWA in Chromium (it needs `playwright-core` and Chrome) with a real card through the browser router, waits for the live transport with 16 lanes, and dials the echo test.

## Build output

`ui/build.mjs` copies native ES modules from `ui/src/` when that directory exists, otherwise from `ui/`. It then:

1. Copies `wasm-core/pkg/` into `dist/wasm-pkg/` when the Rust package exists.
2. Copies `i2phone_router.js`, `i2phone_router_bg.wasm`, and `snippets/` from `target/browser-router-pkg/` into `dist/router-pkg/` when that package exists, so the router and its glue are served from the PWA's own origin. The build includes `LICENSE-emissary` alongside the router. It copies the Yggdrasil carrier, Go runtime and dependency notices to `dist/ygg-wasm/` when present.
3. Always writes `dist/wasm-pkg/i2phone_shim.js` so WASM load failures degrade to a deterministic fallback for the softphone core. The shim contains no router.
4. Generates a precaching service worker `dist/sw.js` that serves the page and its scripts network-first and falls back to the cache only when the network is unreachable. It precaches the handset and `router-pkg/`, downloads `ygg-wasm/` assets on first use, and deletes only older `i2phone-*` caches. The router's own public RouterInfo caches (`gipny-public-netdb*`, entries of at most 4 MiB) are separate and survive an update.
5. Writes `dist/build-manifest.json` with sorted SHA-256 hashes and the selected core mode (`wasm` or `fallback`). That mode describes the softphone core only; the manifest lists `router-pkg/` files when they are present.

The manifest is byte-for-byte deterministic for a given source tree and a given router package.

## GitHub Actions

| Workflow | Runner | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | `ubuntu-24.04` | Rust formatting, forbidden native WASM dependencies, browser router build (`scripts/build_browser_router.py`) and wasm-pack core build, core tests, UI tests/build, forwarder build/tests, server pytest benchmark |
| `.github/workflows/pages.yml` | `ubuntu-latest` | Build the browser router and WASM core, then the UI, run English-only checks, package `_site/`, deploy through `upload-pages-artifact` and `deploy-pages` |
| `.github/workflows/release.yml` | `ubuntu-24.04` | Build the signed `i2phone.swbn` IWA, `i2phone-pwa-dist.tar.gz` (which contains `router-pkg/`), and `SHA256SUMS` on numeric `v` tags or manual dispatch |
| `.github/workflows/doc-paths.yml` | `ubuntu-latest` | Run `scripts/check_doc_paths.py` on every push and pull request |

The CI forbidden-dependency check rejects `tokio`, `rusqlite`, `openssl-sys`, and `ring` in the `wasm-core` WASM tree. Those crates belong to native components and cannot run in the browser target. The check does not cover the separately built browser router package: its dependencies are fixed by the pinned gipny revision and its lockfile (`--locked`).

None of the workflows runs a call against a real gateway, so a green pipeline does not show that a call works.

## Release verification

The release workflow requires the `I2PHONE_IWA_SIGNING_KEY` repository secret containing an Ed25519 or P-256 PEM private key. For an encrypted key, also set `I2PHONE_IWA_SIGNING_PASSPHRASE`. Keep the same signing key for updates: the key determines the IWA identity. The workflow never generates one. Set the `I2PHONE_PUBLIC_BOOTSTRAP_JSON` repository variable to a valid raw public bootstrap configuration without forwarder settings; the workflow refuses to sign without it. A tag must have a numeric version such as `v1.0.0`; a manual run supplies its numeric version as `iwa_version`. The Pages and release workflows build the same adaptive transport configuration. Tabs and installed PWAs start the Yggdrasil carrier. An installed IWA with Direct Sockets starts native NTCP2. Both read the same signed I2P directory. The startup log reports how many verified routers advertised WSS when the publisher inspected netDb.

The release does not include a server deployment bundle: the existing server installer still builds and starts a forwarder and has not been adapted for a bridge-free deployment.

To build a signed bundle locally after the WASM packages and `ui/dist/` are built:

```sh
npm ci --prefix scripts/iwa-tools --ignore-scripts
scripts/build-iwa.sh /path/to/signing-key.pem 1.0.0 /path/to/output
```

This produces `i2phone.swbn`; keep the private key outside the repository. Installation and distribution depend on Chromium's IWA support and policy. Developer-mode installation is for testing and is not proof of general distribution or a working call.

```sh
sha256sum -c SHA256SUMS
tar -tzf i2phone-pwa-dist.tar.gz
```

Deploy the PWA archive to any static host with a secure context. OPFS, WebAudio, and service workers require HTTPS or localhost.

The Pages build also runs the handset in Chromium. It checks small-screen fit, install availability after card import, the visible Caller ID selector, expanding connection details, and SMS submission wording using a simulated gateway. The audio tests feed bursty frames to the worklet at 8, 44.1 and 48 kHz.

For a real echo call, set `NODE_PATH` to the directory containing `playwright-core` and run `node scripts/test-i2p-echo.cjs <site-url> <provisioned-card-file>` with Chrome installed. The probe requires 16 live lanes, a playback frame from extension 9196, and a clean hangup.

Add `--cut-ygg` to close the Yggdrasil WebSockets in the test browser, or `--blackhole-ygg` to silently discard their traffic in both directions. The probe waits for authenticated I2P links over both paths, registers 16 lanes and sends marked audio to the echo service. It measures how long a new audio marker takes to return with only Tor connected and the longest observed interval between playback batches. A pass requires the original registration and call to survive and fresh echo to continue at least eight seconds after it resumes.

The probe reports how long the handset takes to finish hangup. Check the SIP endpoint log to measure when it receives BYE. On failure, the probe prints per-carrier link and tunnel counts, registration count, and received marker counts. Cards and endpoint addresses are excluded from these counters.
