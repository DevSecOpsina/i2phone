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

## Local build

```sh
python3 scripts/prepare_emissary.py
cargo fmt --all -- --check
cargo tree --manifest-path wasm-core/Cargo.toml --target wasm32-unknown-unknown --edges normal
wasm-pack build --target web --release wasm-core
cargo test --manifest-path wasm-core/Cargo.toml
npm test --prefix ui
npm run build --prefix ui
cargo test --manifest-path forwarder/Cargo.toml
cargo build --release --manifest-path forwarder/Cargo.toml
python3 -m pytest server/tests/ -q
python3 scripts/check_doc_paths.py
```

`scripts/prepare_emissary.py` fetches the current upstream Emissary HEAD unless a reproducible commit is supplied with `--revision`.

## UI test suite

`ui/tests/usercard-and-ui.test.mjs` runs with `node --test` and verifies:

- Zero Cyrillic characters across `ui/`, `docs/`, workflows, and owned root documents.
- Deterministic `.b32.i2p` derivation from `usercard.txt` and `I2CARD1-...` codes, including tamper rejection.
- The required `Your verified phone number*` field (`#verified-caller-id`) and blocked `INVITE` when it is empty.
- Exact transmission of the verified Caller ID in the `INVITE` payload and control frame.
- 16-lane packet striping over 2400 frames, lane counters, and jitter reordering.
- RFC 9106 Argon2id, RFC 8439 ChaCha20, and XChaCha20-Poly1305 vectors.
- Deterministic `ui/dist/` generation, file hashes, and the pure-JavaScript fallback shim.

## Build output

`ui/build.mjs` copies native ES modules from `ui/src/` when that directory exists, otherwise from `ui/`. It then:

1. Copies `wasm-core/pkg/` into `dist/wasm-pkg/` when the Rust package exists.
2. Always writes `dist/wasm-pkg/i2phone_shim.js` so WASM load failures degrade to a deterministic fallback.
3. Generates a cache-first service worker `dist/sw.js`.
4. Writes `dist/build-manifest.json` with sorted SHA-256 hashes and the selected router mode.

The manifest is byte-for-byte deterministic for a given source tree.

## GitHub Actions

| Workflow | Runner | Purpose |
| --- | --- | --- |
| `.github/workflows/ci.yml` | `ubuntu-24.04` | Rust formatting, forbidden native WASM dependencies, wasm-pack build, core tests, UI tests/build, forwarder build/tests, server pytest benchmark |
| `.github/workflows/pages.yml` | `ubuntu-latest` | Build WASM and UI, run English-only checks, package `_site/`, deploy through `upload-pages-artifact` and `deploy-pages` |
| `.github/workflows/release.yml` | `ubuntu-24.04` | Build `i2phone-pwa-dist.tar.gz`, `i2phone-forwarder-linux-x86_64`, `i2phone-server-bundle.tar.gz`, and `SHA256SUMS` on `v*` tags or manual dispatch |
| `.github/workflows/doc-paths.yml` | `ubuntu-latest` | Run `scripts/check_doc_paths.py` on every push and pull request |

The CI forbidden-dependency check rejects `tokio`, `rusqlite`, `openssl-sys`, and `ring` in the WASM tree. Those crates belong to native components and cannot run in the browser target.

## Release verification

```sh
sha256sum -c SHA256SUMS
tar -tzf i2phone-pwa-dist.tar.gz
tar -tzf i2phone-server-bundle.tar.gz
```

Deploy the PWA archive to any static host with a secure context. OPFS, WebAudio, and service workers require HTTPS or localhost.
