# MoneroSouk (repo: xmr-counter)

MoneroSouk — a stripped-down, crash-resumable, zero-backend `2-of-3` peer-to-peer Monero exchange
designed for mobile browsers, iOS Home Screen PWAs, signed Android APKs, and low-bandwidth 3G
connections. Repo name stays `xmr-counter` for beta; domain monerosouk.com.

Architecture note: the beta signing path is `monero-oxide` **FROST 2-of-3 threshold DKG + CLSAG**
(not `wallet2` multisig). FROST is the key model, CLSAG today's signer, FCMP++ tomorrow's
membership proof. Any 2-of-3 quorum holds full spend power by design; dispute-only is arbiter
policy, not key-model magic. Public copy must match this.

## Core Design

- **Zero central backend:** Public resting offers, arbiter announcements, and encrypted trade rooms travel over interchangeable Nostr relays (`wss://`). Active trade state is checkpointed locally in browser `IndexedDB`.
- **Pluggable Slot #3 Arbiters (no federation):** Every trade uses an isolated `2-of-3` threshold wallet (`BUYER = 1`, `SELLER = 2`, `CHOSEN_ARBITER = 3`). Honest buyers and sellers settle directly trader-to-trader (`2-of-3`) while the chosen arbiter remains offline. Arbiters publish signed Ed25519 profiles and wake only on disputes.
- **0.00% protocol fee:** No mandatory protocol or developer fee output exists. An opt-in developer tip setting inside `Advanced Settings` defaults strictly to `0 bps` (`0.00%`).
- **Hostile-node Monero RPC hygiene:** Decoy selection follows the deterministic `splitmix64` / Marsaglia-Tsang `gamma(19.28, 1/1.61)` reference distribution with sorted 75-candidate batches, single-shot fail-closed `get_outs` validation (zero retries on faulty nodes), and strict separation between **Node Set A** (decoy sampling and multi-node ring agreement) and **Node Set B** (transaction broadcast).
- **Zero-NPM static frontend (`< 300 KB` gzipped budget):** Pure HTML, CSS, vanilla ES modules, an airgapped WebWorker (`fetch`, `WebSocket`, and `XMLHttpRequest` deleted on boot), and a `wasm32-unknown-unknown` Rust `monero-oxide` threshold CLSAG signer.
- **Global payment rails:** Data-driven currency and rail registry (`client/data/rails.json`) covering SEA, East Asia, Africa, LATAM, EU, US (`Cash by Mail`, `Cash in Person`), and `USDT`/`BTC` bridges, with currency-aware anti-triangulation jitter and flat-JSON localization (`client/i18n/`).

## Repository Structure

```text
xmr-counter/
├── client/                  # Self-contained static web/PWA bundle (serve directly on any static host)
│   ├── data/rails.json      # Extensible global currency, jitter, timer, and payment rail catalog
│   ├── i18n/                # Flat JSON language packs (en, es, pt, id, th, sw)
│   ├── lib/                 # Universal zero-dep ES modules (Ed25519, 2-of-3 protocol, Nostr, RPC guard, IDB, watermark)
│   ├── index.html           # 3-screen mobile UI + Gear -> Advanced Settings
│   ├── styles.css           # Lightweight dark stylesheet
│   ├── app.js               # Main UI controller
│   ├── vault-worker.js      # Network-stripped crypto WebWorker & WASM host
│   ├── sw.js                # Offline-first 3G service worker
│   └── manifest.webmanifest # iOS / Android standalone PWA manifest
├── rust-signer/             # Memory-safe Rust wasm32-unknown-unknown 2-of-3 monero-oxide signer crate
├── scripts/                 # Manifest generator, security linter, and local static preview server
├── tests/                   # Zero-dependency Node 22 unit test suite
└── SHA256SUMS.json          # Deterministic SHA-256 hashes of all files in client/
```

## Quickstart (Node 20+ / 22+, Zero `npm install` Needed)

```bash
# 1. Run security & bundle budget linter
npm run lint

# 2. Run protocol, Ed25519, RPC guard, and Nostr tie-breaker tests
npm test

# 3. Preview static PWA locally on http://127.0.0.1:8080
npm run serve
```

## Building the Rust `wasm32` Threshold Signer

Requires Rust `1.100.1` with target `wasm32-unknown-unknown` (pinned in `rust-signer/rust-toolchain.toml` to match `monero-oxide` commit `3c0222e3`):

```bash
cd rust-signer
./build_wasm.sh
```

`build_wasm.sh` compiles `monero_2of3.wasm` with `--remap-path-prefix` so zero local filesystem paths enter the binary, verifies clean `strings` output, copies `monero_2of3.wasm` into `client/`, and regenerates `SHA256SUMS.json`.

## License

MIT (`LICENSE`).
