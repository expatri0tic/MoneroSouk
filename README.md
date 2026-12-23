<p align="center">
  <img src="site/assets/lockup.png" alt="MoneroSouk" width="420" />
</p>

<h3 align="center">Direct, non-custodial fiat &harr; XMR swaps in your browser.</h3>

<p align="center">
  <strong>Zero accounts &middot; Zero backend servers &middot; 2-of-3 FROST + CLSAG in WASM &middot; Makers pay 0%. Takers pay a flat 50 bps (0.50%) on settlement: normal trades fund protocol maintenance, and disputed trades route that 0.50% to the arbiter</strong>
</p>

---

> **MAINNET BETA v0.2.0-beta.8:** MoneroSouk is early open-source software under active development and has **not** received an independent security audit. Mainnet beta caps each trade at **1 XMR**. Use only small amounts at your own risk. Verify all release artifacts with GPG ([`VERIFYING.md`](VERIFYING.md)) before running.

## What's New in v0.2.0-beta.8

- **Dual-Deposit 2-of-3 Escrow (WASM ABI v7):** Configurable `15%-30%` dual security deposits (`P + D_s` from Seller, `D_b` from Buyer) plus **Tier-0 First-Buy** (`0%` buyer deposit up to `0.15 XMR`, `30 min` window). Protocol fee stays `0.50%` (`50 bps`) on principal `P` (`0%` maker); disputed losers forfeit their security deposit to the winner, and pre-fiat cancellations refund deposits with `0%` protocol fee via Slot #3.
- **Global NIP-69 (`kind 38383`) Order Book & Zero-Lock Liquidity Desk:** Multi-currency, multi-rail maker corridors with `0 XMR` locked upfront under deterministic Anon Nyms (`adjective-noun-## · #xxxx`).
- **E2E NIP-44 Trade Chat & `<= 48 KB` EXIF-Stripped Receipts:** Pairwise 2-way encrypted chat and byte-level EXIF/GPS-stripped watermarked JPEG receipts (`<= 48 KB`), escalating with BIP-340 signed history into a 3-way dispute room.
- **Four Surfaces (Trading PWA, `/arbiter/`, `/plain/` No-JS & Native Rust CLI):** Dedicated `/arbiter/` portal backed by `scripts/arbiter_sentinel.mjs` (`arbiter@expatriotic.me` alerts), zero-JS `/plain/` onion directory for Tor Browser Safest mode, and native `monerosouk` (`rust-cli/`) over Tor SOCKS5 (`ATYP=0x03`).

## Why MoneroSouk?

Custodial P2P markets become honeypots and shut down under pressure. Desktop-only DEXes require gigabytes of RAM and mandatory upfront XMR deposits that lock out newcomers starting with zero Monero.

**MoneroSouk** brings the lightweight, Tor-friendly browser UX of RoboSats to native Monero without custodial hold wallets or central order-book servers:

- **Real 2-of-3 Threshold Signing (Not `wallet2` Multisig):** Built on [`monero-oxide`](https://github.com/monero-oxide/monero-oxide) (`3c0222e`) 2-of-3 FROST DKG + threshold CLSAG compiled to an isolated WebAssembly worker (`monero_2of3.wasm`). No full spend key is ever reconstructed, and the worker strips `fetch`, `WebSocket`, `XMLHttpRequest`, and `EventSource` at boot. Note that this is browser-worker isolation, not hardware airgap: the seed is persisted in local origin IndexedDB, `EXPORT_BACKUP` sends the seed to the main thread when the user explicitly reveals their 24-word phrase, and both the service worker and WASM loader verify pinned SHA-256 hashes.
- **Zero-Backend Nostr Transport:** Signed offers, NIP-59 gift-wrapped envelopes, and NIP-44 v2 encrypted trade rooms move across interchangeable Nostr relays. Nothing to seize, no email/KYC database, and ephemeral per-trade identities by default.
- **Pluggable Arbiters, Offline on Happy Path:** Buyer and Seller co-sign normal releases directly (2-of-3). The chosen arbiter stays offline unless a dispute or timeout refund is opened. *(Trust model note: any 2-of-3 quorum holds full spend power by design; keeping the arbiter dispute-only is protocol policy backed by pinned arbiter profiles, not cryptographic magic.)*
- **Remote-Node Privacy Guardrails:** Single-shot fail-closed `get_outs` decoy selection matching [`monerostar/monero-decoy-vectors`](https://github.com/monerostar/monero-decoy-vectors) 8/8 with zero retry fingerprinting.
- **Transport-Aware Broadcast:** On clearnet the single primary Node Set A that served `get_outs` also receives `/send_raw_transaction` and checks propagation first; only on primary error, rejection, or propagation failure does the already-signed raw tx fail over to Node Set B, without re-running `get_outs`. Tor `.onion` mode currently uses the same curated HTTPS community node pools routed over Tor Browser (dedicated `.onion` Monero RPC endpoints can be configured in Advanced Settings) while keeping Set B broadcast/failover separate from Set A verification. Clearnet does **not** provide IP privacy; real IP privacy requires Tor or a self-hosted node.
- **Zero Dependencies in Client:** 0 `npm` runtime/dev dependencies, strict CSP, crash-safe IndexedDB round checkpoints, 29 currencies, 26 locales including `ar`/`ur`/`fa` RTL, and about **258 KB gzipped** for the core client bundle including the WASM signer, with arbiter portal modules lazy-loaded.

## Current Status & Live Receipts

| Milestone | Status | Notes / Receipt |
|---|---|---|
| **2-of-3 FROST + CLSAG Spend** | Live | Remote Slot #3 over Nostr relays; three independent client happy-path and ARBITER dispute tests pass |
| **Per-Party WASM C-ABI v6** | Implemented | FROST DKG R1/R2/Finalize, Monero address encode, `SignableTransaction` builder, `txLockDigest`, BIP-340 Schnorr + secp256k1 ECDH, NIP-44 v2 |
| **Decoy Selection Vectors** | Passing (8/8) | Tested against `monerostar/monero-decoy-vectors` |
| **Live Nostr Relay Transport (`kind 1059`)** | Implemented (PR2 core) | Native WebSocket relay client, kind 30078 offers/arbiter profiles, NIP-44 v2 pairwise rooms, per-recipient R2 split; 3-client WebSocket ceremony test passes |
| **Browser Chain Scan + Broadcast** | Implemented | Curated disjoint community mainnet pools (`node_pools.mjs`), view+spend output scan (`monero_scan.mjs`), single-shot sorted `/get_outs` with >=2 Set A agreement (`chain_sync.mjs`), 0/10 to 10/10 conf stages; clearnet single primary Set A send + failover to Set B, Tor Set B broadcast/failover + Set A verification |
| **Tor `.onion` + Signed Android APK** | Live | `.onion` mirror live; GPG-signed `arm64-v8a` APK (`com.monerosouk.app`) live on GitHub Releases, Obtainium, and Zapstore (F-Droid recipe included) |
| **Mainnet Beta / v0.2.0-beta.8** | Live | 1 XMR trade cap, Rust-verified `tx_preprocess` outputs, secret DKG view scalar, canonical NIP-01 verification, SW/WASM SHA-256 checks |

## Beta Status & Volunteer Arbiters

MoneroSouk is in **Mainnet Beta** (`v0.2.0-beta.8`), unaudited and capped at **1 XMR per trade**. During initial beta, **`expatri0tic` is the bootstrap Slot #3 arbiter**. Release/code authority and Slot #3 dispute authority are concentrated in one person; Slot #3 alone is 1-of-3 and cannot spend without a second key. The live Arbiter Portal and remote Slot #3 desk run at `/arbiter/`.

- **Beta exit gate:** at least 3 independent volunteer arbiters active; the maintainer steps down from the default arbiter list within **90 days of beta launch**.
- **Volunteers wanted:** no server, Docker stack, or personal Monero node required. Apply at [`site/arbitrate.html`](site/arbitrate.html) or `/arbitrate.html`. No Nostr account is required; a PGP-signed public proof is accepted for Stasher News, Monero Research Lab/Lounge, GitHub, personal site, X, Matrix, Telegram, or Signal.

See [`SECURITY.md`](SECURITY.md) for the arbiter trust model and [`VERIFYING.md`](VERIFYING.md) for GPG verification steps (`4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC`).

## Security Tiers

1. **Convenience / Testing Tier (`https://monerosouk.com`):** Fast browser access for Mainnet Beta previews and tiny swaps, capped at 1 XMR per trade. Any clearnet web host carries potential JS-serving risk if DNS or hosting is compromised.
2. **High-Assurance Tier (Tor `.onion` + Signed APK):** Pinned v3 `.onion` origin at `http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/` in Tor Browser and GPG-signed Android APKs (`com.monerosouk.app`, cert SHA-256 `2f416fd059f8bc1a3ce42e84a05b4db0057fba6882db39335b09ae9a3468b458`) bundling `monero_2of3.wasm` offline with zero Google Play Services.

See [`SECURITY.md`](SECURITY.md) for the full threat model and [`VERIFYING.md`](VERIFYING.md) for GPG verification steps (`4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC`).

## Quick Start (Local Audit & Test)

Requires Node.js >= 22 (zero `npm install` packages needed):

    git clone https://github.com/expatri0tic/MoneroSouk.git
    cd MoneroSouk
    npm test && npm run lint
    node scripts/dev_server.mjs

To rebuild `client/monero_2of3.wasm` from Rust source (`rustc` + `wasm32-unknown-unknown`):

    cd rust-signer
    cargo test --release --features no-precomputed
    ./build_wasm.sh

## Authorship

MoneroSouk was not hand-written by a human. Code, tests and copy were produced by AI under the owner's direction:

- **Gemini (carbon, high reasoning):** primary author — architecture, protocol design, Rust and client code.
- **Hermes Agent:** implementation, tests, repo plumbing, build and verification runs.
- **expatri0tic:** project owner — decisions, vetting, GPG signing, release authority.

Commits are authored by `hermes-build <hermes-build@local>`. Releases and tags are signed with the owner's GPG key. Owner does not claim this as his own code.

## License

MIT — see [`LICENSE`](LICENSE).
