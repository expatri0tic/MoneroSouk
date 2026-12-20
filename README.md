<p align="center">
  <img src="site/assets/lockup.png" alt="MoneroSouk" width="420" />
</p>

<h3 align="center">Direct, non-custodial fiat &harr; XMR swaps in your browser.</h3>

<p align="center">
  <strong>Zero accounts &middot; Zero backend servers &middot; 2-of-3 FROST + CLSAG in WASM &middot; mandatory 0.50% taker-pays protocol fee (0% maker)</strong>
</p>

---

> **ALPHA / STAGENET PREVIEW:** MoneroSouk is early open-source software under active development and has **not** received an independent security audit. **Do not use with mainnet XMR.** Verify all release artifacts with GPG ([`VERIFYING.md`](VERIFYING.md)) before running.

## Why MoneroSouk?

Custodial P2P markets become honeypots and shut down under pressure. Desktop-only DEXes require gigabytes of RAM and mandatory upfront XMR deposits that lock out newcomers starting with zero Monero.

**MoneroSouk** brings the lightweight, Tor-friendly browser UX of RoboSats to native Monero without custodial hold wallets or central order-book servers:

- **Real 2-of-3 Threshold Signing (Not `wallet2` Multisig):** Built on [`monero-oxide`](https://github.com/monero-oxide/monero-oxide) (`3c0222e`) 2-of-3 FROST DKG + threshold CLSAG compiled to an airgapped WebAssembly worker (`monero_2of3.wasm`, ~190 KB gz). No full spend key is ever reconstructed, and the worker deletes `fetch`, `WebSocket`, `XMLHttpRequest`, and `EventSource` at boot.
- **Zero-Backend Nostr Transport:** Signed offers, NIP-59 gift-wrapped envelopes, and NIP-44 v2 encrypted trade rooms move across interchangeable Nostr relays. Nothing to seize, no email/KYC database, and ephemeral per-trade identities by default.
- **Pluggable Arbiters, Offline on Happy Path:** Buyer and Seller co-sign normal releases directly (2-of-3). The chosen arbiter stays offline unless a dispute or timeout refund is opened. *(Trust model note: any 2-of-3 quorum holds full spend power by design; keeping the arbiter dispute-only is protocol policy backed by pinned arbiter profiles, not cryptographic magic.)*
- **Remote-Node Privacy Guardrails:** Single-shot fail-closed `get_outs` decoy selection matching [`monerostar/monero-decoy-vectors`](https://github.com/monerostar/monero-decoy-vectors) 8/8 with zero retry fingerprinting.
- **Zero Dependencies in Client:** 0 `npm` runtime/dev dependencies, strict CSP, crash-safe IndexedDB round checkpoints, and localized strings (`en`, `es`, `id`, `pt`, `sw`, `th`).

## Current Status & Live Receipts

| Milestone | Status | Notes / Receipt |
|---|---|---|
| **2-of-3 FROST + CLSAG Stagenet Spend** | Live / Mined | Stagenet txid `c7a0fabd5efd7bda25c3fd5fd49f6e2ae00e3eb9f06d79c859269c0bebefdb24` (block `2273101`, Buyer + Seller signed, Arbiter offline) |
| **Per-Party WASM C-ABI v6** | Implemented | FROST DKG R1/R2/Finalize, Monero address encode, `SignableTransaction` builder, `txLockDigest`, BIP-340 Schnorr + secp256k1 ECDH, NIP-44 v2 |
| **Decoy Selection Vectors** | Passing (8/8) | Tested against `monerostar/monero-decoy-vectors` |
| **Live Nostr Relay Transport (`kind 1059`)** | Implemented (PR2 core) | Native WebSocket relay client, kind 30078 offers/arbiter profiles, NIP-44 v2 pairwise rooms, per-recipient R2 split; 3-client WebSocket ceremony test passes |
| **Browser Chain Scan + Broadcast** | Implemented (PR2 core) | Curated disjoint community stagenet pools (`node_pools.mjs`), view+spend output scan (`monero_scan.mjs`), single-shot sorted `/get_outs` with >=2 Set A agreement (`chain_sync.mjs`), Set B `/send_raw_transaction` + Set A `/get_transactions` verification; 0/10 to 10/10 conf stages |
| **Tor `.onion` + Reproducible Android APK** | Planned (Beta) | `.onion` mirror + GPG-signed APK for Obtainium, Zapstore, and F-Droid |

## Security Tiers

1. **Convenience / Testing Tier (`https://monerosouk.com`):** Fast browser access for stagenet previews and tiny swaps. Any clearnet web host carries potential JS-serving risk if DNS or hosting is compromised.
2. **High-Assurance Tier (Tor `.onion` + Signed APK):** Pinned v3 `.onion` origin in Tor Browser and reproducible Android APKs pinning the `monero_2of3.wasm` SHA-256 hash out of band.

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
