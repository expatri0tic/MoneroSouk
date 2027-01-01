# Security Policy

## Scope & Architecture

MoneroSouk is client-side, non-custodial open-source software. Maintainers operate zero matching servers, hold zero user funds, and control zero arbiter keys.

Critical security boundaries audited on every release:
- **Mainnet Beta v0.3.0-beta.6 surface:** 13-rank trade-limit ladder (0.20 XMR starter to Sultan unlimited), 49 currencies + custom rails, 26 locales with `ar`/`ur`/`fa` RTL, live `.onion` mirror at `http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/`, and live Arbiter Portal plus remote Slot #3 desk.
- **Isolated Signer Worker (`client/vault-worker.js`) & Key Custody Boundaries:** Strips `fetch`, `WebSocket`, `XMLHttpRequest`, `EventSource`, and `BroadcastChannel` on line 1 before initializing keys or WASM memory. This is browser worker isolation, not a hardware airgap: the persistent seed is stored in local origin IndexedDB, `EXPORT_BACKUP` passes the seed to the main thread when the user explicitly displays their 24-word backup, and `sw.js` + `wasm_signer_runtime.mjs` verify pinned SHA-256 hashes on load (with explicit user-controlled SW updates rather than silent `skipWaiting()`).
- **Authenticated Setup Transcripts:** Every `2-of-3` setup round and arbiter announcement must pass pinned RFC 8032 Ed25519 verification before displaying any Monero deposit address.
- **Single-Shot Fail-Closed `get_outs`:** Decoy requests always mix the real output index into a sorted 75-candidate pass-1 batch on Node Set A and abort immediately with zero retries on any malformed, empty, or locked response.
- **Transport-Aware Broadcast Privacy:** On clearnet the primary Node Set A that served `get_outs` also receives `/send_raw_transaction` and checks propagation first; only on primary failure does the same signed raw tx fail over to Node Set B without re-running `get_outs`. Tor `.onion` mode keeps separate Node Set B broadcast/failover and Node Set A propagation verification. Clearnet does **not** provide IP privacy: Node A can correlate the 16/75 decoys against the public mempool regardless of where the tx is broadcast, so real IP privacy requires Tor or a self-hosted node. Node-splitting on clearnet is never sold as IP privacy.
- **DOM Integrity:** Zero `innerHTML` and strict Content Security Policy (`object-src 'none'; base-uri 'none'`).

## Arbiter Bootstrap (Beta)

During Mainnet Beta `v0.3.0-beta.6`, **`expatri0tic` serves as the temporary default Slot #3 arbiter**. Release/code authority and Slot #3 dispute authority are concentrated in one person; Slot #3 alone is 1-of-3 and cannot spend without a second key. The Arbiter Portal (`/app/#arbiter`) and remote Slot #3 desk are live.

- The maintainer steps down from the default arbiter list within **90 days of beta launch**.
- Beta exit gate: at least **3 independent volunteer arbiters** active.
- Volunteer arbiters do not need a server, Docker stack, or personal Monero node. The live Arbiter Portal supports NIP-07, NIP-46, and encrypted keyfile login; `/arbitrate.html` documents the public-proof application process. No Nostr account is required.

## Responsible Disclosure

Do not post live cryptographic, key-extraction, or XSS exploits in public issues. Report vulnerabilities privately via GitHub Security Advisories or encrypted to the maintainer PGP fingerprint published alongside signed release tags (`SHA256SUMS.json.asc`).

## Escrow View Key Privacy Model

- During 3-party DKG, each participant commits to their random view share in `DKG_R1` using a non-homomorphic salted Keccak-256 hash (`xmr-counter-view-commit-v2`) and opens `(view_share, view_salt)` inside NIP-44 encrypted `DKG_R2` packets bound to the `R1` transcript digest. No rushing participant can steer the final view scalar.
- Upon `DKG_FINALIZE`, all three trade participants (Buyer, Seller, and Arbiter) hold the per-trade escrow view key so each can independently scan and verify deposits on-chain. View privacy protects against external chain observers, not against the other two participants in the same trade.

## Relay Transport & Operator Attribution

- Nostr relays act strictly as untrusted message-passing pipes for public signed NIP-69 order events and NIP-44 encrypted (`kind 1059` / `kind 24133`) ciphertext; relays hold zero keys and cannot forge BIP-340 or FROST/CLSAG signatures.
- Default relay pool: `wss://transport.monerosouk.com` (first-party protocol-only `strfry` relay rejecting non-MoneroSouk event kinds), `wss://relay.monostr.com` (independent Monero-Nostr `strfry` relay operated by Alexander Schmidt, `schmidt1024/monostr`, AGPL-3.0, hosted on Hetzner DE/FI), `wss://relay.primal.net`, `wss://nos.lol`, and `wss://relay.damus.io`. Users can replace all relays in Settings or via `--relay` in the Rust CLI.

## Rust Dependency Pinning (`Cargo.lock` Boundary)

- `rust-signer` pins `monero-oxide` by exact Git commit revision and `modular-frost` to `=0.11.1` with committed `Cargo.lock` verification. Transitive `crypto-bigint 0.5.x` (required by `dalek-ff-group 0.5`) remains on the `0.5` line until upstream `dalek-ff-group` / `k256` completes migration to `crypto-bigint 0.7+`.

## Settlement Receipt Privacy & Subaddress Hygiene

- Normal `receiptVersion: 2` settlement and review receipts (`kind 38385`) omit both the trade contract and `principalAtomic`, deriving settled trade counts and capped volume (`<= 10,000 XMR` per settlement transaction, `<= 1,000,000 XMR` and `<= 10,000` trades aggregate cap, `>= 0.00001 XMR` / `10,000,000` piconero protocol fee floor) from confirmed on-chain fee outputs (`VERIFY_FEE_OUTPUT`) and zero-knowledge claim proofs. Reputation verifiers reject any receipt carrying a `contract` field unless a cryptographically verified Slot #3 `ArbiterRuling` signature attests a disputed trade.
- **Modified-client counterparty boundary:** Both parties in a trade hold the co-signed `TradeContract`, which contains the buyer's payout address, the seller's refund address, and the trade amount. A counterparty running a modified client could publish that co-signed contract to a public relay even on a non-disputed trade. Always use a fresh Monero subaddress for every trade so one counterparty can never link your payout or refund address across other trades.
