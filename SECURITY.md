# Security Policy

## Scope & Architecture

MoneroSouk is client-side, non-custodial open-source software. Maintainers operate zero matching servers, hold zero user funds, and control zero arbiter keys.

Critical security boundaries audited on every release:
- **Mainnet Beta v0.2.0-beta.2 surface:** 1 XMR per-trade cap, 29 currencies, 26 locales with `ar`/`ur`/`fa` RTL, live `.onion` mirror at `http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/`, and live Arbiter Portal plus remote Slot #3 desk.
- **Airgapped Worker (`client/vault-worker.js`):** Strips `fetch`, `WebSocket`, and `XMLHttpRequest` on line 1 before initializing keys or WASM memory.
- **Authenticated Setup Transcripts:** Every `2-of-3` setup round and arbiter announcement must pass pinned RFC 8032 Ed25519 verification before displaying any Monero deposit address.
- **Single-Shot Fail-Closed `get_outs`:** Decoy requests always mix the real output index into a sorted 75-candidate pass-1 batch on Node Set A and abort immediately with zero retries on any malformed, empty, or locked response.
- **Transport-Aware Broadcast Privacy:** On clearnet the primary Node Set A that served `get_outs` also receives `/send_raw_transaction` and checks propagation first; only on primary failure does the same signed raw tx fail over to Node Set B without re-running `get_outs`. Tor `.onion` mode keeps separate Node Set B broadcast/failover and Node Set A propagation verification. Clearnet does **not** provide IP privacy: Node A can correlate the 16/75 decoys against the public mempool regardless of where the tx is broadcast, so real IP privacy requires Tor or a self-hosted node. Node-splitting on clearnet is never sold as IP privacy.
- **DOM Integrity:** Zero `innerHTML` and strict Content Security Policy (`object-src 'none'; base-uri 'none'`).

## Arbiter Bootstrap (Beta)

During Mainnet Beta `v0.2.0-beta.2`, **`expatri0tic` serves as the temporary default Slot #3 arbiter**. Release/code authority and Slot #3 dispute authority are concentrated in one person; Slot #3 alone is 1-of-3 and cannot spend without a second key. The Arbiter Portal (`/app/#arbiter`) and remote Slot #3 desk are live.

- The maintainer steps down from the default arbiter list within **90 days of beta launch**.
- Beta exit gate: at least **3 independent volunteer arbiters** active.
- Volunteer arbiters do not need a server, Docker stack, or personal Monero node. The live Arbiter Portal supports NIP-07, NIP-46, and encrypted keyfile login; `/arbitrate.html` documents the public-proof application process. No Nostr account is required.

## Responsible Disclosure

Do not post live cryptographic, key-extraction, or XSS exploits in public issues. Report vulnerabilities privately via GitHub Security Advisories or encrypted to the maintainer PGP fingerprint published alongside signed release tags (`SHA256SUMS.json.asc`).
