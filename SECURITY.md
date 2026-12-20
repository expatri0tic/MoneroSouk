# Security Policy

## Scope & Architecture

MoneroSouk is client-side, non-custodial open-source software. Maintainers operate zero matching servers, hold zero user funds, and control zero arbiter keys.

Critical security boundaries audited on every release:
- **Airgapped Worker (`client/vault-worker.js`):** Strips `fetch`, `WebSocket`, and `XMLHttpRequest` on line 1 before initializing keys or WASM memory.
- **Authenticated Setup Transcripts:** Every `2-of-3` setup round and arbiter announcement must pass pinned RFC 8032 Ed25519 verification before displaying any Monero deposit address.
- **Single-Shot Fail-Closed `get_outs`:** Decoy requests always mix the real output index into a sorted 75-candidate pass-1 batch on Node Set A and abort immediately with zero retries on any malformed, empty, or locked response.
- **DOM Integrity:** Zero `innerHTML` and strict Content Security Policy (`object-src 'none'; base-uri 'none'`).

## Arbiter Bootstrap (Beta)

During initial beta, **`expatri0tic` is the bootstrap Slot #3 arbiter**. Release/code authority and Slot #3 dispute authority are concentrated in one person; Slot #3 alone is 1-of-3 and cannot spend without a second key.

- The maintainer steps down from the default arbiter list within **90 days of beta launch**.
- Beta exit gate: at least **3 independent volunteer arbiters** active.
- Volunteer arbiters do not need a server, Docker stack, or personal Monero node. Target onboarding requires a persistent Nostr identity, verifiable beta-era participation, and WoT credentials meeting the minimum threshold or a signed vouch from an existing arbiter or maintainer.

## Responsible Disclosure

Do not post live cryptographic, key-extraction, or XSS exploits in public issues. Report vulnerabilities privately via GitHub Security Advisories or encrypted to the maintainer PGP fingerprint published alongside signed release tags (`SHA256SUMS.json.asc`).
