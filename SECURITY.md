# Security Policy

## Scope & Architecture

`xmr-counter` is client-side, non-custodial open-source software. Maintainers operate zero matching servers, hold zero user funds, and control zero arbiter keys.

Critical security boundaries audited on every release:
- **Airgapped Worker (`client/vault-worker.js`):** Strips `fetch`, `WebSocket`, and `XMLHttpRequest` on line 1 before initializing keys or WASM memory.
- **Authenticated Setup Transcripts:** Every `2-of-3` setup round and arbiter announcement must pass pinned RFC 8032 Ed25519 verification before displaying any Monero deposit address.
- **Single-Shot Fail-Closed `get_outs`:** Decoy requests always mix the real output index into a sorted 75-candidate pass-1 batch on Node Set A and abort immediately with zero retries on any malformed, empty, or locked response.
- **DOM Integrity:** Zero `innerHTML` and strict Content Security Policy (`object-src 'none'; base-uri 'none'`).

## Responsible Disclosure

Do not post live cryptographic, key-extraction, or XSS exploits in public issues. Report vulnerabilities privately via GitHub Security Advisories or encrypted to the maintainer PGP fingerprint published alongside signed release tags (`SHA256SUMS.json.asc`).
