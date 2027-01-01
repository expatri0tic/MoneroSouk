<p align="center">
  <img src="site/assets/lockup.png" alt="MoneroSouk" width="420" />
</p>

<h3 align="center">Direct, non-custodial peer-to-peer Monero trading across web, Tor, Android, and Linux terminals.</h3>

<p align="center">
  Zero accounts &middot; Zero central databases &middot; 2-of-3 threshold escrow &middot; 0% maker fee &middot; 1.00% taker fee
</p>

---

> **MAINNET BETA (`v0.3.0-beta.6`):** MoneroSouk is early open-source software under active development and has not received an independent security audit. New traders start at 0.20 XMR or less per trade. Use small amounts at your own risk and verify GPG signatures ([`VERIFYING.md`](VERIFYING.md)) before running any binary or local bundle.

### Overview

MoneroSouk is a non-custodial peer-to-peer marketplace for buying and selling Monero (XMR) against local currencies, bank transfers, mobile payment apps, cash, or custom barter methods. There are no user accounts, no emails, no uploaded IDs, and no company holding escrow funds. Makers post offers across multiple currencies and payment rails with zero Monero locked upfront, and funds only enter escrow after both sides agree to a live trade.

### Four Clients, One Protocol

The **Web App** (`/app/`) runs directly in any modern phone or desktop browser in 26 languages including Arabic, Persian, and Urdu RTL layouts. Its guided single-task flow walks traders through one decision per screen, keeps settings organized in four closed shelves, and routes all cryptographic signing inside an isolated WebAssembly worker (`monero_2of3.wasm`) with zero `npm` dependencies.

The **Tor Onion Mirror and `/plain/` Portal** serve both the graphical app and a zero-JavaScript terminal order directory at `http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/plain/`. Every offer rendered on `/plain/` is BIP-340 signature-verified before static HTML generation so Tor Browser Safest users can inspect live markets and copy native CLI commands with zero scripts or cookies.

The **Android APK** (`com.monerosouk.app`) packages the offline WebAssembly client with zero Google Play Services, zero analytics trackers, adaptive monochrome launcher icons, and native Orbot or InviZible Tor SOCKS5 proxy support. Signed `arm64-v8a` builds ship via GitHub Releases, Obtainium (`packaging/obtainium.json`), and Zapstore (`zapstore.yaml`).

The **Native Rust Terminal Client** (`monerosouk` in `rust-cli/`) is a standalone Linux binary embedding the exact same threshold signer used in WASM. It supports Tor SOCKS5 remote DNS routing (`--tor 127.0.0.1:9050`), a guided one-prompt-at-a-time `wizard`, direct `take` and `post` commands, `0600` local payment-account aging (`pay-account`), and a built-in manual (`monerosouk man`). See [`docs/CLI.md`](docs/CLI.md) for the full terminal guide.

### Escrow, Trade Protections, and Privacy Architecture

Every trade generates a dedicated **2-of-3 FROST DKG and threshold CLSAG RingCT** escrow address using [`monero-oxide`](https://github.com/monero-oxide/monero-oxide) (`3c0222e`). The buyer, seller, and arbiter each hold one key share, and no full spend key is ever reconstructed on any device. Buyer and seller co-sign normal releases directly while the arbiter stays offline; if a dispute or timeout occurs, the arbiter joins as the second signer. Any 2-of-3 quorum holds spend power by design, so keeping the arbiter dispute-only is a protocol policy rather than cryptographic magic.

Both sides lock refundable security deposits (`15%` to `30%`, with seller funding principal plus deposit in a single transfer). Makers pay `0%` fees, and takers pay a flat `1.00%` service fee on the trade principal plus the Monero network mining fee upon settlement (routed to the arbiter on disputed cases, and `0%` protocol fee on pre-fiat mutual refunds). Makers block zero-deposit newcomers by default unless they opt into small `<= 0.15 XMR` starter trades.

> **Fee migration note:** pre-`v0.3.0` receipts anchored to the old `50 bps` protocol fee now fail closed under the `100 bps` gate. Regenerate or use current receipts; old 50 bps proofs are not accepted.

To reduce bank chargeback and triangle-fraud risk, new accounts start at a 0.20 XMR or less first-trade limit (0.15 XMR max on zero-deposit starter buys) and unlock higher limits gradually over settled trades and account age. Reversible bank and fintech rails (SEPA, SEPA Instant, Wise, Revolut, ACH, and domestic bank transfers) require saving and aging the legal or business account holder name via salted SHA-256 commitments (`0` plaintext bytes published to relays) and enforce two separate timers: an arrival timer (`5` days on standard bank rails, `1` hour on SEPA Instant) followed by a `4`-day post-receipt hold window before non-release disputes unlock. If the seller never confirms receipt, the arrival timer alone unlocks the buyer's dispute, so a silent seller cannot leave a paid trade without an exit.

Orders, gift-wrapped trade room envelopes (`kind 1059`), pairwise NIP-44 v2 encrypted chat, and EXIF/GPS-stripped watermarked JPEG receipts (`<= 48 KB`) travel across user-swappable Nostr relays. Counterparty ratings (`1` to `5` stars) and optional `200`-character endorsements require dual-signed trade contracts anchored to confirmed on-chain protocol fee outputs, blocking wash-trading and self-reviews. On-chain decoy selection runs single-shot sorted `get_outs` matching `monerostar/monero-decoy-vectors` 8/8 with disjoint lookup and broadcast node sets, plus custom clearnet or `.onion` Monero node support in Advanced Settings.

### Beta Status and Volunteer Arbiters

During early beta, `expatriotic` runs the temporary default arbiter slot so live trades can begin immediately, with the standalone arbiter desk hosted at `/arbiter/`. Before leaving beta, at least three independent volunteer arbiters will be active and `expatriotic` will step down from the default list within 90 days of launch. Volunteers do not need a server or personal Monero node; apply via `/arbitrate.html` (`site/arbitrate.html`).

See [`SECURITY.md`](SECURITY.md) for the complete threat model and [`VERIFYING.md`](VERIFYING.md) for GPG signature checks against release signing key `4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC` and Android signing certificate `2f416fd059f8bc1a3ce42e84a05b4db0057fba6882db39335b09ae9a3468b458`.

### Local Audit and Build

Running the full test suite and linter requires Node.js 22 or newer with zero `npm` packages installed:

    git clone https://github.com/expatri0tic/MoneroSouk.git
    cd MoneroSouk
    npm test && npm run lint
    node scripts/dev_server.mjs

Rebuilding the WebAssembly threshold signer and native Rust CLI from source requires Cargo with the `wasm32-unknown-unknown` target:

    cd rust-signer && cargo test --release --features no-precomputed && ./build_wasm.sh
    cd ../rust-cli && cargo test --release && cargo build --release --bin monerosouk

### Authorship and License

MoneroSouk was built with AI coding assistance directed, reviewed, tested, and GPG-signed by `expatriotic`, who holds final release authority and does not claim AI-generated code as hand-written. Released under the MIT License; see [`LICENSE`](LICENSE).
