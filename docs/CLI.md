# MoneroSouk Terminal Client (`monerosouk`)

`monerosouk` is a standalone compiled Rust terminal client for people who prefer trading with zero browser surface and zero JavaScript. It embeds the same 2-of-3 threshold signer (`rust-signer`) used by the Android app and web bundle, routes WebSockets and DNS remotely over Tor SOCKS5, and guides you through one step at a time when you run `monerosouk wizard`.

Mainnet Beta (`v0.3.0-beta.6`) is unaudited and starts new traders at 0.20 XMR or less per trade.

### Download and GPG Verification

Import and verify the MoneroSouk release signing key (`4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC`) before running any prebuilt binary:

```bash
curl -fsSL "https://keys.openpgp.org/vks/v1/by-fingerprint/4A723993EA025855E799A0C1CF39A7C1D2E1C8EC" -o RELEASE_SIGNING_KEY.asc
gpg --import RELEASE_SIGNING_KEY.asc
gpg --fingerprint 4A723993EA025855E799A0C1CF39A7C1D2E1C8EC

```

Verify `SHA256SUMS-RELEASE.txt.asc` against `SHA256SUMS-RELEASE.txt` from GitHub Releases or the `.onion/releases/` mirror, check the binary hash, and install it to `/usr/local/bin/monerosouk`:

```bash
gpg --verify SHA256SUMS-RELEASE.txt.asc SHA256SUMS-RELEASE.txt
sha256sum -c --ignore-missing SHA256SUMS-RELEASE.txt
sudo install -m 0755 monerosouk-v0.3.0-beta.6-linux-x86_64 /usr/local/bin/monerosouk

```

To compile from source instead, verify the signed Git tag and build with Cargo:

```bash
git clone https://github.com/expatri0tic/MoneroSouk.git
cd MoneroSouk
git tag -v v0.3.0-beta.6
cargo build --manifest-path rust-cli/Cargo.toml --release --bin monerosouk

```

### Guided Interactive Flow (`wizard`)

Start your local Tor daemon (`127.0.0.1:9050` for system `tor.service`, or `127.0.0.1:9150` alongside Tor Browser) and run `wizard` to step through browsing offers, creating an offer, or saving a payment account one prompt at a time:

```bash
monerosouk --tor 127.0.0.1:9050 wizard

```

You can also view the built-in manual page at any time with `monerosouk man`.

### Saving and Aging Named Payment Accounts (`pay-account`)

Anonymous methods such as Cash in Person and Cardless ATM require no personal details. Reversible bank and fintech transfers (SEPA, SEPA Instant, Wise, Revolut, ACH, Bank Transfer) require saving your legal or business account holder name ahead of time in `~/.monerosouk/payment_accounts.json` (`0600` permissions) so it ages via a salted SHA-256 commitment. If a sender pays from a third-party account whose name does not match, sellers are instructed not to release Monero and may claim the violator's security deposit.

```bash
monerosouk --tor 127.0.0.1:9050 pay-account add \
  --rail "SEPA Instant" \
  --currency EUR \
  --holder "CLINT EASTWOOD" \
  --details "IBAN DE89370400440532013000" \
  --ack-warning

monerosouk pay-account list

```

### Browsing and Taking an Offer (`book`, `tui`, `take`)

Browse verified live offers in a one-shot table, an interactive terminal viewer, or copy any `monerosouk take --order <ID>` command directly from `/plain/`:

```bash
monerosouk --tor 127.0.0.1:9050 book --currency EUR
monerosouk --tor 127.0.0.1:9050 tui

monerosouk --tor 127.0.0.1:9050 take \
  --order ORD-EUR-1A2B \
  --amount 74.35 \
  --rail "SEPA Instant" \
  --address <YOUR_MAINNET_4_OR_8_XMR_ADDRESS> \
  --window 60

```

`take` rejects whole round fiat numbers (such as `70.00`) to protect bank-statement privacy, verifies your saved payment bucket on reversible rails, and prints the two-timer schedule (`1 hour` arrival + `4-day` hold for SEPA Instant; `5 days` arrival + `4-day` hold for standard SEPA, ACH, Wise, and Bank Transfer).

### Posting an Offer (`post`)

Posting an offer locks zero Monero upfront. First-time 0%-deposit newcomers are blocked by default unless you explicitly pass `--tier0`, and custom barter or bullion rails normalize to uppercase when `--custom` is passed:

```bash
monerosouk --tor 127.0.0.1:9050 post \
  --side sell \
  --currency EUR \
  --rails "SEPA Instant,SEPA Bank Transfer,Wise" \
  --min 54.25 \
  --max 485.60 \
  --margin 150 \
  --deposit 1500

```

### 3-Party Escrow Key Setup (`dkg`) and 2-of-3 Signing (`escrow-sign`)

Once matched, run `dkg` to derive the per-trade 2-of-3 Monero escrow address, lock funds from your Monero wallet, wait 10 blocks (~20 minutes), and co-sign release or refund with `escrow-sign`:

```bash
monerosouk --tor 127.0.0.1:9050 dkg \
  --trade TRD-EXAMPLE \
  --role 1 \
  --room-seed <64_HEX_EPHEMERAL_ROOM_SEED> \
  --peers 1:<BUYER_ROOM_PUB>,2:<SELLER_ROOM_PUB>,3:<ARBITER_ROOM_PUB> \
  --contract-digest <64_HEX_CONTRACT_DIGEST>

monerosouk --tor 127.0.0.1:9050 escrow-sign \
  --trade TRD-EXAMPLE \
  --role 1 \
  --coalition 1,2 \
  --room-seed <64_HEX_EPHEMERAL_ROOM_SEED> \
  --peers 1:<BUYER_ROOM_PUB>,2:<SELLER_ROOM_PUB>,3:<ARBITER_ROOM_PUB> \
  --keys <KEYS_HEX_FROM_DKG> \
  --deposit-addr <ESCROW_DEPOSIT_ADDRESS> \
  --primary <BUYER_MAINNET_PAYOUT_ADDRESS> \
  --secondary <SELLER_MAINNET_REFUND_ADDRESS> \
  --secondary-amt <SELLER_DEPOSIT_PICONERO> \
  --fee-base <PRINCIPAL_PICONERO> \
  --inputs <RINGCT_INPUTS_HEX>

```

### 13-Rank Trade Limit Ladder

Every trade is bounded by the offer maximum and the lower unlocked rank limit of the two traders based on each trader's verified fee-anchored settlement count and active days since their first settled trade:

| Rank | Min Verified Trades | Min Active Days | Visual Sublevels | Max Per Trade |
|---|---:|---:|---:|---:|
| Starter | 0 | 0d | None | 0.20 XMR |
| Bronze | 1 | 7d | 2 (I-II) | 0.30 XMR |
| Iron | 2 | 14d | 2 (I-II) | 0.40 XMR |
| Steel | 6 | 21d | 2 (I-II) | 0.60 XMR |
| Obsidian | 8 | 28d | 2 (I-II) | 0.80 XMR |
| Silver | 10 | 35d | 3 (I-III) | 1.00 XMR |
| Gold | 20 | 42d | 3 (I-III) | 2.00 XMR |
| Platinum | 30 | 56d | 3 (I-III) | 3.00 XMR |
| Emerald | 40 | 84d | 4 (I-IV) | 4.00 XMR |
| Ruby | 50 | 112d | 4 (I-IV) | 5.00 XMR |
| Diamond | 75 | 175d | 4 (I-IV) | 7.50 XMR |
| Red Diamond | 100 | 364d | 4 (I-IV) | 10.00 XMR |
| Master | 250 | 525d | 5 (I-V) | 25.00 XMR |
| Sultan | 500 | 728d | 5 (I-V) | Unlimited |
