# MoneroSouk Native Linux CLI (`monerosouk`)

`monerosouk` is a standalone compiled Rust terminal client for users who want zero browser surface, zero JavaScript, and zero clearnet web-delivery trust in their trade loop. It embeds the same 2-of-3 FROST DKG and threshold CLSAG RingCT signer (`rust-signer`) used by the Android APK and local web bundle.

Mainnet Beta (`v0.2.0-beta.9`) is unaudited and enforces a 1 XMR maximum per trade.

---

## 1. Download & GPG Verify (or Build From Source)

Import and check the MoneroSouk release signing key (`4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC`) first:

```bash
curl -fsSL "https://keys.openpgp.org/vks/v1/by-fingerprint/4A723993EA025855E799A0C1CF39A7C1D2E1C8EC" -o RELEASE_SIGNING_KEY.asc
gpg --import RELEASE_SIGNING_KEY.asc
gpg --fingerprint 4A723993EA025855E799A0C1CF39A7C1D2E1C8EC
```

### Option A: Prebuilt Linux x86_64 Binary

Download `monerosouk-v0.2.0-beta.9-linux-x86_64` and `monerosouk-v0.2.0-beta.9-linux-x86_64.asc` from GitHub Releases or `/releases/v0.2.0-beta.9/` on `monerosouk.com` or the `.onion` mirror (`http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/releases/`):

```bash
gpg --verify monerosouk-v0.2.0-beta.9-linux-x86_64.asc monerosouk-v0.2.0-beta.9-linux-x86_64
chmod +x monerosouk-v0.2.0-beta.9-linux-x86_64
sudo install -m 0755 monerosouk-v0.2.0-beta.9-linux-x86_64 /usr/local/bin/monerosouk
```

### Option B: Compile Locally From Signed Git Tag

```bash
git clone https://github.com/expatri0tic/MoneroSouk.git
cd MoneroSouk
git tag -v v0.2.0-beta.9
cargo build --manifest-path rust-cli/Cargo.toml --release --bin monerosouk
./rust-cli/target/release/monerosouk --help
```

---

## 2. Routing Over Tor (`--tor`)

Start your local Tor daemon (`127.0.0.1:9050` on standard Linux `tor.service`, or `127.0.0.1:9150` alongside Tor Browser). Passing `--tor 127.0.0.1:9050` forces SOCKS5 `ATYP=0x03` remote DNS resolution so relay hostnames do not leak to your local resolver.

```bash
# Interactive terminal order book over Tor
monerosouk --tor 127.0.0.1:9050 tui

# One-shot filtered order query (human table or --json)
monerosouk --tor 127.0.0.1:9050 book --currency EUR
monerosouk --tor 127.0.0.1:9050 book --currency USD --json
```

Inside `tui`, type `c EUR` (or `c ALL`) to filter by currency, `r` to refresh across the relay pool, and `q` to quit.

---

## 3. Managing Your Anonymous Nym & Vault Seed

On first use, `monerosouk` generates a 32-byte random vault seed at `~/.monerosouk/vault.seed` with `0600` Unix permissions (no accounts, emails, or KYC):

```bash
monerosouk nym
# Use a custom path or ephemeral seed file:
monerosouk nym --vault /path/to/custom.seed
```

Back up `~/.monerosouk/vault.seed` offline if you post resting maker offers or want persistent fee-anchored reputation across sessions.

---

## 4. Posting a Resting NIP-69 Offer (0 XMR Locked Upfront)

Makers lock zero Monero while offers sit on the order book. Collateral locks on-chain only after you accept a counterparty and complete 3-party FROST DKG:

```bash
monerosouk --tor 127.0.0.1:9050 post \
  --side sell \
  --currency EUR \
  --rails "SEPA Instant,Revolut" \
  --min 50 \
  --max 500 \
  --margin 150 \
  --deposit 1500
```

Flags:
* `--side`: `sell` (you sell XMR for fiat) or `buy` (you buy XMR with fiat).
* `--margin`: Basis points over spot (`150` = `+1.50%`, `-50` = `-0.50%`).
* `--deposit`: Dual security deposit in basis points (`1500` to `3000`, meaning `15%` to `30%`).
* `--tier0`: Optional flag allowing first-time buyers `0%` buyer deposit on small trades up to `0.15 XMR` (30-minute payment window).

---

## 5. Multi-Relay 3-Party FROST DKG & 2-of-3 CLSAG Signing

Both `dkg` and `escrow-sign` fan out encrypted NIP-44 (`kind 1059`) ceremony packets across all reachable relays in `--relay` simultaneously, avoiding single-relay stalls:

```bash
# Step A: Derive the per-trade 2-of-3 Monero escrow deposit address & FROST key share
monerosouk --tor 127.0.0.1:9050 dkg \
  --trade TRD-EXAMPLE \
  --role 1 \
  --room-seed <64_HEX_EPHEMERAL_ROOM_SEED> \
  --peers 1:<BUYER_ROOM_PUB>,2:<SELLER_ROOM_PUB>,3:<ARBITER_ROOM_PUB> \
  --contract-digest <64_HEX_CONTRACT_DIGEST>
```

`dkg` outputs JSON containing `deposit_address`, `group_pub_hex`, `view_scalar_hex`, and your local `keys_hex` share. Fund `deposit_address` from your own Monero wallet (`monero-wallet-cli` or Feather) and wait for **10 mainnet confirmations**.

```bash
# Step B: Co-sign 2-of-3 CLSAG settlement (coalition 1,2 happy path; 1,3 or 2,3 with arbiter)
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

Broadcast the resulting `tx_hex` through your own `monerod` (`/send_raw_transaction`) over Tor.
