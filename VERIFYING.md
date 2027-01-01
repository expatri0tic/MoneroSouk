# Verifying MoneroSouk Releases

Mainnet Beta release `v0.3.0-beta.6` is unaudited. New traders start at 0.20 XMR or less per trade. Use small amounts at your own risk.

> **Fee migration note:** pre-`v0.3.0` receipts anchored to the old `50 bps` protocol fee now fail closed under the `100 bps` gate. Regenerate or use current receipts; old 50 bps proofs are not accepted.

Never run a downloaded wallet or escrow client on trust alone. A compromised web host, CDN, or mirror can swap JavaScript, WebAssembly (`monero_2of3.wasm`), or APK binaries silently.

Every official MoneroSouk release tag, client manifest (`SHA256SUMS.json`), and Android APK is signed with the release signing key (`4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC`).

## 1. Confirm the release signing key out of band

Before importing the key, check that the fingerprint matches across at least two independent places (`monerosouk.com`, `github.com/expatri0tic/MoneroSouk`, `expatriotic.me`, `keys.openpgp.org`):

```
Key type:    rsa4096
UID:         expatriotic <gpg@expatriotic.me>
Fingerprint: 4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC
```

## 2. Import the public key

Fetch the key from `docs/RELEASE_SIGNING_KEY.asc` in the repository, or from `keys.openpgp.org`:

```
curl -fsSL "https://keys.openpgp.org/vks/v1/by-fingerprint/4A723993EA025855E799A0C1CF39A7C1D2E1C8EC" -o RELEASE_SIGNING_KEY.asc
gpg --import RELEASE_SIGNING_KEY.asc
```

Confirm the imported fingerprint matches character for character:

```
gpg --fingerprint 4A723993EA025855E799A0C1CF39A7C1D2E1C8EC
```

## 3. Verify a signed release manifest (web bundle and WASM signer)

A clearnet website cannot securely verify itself with same-host Subresource Integrity (SRI) alone, because an attacker who compromises the host can alter both the HTML and the hashes. Verify the static PWA bundle and WASM binary locally instead:

1. Download the release archive (or clone the repo at a signed tag) along with `SHA256SUMS.json` and `SHA256SUMS.json.asc`.
2. Verify the PGP signature on the manifest:

   ```
   gpg --verify SHA256SUMS.json.asc SHA256SUMS.json
   ```

3. Confirm `Good signature` and the exact fingerprint `4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC`.
4. Check the SHA-256 hash of `client/monero_2of3.wasm` (and every client file) against `SHA256SUMS.json`:

   ```
   sha256sum client/monero_2of3.wasm
   ```

   Compare the output against the `"monero_2of3.wasm"` entry inside `SHA256SUMS.json`. If even one character differs, do not run the bundle.

## 4. Verify the Android APK (GitHub Releases, Obtainium, Zapstore, or Tor mirror)

Download `monerosouk-v0.3.0-beta.6-arm64-v8a.apk` and its detached signature (`.asc`) from GitHub Releases or the `.onion` mirror:

```
gpg --verify monerosouk-v0.3.0-beta.6-arm64-v8a.apk.asc monerosouk-v0.3.0-beta.6-arm64-v8a.apk
```

A valid check must output:

1. `Good signature from "expatriotic <gpg@expatriotic.me>"`
2. `Primary key fingerprint: 4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC`

`gpg` may print a warning that "This key is not certified with a trusted signature" unless you have locally signed or set trust on the key. That warning is normal. What matters is `Good signature` AND an exact match on all 40 characters of the fingerprint.

If you install via Obtainium or Zapstore, verify the signing certificate SHA-256 on first install against `2f416fd059f8bc1a3ce42e84a05b4db0057fba6882db39335b09ae9a3468b458`.

## 4b. Verify the Native Rust CLI Binary (`monerosouk`)

Download `monerosouk-v0.3.0-beta.6-<platform>`, `SHA256SUMS-RELEASE.txt`, and `SHA256SUMS-RELEASE.txt.asc` from GitHub Releases or the `.onion` mirror:

    gpg --verify SHA256SUMS-RELEASE.txt.asc SHA256SUMS-RELEASE.txt
    sha256sum -c --ignore-missing SHA256SUMS-RELEASE.txt

Confirm `Good signature` from fingerprint `4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC` before running `monerosouk --tor 127.0.0.1:9050 tui`. For Android packages, import `packaging/obtainium.json` into Obtainium or install via Zapstore (`zapstore.yaml`).

## 5. Verify signed Git release tags (from source)

If you clone the repository to audit or rebuild the WASM signer from source:

```
git clone https://github.com/expatri0tic/MoneroSouk.git
cd MoneroSouk
git tag -v v0.3.0-beta.6
```

Confirm `Good signature` from `4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC` before building.

## 6. Rebuild the WASM signer locally (optional)

Check that the shipped `client/monero_2of3.wasm` matches the Rust source in `rust-signer/`:

```
cd rust-signer
./build_wasm.sh
sha256sum ../client/monero_2of3.wasm
```

Also run the automated client checks:

```
npm test && npm run lint
```

Lint verifies zero npm dependencies, zero XSS sinks, the airgapped worker boot guard, and the client gzip size budget.
