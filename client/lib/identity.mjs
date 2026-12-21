// Persistent Nostr identity derivation (Milestone 3).
// The recovery seed remains the single backup secret; the secp256k1 Nostr key
// is domain-separated so it is never reused as the Ed25519 reputation key.
import { sha256, bytesToHex, utf8Bytes } from "./ed25519.mjs";

export async function deriveNostrSecretHex(identitySeedHex) {
  if (typeof identitySeedHex !== "string" || !/^[0-9a-f]{64}$/i.test(identitySeedHex)) {
    throw new Error("BAD_IDENTITY_SEED");
  }
  const digest = await sha256(
    utf8Bytes(`MONEROSOUK_NOSTR_IDENTITY_V1|${identitySeedHex.toLowerCase()}`)
  );
  return bytesToHex(digest);
}

export function isValidNostrPubHex(pubHex) {
  return typeof pubHex === "string" && /^[0-9a-f]{64}$/i.test(pubHex);
}
