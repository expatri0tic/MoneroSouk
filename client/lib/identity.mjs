// Persistent Nostr identity: recovery seed stays backup; key is domain-separated.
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
