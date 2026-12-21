// Receiver-generated per-trade fiat verification code (Milestone 3).
// Shown next to the receipt as a fresh handshake marker, not payment proof.
import { sha256, utf8Bytes } from "./ed25519.mjs";

// Vowel-free 32-symbol alphabet; one byte maps uniformly onto 5 bits.
export const RECEIPT_CODE_ALPHABET = "23456789BCDFGHJKLMNPQRSTVWXYZ";

export async function generateFiatVerificationCode({ tradeId, receiverSeedHex }) {
  if (typeof tradeId !== "string" || tradeId.length < 3) throw new Error("BAD_TRADE_ID");
  if (typeof receiverSeedHex !== "string" || !/^[0-9a-f]{64}$/i.test(receiverSeedHex)) {
    throw new Error("BAD_RECEIVER_SEED");
  }
  const digest = await sha256(
    utf8Bytes(`MONEROSOUK_FIAT_RECEIPT_CODE_V1|${receiverSeedHex.toLowerCase()}|${tradeId}`)
  );
  let code = "";
  for (let i = 0; i < 8; i++) {
    code += RECEIPT_CODE_ALPHABET[digest[i] % RECEIPT_CODE_ALPHABET.length];
  }
  return code;
}

export function formatFiatVerificationCode(code) {
  if (typeof code !== "string" || !/^[0-9A-Z]{8}$/.test(code)) throw new Error("BAD_RECEIPT_CODE");
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}
