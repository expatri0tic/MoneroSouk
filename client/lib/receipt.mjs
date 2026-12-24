import { bytesToHex, sha256, utf8Bytes } from "./ed25519.mjs";

export const RECEIPT_CODE_ALPHABET = "23456789BCDFGHJKLMNPQRSTVWXYZ";
export const BANK_COMMIT_FORMAT = "monerosouk-bank-commit-v1";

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

export function normalizeAccountHolderName(rawName) {
  const norm = String(rawName || "")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, " ")
    .trim();
  if (norm.length < 3 || norm.length > 120) {
    throw new Error("BANK_HOLDER_NAME_INVALID");
  }
  return norm;
}

export async function createBankNameCommitment({
  holderName,
  saltHex,
  nowSec = Math.floor(Date.now() / 1000)
}) {
  const normalized = normalizeAccountHolderName(holderName);
  const cleanSalt = String(saltHex || "").toLowerCase();
  if (!/^[0-9a-f]{32,64}$/.test(cleanSalt)) throw new Error("BANK_COMMIT_BAD_SALT");
  const ts = Number(nowSec);
  if (!Number.isInteger(ts) || ts <= 0) throw new Error("BANK_COMMIT_BAD_TIMESTAMP");
  const commitmentHex = bytesToHex(
    await sha256(utf8Bytes(`MONEROSOUK_BANK_HOLDER_V1|${cleanSalt}|${normalized}`))
  );
  return {
    format: BANK_COMMIT_FORMAT,
    commitmentHex,
    saltHex: cleanSalt,
    committedAt: ts,
    tokenCount: normalized.split(" ").length
  };
}

export function evaluateBankCommitmentAge(commitment, nowSec = Math.floor(Date.now() / 1000)) {
  if (!commitment || commitment.format !== BANK_COMMIT_FORMAT) {
    throw new Error("BANK_COMMIT_INVALID");
  }
  if (!/^[0-9a-f]{64}$/.test(String(commitment.commitmentHex || "").toLowerCase())) {
    throw new Error("BANK_COMMIT_INVALID");
  }
  if (!/^[0-9a-f]{32,64}$/.test(String(commitment.saltHex || "").toLowerCase())) {
    throw new Error("BANK_COMMIT_INVALID");
  }
  const committedAt = Number(commitment.committedAt || 0);
  if (!Number.isInteger(committedAt) || committedAt <= 0) throw new Error("BANK_COMMIT_INVALID");
  const ageSec = Math.max(0, Number(nowSec) - committedAt);
  const ageDays = Math.floor(ageSec / 86400);
  const ageTier = ageDays >= 7 ? "ESTABLISHED (7d+)" : ageDays >= 1 ? "AGING (1-7d)" : "NEW (<24h)";
  return { ageSec, ageDays, ageTier, commitmentHex: commitment.commitmentHex.toLowerCase() };
}

export async function verifyBankSenderAgainstCommitment({
  commitment,
  observedSenderName,
  nowSec = Math.floor(Date.now() / 1000)
}) {
  const age = evaluateBankCommitmentAge(commitment, nowSec);
  const normalized = normalizeAccountHolderName(observedSenderName);
  const observedHashHex = bytesToHex(
    await sha256(utf8Bytes(`MONEROSOUK_BANK_HOLDER_V1|${commitment.saltHex.toLowerCase()}|${normalized}`))
  );
  let diff = 0;
  for (let i = 0; i < 64; i++) {
    diff |= observedHashHex.charCodeAt(i) ^ age.commitmentHex.charCodeAt(i);
  }
  const match = diff === 0;
  return {
    match,
    commitmentHex: age.commitmentHex,
    observedHashHex,
    ageDays: age.ageDays,
    ageTier: age.ageTier,
    warning: match ? null : "THIRD_PARTY_SENDER_MISMATCH"
  };
}
