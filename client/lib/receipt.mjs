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

export const PAYMENT_BUCKET_FORMAT = "monerosouk-payment-bucket-v1";
export const PAYMENT_NAME_MATCH_WARNING =
  "The account holder name saved here must match the bank or payment account used in the trade. Sending from an account under a different name blocks Monero release and can forfeit your security deposit at the seller's discretion.";

const NAMED_REVERSIBLE_PATTERNS = [
  "WISE", "SEPA", "REVOLUT", "ACH", "BANK", "FPS", "FASTER PAYMENTS",
  "INTERAC", "PAYID", "OSKO", "FURIKOMI", "IMPS", "SPEI", "EFT", "PAYSHAP",
  "INSTAPAY", "CONNECTIPS", "ZELLE"
];
const ANON_RAIL_PATTERNS = [
  "CASH_IN_PERSON", "CASH IN PERSON", "CARDLESS", "ATM",
  "USDT", "USDC", "BTC", "LTC", "ETH", "BCH", "LIGHTNING", "ON-CHAIN", "ONCHAIN"
];

export function requiresNamedPaymentBucket(railIdOrName) {
  const token = String(railIdOrName || "").toUpperCase().trim();
  if (!token) return false;
  if (ANON_RAIL_PATTERNS.some((p) => token.includes(p))) return false;
  return NAMED_REVERSIBLE_PATTERNS.some((p) => token.includes(p));
}

export async function createPaymentBucket({
  id = "",
  railId,
  currency = "",
  label = "",
  holderName = "",
  accountDetails = "",
  addressNote = "",
  acknowledgeNameMatchWarning = false,
  saltHex,
  nowSec = Math.floor(Date.now() / 1000)
}) {
  const rail = String(railId || "").trim();
  if (!rail) throw new Error("PAYMENT_BUCKET_RAIL_REQUIRED");
  const named = requiresNamedPaymentBucket(rail);
  let commitment = null;
  let cleanHolder = "";
  if (named) {
    if (acknowledgeNameMatchWarning !== true) {
      throw new Error("PAYMENT_BUCKET_NAME_WARNING_ACK_REQUIRED");
    }
    cleanHolder = normalizeAccountHolderName(holderName);
    commitment = await createBankNameCommitment({ holderName: cleanHolder, saltHex, nowSec });
  } else if (String(holderName || "").trim()) {
    cleanHolder = normalizeAccountHolderName(holderName);
    commitment = await createBankNameCommitment({ holderName: cleanHolder, saltHex, nowSec });
  }
  const details = String(accountDetails || "").trim();
  if (named && details.length < 3) {
    throw new Error("PAYMENT_BUCKET_DETAILS_REQUIRED");
  }
  const bucketId = String(id || `bkt-${rail.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${nowSec}`);
  return {
    format: PAYMENT_BUCKET_FORMAT,
    id: bucketId,
    railId: rail,
    currency: String(currency || "").toUpperCase().trim(),
    label: String(label || rail).trim().slice(0, 60),
    requiresNameMatch: named,
    holderName: cleanHolder,
    accountDetails: details.slice(0, 600),
    addressNote: String(addressNote || "").trim().slice(0, 240),
    nameCommitment: commitment,
    createdAt: Number(nowSec)
  };
}

export function buildProtocolPaymentPayload({
  bucket,
  nowSec = Math.floor(Date.now() / 1000)
}) {
  if (!bucket || bucket.format !== PAYMENT_BUCKET_FORMAT) {
    throw new Error("PAYMENT_BUCKET_INVALID");
  }
  const age = bucket.nameCommitment ? evaluateBankCommitmentAge(bucket.nameCommitment, nowSec) : null;
  return {
    railId: bucket.railId,
    currency: bucket.currency,
    requiresNameMatch: Boolean(bucket.requiresNameMatch),
    committedHolderName: bucket.holderName || null,
    accountDetails: bucket.accountDetails,
    addressNote: bucket.addressNote || null,
    commitmentHex: age ? age.commitmentHex : null,
    accountAgeDays: age ? age.ageDays : 0,
    accountAgeTier: age ? age.ageTier : "UNCOMMITTED",
    counterpartyWarning: bucket.requiresNameMatch
      ? "Verify that the sender name on your bank or payment app matches committedHolderName. If it does not match, do not complete the trade; open a dispute."
      : null
  };
}
