// Universal 2-of-3 Protocol Logic (0.50% Taker-Pays Mandatory Protocol Fee, Pluggable Arbiters, Global Rails, Cancel-Lock)
import {
  sha256,
  bytesToHex,
  hexToBytes,
  utf8Bytes,
  ed25519Sign,
  ed25519Verify
} from "./ed25519.mjs";

export const PICONERO = 1_000_000_000_000n;
export const DEFAULT_MINER_FEE_PICONERO = 30_360_000n; // Matched to live Stagenet 2-of-3 tx 2273101
export const PROTOCOL_FEE_BPS = 50n;
export const PROTOCOL_FEE_BPS_NUM = 50;
export const STAGENET_FEE_ADDRESS = "54SYHiF6rYd6ZxrxBFzobgXRVWeMvwCXvdPREvGNb6X5N5LrYdBM2mSJhzPo9SR2VzXPJPRv1wBsu8AbZFAfc8wQNqC78Et";
export const MAINNET_FEE_ADDRESS = "85EV6M5kTmkBpaSctZuGVcZ429VcJvgvAYsMaVchp4PLZTSxPF8VXir1QjcuwPWp8Y74vVtQH9h4bLQUWef2dQJsCXxLM4f";
export const PROTOCOL_FEE_ADDRESS = MAINNET_FEE_ADDRESS;
export const MAX_BETA_TRADE_XMR = 1;
export const MAX_BETA_TRADE_PICONERO = BigInt(MAX_BETA_TRADE_XMR) * PICONERO;

export function isMainnetAddress(address) {
  return typeof address === "string" && /^[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?$/.test(address);
}

export function assertMainnetAddress(address) {
  if (!isMainnetAddress(address)) throw new Error("BAD_MAINNET_ADDRESS");
  return true;
}

export function enforceBetaTradeCap({ principalPiconero, maxXmr = MAX_BETA_TRADE_XMR } = {}) {
  const P = BigInt(principalPiconero);
  if (P > BigInt(maxXmr) * PICONERO) {
    throw new Error(`BETA_TRADE_CAP_EXCEEDED: max ${maxXmr} XMR per trade.`);
  }
  return true;
}

const P_FIELD = (1n << 255n) - 19n;
const modField = (n) => ((n % P_FIELD) + P_FIELD) % P_FIELD;

function modInvField(a) {
  let [res, b, e] = [1n, modField(a), P_FIELD - 2n];
  while (e > 0n) {
    if (e & 1n) res = modField(res * b);
    b = modField(b * b);
    e >>= 1n;
  }
  return res;
}

export function fmtXmr12(piconero) {
  const v = BigInt(piconero);
  const whole = v / PICONERO;
  const frac = (v % PICONERO).toString().padStart(12, "0");
  return `${whole}.${frac}`;
}

function buildFeeSplit({
  side,
  principalPiconero,
  recipientAddr,
  minerFeePiconero,
  feeAddress,
  feeRole,
  feeRouting
}) {
  const P = BigInt(principalPiconero);
  const minerFee = BigInt(minerFeePiconero);
  enforceBetaTradeCap({ principalPiconero: P });
  assertMainnetAddress(recipientAddr);
  assertMainnetAddress(feeAddress);
  if (P <= minerFee) throw new Error("PRINCIPAL_BELOW_MINER_FEE");

  const fee = (P * PROTOCOL_FEE_BPS) / 10_000n;
  if (fee <= 0n) throw new Error("PROTOCOL_FEE_ZERO");

  if (side === "MAKER_SELLS_XMR") {
    const netBuyer = P - fee - minerFee;
    if (netBuyer <= 0n) throw new Error("NET_OUTPUT_NON_POSITIVE");
    return {
      protocolFeePiconero: fee,
      feeBps: PROTOCOL_FEE_BPS_NUM,
      feePayer: "TAKER",
      feeRouting,
      feeRole,
      feeAddress,
      minerFeePiconero: minerFee,
      depositRequiredPiconero: P,
      outputs: [
        { role: "BUYER_RECIPIENT", address: recipientAddr, amount: netBuyer },
        { role: feeRole, address: feeAddress, amount: fee }
      ]
    };
  }

  if (side === "MAKER_BUYS_XMR") {
    return {
      protocolFeePiconero: fee,
      feeBps: PROTOCOL_FEE_BPS_NUM,
      feePayer: "TAKER",
      feeRouting,
      feeRole,
      feeAddress,
      minerFeePiconero: minerFee,
      depositRequiredPiconero: P + fee + minerFee,
      outputs: [
        { role: "MAKER_RECIPIENT", address: recipientAddr, amount: P },
        { role: feeRole, address: feeAddress, amount: fee }
      ]
    };
  }

  throw new Error(`UNKNOWN_SIDE: ${side}`);
}

// Mandatory 0.50% taker-pays split; fee destination fixed to PROTOCOL_FEE_ADDRESS.
export function computeProtocolSplit({
  side,
  principalPiconero,
  recipientAddr,
  minerFeePiconero = DEFAULT_MINER_FEE_PICONERO,
  feeAddress = PROTOCOL_FEE_ADDRESS
}) {
  if (feeAddress !== PROTOCOL_FEE_ADDRESS) throw new Error("BAD_FEE_ADDRESS");
  return buildFeeSplit({
    side,
    principalPiconero,
    recipientAddr,
    minerFeePiconero,
    feeAddress,
    feeRole: "PROTOCOL_FEE",
    feeRouting: "PROTOCOL"
  });
}

// Disputed release: same 50 bps output, routed to the chosen arbiter fee address.
export function computeArbiterDisputeSplit({
  side,
  principalPiconero,
  recipientAddr,
  minerFeePiconero = DEFAULT_MINER_FEE_PICONERO,
  arbiterFeeAddress
}) {
  if (!isMainnetAddress(arbiterFeeAddress)) {
    throw new Error("BAD_ARBITER_FEE_ADDRESS");
  }
  return buildFeeSplit({
    side,
    principalPiconero,
    recipientAddr,
    minerFeePiconero,
    feeAddress: arbiterFeeAddress,
    feeRole: "ARBITER_FEE",
    feeRouting: "ARBITER"
  });
}

// Floating spot, USDT street FX, fixed rate, and crash-guard floors/ceilings.
export function computeProtectedRate({
  side,
  pricingMode = "FLOATING_SPOT",
  spotFiat,
  streetFxMultiplier = 1.0,
  fixedRateFiat = null,
  marginBps = 0,
  floorPriceFiat = null,
  ceilingPriceFiat = null
}) {
  let rawRate;
  if (pricingMode === "FIXED_RATE") {
    rawRate = Number(fixedRateFiat);
  } else if (pricingMode === "USDT_STREET") {
    rawRate = (Number(spotFiat) * Number(streetFxMultiplier) * (10000 + Number(marginBps))) / 10000;
  } else {
    rawRate = (Number(spotFiat) * (10000 + Number(marginBps))) / 10000;
  }
  if (!(rawRate > 0)) throw new Error("INVALID_EFFECTIVE_RATE");

  if (side === "MAKER_SELLS_XMR" && floorPriceFiat != null && Number(floorPriceFiat) > rawRate) {
    return { effectiveRate: Number(floorPriceFiat), floatingRate: rawRate, boundTriggered: "FLOOR_ACTIVE" };
  }
  if (side === "MAKER_BUYS_XMR" && ceilingPriceFiat != null && Number(ceilingPriceFiat) < rawRate) {
    return { effectiveRate: Number(ceilingPriceFiat), floatingRate: rawRate, boundTriggered: "CEILING_ACTIVE" };
  }
  return { effectiveRate: rawRate, floatingRate: rawRate, boundTriggered: null };
}

// New-npub starter cap; larger sizes need settled trade receipts.
export function enforceNpubStarterLimit({
  amount,
  currencyMeta,
  minSettledTradesAboveStarter = 3,
  takerSettledTrades = 0
}) {
  const val = Number(amount);
  if (val < Number(currencyMeta.minTrade) || val > Number(currencyMeta.maxTrade)) {
    throw new Error(`AMOUNT_OUT_OF_RANGE: Allowed ${currencyMeta.minTrade}..${currencyMeta.maxTrade}.`);
  }
  if (val > Number(currencyMeta.starterLimit) && Number(takerSettledTrades) < Number(minSettledTradesAboveStarter)) {
    throw new Error(
      `STARTER_LIMIT_EXCEEDED: New key (${takerSettledTrades} settled trades) capped at ${currencyMeta.starterLimit}.`
    );
  }
  return true;
}

// Currency-aware anti-triangulation jitter across 2-dp, 0-dp, 8-dp, and memo-less rails.
export async function computeCurrencyJitter({ tradeId, baseAmount, currencyMeta, railMeta }) {
  const digest = await sha256(utf8Bytes(`JITTER_V2|${tradeId}`));
  const word = ((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
  const bucket = (word % 89) + 1; // 1..89
  const base = Number(baseAmount);
  let exactAmountToSend = base;

  switch (currencyMeta.jitterMode) {
    case "CENTS_01_89":
      exactAmountToSend = Number((base + bucket / 100).toFixed(2));
      break;
    case "INT_1_89":
      exactAmountToSend = Math.round(base) + bucket;
      break;
    case "INT_10_890":
      exactAmountToSend = Math.round(base) + bucket * 10;
      break;
    case "INT_100_8900":
      exactAmountToSend = Math.round(base) + bucket * 100;
      break;
    case "SATS_10_89":
      exactAmountToSend = Number((base + (bucket * 10) / 1e8).toFixed(8));
      break;
    default:
      exactAmountToSend = Number((base + bucket / 100).toFixed(currencyMeta.decimals ?? 2));
  }

  const alphabet = "23456789BCDFGHJKLMNPQRSTVWXYZ"; // Vowel-free neutral reference code
  let memoCode = null;
  if (railMeta.supportsMemo) {
    memoCode = [0, 1, 2, 3].map((i) => alphabet[digest[4 + i] % alphabet.length]).join("");
  }

  return {
    exactAmountToSend,
    memoCode,
    verifyByReceiptIdOnly: !railMeta.supportsMemo
  };
}

// Tiered payment window and FIAT_MARKED_SENT cancel-lock state machine.
export function activatePaymentWindow(tradeRecord, nowUnixSec, windowMinutes = 90) {
  if (tradeRecord.state !== "AWAITING_ONCHAIN_DEPOSIT") {
    throw new Error(`INVALID_TRANSITION: Cannot confirm deposit from [${tradeRecord.state}].`);
  }
  const now = Number(nowUnixSec);
  tradeRecord.confirmations = 10;
  tradeRecord.state = "DEPOSIT_LOCKED_10_CONFS";
  tradeRecord.confirmedAtUnix = now;
  tradeRecord.paymentDeadlineUnix = now + Number(windowMinutes) * 60;
  tradeRecord.cancelLocked = false;
  return tradeRecord;
}

export function markPaymentSentAndLockCancel(tradeRecord, nowUnixSec, trackingOrReceiptRef = null) {
  if (tradeRecord.state !== "DEPOSIT_LOCKED_10_CONFS") {
    throw new Error(`INVALID_TRANSITION: Cannot mark paid from [${tradeRecord.state}].`);
  }
  const now = Number(nowUnixSec);
  if (now > tradeRecord.paymentDeadlineUnix) {
    throw new Error("PAYMENT_WINDOW_EXPIRED");
  }
  tradeRecord.state = "FIAT_MARKED_SENT";
  tradeRecord.fiatMarkedSentAtUnix = now;
  tradeRecord.cancelLocked = true;
  if (trackingOrReceiptRef) tradeRecord.receiptRef = String(trackingOrReceiptRef);
  return tradeRecord;
}

export function cancelExpiredUnpaidTrade(tradeRecord, nowUnixSec) {
  if (tradeRecord.state === "FIAT_MARKED_SENT" || tradeRecord.cancelLocked) {
    throw new Error("CANCEL_LOCKED_FIAT_SENT: Buyer marked payment sent; only 2-of-3 release or arbiter dispute allowed.");
  }
  if (tradeRecord.state !== "DEPOSIT_LOCKED_10_CONFS") {
    throw new Error(`INVALID_TRANSITION: Cannot expire from [${tradeRecord.state}].`);
  }
  const now = Number(nowUnixSec);
  if (now <= tradeRecord.paymentDeadlineUnix) {
    throw new Error(`PAYMENT_WINDOW_ACTIVE: ${tradeRecord.paymentDeadlineUnix - now}s remaining.`);
  }
  tradeRecord.state = "EXPIRED_REFUND_UNLOCKED";
  return tradeRecord;
}

// Pluggable Slot #3 arbiter announcement authentication (RFC 8032 Ed25519).
export function canonicalJsonBytes(obj) {
  const keys = Object.keys(obj).sort();
  const normalized = {};
  for (const k of keys) normalized[k] = obj[k];
  return utf8Bytes(JSON.stringify(normalized));
}

export async function signArbiterAnnouncement(announcementObj, arbiterSeed32) {
  const sig = await ed25519Sign(arbiterSeed32, canonicalJsonBytes(announcementObj));
  return bytesToHex(sig);
}

export async function verifyPluggableArbiter({
  announcementObj,
  signatureHex,
  pinnedArbiterPubHex,
  currency,
  rail
}) {
  const ok = await ed25519Verify(
    hexToBytes(pinnedArbiterPubHex),
    canonicalJsonBytes(announcementObj),
    hexToBytes(signatureHex)
  );
  if (!ok) {
    throw new Error("UNAUTHENTICATED_ARBITER: Failed pinned Ed25519 verification.");
  }
  if (!announcementObj.supportedCurrencies.includes(currency)) {
    throw new Error(`ARBITER_CURRENCY_UNSUPPORTED: ${currency}`);
  }
  if (
    announcementObj.supportedRails &&
    !announcementObj.supportedRails.includes("*") &&
    !announcementObj.supportedRails.includes(rail)
  ) {
    throw new Error(`ARBITER_RAIL_UNSUPPORTED: ${rail}`);
  }
  return true;
}

// Pure 2-of-3 session model (BUYER=1, SELLER=2, CHOSEN_ARBITER=3, T=2).
export class Pluggable2of3Session {
  constructor(tradeId, chosenArbiterNpub) {
    this.tradeId = tradeId;
    this.chosenArbiterNpub = chosenArbiterNpub;
    this.threshold = 2;
    this.total = 3;
    this.burnedNonces = new Set();

    const rndA = new Uint8Array(31);
    const rndB = new Uint8Array(31);
    globalThis.crypto.getRandomValues(rndA);
    globalThis.crypto.getRandomValues(rndB);
    this.secret = BigInt("0x" + bytesToHex(rndA));
    const slope = BigInt("0x" + bytesToHex(rndB));

    const evalAt = (x) => modField(this.secret + modField(slope * BigInt(x)));
    this.shares = {
      BUYER: { x: 1n, y: evalAt(1) },
      SELLER: { x: 2n, y: evalAt(2) },
      CHOSEN_ARBITER: { x: 3n, y: evalAt(3) }
    };
  }

  newNonce(role) {
    const b = new Uint8Array(8);
    globalThis.crypto.getRandomValues(b);
    return { id: `${this.tradeId}:${role}:${bytesToHex(b)}`, burned: false };
  }

  signShare({ role, nonce, txHash }) {
    if (!this.shares[role]) throw new Error(`UNKNOWN_ROLE: ${role}`);
    if (nonce.burned || this.burnedNonces.has(nonce.id)) {
      throw new Error("ROS_NONCE_ALREADY_BURNED");
    }
    nonce.burned = true;
    this.burnedNonces.add(nonce.id);
    return { role, txHash, point: this.shares[role] };
  }

  combine(bundles) {
    const uniq = new Map();
    for (const b of bundles) uniq.set(b.point.x.toString(), b.point);
    const pts = [...uniq.values()];
    let rec = 0n;
    for (let i = 0; i < pts.length; i++) {
      let [num, den] = [1n, 1n];
      for (let j = 0; j < pts.length; j++) {
        if (i === j) continue;
        num = modField(num * modField(-pts[j].x));
        den = modField(den * modField(pts[i].x - pts[j].x));
      }
      rec = modField(rec + modField(pts[i].y * modField(num * modInvField(den))));
    }
    return {
      valid: rec === this.secret,
      signers: pts.length,
      threshold: 2,
      total: 3,
      arbiterInvolved: bundles.some((b) => b.role === "CHOSEN_ARBITER")
    };
  }
}

// Progressive non-day-1 privacy warnings.
export function evaluateDelayedPrivacyNudges({
  accountAgeHours = 0,
  completedTrades = 0,
  tradeAmount = 0,
  starterLimit = 9000,
  isTorOrVpn = false,
  hasBackedUpSeed = false
}) {
  const nudges = [];
  if (completedTrades >= 1 && !hasBackedUpSeed) {
    nudges.push("NUDGE_BACKUP_SEED");
  }
  const unlockedContext =
    Number(accountAgeHours) >= 24 ||
    Number(completedTrades) >= 2 ||
    Number(tradeAmount) > Number(starterLimit);
  if (unlockedContext && !isTorOrVpn) {
    nudges.push("WARN_CLEARNET_DELAYED");
  }
  if (unlockedContext) {
    nudges.push("WARN_MEMO_DELAYED");
  }
  return nudges;
}
