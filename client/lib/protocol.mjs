import { sha256, bytesToHex, hexToBytes, utf8Bytes, ed25519Sign, ed25519Verify } from "./ed25519.mjs";
export const PICONERO = 1_000_000_000_000n;
export const DEFAULT_MINER_FEE_PICONERO = 30_360_000n; // Matched to live Stagenet 2-of-3 tx 2273101
export const PROTOCOL_FEE_BPS = 100n;
export const PROTOCOL_FEE_BPS_NUM = 100;
export const STAGENET_FEE_ADDRESS = "54SYHiF6rYd6ZxrxBFzobgXRVWeMvwCXvdPREvGNb6X5N5LrYdBM2mSJhzPo9SR2VzXPJPRv1wBsu8AbZFAfc8wQNqC78Et";
export const MAINNET_FEE_ADDRESS = "85EV6M5kTmkBpaSctZuGVcZ429VcJvgvAYsMaVchp4PLZTSxPF8VXir1QjcuwPWp8Y74vVtQH9h4bLQUWef2dQJsCXxLM4f";
export const PROTOCOL_FEE_ADDRESS = MAINNET_FEE_ADDRESS;
export const MAX_PROTOCOL_TRADE_XMR = 10_000;
export const MAX_PROTOCOL_TRADE_PICONERO = BigInt(MAX_PROTOCOL_TRADE_XMR) * PICONERO;
export const ROMAN_SUBLEVELS = Object.freeze(["", "I", "II", "III", "IV", "V"]);
export const TRADE_RANKS = Object.freeze([
  Object.freeze({ index: 0, key: "starter", name: "Starter", trades: 0, weeks: 0, days: 0, maxXmr: 0.2, levels: 0, unlimited: false }),
  Object.freeze({ index: 1, key: "bronze", name: "Bronze", trades: 1, weeks: 1, days: 7, maxXmr: 0.3, levels: 2, unlimited: false }),
  Object.freeze({ index: 2, key: "iron", name: "Iron", trades: 2, weeks: 2, days: 14, maxXmr: 0.4, levels: 2, unlimited: false }),
  Object.freeze({ index: 3, key: "steel", name: "Steel", trades: 6, weeks: 3, days: 21, maxXmr: 0.6, levels: 2, unlimited: false }),
  Object.freeze({ index: 4, key: "obsidian", name: "Obsidian", trades: 8, weeks: 4, days: 28, maxXmr: 0.8, levels: 2, unlimited: false }),
  Object.freeze({ index: 5, key: "silver", name: "Silver", trades: 10, weeks: 5, days: 35, maxXmr: 1.0, levels: 3, unlimited: false }),
  Object.freeze({ index: 6, key: "gold", name: "Gold", trades: 20, weeks: 6, days: 42, maxXmr: 2.0, levels: 3, unlimited: false }),
  Object.freeze({ index: 7, key: "platinum", name: "Platinum", trades: 30, weeks: 8, days: 56, maxXmr: 3.0, levels: 3, unlimited: false }),
  Object.freeze({ index: 8, key: "emerald", name: "Emerald", trades: 40, weeks: 12, days: 84, maxXmr: 4.0, levels: 4, unlimited: false }),
  Object.freeze({ index: 9, key: "ruby", name: "Ruby", trades: 50, weeks: 16, days: 112, maxXmr: 5.0, levels: 4, unlimited: false }),
  Object.freeze({ index: 10, key: "diamond", name: "Diamond", trades: 75, weeks: 25, days: 175, maxXmr: 7.5, levels: 4, unlimited: false }),
  Object.freeze({ index: 11, key: "red-diamond", name: "Red Diamond", trades: 100, weeks: 52, days: 364, maxXmr: 10.0, levels: 4, unlimited: false }),
  Object.freeze({ index: 12, key: "master", name: "Master", trades: 250, weeks: 75, days: 525, maxXmr: 25.0, levels: 5, unlimited: false }),
  Object.freeze({ index: 13, key: "sultan", name: "Sultan", trades: 500, weeks: 104, days: 728, maxXmr: 10_000, levels: 5, unlimited: true })
]);
export function activeWeeksSince(firstTradeSettledAtUnix, nowUnixSec = Math.floor(Date.now() / 1000)) {
  const first = Number(firstTradeSettledAtUnix || 0);
  if (!(first > 0)) return 0;
  return Math.max(0, (Number(nowUnixSec) - first) / (7 * 86400));
}
function resolveActiveWeeks({ firstTradeSettledAtUnix = null, ageDays = null, nowUnixSec = Math.floor(Date.now() / 1000) } = {}) {
  if (ageDays != null && Number.isFinite(Number(ageDays)) && Number(ageDays) >= 0) {
    const fromFirst = activeWeeksSince(firstTradeSettledAtUnix, nowUnixSec);
    return Math.max(fromFirst, Number(ageDays) / 7);
  }
  return activeWeeksSince(firstTradeSettledAtUnix, nowUnixSec);
}
export function rankForTrader({
  completedTrades = 0,
  firstTradeSettledAtUnix = null,
  ageDays = null,
  nowUnixSec = Math.floor(Date.now() / 1000)
} = {}) {
  const trades = Math.max(0, Number(completedTrades || 0));
  const weeks = resolveActiveWeeks({ firstTradeSettledAtUnix, ageDays, nowUnixSec });
  let current = TRADE_RANKS[0];
  for (const rank of TRADE_RANKS) {
    if (trades >= rank.trades && weeks + 1e-9 >= rank.weeks) current = rank;
  }
  return current;
}
export function rankProgressForTrader({
  completedTrades = 0,
  firstTradeSettledAtUnix = null,
  ageDays = null,
  nowUnixSec = Math.floor(Date.now() / 1000)
} = {}) {
  const trades = Math.max(0, Math.floor(Number(completedTrades || 0)));
  const weeks = resolveActiveWeeks({ firstTradeSettledAtUnix, ageDays, nowUnixSec });
  const days = Math.floor(weeks * 7 + 1e-9);
  const rank = rankForTrader({ completedTrades: trades, firstTradeSettledAtUnix, ageDays, nowUnixSec });
  const nextRank = TRADE_RANKS[rank.index + 1] || null;
  let sublevel = 0;
  let globalSublevel = 0;
  if (rank.levels > 0) {
    let priorLevels = 0;
    for (let i = 1; i < rank.index; i++) priorLevels += TRADE_RANKS[i].levels;
    const tradeSpan = nextRank ? Math.max(1, nextRank.trades - rank.trades) : 500;
    const weekSpan = nextRank ? Math.max(1, nextRank.weeks - rank.weeks) : 104;
    const tradeFrac = Math.min(0.999999, Math.max(0, (trades - rank.trades) / tradeSpan));
    const weekFrac = Math.min(0.999999, Math.max(0, (weeks - rank.weeks) / weekSpan));
    const jointProgress = Math.min(tradeFrac, weekFrac);
    sublevel = 1 + Math.min(rank.levels - 1, Math.floor(jointProgress * rank.levels));
    globalSublevel = priorLevels + sublevel;
  }
  return {
    rank,
    nextRank,
    sublevel,
    roman: ROMAN_SUBLEVELS[sublevel] || "",
    globalSublevel,
    completedTrades: trades,
    activeDays: days,
    activeWeeks: weeks,
    tradesRemaining: nextRank ? Math.max(0, nextRank.trades - trades) : 0,
    daysRemaining: nextRank ? Math.max(0, Math.ceil(nextRank.days - weeks * 7)) : 0
  };
}
export function evaluateTwoPartyTradeLimit({
  amountXmr,
  offerMaxXmr = MAX_PROTOCOL_TRADE_XMR,
  makerTrades = 0,
  makerFirstTradeAtUnix = null,
  makerAgeDays = null,
  takerTrades = 0,
  takerFirstTradeAtUnix = null,
  takerAgeDays = null,
  buyerAccountCapXmr = null,
  nowUnixSec = Math.floor(Date.now() / 1000)
} = {}) {
  const xmr = Number(amountXmr);
  const makerRank = rankForTrader({
    completedTrades: makerTrades,
    firstTradeSettledAtUnix: makerFirstTradeAtUnix,
    ageDays: makerAgeDays,
    nowUnixSec
  });
  const takerRank = rankForTrader({
    completedTrades: takerTrades,
    firstTradeSettledAtUnix: takerFirstTradeAtUnix,
    ageDays: takerAgeDays,
    nowUnixSec
  });
  const rawOffer = offerMaxXmr != null && Number.isFinite(Number(offerMaxXmr)) && Number(offerMaxXmr) > 0
    ? Number(offerMaxXmr)
    : MAX_PROTOCOL_TRADE_XMR;
  const offerCapXmr = Math.min(MAX_PROTOCOL_TRADE_XMR, rawOffer);
  const makerCapXmr = makerRank.maxXmr;
  const takerCapXmr = takerRank.maxXmr;
  const hasAcctCap = buyerAccountCapXmr != null && Number.isFinite(Number(buyerAccountCapXmr)) && Number(buyerAccountCapXmr) > 0;
  const acctCapXmr = hasAcctCap ? Number(buyerAccountCapXmr) : MAX_PROTOCOL_TRADE_XMR;
  const maxAllowedXmr = Math.min(offerCapXmr, makerCapXmr, takerCapXmr, acctCapXmr);
  let limitingParty = "OFFER_MAX";
  if (hasAcctCap && acctCapXmr <= Math.min(takerCapXmr, makerCapXmr, offerCapXmr)) limitingParty = "PAYMENT_ACCOUNT";
  else if (takerCapXmr <= makerCapXmr && takerCapXmr <= offerCapXmr) limitingParty = "TAKER_RANK";
  else if (makerCapXmr <= offerCapXmr) limitingParty = "MAKER_RANK";
  if (!(xmr > 0) || xmr > maxAllowedXmr + 1e-9) {
    const reason = limitingParty === "PAYMENT_ACCOUNT"
      ? "PAYMENT_ACCOUNT_LIMIT_EXCEEDED"
      : limitingParty === "TAKER_RANK"
        ? "TAKER_RANK_LIMIT_EXCEEDED"
        : limitingParty === "MAKER_RANK"
          ? "MAKER_RANK_LIMIT_EXCEEDED"
          : "OFFER_MAX_EXCEEDED";
    return {
      allowed: false,
      reason,
      limitingParty,
      maxAllowedXmr,
      offerMaxXmr: offerCapXmr,
      makerCapXmr,
      takerCapXmr,
      buyerAccountCapXmr: acctCapXmr,
      makerRank,
      takerRank
    };
  }
  return {
    allowed: true,
    reason: null,
    limitingParty,
    maxAllowedXmr,
    offerMaxXmr: offerCapXmr,
    makerCapXmr,
    takerCapXmr,
    buyerAccountCapXmr: acctCapXmr,
    makerRank,
    takerRank
  };
}

export const UNSIGNED_BANK_ACCOUNT_MAX_XMR = 0.2;
export const ACCOUNT_SIGN_PURGATORY_SEC = 7 * 86400;

export function evaluatePaymentAccountTrust({
  railId = "",
  isCustomRail = false,
  role = "BUYER",
  accountCommitmentHex = null,
  signedAtUnix = null,
  nowUnixSec = Math.floor(Date.now() / 1000)
} = {}) {
  const effRail = isCustomRail && !normalizeRailToken(railId).startsWith("CUSTOM:")
    ? `CUSTOM: ${String(railId || "").trim()}`
    : String(railId || "").trim();
  if (String(role || "BUYER").toUpperCase() !== "BUYER" || (effRail && isExactAnonymousRail(effRail))) {
    return { status: "EXEMPT", maxXmr: MAX_PROTOCOL_TRADE_XMR, remainingPurgatorySec: 0, unlocksAtUnix: null };
  }
  const hasCommit = /^[0-9a-f]{64}$/i.test(String(accountCommitmentHex || ""));
  const signedTs = Number(signedAtUnix || 0);
  if (!hasCommit || !(signedTs > 0)) {
    return { status: "UNSIGNED", maxXmr: UNSIGNED_BANK_ACCOUNT_MAX_XMR, remainingPurgatorySec: null, unlocksAtUnix: null };
  }
  const elapsed = Math.max(0, Number(nowUnixSec) - signedTs);
  if (elapsed < ACCOUNT_SIGN_PURGATORY_SEC) {
    return {
      status: "PURGATORY",
      maxXmr: UNSIGNED_BANK_ACCOUNT_MAX_XMR,
      remainingPurgatorySec: ACCOUNT_SIGN_PURGATORY_SEC - elapsed,
      unlocksAtUnix: signedTs + ACCOUNT_SIGN_PURGATORY_SEC,
      signedAtUnix: signedTs
    };
  }
  return {
    status: "VERIFIED",
    maxXmr: MAX_PROTOCOL_TRADE_XMR,
    remainingPurgatorySec: 0,
    unlocksAtUnix: signedTs + ACCOUNT_SIGN_PURGATORY_SEC,
    signedAtUnix: signedTs
  };
}
export function evaluateTradeLimit({
  amountXmr,
  completedTrades = 0,
  firstTradeSettledAtUnix = null,
  ageDays = null,
  nowUnixSec = Math.floor(Date.now() / 1000),
  maxXmr = null,
  offerMaxXmr = null,
  makerCapXmr = null,
  counterpartyCompletedTrades = null,
  counterpartyFirstTradeSettledAtUnix = null,
  counterpartyAgeDays = null
} = {}) {
  const xmr = Number(amountXmr);
  const rank = rankForTrader({ completedTrades, firstTradeSettledAtUnix, ageDays, nowUnixSec });
  let cap = rank.maxXmr;
  if (maxXmr != null && Number.isFinite(Number(maxXmr)) && Number(maxXmr) > 0) {
    cap = Math.min(cap, Number(maxXmr));
  }
  if (offerMaxXmr != null && Number.isFinite(Number(offerMaxXmr)) && Number(offerMaxXmr) > 0) {
    cap = Math.min(cap, Number(offerMaxXmr));
  }
  let peerRank = null;
  if (makerCapXmr != null && Number.isFinite(Number(makerCapXmr)) && Number(makerCapXmr) > 0) {
    cap = Math.min(cap, Number(makerCapXmr));
  } else if (counterpartyCompletedTrades != null) {
    peerRank = rankForTrader({
      completedTrades: counterpartyCompletedTrades,
      firstTradeSettledAtUnix: counterpartyFirstTradeSettledAtUnix,
      ageDays: counterpartyAgeDays,
      nowUnixSec
    });
    cap = Math.min(cap, peerRank.maxXmr);
  }
  if (!(xmr > 0) || xmr > cap + 1e-9) {
    return { allowed: false, reason: "TRADE_LIMIT_EXCEEDED", maxAllowedXmr: cap, rank, peerRank };
  }
  return { allowed: true, maxAllowedXmr: cap, rank, peerRank };
}
export const TIER0_MAX_XMR = 0.15;
export const TIER0_MAX_PICONERO = 150_000_000_000n;
export const TIER0_WINDOW_MINS = 30;
export const TIER0_SELLER_DEPOSIT_BPS = 1500;
export const MIN_DEPOSIT_BPS = 1500;
export const MAX_DEPOSIT_BPS = 3000;
export function isMainnetAddress(address) {
  return typeof address === "string" && /^[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?$/.test(address);
}
export function assertMainnetAddress(address) {
  if (!isMainnetAddress(address)) throw new Error("BAD_MAINNET_ADDRESS");
  return true;
}
export function fmtXmr12(piconero) {
  const v = BigInt(piconero);
  const whole = v / PICONERO;
  const frac = (v % PICONERO).toString().padStart(12, "0");
  return `${whole}.${frac}`;
}
export function fmtXmrDisplay(piconero) {
  return fmtXmr12(piconero).replace(/(\.\d{6}\d*?[1-9])0+$|(\.\d{6})0+$/, "$1$2");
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
  if (P > MAX_PROTOCOL_TRADE_PICONERO) throw new Error("TRADE_LIMIT_EXCEEDED");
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
    case "PRECIOUS_4DEC":
      exactAmountToSend = Number((base + bucket / 10000).toFixed(currencyMeta.decimals ?? 4));
      break;
    case "PRECIOUS_3DEC":
      exactAmountToSend = Number((base + bucket / 1000).toFixed(currencyMeta.decimals ?? 3));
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
// Deposit step: the seller may fund before the buyer's security deposit leg exists.
// Decide which shape to verify. The seller's own leg is verified alone first and
// recorded so the trade reads as funded (abandon hidden, 30-day sweep keeps it);
// the payment window still opens only once the full escrow is verified.
export function resolveDepositVerificationPlan({ needBuyerLeg, sellerTxid, buyerTxid, recordedSellerTxid, recordedBuyerTxid }) {
  const seller = String(sellerTxid || "").trim().toLowerCase();
  const buyer = String(buyerTxid || "").trim().toLowerCase();
  const recordedSeller = String(recordedSellerTxid || "").trim().toLowerCase();
  if (needBuyerLeg && buyer) {
    const resolved = seller || recordedSeller;
    if (!/^[0-9a-f]{64}$/.test(resolved)) throw new Error("Paste a valid 64-character Monero transaction ID.");
    if (!/^[0-9a-f]{64}$/.test(buyer)) throw new Error("Paste a valid 64-character buyer deposit transaction ID.");
    if (buyer === resolved) throw new Error("Buyer and seller deposit transaction IDs must be distinct.");
    return { mode: "BOTH_LEGS", sellerTxid: resolved, buyerTxid: buyer };
  }
  if (!seller && recordedSeller && !recordedBuyerTxid) {
    return { mode: "WAIT_BUYER_LEG", sellerTxid: recordedSeller, buyerTxid: "" };
  }
  if (!/^[0-9a-f]{64}$/.test(seller)) throw new Error("Paste a valid 64-character Monero transaction ID.");
  return { mode: needBuyerLeg ? "SELLER_LEG_FIRST" : "SINGLE_TX", sellerTxid: seller, buyerTxid: "" };
}
export function recordSellerDepositLeg(tradeRecord, leg, nowUnixSec) {
  if (tradeRecord.state !== "AWAITING_ONCHAIN_DEPOSIT") {
    throw new Error(`INVALID_TRANSITION: Cannot record a deposit leg from [${tradeRecord.state}].`);
  }
  if (tradeRecord.buyerDepositTxid) throw new Error("BUYER_LEG_ALREADY_RECORDED");
  const required = BigInt(tradeRecord.escrowSummary?.sellerFundingAtomic ?? 0n);
  if (required <= 0n) throw new Error("SELLER_FUNDING_UNKNOWN");
  const amount = BigInt(leg?.amountAtomic ?? 0n);
  if (amount < required) throw new Error(`SELLER_LEG_TOO_SMALL:${amount.toString()}<${required.toString()}`);
  if (typeof leg?.inputsHex !== "string" || !/^[0-9a-f]+$/i.test(leg.inputsHex)) throw new Error("DEPOSIT_INPUTS_INVALID");
  tradeRecord.depositTxid = String(leg.txid).toLowerCase();
  tradeRecord.depositInputsHex = leg.inputsHex;
  tradeRecord.depositAmountAtomic = amount.toString();
  tradeRecord.depositConfirmations = Number(leg.confirmations);
  tradeRecord.sellerLegRecordedAtUnix = Number(nowUnixSec);
  return tradeRecord;
}
export function markPaymentSentAndLockCancel(tradeRecord, nowUnixSec, trackingOrReceiptRef = null, actorRole = null) {
  if (tradeRecord.state !== "DEPOSIT_LOCKED_10_CONFS") {
    throw new Error(`INVALID_TRANSITION: Cannot mark paid from [${tradeRecord.state}].`);
  }
  const role = actorRole ?? tradeRecord.ceremony?.roleIndex ?? tradeRecord.roleIndex ?? null;
  if (role == null || (Number(role) !== 1 && String(role).toUpperCase() !== "BUYER")) {
    throw new Error("ONLY_BUYER_CAN_MARK_FIAT_SENT");
  }
  const now = Number(nowUnixSec);
  if (!Number.isFinite(Number(tradeRecord.paymentDeadlineUnix)) || now > tradeRecord.paymentDeadlineUnix) {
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
  const deadline = tradeRecord.arrivalDeadlineUnix ?? tradeRecord.paymentDeadlineUnix;
  if (now <= deadline) {
    throw new Error(`PAYMENT_WINDOW_ACTIVE: ${deadline - now}s remaining.`);
  }
  tradeRecord.state = "EXPIRED_REFUND_UNLOCKED";
  return tradeRecord;
}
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
export const TRADE_CONTRACT_FORMAT = "monerosouk-trade-contract-v1";
export const TRADE_CONTRACT_FIELDS = [
  "tradeId",
  "offerEventId",
  "buyerNostrPub",
  "sellerNostrPub",
  "arbiterNostrPub",
  "buyerRoomPubHex",
  "sellerRoomPubHex",
  "buyerPayoutAddress",
  "sellerRefundAddress",
  "amountAtomic",
  "feeBps",
  "protocolFeeAddress",
  "arbiterFeeAddress",
  "paymentWindowSec"
];
function canonicalContract(input) {
  if (!input || typeof input !== "object") throw new Error("BAD_TRADE_CONTRACT");
  const out = {};
  for (const k of TRADE_CONTRACT_FIELDS) {
    if (!(k in input)) throw new Error(`MISSING_CONTRACT_FIELD:${k}`);
    out[k] = k === "feeBps" || k === "paymentWindowSec" ? Number(input[k]) : String(input[k]);
  }
  if (!out.tradeId || out.tradeId.length > 96 || !out.offerEventId || out.offerEventId.length > 128) throw new Error("BAD_TRADE_CONTRACT_ID");
  for (const k of ["buyerNostrPub", "sellerNostrPub", "arbiterNostrPub", "buyerRoomPubHex", "sellerRoomPubHex"]) {
    if (!/^[0-9a-f]{64}$/i.test(out[k])) throw new Error(`BAD_CONTRACT_KEY:${k}`);
    out[k] = out[k].toLowerCase();
  }
  if (out.buyerNostrPub === out.sellerNostrPub) throw new Error("CONTRACT_DUPLICATE_PARTICIPANT");
  if (out.arbiterNostrPub === out.buyerNostrPub || out.arbiterNostrPub === out.sellerNostrPub) {
    throw new Error("CONTRACT_ARBITER_SELF_DEALING");
  }
  if (out.buyerRoomPubHex === out.sellerRoomPubHex) throw new Error("CONTRACT_DUPLICATE_ROOM_KEY");
  if (!isMainnetAddress(out.buyerPayoutAddress)) throw new Error("BAD_MAINNET_ADDRESS");
  if (!isMainnetAddress(out.sellerRefundAddress)) throw new Error("BAD_MAINNET_ADDRESS");
  if (!isMainnetAddress(out.protocolFeeAddress)) throw new Error("BAD_MAINNET_ADDRESS");
  if (!isMainnetAddress(out.arbiterFeeAddress)) throw new Error("BAD_MAINNET_ADDRESS");
  if (out.protocolFeeAddress !== MAINNET_FEE_ADDRESS) throw new Error("BAD_PROTOCOL_FEE_ADDRESS");
  if (out.feeBps !== PROTOCOL_FEE_BPS_NUM) throw new Error("BAD_FEE_BPS");
  if (!/^\d{1,20}$/.test(out.amountAtomic) || BigInt(out.amountAtomic) <= 0n) throw new Error("BAD_AMOUNT_ATOMIC");
  if (BigInt(out.amountAtomic) > MAX_PROTOCOL_TRADE_PICONERO) throw new Error("TRADE_LIMIT_EXCEEDED");
  if (!Number.isInteger(out.paymentWindowSec) || out.paymentWindowSec <= 0) throw new Error("BAD_PAYMENT_WINDOW");
  return out;
}
export function canonicalTradeContract(input) {
  return canonicalContract(input);
}
export async function tradeContractDigestHex(input) {
  const c = canonicalContract(input);
  return bytesToHex(await sha256(utf8Bytes(JSON.stringify(c))));
}
async function verifyContractAddresses(c, signer) {
  for (const field of ["buyerPayoutAddress", "sellerRefundAddress", "protocolFeeAddress", "arbiterFeeAddress"]) {
    const r = await signer("VALIDATE_ADDRESS", { net: 0, address: c[field] });
    if (!r || !r.valid) throw new Error(`BAD_MAINNET_ADDRESS:${field}`);
  }
}
export async function signTradeContract({ contract, role, skHex, signer, auxHex = null }) {
  if (role !== "buyer" && role !== "seller") throw new Error("BAD_CONTRACT_SIGNER_ROLE");
  if (!/^[0-9a-f]{64}$/i.test(String(skHex || ""))) throw new Error("BAD_CONTRACT_SIGNER_KEY");
  const c = canonicalContract(contract);
  await verifyContractAddresses(c, signer);
  const digestHex = await tradeContractDigestHex(c);
  let aux = auxHex;
  if (!aux) { aux = new Uint8Array(32); globalThis.crypto.getRandomValues(aux); aux = bytesToHex(aux); }
  const out = await signer("BIP340_SIGN", { skHex, msgHex: digestHex, auxHex: aux });
  return { digestHex, sigHex: out.sigHex };
}
export async function verifyTradeContract({ contract, signatures, signer }) {
  const c = canonicalContract(contract);
  await verifyContractAddresses(c, signer);
  const digestHex = await tradeContractDigestHex(c);
  const buyerSig = signatures && (signatures.buyer || signatures.buyerSignature);
  const sellerSig = signatures && (signatures.seller || signatures.sellerSignature);
  if (!/^[0-9a-f]{128}$/i.test(String(buyerSig || ""))) throw new Error("MISSING_BUYER_CONTRACT_SIGNATURE");
  if (!/^[0-9a-f]{128}$/i.test(String(sellerSig || ""))) throw new Error("MISSING_SELLER_CONTRACT_SIGNATURE");
  const b = await signer("BIP340_VERIFY", { pubHex: c.buyerNostrPub, msgHex: digestHex, sigHex: buyerSig });
  if (!b.valid) throw new Error("BAD_BUYER_CONTRACT_SIGNATURE");
  const s = await signer("BIP340_VERIFY", { pubHex: c.sellerNostrPub, msgHex: digestHex, sigHex: sellerSig });
  if (!s.valid) throw new Error("BAD_SELLER_CONTRACT_SIGNATURE");
  return { contract: c, digestHex };
}

export function computeDualDepositEscrow({
  principalPiconero,
  depositBps = MIN_DEPOSIT_BPS,
  isTier0 = false,
  buyerPayoutAddress,
  sellerRefundAddress,
  minerFeePiconero = DEFAULT_MINER_FEE_PICONERO,
  feeAddress = PROTOCOL_FEE_ADDRESS
}) {
  const P = BigInt(principalPiconero);
  const minerFee = BigInt(minerFeePiconero);
  if (P > MAX_PROTOCOL_TRADE_PICONERO) throw new Error("TRADE_LIMIT_EXCEEDED");
  assertMainnetAddress(buyerPayoutAddress);
  assertMainnetAddress(sellerRefundAddress);
  if (feeAddress !== PROTOCOL_FEE_ADDRESS) throw new Error("BAD_FEE_ADDRESS");
  if (P <= minerFee) throw new Error("PRINCIPAL_BELOW_MINER_FEE");
  const tier0 = Boolean(isTier0);
  let sellerDepositBps;
  let buyerDepositBps;
  let paymentWindowMins;
  if (tier0) {
    if (P > TIER0_MAX_PICONERO) throw new Error("TIER0_CAP_EXCEEDED: max 0.15 XMR for 0% buyer deposit.");
    sellerDepositBps = TIER0_SELLER_DEPOSIT_BPS;
    buyerDepositBps = 0;
    paymentWindowMins = TIER0_WINDOW_MINS;
  } else {
    const bps = Number(depositBps);
    if (!Number.isInteger(bps) || bps < MIN_DEPOSIT_BPS || bps > MAX_DEPOSIT_BPS) {
      throw new Error("DEPOSIT_BPS_OUT_OF_RANGE: must be 1500..3000 (15%-30%).");
    }
    sellerDepositBps = bps;
    buyerDepositBps = bps;
    paymentWindowMins = 90;
  }
  const sellerDepositAtomic = (P * BigInt(sellerDepositBps)) / 10_000n;
  const buyerDepositAtomic = (P * BigInt(buyerDepositBps)) / 10_000n;
  const sellerFundingAtomic = P + sellerDepositAtomic;
  const buyerFundingAtomic = buyerDepositAtomic;
  const totalEscrowAtomic = sellerFundingAtomic + buyerFundingAtomic;
  const protocolFeeAtomic = (P * PROTOCOL_FEE_BPS) / 10_000n;
  if (protocolFeeAtomic <= 0n) throw new Error("PROTOCOL_FEE_ZERO");
  const happyBuyerNet = P + buyerDepositAtomic - protocolFeeAtomic - minerFee;
  if (happyBuyerNet <= 0n) throw new Error("NET_OUTPUT_NON_POSITIVE");
  return {
    isTier0: tier0,
    maxOpenTrades: tier0 ? 1 : null,
    paymentWindowMins,
    principalPiconero: P,
    sellerDepositBps,
    buyerDepositBps,
    sellerDepositAtomic,
    buyerDepositAtomic,
    sellerFundingAtomic,
    buyerFundingAtomic,
    totalEscrowAtomic,
    protocolFeeAtomic,
    feeBps: PROTOCOL_FEE_BPS_NUM,
    feeAddress,
    minerFeePiconero: minerFee,
    plans: {
      happyRelease: {
        coalition: [1, 2],
        primaryRecipient: buyerPayoutAddress,
        primaryAmount: happyBuyerNet,
        secondaryRecipient: sellerRefundAddress,
        secondaryAmount: sellerDepositAtomic,
        feeAddress,
        feeBps: PROTOCOL_FEE_BPS_NUM,
        feeBaseAmount: P,
        feeAmount: protocolFeeAtomic
      },
      disputeBuyerWins: {
        coalition: [1, 3],
        primaryRecipient: buyerPayoutAddress,
        primaryAmount: totalEscrowAtomic - protocolFeeAtomic - minerFee,
        secondaryRecipient: "",
        secondaryAmount: 0n,
        feeAddress,
        feeBps: PROTOCOL_FEE_BPS_NUM,
        feeBaseAmount: P,
        feeAmount: protocolFeeAtomic
      },
      disputeSellerWins: {
        coalition: [2, 3],
        primaryRecipient: sellerRefundAddress,
        primaryAmount: totalEscrowAtomic - protocolFeeAtomic - minerFee,
        secondaryRecipient: "",
        secondaryAmount: 0n,
        feeAddress,
        feeBps: PROTOCOL_FEE_BPS_NUM,
        feeBaseAmount: P,
        feeAmount: protocolFeeAtomic
      },
      preFiatCancel: {
        coalition: [2, 3],
        primaryRecipient: sellerRefundAddress,
        primaryAmount: sellerFundingAtomic - minerFee,
        secondaryRecipient: buyerDepositAtomic > 0n ? buyerPayoutAddress : "",
        secondaryAmount: buyerDepositAtomic,
        feeAddress: "",
        feeBps: 0,
        feeBaseAmount: 0n,
        feeAmount: 0n
      }
    }
  };
}

export const DUAL_DEPOSIT_CONTRACT_FORMAT = "monerosouk-trade-contract-v2";
export const DUAL_DEPOSIT_CONTRACT_FIELDS = [
  ...TRADE_CONTRACT_FIELDS,
  "sellerDepositAtomic",
  "buyerDepositAtomic",
  "depositBps",
  "isTier0"
];

export function canonicalDualDepositContract(input) {
  const base = canonicalContract(input);
  const isTier0 = Boolean(input.isTier0);
  const depositBps = Number(input.depositBps ?? (isTier0 ? TIER0_SELLER_DEPOSIT_BPS : MIN_DEPOSIT_BPS));
  const escrow = computeDualDepositEscrow({
    principalPiconero: BigInt(base.amountAtomic),
    depositBps,
    isTier0,
    buyerPayoutAddress: base.buyerPayoutAddress,
    sellerRefundAddress: base.sellerRefundAddress,
    feeAddress: base.protocolFeeAddress
  });
  const sellerDepositAtomic = String(input.sellerDepositAtomic ?? escrow.sellerDepositAtomic.toString());
  const buyerDepositAtomic = String(input.buyerDepositAtomic ?? escrow.buyerDepositAtomic.toString());
  if (sellerDepositAtomic !== escrow.sellerDepositAtomic.toString()) throw new Error("BAD_SELLER_DEPOSIT_ATOMIC");
  if (buyerDepositAtomic !== escrow.buyerDepositAtomic.toString()) throw new Error("BAD_BUYER_DEPOSIT_ATOMIC");
  if (isTier0 && base.paymentWindowSec > TIER0_WINDOW_MINS * 60) throw new Error("BAD_TIER0_WINDOW");
  return {
    ...base,
    sellerDepositAtomic,
    buyerDepositAtomic,
    depositBps: escrow.sellerDepositBps,
    isTier0
  };
}

export async function dualDepositContractDigestHex(input) {
  const c = canonicalDualDepositContract(input);
  return bytesToHex(await sha256(utf8Bytes(JSON.stringify(c))));
}

export async function signDualDepositContract({ contract, role, skHex, signer, auxHex = null }) {
  if (role !== "buyer" && role !== "seller") throw new Error("BAD_CONTRACT_SIGNER_ROLE");
  if (!/^[0-9a-f]{64}$/i.test(String(skHex || ""))) throw new Error("BAD_CONTRACT_SIGNER_KEY");
  const c = canonicalDualDepositContract(contract);
  await verifyContractAddresses(c, signer);
  const digestHex = await dualDepositContractDigestHex(c);
  let aux = auxHex;
  if (!aux) { aux = new Uint8Array(32); globalThis.crypto.getRandomValues(aux); aux = bytesToHex(aux); }
  const out = await signer("BIP340_SIGN", { skHex, msgHex: digestHex, auxHex: aux });
  return { contract: c, digestHex, sigHex: out.sigHex };
}

export async function verifyDualDepositContract({ contract, signatures, signer }) {
  const c = canonicalDualDepositContract(contract);
  await verifyContractAddresses(c, signer);
  const digestHex = await dualDepositContractDigestHex(c);
  const buyerSig = signatures && (signatures.buyer || signatures.buyerSignature);
  const sellerSig = signatures && (signatures.seller || signatures.sellerSignature);
  if (!/^[0-9a-f]{128}$/i.test(String(buyerSig || ""))) throw new Error("MISSING_BUYER_CONTRACT_SIGNATURE");
  if (!/^[0-9a-f]{128}$/i.test(String(sellerSig || ""))) throw new Error("MISSING_SELLER_CONTRACT_SIGNATURE");
  const b = await signer("BIP340_VERIFY", { pubHex: c.buyerNostrPub, msgHex: digestHex, sigHex: buyerSig });
  if (!b.valid) throw new Error("BAD_BUYER_CONTRACT_SIGNATURE");
  const s = await signer("BIP340_VERIFY", { pubHex: c.sellerNostrPub, msgHex: digestHex, sigHex: sellerSig });
  if (!s.valid) throw new Error("BAD_SELLER_CONTRACT_SIGNATURE");
  return { contract: c, digestHex };
}

export function isDualDepositContract(input) {
  return Boolean(
    input &&
    typeof input === "object" &&
    ("depositBps" in input || "sellerDepositAtomic" in input || "buyerDepositAtomic" in input || "isTier0" in input)
  );
}

export function canonicalAnyTradeContract(input) {
  return isDualDepositContract(input) ? canonicalDualDepositContract(input) : canonicalTradeContract(input);
}

export async function anyTradeContractDigestHex(input) {
  return isDualDepositContract(input) ? dualDepositContractDigestHex(input) : tradeContractDigestHex(input);
}

export async function verifyAnyTradeContract({ contract, signatures, signer }) {
  return isDualDepositContract(contract)
    ? verifyDualDepositContract({ contract, signatures, signer })
    : verifyTradeContract({ contract, signatures, signer });
}

export const BISQ_FIRST_TRADE_MIN_USD = 50;
export const BISQ_FIRST_TRADE_MAX_USD = 80;
export const BISQ_FULL_LIMIT_WAIT_SEC = 7 * 86400;
export const STANDARD_BANK_ARRIVAL_SEC = 5 * 86400;
export const INSTANT_BANK_ARRIVAL_SEC = 3600;
export const REVERSIBLE_CLAWBACK_HOLD_SEC = 4 * 86400;
export const ALLOWED_TAKER_COMMIT_WINDOWS_MIN = Object.freeze([30, 60, 240, 720, 1440]);

export function normalizeCustomRailName(rawName) {
  const cleaned = String(rawName || "")
    .replace(/[\u0000-\u001f<>]/g, " ")
    .replace(/^(?:(?:CUSTOM|OTHER)\s*:\s*)+/i, "")
    .toUpperCase()
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length < 2 || cleaned.length > 40) {
    throw new Error("CUSTOM_RAIL_NAME_INVALID");
  }
  return cleaned;
}

export function friendlyXmrValidationError(codeOrMsg, maxXmr = MAX_PROTOCOL_TRADE_XMR) {
  const m = String(codeOrMsg || "");
  if (m === "XMR_PRECISION_OR_FORMAT_INVALID") {
    return "Enter a plain decimal Monero amount with up to 8 decimal places (for example, 0.125).";
  }
  if (m === "XMR_AMOUNT_OUT_OF_RANGE") {
    return `Enter a Monero amount above 0 and up to ${maxXmr} XMR.`;
  }
  if (m === "WHOLE_FIAT_AMOUNT_BAD_FOR_PRIVACY") {
    return "Avoid XMR amounts that equal whole round fiat numbers (bad for privacy). Adjust the last decimal slightly.";
  }
  return m;
}

export function formatMarginSentence(marginBps, templates = {}) {
  const bps = Number(marginBps || 0);
  if (!Number.isFinite(bps)) throw new Error("INVALID_MARGIN_BPS");
  if (bps === 0) return String(templates.market || "market");
  const absPct = (Math.abs(bps) / 100).toFixed(1).replace(/\.0$/, "");
  if (bps < 0) {
    const tpl = String(templates.discount || "-{pct}% discount");
    return tpl.replace("{pct}", absPct);
  }
  const tpl = String(templates.markup || "{pct}% markup");
  return tpl.replace("{pct}", absPct);
}

export function isWholeRoundFiatAmount(amount, decimals = 2) {
  const val = Number(amount);
  if (!Number.isFinite(val) || val <= 0) return false;
  if (decimals > 0) {
    const isInt = Math.abs(val - Math.round(val)) < 1e-9;
    return isInt && Math.round(val) % 10 === 0;
  }
  return Math.round(val) % 100 === 0;
}

export function validateTradeXmrInput(rawXmr, {
  spotFiatRate = null,
  fiatDecimals = 2,
  maxXmr = MAX_PROTOCOL_TRADE_XMR,
  rejectWholeFiat = false
} = {}) {
  const str = String(rawXmr ?? "").trim();
  if (!/^\d+(?:\.\d{1,8})?$/.test(str)) {
    throw new Error("XMR_PRECISION_OR_FORMAT_INVALID");
  }
  const xmr = Number(str);
  if (!(xmr > 0) || xmr > maxXmr) {
    throw new Error("XMR_AMOUNT_OUT_OF_RANGE");
  }
  let estimatedFiat = null;
  if (spotFiatRate != null && Number(spotFiatRate) > 0) {
    estimatedFiat = Number((xmr * Number(spotFiatRate)).toFixed(fiatDecimals));
    if (rejectWholeFiat && isWholeRoundFiatAmount(estimatedFiat, fiatDecimals)) {
      throw new Error("WHOLE_FIAT_AMOUNT_BAD_FOR_PRIVACY");
    }
  }
  return { xmr, atomic: BigInt(Math.round(xmr * 1e8)) * 10_000n, estimatedFiat };
}

export function evaluateBisqTradeLimit({
  amountXmr,
  xmrUsdRate,
  settledTradesCount = 0,
  firstTradeSettledAtUnix = null,
  nowUnixSec = Math.floor(Date.now() / 1000)
}) {
  const xmr = Number(amountXmr);
  const usdRate = Number(xmrUsdRate);
  if (!(xmr > 0) || xmr > MAX_PROTOCOL_TRADE_XMR) {
    return { allowed: false, reason: "EXCEEDS_BETA_1_XMR_CAP", maxAllowedXmr: MAX_PROTOCOL_TRADE_XMR };
  }
  const firstCapXmr = usdRate > 0
    ? Math.min(MAX_PROTOCOL_TRADE_XMR, Number((BISQ_FIRST_TRADE_MAX_USD / usdRate).toFixed(6)))
    : 0.3;
  if (Number(settledTradesCount) === 0) {
    if (xmr > firstCapXmr + 1e-9) {
      return {
        allowed: false,
        reason: "FIRST_TRADE_CAP_EXCEEDED",
        maxAllowedXmr: firstCapXmr,
        targetUsdRange: [BISQ_FIRST_TRADE_MIN_USD, BISQ_FIRST_TRADE_MAX_USD]
      };
    }
    return { allowed: true, tier: "FIRST_TRADE", maxAllowedXmr: firstCapXmr };
  }
  const firstTs = Number(firstTradeSettledAtUnix || 0);
  const elapsed = firstTs > 0 ? Math.max(0, Number(nowUnixSec) - firstTs) : 0;
  if (elapsed < BISQ_FULL_LIMIT_WAIT_SEC) {
    const remainingSec = BISQ_FULL_LIMIT_WAIT_SEC - elapsed;
    if (xmr > firstCapXmr + 1e-9) {
      return {
        allowed: false,
        reason: "SEVEN_DAY_AGING_ACTIVE",
        maxAllowedXmr: firstCapXmr,
        remainingWaitSec: remainingSec
      };
    }
    return { allowed: true, tier: "AGING_7D", maxAllowedXmr: firstCapXmr, remainingWaitSec: remainingSec };
  }
  return { allowed: true, tier: "FULL_BETA_1_XMR", maxAllowedXmr: MAX_PROTOCOL_TRADE_XMR };
}

export const EXACT_DIRECT_ANON_RAILS = Object.freeze(new Set([
  "CASH_IN_PERSON", "CASH IN PERSON", "CASH IN PERSON (BALI / JAKARTA)",
  "CASH IN PERSON (TH)", "CASH IN PERSON (TOKYO / OSAKA)",
  "CARDLESS", "CARDLESS ATM", "CARDLESS_ATM",
  "BITCOIN CASH ON-CHAIN", "BITCOIN LIGHTNING", "BITCOIN ON-CHAIN",
  "ETHEREUM / L2", "LITECOIN ON-CHAIN", "USDC (ON-CHAIN / L2)",
  "USDT-ARBITRUM", "USDT-ERC20", "USDT-LIQUID", "USDT-POLYGON", "USDT-TRC20",
  "USDT", "USDC", "BTC", "LTC", "ETH", "BCH", "LIGHTNING"
]));

export const EXACT_MAIL_ANON_RAILS = Object.freeze(new Set([
  "CASH_BY_MAIL", "CASH BY MAIL", "CASH BY MAIL (TRACKED)",
  "CASH IN PERSON / BY MAIL (EU)", "GOLD BULLION (TRACKED MAIL)", "SILVER BULLION (TRACKED MAIL)"
]));

export function normalizeRailToken(railIdOrName) {
  return String(railIdOrName || "")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/[a-z]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 32));
}

export function isExactAnonymousRail(railIdOrName) {
  const token = normalizeRailToken(railIdOrName);
  if (!token || token.startsWith("CUSTOM:")) return false;
  return EXACT_DIRECT_ANON_RAILS.has(token) || EXACT_MAIL_ANON_RAILS.has(token);
}

export function getRailTimingPolicy(railIdOrName) {
  const token = normalizeRailToken(railIdOrName);
  if (token && !token.startsWith("CUSTOM:")) {
    if (EXACT_MAIL_ANON_RAILS.has(token)) {
      const arrival = 10 * 86400;
      return {
        isReversible: false,
        requiresNameMatch: false,
        arrivalWindowSec: arrival,
        clawbackHoldSec: 0,
        totalMaxWindowSec: arrival
      };
    }
    if (EXACT_DIRECT_ANON_RAILS.has(token)) {
      const arrival = 90 * 60;
      return {
        isReversible: false,
        requiresNameMatch: false,
        arrivalWindowSec: arrival,
        clawbackHoldSec: 0,
        totalMaxWindowSec: arrival
      };
    }
    if (token === "SEPA_INSTANT" || token === "SEPA INSTANT") {
      return {
        isReversible: true,
        requiresNameMatch: true,
        arrivalWindowSec: INSTANT_BANK_ARRIVAL_SEC,
        clawbackHoldSec: REVERSIBLE_CLAWBACK_HOLD_SEC,
        totalMaxWindowSec: INSTANT_BANK_ARRIVAL_SEC + REVERSIBLE_CLAWBACK_HOLD_SEC
      };
    }
  }
  return {
    isReversible: true,
    requiresNameMatch: true,
    arrivalWindowSec: STANDARD_BANK_ARRIVAL_SEC,
    clawbackHoldSec: REVERSIBLE_CLAWBACK_HOLD_SEC,
    totalMaxWindowSec: STANDARD_BANK_ARRIVAL_SEC + REVERSIBLE_CLAWBACK_HOLD_SEC
  };
}

export function paymentWindowSec(trade, fallback = 5400) {
  const seconds = Math.max(60, trade.winMins ? Number(trade.winMins) * 60 : fallback);
  return trade.isTier0 ? Math.min(seconds, TIER0_WINDOW_MINS * 60) : seconds;
}

export function activateTwoStagePaymentWindow(tradeRecord, nowUnixSec, railIdOrName) {
  const rawLabel = String(railIdOrName ?? tradeRecord?.rail?.name ?? tradeRecord?.rail ?? "");
  const effLabel = tradeRecord?.isCustomRail && !normalizeRailToken(rawLabel).startsWith("CUSTOM:")
    ? `CUSTOM: ${rawLabel}`
    : rawLabel;
  const derived = getRailTimingPolicy(effLabel);
  const prev = tradeRecord?.railTimingPolicy;
  const policy = (prev && prev.isReversible && !derived.isReversible) ? prev : derived;
  const rec = activatePaymentWindow(tradeRecord, nowUnixSec, policy.arrivalWindowSec / 60);
  rec.railTimingPolicy = policy;
  rec.arrivalDeadlineUnix = rec.paymentDeadlineUnix;
  // The starter cap governs marking payment sent. Allow the full rail window for delivery.
  if (rec.isTier0) {
    const windowSec = Math.min(rec.contract?.paymentWindowSec ?? paymentWindowSec(rec), TIER0_WINDOW_MINS * 60);
    rec.paymentDeadlineUnix = rec.confirmedAtUnix + windowSec;
  }
  rec.holdReleaseUnix = null;
  return rec;
}

export function flagPrePaymentNameMismatch(tradeRecord, nowUnixSec, actorRole, note = "") {
  if (tradeRecord.state !== "DEPOSIT_LOCKED_10_CONFS") {
    throw new Error("MISMATCH_FLAG_ONLY_BEFORE_FIAT_SENT");
  }
  tradeRecord.state = "PRE_PAYMENT_NAME_MISMATCH";
  tradeRecord.mismatchFlaggedAtUnix = Number(nowUnixSec);
  tradeRecord.mismatchFlaggedBy = String(actorRole || "UNKNOWN");
  tradeRecord.mismatchNote = String(note || "").slice(0, 200);
  tradeRecord.cancelLocked = true;
  return tradeRecord;
}

export function resolvePrePaymentNameMismatch(tradeRecord, nowUnixSec, sellerDecision) {
  if (tradeRecord.state !== "PRE_PAYMENT_NAME_MISMATCH") {
    throw new Error("NO_PRE_PAYMENT_MISMATCH_ACTIVE");
  }
  const decision = String(sellerDecision || "").toUpperCase();
  if (decision === "RETURN_DEPOSIT") {
    tradeRecord.state = "MUTUAL_REFUND_READY";
    tradeRecord.mismatchResolution = "RETURN_DEPOSIT";
    tradeRecord.cancelLocked = false;
  } else if (decision === "CLAIM_DEPOSIT") {
    tradeRecord.state = "SELLER_DEPOSIT_CLAIM_READY";
    tradeRecord.mismatchResolution = "CLAIM_DEPOSIT";
  } else {
    throw new Error("INVALID_MISMATCH_DECISION");
  }
  tradeRecord.mismatchResolvedAtUnix = Number(nowUnixSec);
  return tradeRecord;
}

export function markFiatReceivedStartHold(tradeRecord, nowUnixSec, actorRole = null, {
  nameMatchConfirmed = false, verifiedPeerReceipt = false
} = {}) {
  if (tradeRecord.state !== "DEPOSIT_LOCKED_10_CONFS" && tradeRecord.state !== "FIAT_MARKED_SENT") {
    throw new Error(`INVALID_TRANSITION: Cannot mark funds received from [${tradeRecord.state}].`);
  }
  const role = actorRole ?? tradeRecord.ceremony?.roleIndex ?? tradeRecord.roleIndex ?? null;
  if (role == null || (Number(role) !== 2 && String(role).toUpperCase() !== "SELLER")) {
    throw new Error("ONLY_SELLER_CAN_CONFIRM_FUNDS_RECEIVED");
  }
  const now = Number(nowUnixSec);
  const arrivalDeadline = Number(tradeRecord.arrivalDeadlineUnix ?? tradeRecord.paymentDeadlineUnix);
  // A verified seller receipt was already subject to the seller's local arrival window.
  if (!verifiedPeerReceipt && Number.isFinite(arrivalDeadline) && now > arrivalDeadline) {
    throw new Error("FUNDS_ARRIVAL_WINDOW_EXPIRED");
  }
  const policy = tradeRecord.railTimingPolicy || getRailTimingPolicy(tradeRecord.rail || "");
  if (policy.requiresNameMatch && nameMatchConfirmed !== true) {
    throw new Error("SELLER_NAME_MATCH_CONFIRMATION_REQUIRED");
  }
  tradeRecord.fiatReceivedAtUnix = now;
  tradeRecord.nameMatchConfirmed = Boolean(nameMatchConfirmed);
  tradeRecord.cancelLocked = true;
  if (policy.clawbackHoldSec > 0) {
    tradeRecord.state = "FIAT_RECEIVED_HOLD_ACTIVE";
    tradeRecord.holdReleaseUnix = now + policy.clawbackHoldSec;
  } else {
    tradeRecord.state = "FIAT_RECEIVED_READY_TO_RELEASE";
    tradeRecord.holdReleaseUnix = now;
  }
  return tradeRecord;
}

export function evaluateHoldAndDisputeGate(tradeRecord, nowUnixSec = Math.floor(Date.now() / 1000)) {
  const now = Number(nowUnixSec);
  const arrivalDeadline = Number(tradeRecord.arrivalDeadlineUnix ?? tradeRecord.paymentDeadlineUnix ?? 0);
  const holdRelease = tradeRecord.holdReleaseUnix != null ? Number(tradeRecord.holdReleaseUnix) : null;
  const timer1RemainingSec = arrivalDeadline > 0 && tradeRecord.fiatReceivedAtUnix == null
    ? Math.max(0, arrivalDeadline - now)
    : 0;
  const timer2RemainingSec = holdRelease != null ? Math.max(0, holdRelease - now) : null;
  const holdActive = timer2RemainingSec != null && timer2RemainingSec > 0;
  const fundsReceived = tradeRecord.fiatReceivedAtUnix != null;
  const arrivalElapsed = arrivalDeadline > 0 && now > arrivalDeadline;
  const buyerSilenceEscalation = !fundsReceived
    && tradeRecord.state === "FIAT_MARKED_SENT"
    && arrivalElapsed;
  return {
    fundsReceived,
    timer1RemainingSec,
    timer2RemainingSec,
    holdActive,
    sellerCanRelease: fundsReceived || tradeRecord.state === "FIAT_MARKED_SENT",
    sellerEarlyTrustWarning: holdActive,
    buyerInformedSellerAdvisedToHold: holdActive,
    buyerCanOpenNonReleaseDispute: fundsReceived ? !holdActive : buyerSilenceEscalation,
    buyerSilenceEscalation
  };
}

// Pre-fiat refund states. The zero-fee refund is the only designed exit and the
// arbiter is its second signer, so either party must be able to reach the arbiter
// from here (the refund ceremony itself has no arbiter-side trigger).
export function canOpenRefundDispute(tradeRecord, nowUnixSec = Math.floor(Date.now() / 1000)) {
  const st = tradeRecord?.state;
  if (st === "EXPIRED_REFUND_UNLOCKED" || st === "MUTUAL_REFUND_READY") return true;
  // After a name mismatch the seller holds the only exit; once the arrival window
  // has elapsed without a seller decision, the buyer may ask the arbiter instead.
  if (st !== "PRE_PAYMENT_NAME_MISMATCH") return false;
  const arrival = Number(tradeRecord.arrivalDeadlineUnix ?? tradeRecord.paymentDeadlineUnix ?? 0);
  return arrival > 0 && Number(nowUnixSec) > arrival;
}

// The arbiter's RETURN_DEPOSITS ruling is the no-fault decision the seller would
// otherwise make by resolving the name mismatch: it moves the trade to
// MUTUAL_REFUND_READY so the existing zero-fee refund ceremony can run.
export function applyReturnDepositsRuling(tradeRecord, ruling, nowUnixSec) {
  if (!ruling || ruling.planKind !== "RETURN_DEPOSITS") throw new Error("RETURN_DEPOSITS_RULING_REQUIRED");
  const st = tradeRecord?.state;
  if (st === "PRE_PAYMENT_NAME_MISMATCH") {
    tradeRecord.state = "MUTUAL_REFUND_READY";
    tradeRecord.mismatchResolution = "RETURN_DEPOSIT";
    tradeRecord.mismatchResolvedAtUnix = Number(nowUnixSec);
    tradeRecord.cancelLocked = false;
  } else if (st !== "MUTUAL_REFUND_READY" && st !== "EXPIRED_REFUND_UNLOCKED") {
    throw new Error(`INVALID_TRANSITION: Cannot apply a refund ruling from [${st}].`);
  }
  tradeRecord.refundRulingAtUnix = Number(nowUnixSec);
  return tradeRecord;
}

export function sortCurrenciesByOfferCount(currencyCodes = [], activeOffers = []) {
  const counts = new Map();
  for (const c of currencyCodes) counts.set(String(c).toUpperCase(), 0);
  for (const o of activeOffers || []) {
    if (!o || !o.currency) continue;
    const cur = String(o.currency).toUpperCase();
    counts.set(cur, (counts.get(cur) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => (b[1] - a[1]) || a[0].localeCompare(b[0], "en"))
    .map(([code, count]) => ({ code, count }));
}

export function sortRailsByOfferCount(baseRails = [], activeOffers = []) {
  const counts = new Map();
  for (const r of baseRails) {
    const label = String(r || "").trim();
    if (label) counts.set(label, 0);
  }
  for (const o of activeOffers || []) {
    const list = Array.isArray(o?.rails) && o.rails.length ? o.rails : (o?.rail ? [o.rail] : []);
    for (const raw of list) {
      let key;
      try {
        key = o?.isCustomRail ? normalizeCustomRailName(raw) : String(raw || "").trim();
      } catch (_) {
        continue;
      }
      if (!key) continue;
      counts.set(key, (counts.get(key) || 0) + 1);
    }
  }
  return [...counts.entries()]
    .sort((a, b) => (b[1] - a[1]) || a[0].localeCompare(b[0], "en"))
    .map(([rail, count]) => ({ rail, count }));
}
