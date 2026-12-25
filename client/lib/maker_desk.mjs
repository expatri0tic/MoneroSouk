import {
  MAINNET_FEE_ADDRESS,
  PROTOCOL_FEE_BPS,
  MIN_DEPOSIT_BPS,
  MAX_DEPOSIT_BPS,
  normalizeCustomRailName
} from "./protocol.mjs";
import { formatAnonNym } from "./identity.mjs";
import { buildNip69OrderTemplate } from "./nostr_transport.mjs";
import { DEFAULT_SENTINEL_PUBKEY, KIND_TRADE_RECEIPT } from "./nostr_client.mjs";

export const MAX_TESTIMONIAL_CHARS = 200;

export function sanitizeTestimonialText(rawText) {
  const clean = String(rawText || "")
    .replace(/[\u0000-\u001f<>]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (clean.length > MAX_TESTIMONIAL_CHARS) {
    throw new Error("TESTIMONIAL_TOO_LONG");
  }
  return clean;
}

export class MakerLiquidityDesk {
  constructor({
    maxOpenXmr = 1,
    securityDepositBps = MIN_DEPOSIT_BPS,
    allowFirstBuyZeroDeposit = false,
    rows = []
  } = {}) {
    this.maxOpenXmr = Math.max(0.01, Number(maxOpenXmr || 1));
    this.setDepositBps(securityDepositBps);
    this.allowFirstBuyZeroDeposit = Boolean(allowFirstBuyZeroDeposit);
    this.rows = [];
    this.activeReservations = new Map();
    this.collapsedGroups = new Set();
    for (const row of rows) this.addRow(row);
  }
  setDepositBps(bps) {
    const v = Number(bps);
    if (!Number.isInteger(v) || v < MIN_DEPOSIT_BPS || v > MAX_DEPOSIT_BPS) {
      throw new Error("DEPOSIT_BPS_OUT_OF_RANGE");
    }
    this.securityDepositBps = v;
  }
  addRow({
    id,
    offerGroupId = null,
    side = "MAKER_SELLS_XMR",
    currency,
    rails = [],
    isCustomRail = false,
    customDetails = "",
    marginBps = 150,
    pricingMode = "FLOATING_SPOT",
    floorPriceFiat = null,
    ceilingPriceFiat = null,
    amountMin = 50,
    amountMax = 1000,
    minSettledTrades = 0,
    minAccountAgeDays = 0,
    operatingHours = "Always available",
    timezone = "UTC",
    offerLifespanSec = 604800
  }) {
    const cur = String(currency || "").toUpperCase().trim();
    if (!cur) throw new Error("DESK_ROW_CURRENCY_REQUIRED");
    const normSide = String(side).includes("BUY") ? "MAKER_BUYS_XMR" : "MAKER_SELLS_XMR";
    const rawRails = (Array.isArray(rails) ? rails : [rails]).map((r) => String(r || "").trim()).filter(Boolean);
    const pm = [...new Set(rawRails.map((r) => (isCustomRail ? normalizeCustomRailName(r) : r)))];
    if (!pm.length) throw new Error("DESK_ROW_RAIL_REQUIRED");
    for (const candidate of pm) {
      const key = candidate.toUpperCase();
      for (const existing of this.rows) {
        if (existing.paused) continue;
        if (existing.side === normSide && existing.currency === cur) {
          if (existing.rails.some((er) => er.toUpperCase() === key)) {
            throw new Error(`DUPLICATE_OFFER_CORRIDOR:${normSide}:${cur}:${candidate}`);
          }
        }
      }
    }
    const min = Number(amountMin);
    const max = Number(amountMax);
    if (!(min > 0) || !(max >= min)) throw new Error("INVALID_OFFER_RANGE");
    const rowId = String(id || `DESK-${cur}-${this.rows.length + 1}`);
    const row = {
      id: rowId,
      offerGroupId: String(offerGroupId || `GRP-${rowId}`),
      side: normSide,
      currency: cur,
      rails: pm,
      isCustomRail: Boolean(isCustomRail),
      customDetails: String(customDetails || "").slice(0, 500),
      marginBps: Number(marginBps || 0),
      pricingMode: String(pricingMode || "FLOATING_SPOT"),
      floorPriceFiat: floorPriceFiat != null && floorPriceFiat !== "" ? Number(floorPriceFiat) : null,
      ceilingPriceFiat: ceilingPriceFiat != null && ceilingPriceFiat !== "" ? Number(ceilingPriceFiat) : null,
      amountMin: min,
      amountMax: max,
      minSettledTrades: Math.max(0, Number(minSettledTrades || 0)),
      minAccountAgeDays: Math.max(0, Number(minAccountAgeDays || 0)),
      operatingHours: String(operatingHours || "Always available"),
      timezone: String(timezone || "UTC"),
      offerLifespanSec: Math.max(300, Number(offerLifespanSec || 604800)),
      paused: false
    };
    this.rows.push(row);
    return row;
  }
  setRowPaused(rowId, paused = true) {
    const hit = this.rows.find((r) => r.id === rowId);
    if (!hit) throw new Error("OFFER_ROW_NOT_FOUND");
    hit.paused = Boolean(paused);
    return hit;
  }
  removeRow(rowId) {
    const idx = this.rows.findIndex((r) => r.id === rowId);
    if (idx >= 0) this.rows.splice(idx, 1);
  }
  reservedXmr() {
    let sum = 0;
    for (const v of this.activeReservations.values()) sum += v;
    return sum;
  }
  availableXmr() {
    return Math.max(0, Number((this.maxOpenXmr - this.reservedXmr()).toFixed(8)));
  }
  reserveTrade(tradeId, xmrAmount, offerGroupId = null) {
    const tid = String(tradeId || "").trim();
    const amt = Number(xmrAmount);
    if (!tid || !(amt > 0)) throw new Error("BAD_RESERVATION");
    if (offerGroupId && this.collapsedGroups.has(String(offerGroupId))) {
      throw new Error("OFFER_GROUP_ALREADY_TAKEN");
    }
    if (this.activeReservations.has(tid)) return this.availableXmr();
    if (this.reservedXmr() + amt > this.maxOpenXmr + 1e-9) {
      throw new Error("MAKER_POOL_CAPACITY_EXCEEDED");
    }
    this.activeReservations.set(tid, amt);
    if (offerGroupId) this.collapsedGroups.add(String(offerGroupId));
    return this.availableXmr();
  }
  releaseReservation(tradeId, offerGroupId = null) {
    this.activeReservations.delete(String(tradeId || "").trim());
    if (offerGroupId) this.collapsedGroups.delete(String(offerGroupId));
    return this.availableXmr();
  }
  buildOrderTemplates({ arbiterPubHex = DEFAULT_SENTINEL_PUBKEY, splitByRail = false } = {}) {
    const lockedXmrToPost = 0;
    const activeRows = this.rows.filter((r) => !r.paused && !this.collapsedGroups.has(r.offerGroupId));
    const templates = [];
    for (const row of activeRows) {
      if (splitByRail && row.rails.length > 1) {
        row.rails.forEach((singleRail, idx) => {
          templates.push(buildNip69OrderTemplate({
            offerId: `${row.id}-R${idx + 1}`,
            offerGroupId: row.offerGroupId,
            side: row.side,
            currency: row.currency,
            rails: [singleRail],
            isCustomRail: row.isCustomRail,
            customDetails: row.customDetails,
            amountMin: row.amountMin,
            amountMax: row.amountMax,
            marginBps: row.marginBps,
            pricingMode: row.pricingMode,
            floorPriceFiat: row.floorPriceFiat,
            ceilingPriceFiat: row.ceilingPriceFiat,
            depositBps: this.securityDepositBps,
            allowFirstBuyZeroDeposit: this.allowFirstBuyZeroDeposit && row.side === "MAKER_SELLS_XMR",
            minSettledTrades: row.minSettledTrades,
            minAccountAgeDays: row.minAccountAgeDays,
            operatingHours: row.operatingHours,
            timezone: row.timezone,
            offerLifespanSec: row.offerLifespanSec,
            arbiterPubHex
          }));
        });
      } else {
        templates.push(buildNip69OrderTemplate({
          offerId: row.id,
          offerGroupId: row.offerGroupId,
          side: row.side,
          currency: row.currency,
          rails: row.rails,
          isCustomRail: row.isCustomRail,
          customDetails: row.customDetails,
          amountMin: row.amountMin,
          amountMax: row.amountMax,
          marginBps: row.marginBps,
          pricingMode: row.pricingMode,
          floorPriceFiat: row.floorPriceFiat,
          ceilingPriceFiat: row.ceilingPriceFiat,
          depositBps: this.securityDepositBps,
          allowFirstBuyZeroDeposit: this.allowFirstBuyZeroDeposit && row.side === "MAKER_SELLS_XMR",
          minSettledTrades: row.minSettledTrades,
          minAccountAgeDays: row.minAccountAgeDays,
          operatingHours: row.operatingHours,
          timezone: row.timezone,
          offerLifespanSec: row.offerLifespanSec,
          arbiterPubHex
        }));
      }
    }
    return {
      lockedXmrToPost,
      availableXmr: this.availableXmr(),
      templates
    };
  }
}

export function collapseOfferGroupFromBook(offers = [], acceptedOfferOrGroupId) {
  const groupId = typeof acceptedOfferOrGroupId === "string"
    ? acceptedOfferOrGroupId
    : acceptedOfferOrGroupId?.offerGroupId;
  const offerId = typeof acceptedOfferOrGroupId === "object" ? acceptedOfferOrGroupId?.offerId : null;
  const makerPub = typeof acceptedOfferOrGroupId === "object" ? acceptedOfferOrGroupId?.pubkey : null;
  return (offers || []).filter((o) => {
    if (!o) return false;
    if (offerId && o.offerId === offerId) return false;
    if (groupId && o.offerGroupId === groupId && (!makerPub || o.pubkey === makerPub)) return false;
    return true;
  });
}

export function buildSignedTradeReceiptTemplate({
  contractDigestHex,
  contractSignatures,
  buyerNostrPub,
  sellerNostrPub,
  principalAtomic,
  settlementTxid,
  disputed = false,
  ratingStars = null,
  testimonial = "",
  makerReplySec = null
}) {
  const digest = String(contractDigestHex || "").toLowerCase();
  const buyerPub = String(buyerNostrPub || "").toLowerCase();
  const sellerPub = String(sellerNostrPub || "").toLowerCase();
  const buyerSig = String(contractSignatures?.buyer || contractSignatures?.buyerSignature || "").toLowerCase();
  const sellerSig = String(contractSignatures?.seller || contractSignatures?.sellerSignature || "").toLowerCase();
  const txid = String(settlementTxid || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(digest)) throw new Error("RECEIPT_BAD_CONTRACT_DIGEST");
  if (!/^[0-9a-f]{64}$/.test(buyerPub) || !/^[0-9a-f]{64}$/.test(sellerPub) || buyerPub === sellerPub) {
    throw new Error("RECEIPT_BAD_PARTIES");
  }
  if (!/^[0-9a-f]{128}$/.test(buyerSig) || !/^[0-9a-f]{128}$/.test(sellerSig)) {
    throw new Error("RECEIPT_DUAL_SIGNATURES_REQUIRED");
  }
  if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error("RECEIPT_BAD_SETTLEMENT_TXID");
  const principal = BigInt(principalAtomic || "0");
  if (principal <= 0n) throw new Error("RECEIPT_BAD_PRINCIPAL");

  let stars = null;
  if (ratingStars != null && ratingStars !== "") {
    const s = Number(ratingStars);
    if (!Number.isInteger(s) || s < 1 || s > 5) throw new Error("RECEIPT_STARS_OUT_OF_RANGE");
    stars = s;
  }
  const cleanNote = sanitizeTestimonialText(testimonial);
  const replySec = makerReplySec != null && Number.isFinite(Number(makerReplySec)) && Number(makerReplySec) >= 0
    ? Math.round(Number(makerReplySec))
    : null;

  return {
    kind: KIND_TRADE_RECEIPT,
    tags: [
      ["d", `monerosouk-v1:receipt:${digest}:${stars != null ? "review" : "base"}`],
      ["t", "monerosouk-v1"],
      ["p", buyerPub],
      ["p", sellerPub]
    ],
    content: JSON.stringify({
      contractDigestHex: digest,
      contractSignatures: { buyer: buyerSig, seller: sellerSig },
      buyerNostrPub: buyerPub,
      sellerNostrPub: sellerPub,
      principalAtomic: principal.toString(),
      settlementTxid: txid,
      disputed: Boolean(disputed),
      ratingStars: stars,
      testimonial: cleanNote,
      makerReplySec: replySec
    })
  };
}

const MIN_RECEIPT_EPOCH_SEC = 1_700_000_000;
const MAX_RECEIPT_FUTURE_SKEW_SEC = 300;
const MAX_RECEIPT_PREBLOCK_SKEW_SEC = 3600;

export async function evaluateFeeAnchoredReputation({
  pubkey,
  receiptEvents = [],
  verifyEvent = null,
  signer = null,
  confirmedFeeProofs = new Map(),
  nowSec = Math.floor(Date.now() / 1000),
  dedupState = null
} = {}) {
  const target = String(pubkey || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(target)) throw new Error("BAD_REP_PUBKEY");
  if (typeof verifyEvent !== "function" || typeof signer !== "function") {
    throw new Error("REP_VERIFIERS_REQUIRED");
  }

  const ordered = [...(receiptEvents || [])]
    .filter((ev) => ev && ev.kind === KIND_TRADE_RECEIPT)
    .sort((a, b) => (Number(a.created_at || 0) - Number(b.created_at || 0)) || String(a.id || "").localeCompare(String(b.id || "")));

  const settledByTxid = dedupState?.settledByTxid instanceof Map ? dedupState.settledByTxid : new Map();
  const globalSeenContracts = dedupState?.globalSeenContracts instanceof Map ? dedupState.globalSeenContracts : new Map();
  const reviewsByTxAndAuthor = new Set();
  const endorsements = [];
  const replySamples = [];

  for (const ev of ordered) {
    if (!(await verifyEvent(ev))) continue;
    let body;
    try { body = JSON.parse(ev.content || "{}"); } catch { continue; }
    const buyerPub = String(body.buyerNostrPub || "").toLowerCase();
    const sellerPub = String(body.sellerNostrPub || "").toLowerCase();
    const authorPub = String(ev.pubkey || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(buyerPub) || !/^[0-9a-f]{64}$/.test(sellerPub)) continue;
    if (buyerPub === sellerPub) continue;
    if (authorPub !== buyerPub && authorPub !== sellerPub) continue;

    const digestHex = String(body.contractDigestHex || "").toLowerCase();
    const sigs = body.contractSignatures || {};
    const buyerSig = String(sigs.buyer || sigs.buyerSignature || body.buyerContractSig || "").toLowerCase();
    const sellerSig = String(sigs.seller || sigs.sellerSignature || body.sellerContractSig || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(digestHex) || !/^[0-9a-f]{128}$/.test(buyerSig) || !/^[0-9a-f]{128}$/.test(sellerSig)) {
      continue;
    }

    const txid = String(body.settlementTxid || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(txid)) continue;

    if (globalSeenContracts.has(digestHex) && globalSeenContracts.get(digestHex) !== txid) continue;
    if (settledByTxid.has(txid) && settledByTxid.get(txid).digestHex !== digestHex) continue;

    const evTs = Number(ev.created_at || 0);
    if (!Number.isFinite(evTs) || evTs < MIN_RECEIPT_EPOCH_SEC || evTs > Number(nowSec) + MAX_RECEIPT_FUTURE_SKEW_SEC) {
      continue;
    }

    const proof = confirmedFeeProofs instanceof Map ? confirmedFeeProofs.get(txid) : confirmedFeeProofs[txid];
    if (!proof || proof.feeAddress !== MAINNET_FEE_ADDRESS || Number(proof.confirmations || 0) < 10) continue;
    const blockTs = Number(proof.blockTimestamp || 0);
    if (blockTs > 0 && evTs < blockTs - MAX_RECEIPT_PREBLOCK_SKEW_SEC) {
      continue;
    }
    let principal;
    try { principal = BigInt(body.principalAtomic || "0"); } catch { continue; }
    const minFee = (principal * PROTOCOL_FEE_BPS) / 10_000n;
    if (principal <= 0n || BigInt(proof.feeAmountAtomic || "0") < minFee) continue;

    const bOk = await signer("BIP340_VERIFY", { pubHex: buyerPub, msgHex: digestHex, sigHex: buyerSig });
    if (!bOk || !bOk.valid) continue;
    const sOk = await signer("BIP340_VERIFY", { pubHex: sellerPub, msgHex: digestHex, sigHex: sellerSig });
    if (!sOk || !sOk.valid) continue;

    if (!settledByTxid.has(txid)) {
      globalSeenContracts.set(digestHex, txid);
      settledByTxid.set(txid, {
        digestHex,
        buyerPub,
        sellerPub,
        principal,
        disputed: body.disputed === true,
        createdAt: Number(ev.created_at || 0)
      });
    }

    const reviewedPub = authorPub === buyerPub ? sellerPub : buyerPub;
    const reviewKey = `${txid}:${authorPub}`;
    if (reviewedPub === target && !reviewsByTxAndAuthor.has(reviewKey)) {
      const stars = Number(body.ratingStars);
      let cleanText = "";
      try { cleanText = sanitizeTestimonialText(body.testimonial || ""); } catch { cleanText = ""; }
      if (Number.isInteger(stars) && stars >= 1 && stars <= 5) {
        reviewsByTxAndAuthor.add(reviewKey);
        endorsements.push({
          stars,
          testimonial: cleanText,
          reviewerPub: authorPub,
          reviewerName: formatAnonNym(authorPub).humanName,
          settlementTxid: txid,
          createdAt: Number(ev.created_at || 0)
        });
      }
      if (body.makerReplySec != null && Number.isFinite(Number(body.makerReplySec)) && Number(body.makerReplySec) >= 0) {
        replySamples.push(Math.round(Number(body.makerReplySec)));
      }
    }
  }

  let settledTrades = 0;
  let disputes = 0;
  let volumeAtomic = 0n;
  let firstSeenAt = null;
  for (const t of settledByTxid.values()) {
    if (t.buyerPub !== target && t.sellerPub !== target) continue;
    settledTrades += 1;
    volumeAtomic += t.principal;
    if (t.disputed) disputes += 1;
    if (t.createdAt > 0 && (firstSeenAt === null || t.createdAt < firstSeenAt)) {
      firstSeenAt = t.createdAt;
    }
  }

  const ratingsCount = endorsements.length;
  const averageStars = ratingsCount
    ? Number((endorsements.reduce((acc, r) => acc + r.stars, 0) / ratingsCount).toFixed(1))
    : null;
  replySamples.sort((a, b) => a - b);
  const medianReplySec = replySamples.length
    ? replySamples[Math.floor(replySamples.length / 2)]
    : null;
  const fastSettler = settledTrades >= 2 && medianReplySec != null && medianReplySec <= 600;

  const nymObj = formatAnonNym(target);
  const xmrVol = Number(volumeAtomic) / 1e12;
  const volumeTier = xmrVol >= 10 ? "T3 (10+ XMR)" : xmrVol >= 1 ? "T2 (1+ XMR)" : xmrVol > 0 ? "T1 (<1 XMR)" : "T0 (New)";
  const ageDays = firstSeenAt ? Math.max(0, Math.floor((Number(nowSec) - firstSeenAt) / 86400)) : 0;
  return {
    pubkey: target,
    nym: nymObj.display,
    humanName: nymObj.humanName,
    settledTrades,
    disputes,
    volumeAtomic: volumeAtomic.toString(),
    volumeTier,
    firstSeenAt,
    ageDays,
    averageStars,
    ratingsCount,
    testimonials: endorsements.filter((e) => e.testimonial.length > 0),
    endorsements,
    medianReplySec,
    fastSettler,
    tier0Eligible: settledTrades === 0
  };
}
