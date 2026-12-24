// Lazy-loaded Maker Liquidity Desk (NIP-69 multi-currency/multi-rail) & fee-anchored reputation.
import {
  MAINNET_FEE_ADDRESS,
  PROTOCOL_FEE_BPS,
  MIN_DEPOSIT_BPS,
  MAX_DEPOSIT_BPS
} from "./protocol.mjs";
import { formatAnonNym } from "./identity.mjs";
import { buildNip69OrderTemplate } from "./nostr_transport.mjs";
import { DEFAULT_SENTINEL_PUBKEY, KIND_TRADE_RECEIPT } from "./nostr_client.mjs";

export class MakerLiquidityDesk {
  constructor({
    maxOpenXmr = 1,
    securityDepositBps = MIN_DEPOSIT_BPS,
    allowFirstBuyZeroDeposit = true,
    rows = []
  } = {}) {
    this.maxOpenXmr = Math.max(0.01, Number(maxOpenXmr || 1));
    this.setDepositBps(securityDepositBps);
    this.allowFirstBuyZeroDeposit = Boolean(allowFirstBuyZeroDeposit);
    this.rows = [];
    this.activeReservations = new Map();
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
    side = "MAKER_SELLS_XMR",
    currency,
    rails = [],
    marginBps = 150,
    pricingMode = "FLOATING_SPOT",
    floorPriceFiat = null,
    ceilingPriceFiat = null,
    amountMin = 50,
    amountMax = 1000
  }) {
    const cur = String(currency || "").toUpperCase().trim();
    if (!cur) throw new Error("DESK_ROW_CURRENCY_REQUIRED");
    const pm = [...new Set((Array.isArray(rails) ? rails : [rails]).map((r) => String(r || "").trim()).filter(Boolean))];
    if (!pm.length) throw new Error("DESK_ROW_RAIL_REQUIRED");
    const min = Number(amountMin);
    const max = Number(amountMax);
    if (!(min > 0) || !(max >= min)) throw new Error("INVALID_OFFER_RANGE");
    const row = {
      id: String(id || `DESK-${cur}-${this.rows.length + 1}`),
      side: String(side).includes("BUY") ? "MAKER_BUYS_XMR" : "MAKER_SELLS_XMR",
      currency: cur,
      rails: pm,
      marginBps: Number(marginBps || 0),
      pricingMode: String(pricingMode || "FLOATING_SPOT"),
      floorPriceFiat: floorPriceFiat != null && floorPriceFiat !== "" ? Number(floorPriceFiat) : null,
      ceilingPriceFiat: ceilingPriceFiat != null && ceilingPriceFiat !== "" ? Number(ceilingPriceFiat) : null,
      amountMin: min,
      amountMax: max
    };
    this.rows.push(row);
    return row;
  }
  reservedXmr() {
    let sum = 0;
    for (const v of this.activeReservations.values()) sum += v;
    return sum;
  }
  availableXmr() {
    return Math.max(0, Number((this.maxOpenXmr - this.reservedXmr()).toFixed(8)));
  }
  reserveTrade(tradeId, xmrAmount) {
    const tid = String(tradeId || "").trim();
    const amt = Number(xmrAmount);
    if (!tid || !(amt > 0)) throw new Error("BAD_RESERVATION");
    if (this.activeReservations.has(tid)) return this.availableXmr();
    if (this.reservedXmr() + amt > this.maxOpenXmr + 1e-9) {
      throw new Error("MAKER_POOL_CAPACITY_EXCEEDED");
    }
    this.activeReservations.set(tid, amt);
    return this.availableXmr();
  }
  releaseReservation(tradeId) {
    this.activeReservations.delete(String(tradeId || "").trim());
    return this.availableXmr();
  }
  buildOrderTemplates({ arbiterPubHex = DEFAULT_SENTINEL_PUBKEY } = {}) {
    const lockedXmrToPost = 0;
    return {
      lockedXmrToPost,
      availableXmr: this.availableXmr(),
      templates: this.rows.map((row) => buildNip69OrderTemplate({
        offerId: row.id,
        side: row.side,
        currency: row.currency,
        rails: row.rails,
        amountMin: row.amountMin,
        amountMax: row.amountMax,
        marginBps: row.marginBps,
        pricingMode: row.pricingMode,
        floorPriceFiat: row.floorPriceFiat,
        ceilingPriceFiat: row.ceilingPriceFiat,
        depositBps: this.securityDepositBps,
        allowFirstBuyZeroDeposit: this.allowFirstBuyZeroDeposit && row.side === "MAKER_SELLS_XMR",
        arbiterPubHex
      }))
    };
  }
}

export function buildSignedTradeReceiptTemplate({
  contractDigestHex,
  contractSignatures,
  buyerNostrPub,
  sellerNostrPub,
  principalAtomic,
  settlementTxid,
  disputed = false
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
  return {
    kind: KIND_TRADE_RECEIPT,
    tags: [
      ["d", `monerosouk-v1:receipt:${digest}`],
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
      disputed: Boolean(disputed)
    })
  };
}

export async function evaluateFeeAnchoredReputation({
  pubkey,
  receiptEvents = [],
  verifyEvent = null,
  signer = null,
  confirmedFeeProofs = new Map(),
  nowSec = Math.floor(Date.now() / 1000)
} = {}) {
  const target = String(pubkey || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(target)) throw new Error("BAD_REP_PUBKEY");
  if (typeof verifyEvent !== "function" || typeof signer !== "function") {
    throw new Error("REP_VERIFIERS_REQUIRED");
  }

  const ordered = [...(receiptEvents || [])]
    .filter((ev) => ev && ev.kind === KIND_TRADE_RECEIPT)
    .sort((a, b) => (Number(a.created_at || 0) - Number(b.created_at || 0)) || String(a.id || "").localeCompare(String(b.id || "")));

  const globalSeenTxids = new Set();
  const globalSeenContracts = new Set();
  const acceptedTrades = [];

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
    if (globalSeenTxids.has(txid) || globalSeenContracts.has(digestHex)) continue;

    const proof = confirmedFeeProofs instanceof Map ? confirmedFeeProofs.get(txid) : confirmedFeeProofs[txid];
    if (!proof || proof.feeAddress !== MAINNET_FEE_ADDRESS || Number(proof.confirmations || 0) < 10) continue;
    let principal;
    try { principal = BigInt(body.principalAtomic || "0"); } catch { continue; }
    const minFee = (principal * PROTOCOL_FEE_BPS) / 10_000n;
    if (principal <= 0n || BigInt(proof.feeAmountAtomic || "0") < minFee) continue;

    const bOk = await signer("BIP340_VERIFY", { pubHex: buyerPub, msgHex: digestHex, sigHex: buyerSig });
    if (!bOk || !bOk.valid) continue;
    const sOk = await signer("BIP340_VERIFY", { pubHex: sellerPub, msgHex: digestHex, sigHex: sellerSig });
    if (!sOk || !sOk.valid) continue;

    globalSeenTxids.add(txid);
    globalSeenContracts.add(digestHex);
    acceptedTrades.push({
      buyerPub,
      sellerPub,
      principal,
      disputed: body.disputed === true,
      createdAt: Number(ev.created_at || 0)
    });
  }

  let settledTrades = 0;
  let disputes = 0;
  let volumeAtomic = 0n;
  let firstSeenAt = null;
  for (const t of acceptedTrades) {
    if (t.buyerPub !== target && t.sellerPub !== target) continue;
    settledTrades += 1;
    volumeAtomic += t.principal;
    if (t.disputed) disputes += 1;
    if (t.createdAt > 0 && (firstSeenAt === null || t.createdAt < firstSeenAt)) {
      firstSeenAt = t.createdAt;
    }
  }

  const xmrVol = Number(volumeAtomic) / 1e12;
  const volumeTier = xmrVol >= 10 ? "T3 (10+ XMR)" : xmrVol >= 1 ? "T2 (1+ XMR)" : xmrVol > 0 ? "T1 (<1 XMR)" : "T0 (New)";
  const ageDays = firstSeenAt ? Math.max(0, Math.floor((Number(nowSec) - firstSeenAt) / 86400)) : 0;
  return {
    pubkey: target,
    nym: formatAnonNym(target).display,
    settledTrades,
    disputes,
    volumeAtomic: volumeAtomic.toString(),
    volumeTier,
    ageDays,
    tier0Eligible: settledTrades === 0
  };
}
