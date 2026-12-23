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

export async function evaluateFeeAnchoredReputation({
  pubkey,
  receiptEvents = [],
  verifyEvent = null,
  confirmedFeeProofs = new Map(),
  nowSec = Math.floor(Date.now() / 1000)
} = {}) {
  const target = String(pubkey || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(target)) throw new Error("BAD_REP_PUBKEY");
  const seenTxids = new Set();
  let settledTrades = 0;
  let disputes = 0;
  let volumeAtomic = 0n;
  let firstSeenAt = null;
  for (const ev of receiptEvents || []) {
    if (!ev || ev.kind !== KIND_TRADE_RECEIPT) continue;
    if (typeof verifyEvent === "function" && !(await verifyEvent(ev))) continue;
    let body;
    try { body = JSON.parse(ev.content || "{}"); } catch { continue; }
    const buyerPub = String(body.buyerNostrPub || "").toLowerCase();
    const sellerPub = String(body.sellerNostrPub || "").toLowerCase();
    if (buyerPub !== target && sellerPub !== target) continue;
    const txid = String(body.settlementTxid || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(txid) || seenTxids.has(txid)) continue;
    const proof = confirmedFeeProofs instanceof Map ? confirmedFeeProofs.get(txid) : confirmedFeeProofs[txid];
    if (!proof || proof.feeAddress !== MAINNET_FEE_ADDRESS || Number(proof.confirmations || 0) < 10) continue;
    const principal = BigInt(body.principalAtomic || "0");
    const minFee = (principal * PROTOCOL_FEE_BPS) / 10_000n;
    if (principal <= 0n || BigInt(proof.feeAmountAtomic || "0") < minFee) continue;
    seenTxids.add(txid);
    settledTrades += 1;
    volumeAtomic += principal;
    if (body.disputed === true) disputes += 1;
    const ts = Number(ev.created_at || 0);
    if (ts > 0 && (firstSeenAt === null || ts < firstSeenAt)) firstSeenAt = ts;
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
