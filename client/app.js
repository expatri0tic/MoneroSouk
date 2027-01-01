import {
  fmtXmr12,
  fmtXmrDisplay,
  computeDualDepositEscrow,
  PROTOCOL_FEE_BPS_NUM,
  PROTOCOL_FEE_ADDRESS,
  TIER0_MAX_PICONERO,
  MIN_DEPOSIT_BPS,
  computeCurrencyJitter,
  evaluateDelayedPrivacyNudges,
  normalizeCustomRailName,
  friendlyXmrValidationError,
  formatMarginSentence,
  isWholeRoundFiatAmount,
  validateTradeXmrInput,
  evaluateTradeLimit,
  evaluateTwoPartyTradeLimit,
  evaluatePaymentAccountTrust,
  rankForTrader,
  rankProgressForTrader,
  MAX_PROTOCOL_TRADE_XMR,
  TRADE_RANKS,
  getRailTimingPolicy,
  activateTwoStagePaymentWindow,
  flagPrePaymentNameMismatch,
  resolvePrePaymentNameMismatch,
  markPaymentSentAndLockCancel,
  markFiatReceivedStartHold,
  evaluateHoldAndDisputeGate,
  cancelExpiredUnpaidTrade,
  sortCurrenciesByOfferCount,
  sortRailsByOfferCount,
  resolveDepositVerificationPlan,
  recordSellerDepositLeg,
  canOpenRefundDispute,
  applyReturnDepositsRuling
} from "./lib/protocol.mjs";
import {
  APP_CLIENT_VERSION,
  buildGlobalOrderBookFilter,
  buildTradeReceiptFilter,
  buildVersionPolicyFilter,
  evaluateVerifiedVersionPolicy,
  fetchOffersOnceLowData,
  mergeVerifiedOfferBook,
  deriveTwoKeyIdentitySplit,
  DEFAULT_SENTINEL_PUBKEY,
  KIND_P2P_ORDER,
  KIND_TRADE_RECEIPT
} from "./lib/nostr_client.mjs";
import {
  NostrRelayClient,
  relayDefaultsForHost,
  buildNip69OrderTemplate,
  verifyNostrEvent as verifySignedNostrEvent
} from "./lib/nostr_transport.mjs";
import { formatAnonNym, deriveAvatarSpec } from "./lib/identity.mjs";
import {
  formatFiatVerificationCode,
  normalizeAccountHolderName,
  canonicalRailMatchKey,
  requiresNamedPaymentBucket,
  classifyPaymentRailForNameWarning,
  railsMatchForBucket,
  findCatalogRailMatch,
  getMultiCurrencyFamily,
  MULTI_CURRENCY_FAMILIES,
  PAYMENT_NAME_MATCH_WARNING,
  PAYMENT_CUSTOM_NAME_WARNING,
  createPaymentBucket,
  evaluateBankCommitmentAge,
  buildProtocolPaymentPayload,
  verifyProtocolPaymentPayload
} from "./lib/receipt.mjs";
import { getPriceOracle, rateForCurrency } from "./lib/price_oracle.mjs";
import { assertDisjointNodeSets } from "./lib/rpc_guard.mjs";
import { prepareLiveDepositInput, broadcastSignedTx } from "./lib/chain_sync.mjs";
import { nodeSetsForHost, parseNodeList } from "./lib/node_pools.mjs";
import { CrashSafeJournal } from "./lib/storage_idb.mjs";
import { ROLE_INDEX, combineLiveInputsHex } from "./lib/trade_room.mjs";
import { watermarkAndCompressReceiptImage } from "./lib/watermark.mjs";
import { bytesToHex } from "./lib/ed25519.mjs";
import { ensureSignerAbi } from "./lib/wasm_signer_runtime.mjs";
import { applyDocumentDirection } from "./lib/rtl.mjs";
import {
  renderRankBadgeSvg,
  evaluateTraderAchievements,
  svgToDataUri
} from "./lib/badges.mjs";

let swReloading = false;
const OFFER_MAX_LIFESPAN_SEC = 30 * 86400;
let swUpdateReady = false;
let swWaitingWorker = null;
function swTradeBusy() {
  return Boolean(activeTrade && activeTrade._dkgRunning) || (pendingWorker && pendingWorker.size > 0);
}
try {
  if ("serviceWorker" in navigator && location.hostname === "appassets.androidplatform.net") {
    navigator.serviceWorker.getRegistrations().then((regs) => {
      for (const r of regs) r.unregister().catch(() => {});
    }).catch(() => {});
  } else if ("serviceWorker" in navigator) {
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (swReloading) return;
      if (swTradeBusy()) { swUpdateReady = true; return; }
      swReloading = true;
      location.reload();
    });
    navigator.serviceWorker.register("./sw.js").then((reg) => {
      const promptSwUpdate = (w) => {
        if (!w) return;
        swUpdateReady = true;
        swWaitingWorker = w;
        const bar = document.getElementById("nudge-bar");
        if (!bar || bar.dataset.swPrompt === "1") return;
        bar.dataset.swPrompt = "1";
        bar.textContent = "A new MoneroSouk update is ready. ";
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-primary small";
        btn.textContent = "Apply Update";
        btn.onclick = () => {
          if (swTradeBusy()) return;
          if (swWaitingWorker) { try { swWaitingWorker.postMessage("SKIP_WAITING"); } catch (_) {} }
        };
        bar.appendChild(btn);
        bar.classList.remove("hidden");
      };
      const activateWaiting = (w) => promptSwUpdate(w);
      if (reg.waiting) activateWaiting(reg.waiting);
      reg.addEventListener("updatefound", () => {
        const inst = reg.installing;
        if (!inst) return;
        inst.addEventListener("statechange", () => {
          if (inst.state === "installed" && navigator.serviceWorker.controller) {
            activateWaiting(inst);
          }
        });
      });
    }).catch(() => {});
  }
} catch (_) {}

const worker = new Worker("./vault-worker.js", { type: "module" });
const journal = new CrashSafeJournal();
const pendingWorker = new Map();
let workerSeq = 0;

let catalog = null;
let strings = {};
let currentLang = "en";
let nostrIdentityPubHex = null;
let priceOracle = null;
let gateDismissed = false;
let relayConnected = false;

// Offers & Reputation caches
let cachedOffers = [];
let bookOffline = false;
let latestBookRequest = null;
let cachedReceipts = [];
const peerRepCache = new Map();
const confirmedFeeProofCache = new Map();
let repRefreshInFlight = false;
let activePeerModalPubHex = null;
let versionGateHalted = false;
let versionGateAlert = "";

// Flow B Multi-Select Filter State
let browseSide = "MAKER_SELLS_XMR"; // Viewer perspective: Buy Monero = maker sells XMR
const selectedCurrencies = new Set(); // empty = ALL
const selectedRails = new Set(); // empty = ALL

// Take Offer Wizard State
let selectedOffer = null;
let takeStep = 1;
let takeChosenRail = "";
let returnToTakeAfterBucket = false;

// Create Offer Wizard State
let makeStep = 1;
let makeDirection = "MAKER_SELLS_XMR";
let makeMarginBps = 150;
let editingOfferId = null;
let draftOfferId = null;
let publishInFlight = false;
let makerDeskMod = null;

// Concurrent Active Trades State (supports Buy + Sell arbitrage & multiple trades)
const openTrades = new Map();
const incompleteTrades = new Set();
let activeTrade = null;
const reviewDrafts = new Map();

// Encrypted Trade Chat & Multi-Room Watcher State
let tradeChatMod = null;
let arbiterDeskMod = null;
let backgroundWatcher = null;
let activeChatSession = null;
let activeChatTransport = null;
let stagedReceipt = null;
const receiptBlobUrls = new Map();
const seenProposalTradeIds = new Set();
const proposalSenderCounts = new Map();

const memStore = new Map();
function lsGet(k, d = "") {
  try { const v = globalThis.localStorage?.getItem(k); return v ?? memStore.get(k) ?? d; } catch (_) { return memStore.get(k) ?? d; }
}
function lsSet(k, v) {
  memStore.set(k, String(v));
  try { globalThis.localStorage?.setItem(k, String(v)); } catch (_) {}
}

let settledTradesCount = Number(lsGet("xmr_settled_count") || 0);
let firstTradeSettledAt = Number(lsGet("xmr_first_settled_at") || 0) || null;

(function captureReferralFromHash() {
  try {
    const m = /(?:^|[#&?])ref=([0-9a-f]{64})(?:$|&)/i.exec(location.hash || "");
    if (m && !lsGet("xmr_referred_by")) {
      lsSet("xmr_referred_by", m[1].toLowerCase());
    }
  } catch (_) {}
})();

function localStatsKey(prefix) {
  const suffix = nostrIdentityPubHex ? nostrIdentityPubHex.slice(0, 16).toLowerCase() : "anon";
  return `${prefix}_${suffix}`;
}
function loadLocalTradeHistory() {
  try {
    const arr = JSON.parse(lsGet(localStatsKey("xmr_trade_hist_v1"), "[]"));
    return Array.isArray(arr) ? arr : [];
  } catch (_) { return []; }
}
function saveLocalTradeHistory(list) {
  lsSet(localStatsKey("xmr_trade_hist_v1"), JSON.stringify(list.slice(-500)));
}
function loadPersistedBadgeUnlocks() {
  try {
    const obj = JSON.parse(lsGet(localStatsKey("xmr_ach_unlocks_v1"), "{}"));
    return obj && typeof obj === "object" ? obj : {};
  } catch (_) { return {}; }
}
function savePersistedBadgeUnlocks(mapObj) {
  lsSet(localStatsKey("xmr_ach_unlocks_v1"), JSON.stringify(mapObj || {}));
}
function isCurrentTransportOnion() {
  if (isOnionHost) return true;
  const nodes = [...parseNodeList($("adv-node-a")?.value || ""), ...parseNodeList($("adv-node-b")?.value || "")];
  if (nodes.some((u) => u.toLowerCase().includes(".onion"))) return true;
  const rls = ($("adv-relays")?.value || "").split(/\s+/).filter(Boolean);
  return rls.some((u) => u.toLowerCase().includes(".onion")) && $("adv-net")?.value === "tor_vpn";
}
function formatRankCapText(maxXmr) {
  return Number(maxXmr) >= MAX_PROTOCOL_TRADE_XMR
    ? tr("prof_rank_unlimited", "Unlimited")
    : `${maxXmr} XMR`;
}
function offerXmrBounds(offer) {
  const spot = spotRateFor(offer.currency);
  const effRate = spot * (1 + Number(offer.marginBps || 0) / 10000);
  const minXmr = offer.minXmr != null && Number(offer.minXmr) > 0
    ? Number(offer.minXmr)
    : (offer.amountMin != null && effRate > 0 ? Number((Number(offer.amountMin) / effRate).toFixed(6)) : 0.001);
  const maxXmr = offer.maxXmr != null && Number(offer.maxXmr) > 0
    ? Number(offer.maxXmr)
    : (offer.amountMax != null && effRate > 0 ? Number((Number(offer.amountMax) / effRate).toFixed(6)) : MAX_PROTOCOL_TRADE_XMR);
  return { minXmr, maxXmr, effRate };
}
function signedAtForAccountHash(acctHash, pubHex = nostrIdentityPubHex) {
  const clean = String(acctHash || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) return null;
  const cleanPub = String(pubHex || "").toLowerCase();
  const rep = peerRepCache.get(cleanPub);
  const repTs = Number(rep?.signedAccounts?.[clean] || 0);
  let localTs = 0;
  if (cleanPub && nostrIdentityPubHex && cleanPub === String(nostrIdentityPubHex).toLowerCase()) {
    const saved = loadLocalSignedAccounts(cleanPub);
    localTs = Number(saved[clean] || 0);
  }
  if (repTs > 0 && localTs > 0) return Math.min(repTs, localTs);
  return repTs > 0 ? repTs : (localTs > 0 ? localTs : null);
}

function loadLocalSignedAccounts(pubHex = nostrIdentityPubHex) {
  if (typeof lsGet !== "function") return {};
  const cleanPub = String(pubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanPub)) return {};
  try {
    const raw = lsGet(`xmr_signed_accts_v1:${cleanPub}`, "");
    const parsed = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch (_) {
    return {};
  }
}

function mergeLocalSignedAccounts(pubHex, incomingMap) {
  if (typeof lsSet !== "function" || !incomingMap || typeof incomingMap !== "object") return;
  const cleanPub = String(pubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanPub)) return;
  const cur = { ...loadLocalSignedAccounts(cleanPub) };
  let changed = false;
  for (const [hash, tsRaw] of Object.entries(incomingMap)) {
    const h = String(hash || "").toLowerCase();
    const ts = Number(tsRaw || 0);
    if (!/^[0-9a-f]{64}$/.test(h) || !(ts > 0)) continue;
    const prev = Number(cur[h] || 0);
    if (!(prev > 0) || ts < prev) {
      cur[h] = ts;
      changed = true;
    }
  }
  if (changed) {
    lsSet(`xmr_signed_accts_v1:${cleanPub}`, JSON.stringify(cur));
  }
}

function bucketAccountHash(b) {
  return String(b?.accountCommitmentHex || b?.nameCommitment?.commitmentHex || b?.commitmentHex || "").toLowerCase() || null;
}

function bucketTrustStatus(b, rail, isCustom = false, role = "BUYER", pubHex = nostrIdentityPubHex) {
  const h = bucketAccountHash(b);
  return evaluatePaymentAccountTrust({
    railId: rail || b?.railId || "",
    isCustomRail: isCustom,
    role,
    accountCommitmentHex: h,
    signedAtUnix: signedAtForAccountHash(h, pubHex)
  });
}

function formatTrustLabel(t) {
  if (!t || t.status === "EXEMPT") return "";
  if (t.status === "VERIFIED") return "Verified";
  if (t.status === "PURGATORY") return `Signed \u00b7 ${Math.max(1, Math.ceil(Number(t.remainingPurgatorySec || 0) / 86400))}d left at ${t.maxXmr} XMR`;
  return `Unsigned \u00b7 max ${t.maxXmr} XMR`;
}

function bucketSupportsCurrency(b, currency) {
  const want = String(currency || "").toUpperCase().trim();
  if (!want) return true;
  if (Array.isArray(b?.currencies) && b.currencies.length) {
    return b.currencies.some((c) => String(c || "").toUpperCase().trim() === want);
  }
  const bc = String(b?.currency || "").toUpperCase().trim();
  return !bc || bc === want;
}

function bucketMatchesOffer(b, currency, rail) {
  if (!b || !b.railId) return false;
  return bucketSupportsCurrency(b, currency) && railsMatchForBucket(b.railId, rail);
}

function bucketTrustRank(b, rail, isCustom = false, role = "BUYER", pubHex = nostrIdentityPubHex) {
  const t = bucketTrustStatus(b, rail, isCustom, role, pubHex);
  return t.status === "VERIFIED" ? 0 : t.status === "PURGATORY" ? 1 : 2;
}

function bestBucketsForOffer(currency, rail, isCustom = false, role = "BUYER") {
  return loadPaymentBuckets()
    .filter((b) => bucketMatchesOffer(b, currency, rail))
    .sort((a, b) => bucketTrustRank(a, rail, isCustom, role) - bucketTrustRank(b, rail, isCustom, role)
      || Number(b.createdAt || 0) - Number(a.createdAt || 0));
}

function bestBucketForOffer(currency, rail, isCustom = false, role = "BUYER") {
  return bestBucketsForOffer(currency, rail, isCustom, role)[0] || null;
}

function railMetaFor(currency, railName, isCustomRail = false) {
  const hit = !isCustomRail
    ? railsForCurrency(currencyMetaFor(currency)).find((r) => railsMatchForBucket(r.name, railName) || railsMatchForBucket(r.id, railName))
    : null;
  return {
    id: hit?.id || railName,
    name: railName,
    tier: hit?.tier || "INSTANT_PUSH",
    supportsMemo: hit ? Boolean(hit.supportsMemo) : true
  };
}

function twoPartyLimitForOffer(offer, candidateXmr = 0.001, { buyerBucket = null, railName = null } = {}) {
  const { maxXmr: offerMaxXmr } = offerXmrBounds(offer);
  const isSelfMaker = Boolean(nostrIdentityPubHex && offer.pubkey === nostrIdentityPubHex);
  const makerRep = isSelfMaker
    ? { settledTrades: settledTradesCount, firstSeenAt: firstTradeSettledAt, ageDays: null }
    : (peerRepCache.get(String(offer.pubkey || "").toLowerCase()) || { settledTrades: 0, firstSeenAt: null, ageDays: 0 });
  let buyerAccountCapXmr = null;
  let accountTrust = null;
  if (offer.side === "MAKER_SELLS_XMR") {
    const candRails = railName
      ? [railName]
      : (Array.isArray(offer.rails) && offer.rails.length ? offer.rails : [offer.rail || ""]);
    let bestTrust = null;
    for (const r of candRails) {
      const bkt = (buyerBucket && bucketMatchesOffer(buyerBucket, offer.currency, r))
        ? buyerBucket
        : bestBucketForOffer(offer.currency, r, Boolean(offer.isCustomRail), "BUYER");
      const t = bucketTrustStatus(bkt, r, Boolean(offer.isCustomRail), "BUYER", nostrIdentityPubHex);
      if (!bestTrust || t.maxXmr > bestTrust.maxXmr || (t.status === "VERIFIED" && bestTrust.status !== "VERIFIED")) {
        bestTrust = t;
      }
    }
    accountTrust = bestTrust || bucketTrustStatus(null, candRails[0] || "", Boolean(offer.isCustomRail), "BUYER", nostrIdentityPubHex);
    if (accountTrust.status === "UNSIGNED" || accountTrust.status === "PURGATORY") buyerAccountCapXmr = accountTrust.maxXmr;
  }
  return {
    ...evaluateTwoPartyTradeLimit({
      amountXmr: candidateXmr,
      offerMaxXmr,
      makerTrades: makerRep.settledTrades || 0,
      makerFirstTradeAtUnix: makerRep.firstSeenAt || null,
      makerAgeDays: makerRep.ageDays ?? null,
      takerTrades: settledTradesCount,
      takerFirstTradeAtUnix: firstTradeSettledAt,
      buyerAccountCapXmr
    }),
    accountTrust
  };
}

const isOnionHost = location.hostname.endsWith(".onion");
const isAndroidApk = location.hostname === "appassets.androidplatform.net" || typeof globalThis.MoneroSoukAndroid === "object";
if (isAndroidApk) document.body.classList.add("is-apk");
const quitAppBtn = document.getElementById("btn-quit-app");
if (quitAppBtn && isAndroidApk) {
  quitAppBtn.classList.remove("hidden");
  quitAppBtn.onclick = () => { try { globalThis.MoneroSoukAndroid?.quitApp?.(); } catch (_) {} };
}

const BLOCKED_DONATION_ADDRESS = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
const PINNED_ARBITER = Object.freeze({
  id: "sentinel",
  pubHex: DEFAULT_SENTINEL_PUBKEY,
  feeAddress: PROTOCOL_FEE_ADDRESS
});

if (typeof window !== "undefined" && window.self !== window.top) {
  document.documentElement.textContent = "";
  try { window.top.location = window.self.location.href; } catch (_) {}
  throw new Error("FRAME_EMBEDDING_BLOCKED");
}
const $ = (id) => document.getElementById(id);
const tr = (key, fallback = "") => strings[key] || fallback || key;
const SELLER_LEG_RECORDED_TEXT = "Your Monero deposit is verified and recorded on this trade. Waiting for the buyer's security deposit leg. The payment window starts once both legs are verified.";

function bdiNode(text) {
  const el = document.createElement("bdi");
  el.textContent = String(text ?? "");
  return el;
}

function summaryRow(label, valueText) {
  const row = document.createElement("div");
  const sp = document.createElement("span");
  sp.textContent = label;
  const st = document.createElement("strong");
  st.appendChild(bdiNode(valueText));
  row.append(sp, st);
  return row;
}

function renderAvatarInto(container, pubHex, sizePx = 24) {
  if (!container) return;
  container.textContent = "";
  const spec = deriveAvatarSpec(pubHex);
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 5 5");
  svg.setAttribute("width", String(sizePx));
  svg.setAttribute("height", String(sizePx));
  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("width", "5");
  bg.setAttribute("height", "5");
  bg.setAttribute("fill", spec.bgColor);
  svg.appendChild(bg);
  for (let y = 0; y < 5; y++) {
    for (let x = 0; x < 5; x++) {
      if (!spec.cells[y][x]) continue;
      const cell = document.createElementNS(NS, "rect");
      cell.setAttribute("x", String(x));
      cell.setAttribute("y", String(y));
      cell.setAttribute("width", "1");
      cell.setAttribute("height", "1");
      cell.setAttribute("fill", (x + y) % 2 === 0 ? spec.primaryColor : spec.secondaryColor);
      svg.appendChild(cell);
    }
  }
  container.appendChild(svg);
}

let pendingAndroidSaveResolve = null;
globalThis.__msoukOnBackupSaveResult = (ok) => {
  const fn = pendingAndroidSaveResolve;
  pendingAndroidSaveResolve = null;
  if (typeof fn === "function") fn(Boolean(ok));
};
if (typeof window === "object" && window) {
  window.__msoukOnBackupSaveResult = globalThis.__msoukOnBackupSaveResult;
}
function saveJsonDownload(filename, text) {
  if (typeof globalThis.MoneroSoukAndroid?.saveBackupFile === "function") {
    return new Promise((resolve) => {
      if (typeof pendingAndroidSaveResolve === "function") pendingAndroidSaveResolve(false);
      pendingAndroidSaveResolve = resolve;
      try {
        globalThis.MoneroSoukAndroid.saveBackupFile(filename, text);
      } catch (_) {
        pendingAndroidSaveResolve = null;
        resolve(false);
      }
    });
  }
  const blob = new Blob([text], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return Promise.resolve(true);
}

worker.onmessage = (e) => {
  const fn = pendingWorker.get(e.data.id);
  if (fn) {
    pendingWorker.delete(e.data.id);
    fn(e.data);
  }
  if (swUpdateReady && swWaitingWorker && !swTradeBusy()) {
    const w = swWaitingWorker;
    swWaitingWorker = null;
    try { w.postMessage("SKIP_WAITING"); } catch (_) {}
  }
};
function callWorker(op, payload = {}) {
  const id = ++workerSeq;
  return new Promise((resolve) => {
    pendingWorker.set(id, resolve);
    worker.postMessage({ id, op, payload });
  });
}
async function ceremonySigner(op, payload) {
  const r = await callWorker(op, payload);
  if (!r || !r.ok) throw new Error((r && r.error) || `worker ${op} failed`);
  const out = {};
  for (const [k, v] of Object.entries(r)) {
    if (k === "id" || k === "ok") continue;
    out[k] = v;
  }
  return out;
}
async function verifyNostrEvent(ev) {
  return verifySignedNostrEvent(ev, ceremonySigner);
}

function relayList() {
  return $("adv-relays").value
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 5);
}

function updateConnectivityBadge(state) {
  const dot = $("conn-dot");
  if (dot) {
    dot.classList.toggle("offline", state === "offline");
    dot.classList.toggle("connecting", state === "connecting");
  }
  const torOn = isOnionHost || $("adv-net")?.value === "tor_vpn";
  if ($("tor-pill")) $("tor-pill").classList.toggle("hidden", !torOn);
}

async function publishNostrTemplates(templates) {
  const relays = relayList();
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  const signedEvents = [];
  for (const template of templates) {
    const signed = await callWorker("NOSTR_SIGN_EVENT", { event: template });
    if (!signed.ok || !signed.event) throw new Error(signed.error || "SIGN_FAILED");
    signedEvents.push(signed.event);
  }
  const client = new NostrRelayClient({ relays });
  try {
    let sent = 0;
    let total = relays.length;
    for (const ev of signedEvents) {
      const res = await client.publish(ev);
      sent = Math.max(sent, res.relaysSent);
      total = res.relaysTotal;
    }
    relayConnected = sent > 0;
    updateConnectivityBadge(relayConnected ? "online" : "offline");
    return { events: signedEvents, relaysSent: sent, relaysTotal: total };
  } finally {
    client.close();
  }
}

// Saved Payment Buckets & Saved Monero Wallets
function loadPaymentBuckets() {
  try {
    const raw = lsGet("xmr_payment_buckets_v1", "[]");
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr : [];
  } catch (_) { return []; }
}
function savePaymentBuckets(list) {
  lsSet("xmr_payment_buckets_v1", JSON.stringify(list));
}
function loadSavedWallets() {
  try {
    const raw = lsGet("xmr_saved_wallets_v1", "[]");
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr : [];
  } catch (_) { return []; }
}
function saveWalletsList(list) {
  lsSet("xmr_saved_wallets_v1", JSON.stringify(list));
}
function rememberWallet(address, label = "") {
  const clean = String(address || "").trim();
  if (!clean) return;
  const list = loadSavedWallets();
  if (list.some((w) => w.address === clean)) return;
  list.unshift({ label: String(label || `Wallet ${list.length + 1}`).slice(0, 32), address: clean });
  saveWalletsList(list.slice(0, 12));
}

function loadMyPostedOffers() {
  try {
    const raw = lsGet("xmr_my_offers_v3", "[]");
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr : [];
  } catch (_) { return []; }
}
function saveMyPostedOffers(list) {
  lsSet("xmr_my_offers_v3", JSON.stringify(list));
  updateNavBadges();
}

function playAlertChime() {
  if (lsGet("xmr_sound_alerts", "1") === "0") return;
  try {
    const Ctx = globalThis.AudioContext || globalThis.webkitAudioContext;
    if (!Ctx) return;
    const ctx = new Ctx();
    const now = ctx.currentTime;
    for (const [freq, offset] of [[587.33, 0], [880, 0.09]]) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(freq, now + offset);
      gain.gain.setValueAtTime(0.001, now + offset);
      gain.gain.exponentialRampToValueAtTime(0.08, now + offset + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + offset + 0.22);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + offset);
      osc.stop(now + offset + 0.24);
    }
    setTimeout(() => { try { ctx.close(); } catch (_) {} }, 400);
  } catch (_) {}
}

function notifyUserTradeEvent(title, body, tradeId = "") {
  playAlertChime();
  const safeTitle = String(title || "MoneroSouk").slice(0, 64);
  const safeBody = String(body || "Encrypted trade update").slice(0, 120);
  if (isAndroidApk && typeof globalThis.MoneroSoukAndroid?.notifyTradeEvent === "function") {
    const inFg = typeof globalThis.MoneroSoukAndroid.isAppInForeground === "function"
      ? globalThis.MoneroSoukAndroid.isAppInForeground()
      : !document.hidden;
    if (!inFg) {
      try { globalThis.MoneroSoukAndroid.notifyTradeEvent(safeTitle, safeBody, String(tradeId || "")); } catch (_) {}
      return;
    }
  }
  if (typeof globalThis.Notification === "function" && document.hidden && Notification.permission === "granted") {
    try {
      const n = new Notification(safeTitle, { body: safeBody, tag: `msouk-${tradeId || "trade"}` });
      n.onclick = () => {
        try { window.focus(); } catch (_) {}
        if (tradeId && typeof window.__msoukOpenTrade === "function") window.__msoukOpenTrade(tradeId);
      };
    } catch (_) {}
  }
}

function refreshAndroidBatteryPrompt() {
  const wrap = $("wrap-apk-battery");
  if (!wrap || !isAndroidApk || typeof globalThis.MoneroSoukAndroid?.isBackgroundUnrestricted !== "function") return;
  const unrestricted = Boolean(globalThis.MoneroSoukAndroid.isBackgroundUnrestricted());
  const hasLiveWork = openTrades.size > 0 || loadMyPostedOffers().some((o) => !o.paused);
  wrap.classList.toggle("hidden", unrestricted && !hasLiveWork);
  if ($("out-battery-status")) {
    $("out-battery-status").textContent = unrestricted ? tr("notif_battery_ok", "Background connection unrestricted") : "";
  }
}

function syncAndroidTradeGuard(activeTradesCount, activeOffersCount) {
  if (!isAndroidApk || typeof globalThis.MoneroSoukAndroid?.setTradeGuardActive !== "function") return;
  const active = activeTradesCount > 0 || activeOffersCount > 0;
  try {
    globalThis.MoneroSoukAndroid.setTradeGuardActive(active, activeTradesCount, activeOffersCount);
  } catch (_) {}
  refreshAndroidBatteryPrompt();
}

function updateChatButtonBadge(rec = activeTrade) {
  const btn = $("btn-toggle-chat");
  if (!btn) return;
  const unread = Number(rec?.unreadCount || 0);
  const base = tr("room_chat_btn", "Encrypted Chat");
  btn.textContent = unread > 0 ? `${base} (${unread})` : base;
  btn.classList.toggle("has-unread", unread > 0);
}

function updateNavBadges() {
  const tCount = openTrades.size;
  const oCount = loadMyPostedOffers().filter((o) => !o.paused).length;
  let totalUnread = 0;
  for (const t of openTrades.values()) {
    totalUnread += Number(t.unreadCount || 0) + (t.awaitingMakerAccept ? 1 : 0);
  }
  if ($("badge-trades-count")) {
    $("badge-trades-count").textContent = totalUnread > 0 ? `${tCount} · ${totalUnread}` : String(tCount);
    $("badge-trades-count").classList.toggle("hidden", tCount === 0);
  }
  if ($("badge-offers-count")) {
    $("badge-offers-count").textContent = String(oCount);
    $("badge-offers-count").classList.toggle("hidden", oCount === 0);
  }
  document.title = totalUnread > 0 ? `(${totalUnread}) MoneroSouk` : "MoneroSouk";
  updateChatButtonBadge(activeTrade);
  const banner = $("home-active-banner");
  if (banner) {
    if (tCount > 0) {
      const extra = totalUnread > 0 ? ` (${totalUnread})` : "";
      banner.textContent = `${tr("home_active_trades", "Open trades in progress")}: ${tCount}${extra}`;
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }
  }
  syncAndroidTradeGuard(tCount, oCount);
}

window.__msoukOpenTrade = (tradeId) => {
  const hit = openTrades.get(String(tradeId || ""));
  if (!hit) return false;
  activeTrade = hit;
  renderRoom(hit);
  showView("view-room");
  return true;
};

const ALL_VIEWS = [
  "view-home", "view-see-offers", "view-take-wizard", "view-create-offer",
  "view-my-trades", "view-my-offers", "view-room", "view-profile",
  "view-peer-profile", "view-gear"
];
function showView(viewId) {
  $("info-popover")?.classList.add("hidden");
  for (const id of ALL_VIEWS) {
    $(id)?.classList.toggle("hidden", id !== viewId);
  }
  $("nav-home")?.classList.toggle("active", ["view-home", "view-see-offers", "view-take-wizard", "view-create-offer"].includes(viewId));
  $("nav-trades")?.classList.toggle("active", ["view-my-trades", "view-room"].includes(viewId));
  $("nav-offers")?.classList.toggle("active", viewId === "view-my-offers");
}

window.__msoukBack = () => {
  if ($("info-popover") && !$("info-popover").classList.contains("hidden")) {
    $("info-popover").classList.add("hidden");
    return true;
  }
  const visible = ALL_VIEWS.find((id) => $(id) && !$(id).classList.contains("hidden"));
  if (!visible || visible === "view-home") return false;
  if (visible === "view-take-wizard") {
    if (takeStep > 1) showTakeStep(takeStep - 1);
    else showView("view-see-offers");
    return true;
  }
  if (visible === "view-create-offer") {
    if (makeStep > 1) showMakeStep(makeStep - 1);
    else showView("view-home");
    return true;
  }
  if (visible === "view-room") {
    if ($("room-chat-panel") && !$("room-chat-panel").classList.contains("hidden")) {
      $("room-chat-panel").classList.add("hidden");
      return true;
    }
    renderMyTradesList();
    showView("view-my-trades");
    return true;
  }
  if (visible === "view-peer-profile") { showView("view-see-offers"); return true; }
  showView("view-home");
  return true;
};

// Accessible (i) info popover binding
document.addEventListener("click", (ev) => {
  const btn = ev.target.closest?.(".info-btn");
  if (!btn) return;
  const key = btn.getAttribute("data-info-key");
  if (!key) return;
  const pop = $("info-popover");
  const txt = $("info-popover-text");
  if (pop && txt) {
    txt.textContent = tr(key);
    pop.classList.remove("hidden");
  }
});
$("btn-info-close").onclick = () => $("info-popover").classList.add("hidden");

// Exclusive one-at-a-time Settings shelves
for (const shelf of document.querySelectorAll("#view-gear details.shelf")) {
  shelf.addEventListener("toggle", () => {
    if (!shelf.open) return;
    for (const other of document.querySelectorAll("#view-gear details.shelf")) {
      if (other !== shelf) other.open = false;
    }
  });
}

async function loadNostrIdentity() {
  const r = await callWorker("NOSTR_IDENTITY");
  if (r.ok) {
    nostrIdentityPubHex = r.pubHex;
    const nym = formatAnonNym(r.pubHex);
    $("top-nym-text").textContent = nym.humanName;
    $("out-nym").textContent = nym.humanName;
    $("out-identity").textContent = r.pubHex;
    renderAvatarInto($("top-avatar"), r.pubHex, 24);
    renderAvatarInto($("prof-avatar"), r.pubHex, 64);
    if (lsGet("xmr_referred_by") === String(r.pubHex).toLowerCase()) {
      lsSet("xmr_referred_by", "");
    }
  } else {
    $("top-nym-text").textContent = tr("status_offline", "Offline");
    $("out-nym").textContent = tr("status_offline", "Offline");
    $("out-identity").textContent = "unavailable";
  }
}

const ALLOWED_LANGS = new Set([
  "en","es","pt","id","th","sw","zh","hi","ar","fr","bn","ur","ru",
  "de","ja","pcm","vi","tl","mr","te","ta","pa","tr","fa","ha","ko"
]);
let localeRequest = 0;
async function loadLocale(rawLang) {
  const request = ++localeRequest;
  const lang = ALLOWED_LANGS.has(String(rawLang || "").toLowerCase()) ? String(rawLang).toLowerCase() : "en";
  currentLang = lang;
  lsSet("xmr_lang", lang);
  const res = await fetch(`./i18n/${lang}.json`);
  const dictionary = await res.json();
  if (request !== localeRequest) return;
  strings = dictionary;
  applyDocumentDirection(document, lang);
  const sel = $("sel-lang");
  if (sel && sel.value !== lang) sel.value = lang;
  for (const el of document.querySelectorAll("[data-i18n]")) {
    const k = el.getAttribute("data-i18n");
    if (strings[k]) el.textContent = strings[k];
  }
  for (const el of document.querySelectorAll("[data-i18n-target]")) {
    const k = el.getAttribute("data-i18n-target");
    if (strings[k]) el.textContent = strings[k];
  }
  for (const el of document.querySelectorAll("[data-i18n-ph]")) {
    const k = el.getAttribute("data-i18n-ph");
    if (strings[k]) el.setAttribute("placeholder", strings[k]);
  }
  for (const el of document.querySelectorAll("[data-i18n-aria]")) {
    const k = el.getAttribute("data-i18n-aria");
    if (strings[k]) el.setAttribute("aria-label", strings[k]);
  }
  updateMarginSentenceUI();
  renderOfferBook();
  refreshNudgeBanner();
}

function refreshNudgeBanner() {
  if (!catalog) return;
  const nudges = evaluateDelayedPrivacyNudges({
    accountAgeHours: settledTradesCount >= 2 ? 36 : 1,
    completedTrades: settledTradesCount,
    tradeAmount: Number($("inp-amount")?.value || 0),
    starterLimit: 250,
    isTorOrVpn: $("adv-net").value === "tor_vpn",
    hasBackedUpSeed: lsGet("xmr_seed_backed_up") === "1"
  });
  if (nudges.includes("WARN_CLEARNET_DELAYED")) {
    $("nudge-bar").textContent = strings.warn_clearnet || "";
    $("nudge-bar").classList.remove("hidden");
  } else {
    $("nudge-bar").classList.add("hidden");
  }
}

const UNIVERSAL_RAILS = [
  { id: "CASH_IN_PERSON", name: "Cash in Person", tier: "CASH_IN_PERSON", supportsMemo: false },
  { id: "CASH_BY_MAIL", name: "Cash by Mail (Tracked)", tier: "CASH_BY_MAIL", supportsMemo: false },
  { id: "CARDLESS_ATM", name: "Cardless ATM", tier: "CASH_IN_PERSON", supportsMemo: false }
];

function railsForCurrency(meta) {
  const base = (meta && Array.isArray(meta.rails)) ? [...meta.rails] : [];
  const seen = new Set(base.map((r) => r.id));
  for (const u of UNIVERSAL_RAILS) {
    if (!seen.has(u.id)) base.push(u);
  }
  return base;
}

function currencyMetaFor(code) {
  if (catalog && catalog.currencies[code]) return catalog.currencies[code];
  const usd = catalog?.currencies?.USD;
  return {
    region: "GLOBAL",
    decimals: 2,
    jitterMode: "CENTS_01_89",
    sampleRate: usd ? usd.sampleRate : 250,
    starterLimit: 250,
    minTrade: 1,
    maxTrade: 100000,
    rails: UNIVERSAL_RAILS,
    custom: true
  };
}

async function refreshOracle() {
  if (!gateDismissed) return null;
  priceOracle = await getPriceOracle();
  return priceOracle;
}
function spotRateFor(code) {
  const meta = currencyMetaFor(code);
  const live = rateForCurrency(priceOracle, code);
  if (live && live.rate > 0) return live.rate;
  return Number(meta.sampleRate || 250);
}
function usingSampleRateFor(code) {
  const meta = currencyMetaFor(code);
  if (meta.custom) return false;
  const live = rateForCurrency(priceOracle, code);
  return !(live && live.rate > 0);
}
function formatFiat(val, decimals = 2) {
  const n = Number(val);
  if (!Number.isFinite(n)) return "--";
  return n.toLocaleString(undefined, { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
}

// Multi-select filter rendering (sorted descending by active offer count, then strict alphabetical)
function renderFilterDrawers() {
  if (!catalog) return;
  const sideOffers = cachedOffers.filter((o) => o.side === browseSide);
  const allCodes = Object.keys(catalog.currencies);
  const sortedCurs = sortCurrenciesByOfferCount(allCodes, sideOffers);

  const curBox = $("flt-currency");
  curBox.textContent = "";
  const allCurLbl = document.createElement("label");
  allCurLbl.className = "chk-row";
  const allCurChk = document.createElement("input");
  allCurChk.type = "checkbox";
  allCurChk.checked = selectedCurrencies.size === 0;
  allCurChk.onchange = () => {
    selectedCurrencies.clear();
    renderFilterDrawers();
    renderOfferBook();
  };
  allCurLbl.append(allCurChk, bdiNode(`${tr("flt_all_currencies", "All Currencies")} (${sideOffers.length})`));
  curBox.appendChild(allCurLbl);

  for (const { code, count } of sortedCurs) {
    const lbl = document.createElement("label");
    lbl.className = "chk-row";
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = selectedCurrencies.has(code);
    chk.onchange = () => {
      if (chk.checked) selectedCurrencies.add(code);
      else selectedCurrencies.delete(code);
      renderFilterDrawers();
      renderOfferBook();
    };
    lbl.append(chk, bdiNode(`${code} (${count})`));
    curBox.appendChild(lbl);
  }
  $("flt-currency-summary").textContent = selectedCurrencies.size
    ? [...selectedCurrencies].join(", ")
    : tr("flt_all_currencies", "All Currencies");

  // Payment methods sorted descending by active offers (including uppercase CUSTOM methods)
  const curFilteredOffers = selectedCurrencies.size
    ? sideOffers.filter((o) => selectedCurrencies.has(o.currency))
    : sideOffers;
  const baseMethodNames = new Set();
  const codesForRails = selectedCurrencies.size ? [...selectedCurrencies] : allCodes;
  for (const c of codesForRails) {
    for (const r of railsForCurrency(currencyMetaFor(c))) baseMethodNames.add(r.name);
  }
  const sortedRails = sortRailsByOfferCount([...baseMethodNames], curFilteredOffers);

  const railBox = $("flt-rail");
  railBox.textContent = "";
  const allRailLbl = document.createElement("label");
  allRailLbl.className = "chk-row";
  const allRailChk = document.createElement("input");
  allRailChk.type = "checkbox";
  allRailChk.checked = selectedRails.size === 0;
  allRailChk.onchange = () => {
    selectedRails.clear();
    renderFilterDrawers();
    renderOfferBook();
  };
  allRailLbl.append(allRailChk, bdiNode(tr("flt_all_methods", "All Payment Methods")));
  railBox.appendChild(allRailLbl);

  for (const { rail, count } of sortedRails) {
    const lbl = document.createElement("label");
    lbl.className = "chk-row";
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.checked = selectedRails.has(rail);
    chk.onchange = () => {
      if (chk.checked) selectedRails.add(rail);
      else selectedRails.delete(rail);
      renderFilterDrawers();
      renderOfferBook();
    };
    lbl.append(chk, bdiNode(`${rail} (${count})`));
    railBox.appendChild(lbl);
  }
  $("flt-rail-summary").textContent = selectedRails.size
    ? [...selectedRails].join(", ")
    : tr("flt_all_methods", "All Payment Methods");
}

function maxAgedBucketDaysForRails(rails = [], currency = "") {
  const buckets = loadPaymentBuckets();
  let best = 0;
  for (const r of rails) {
    if (!requiresNamedPaymentBucket(r)) return 9999;
    for (const b of buckets) {
      if (bucketMatchesOffer(b, currency, r) && b.nameCommitment) {
        try {
          const age = evaluateBankCommitmentAge(b.nameCommitment);
          if (age.ageDays > best) best = age.ageDays;
        } catch (_) {}
      }
    }
  }
  return best;
}

function checkViewerEligibility(offer) {
  const reasons = [];
  const minTrades = Number(offer.minSettledTrades || 0);
  if (settledTradesCount < minTrades) {
    reasons.push(tr("req_min_trades", "{count}+ trades").replace("{count}", String(minTrades)));
  }
  const minAge = Number(offer.minAccountAgeDays || 0);
  if (minAge > 0) {
    const rails = offer.rails && offer.rails.length ? offer.rails : [offer.rail];
    const viewerAge = maxAgedBucketDaysForRails(rails, offer.currency);
    if (viewerAge < minAge) {
      reasons.push(tr("req_aged_acct", "Account {days}d+").replace("{days}", String(minAge)));
    }
  }
  const { minXmr } = offerXmrBounds(offer);
  const tp = twoPartyLimitForOffer(offer, minXmr);
  if (minXmr > tp.maxAllowedXmr + 1e-9) {
    reasons.push(`Max ${tp.maxAllowedXmr} XMR`);
  }
  return { eligible: reasons.length === 0, reasons, twoPartyMaxXmr: tp.maxAllowedXmr };
}

function localizedMarginText(marginBps) {
  return formatMarginSentence(marginBps, {
    discount: tr("margin_discount", "-{pct}% discount"),
    market: tr("margin_market", "market"),
    markup: tr("margin_markup", "{pct}% markup")
  });
}

function renderOfferBook() {
  const list = $("offer-list");
  if (!list || !catalog) return;
  list.textContent = "";

  const filtered = cachedOffers.filter((o) => {
    if (o.side !== browseSide) return false;
    if (selectedCurrencies.size && !selectedCurrencies.has(o.currency)) return false;
    if (selectedRails.size) {
      const oRails = (o.rails && o.rails.length ? o.rails : [o.rail])
        .map((r) => (o.isCustomRail ? normalizeCustomRailName(r) : String(r || "").trim()));
      if (!oRails.some((r) => selectedRails.has(r))) return false;
    }
    return true;
  });

  const status = $("book-offline");
  status.classList.toggle("hidden", !bookOffline);
  status.textContent = bookOffline ? tr("status_offline", "Offline") : "";
  if (bookOffline) {
    if (!filtered.length) return;
    status.textContent += " · " + tr("offers_cached", "Showing cached offers.");
  }
  if (!filtered.length) {
    const empty = document.createElement("p");
    empty.className = "sub";
    empty.textContent = tr("empty_offers", "No matching offers right now.");
    list.appendChild(empty);
    return;
  }

  for (const offer of filtered) {
    try {
    const elig = checkViewerEligibility(offer);
    const card = document.createElement("div");
    card.className = `offer-card${elig.eligible ? "" : " disabled"}`;
    if (!elig.eligible) card.setAttribute("aria-disabled", "true");

    const top = document.createElement("div");
    top.className = "offer-top";

    const peerBtn = document.createElement("button");
    peerBtn.type = "button";
    peerBtn.className = "peer-chip";
    const av = document.createElement("span");
    av.className = "avatar-slot";
    renderAvatarInto(av, offer.pubkey || "", 22);
    const peerName = offer.makerHumanName || formatAnonNym(offer.pubkey || "").humanName;
    peerBtn.append(av, bdiNode(peerName));
    peerBtn.onclick = (ev) => {
      ev.stopPropagation();
      openPeerProfileModal(offer.pubkey, peerName);
    };

    const rep = peerRepCache.get(String(offer.pubkey || "").toLowerCase()) || { settledTrades: 0, ageDays: 0, averageStars: null, fastSettler: false, medianReplySec: null };
    const statsSpan = document.createElement("span");
    statsSpan.className = "sub";
    const starPart = rep.averageStars != null ? ` · ★ ${rep.averageStars}` : "";
    statsSpan.appendChild(bdiNode(`${rep.settledTrades} ${tr("prof_trades", "Trades")} · ${rep.ageDays}d${starPart}`));
    top.append(peerBtn, statsSpan);

    const mid = document.createElement("div");
    mid.className = "offer-top";
    const spot = spotRateFor(offer.currency);
    const effRate = spot * (1 + Number(offer.marginBps || 0) / 10000);
    const meta = currencyMetaFor(offer.currency);
    const priceStrong = document.createElement("strong");
    priceStrong.appendChild(bdiNode(`${formatFiat(effRate, meta.decimals)} ${offer.currency} / XMR`));
    const marginBadge = document.createElement("span");
    marginBadge.className = "chip";
    marginBadge.appendChild(bdiNode(localizedMarginText(offer.marginBps)));
    mid.append(priceStrong, marginBadge);

    const limLine = document.createElement("div");
    limLine.className = "sub";
    const minVal = offer.amountMin ?? "?";
    const maxVal = offer.amountMax ?? "?";
    limLine.appendChild(bdiNode(`${minVal} - ${maxVal} ${offer.currency} · ${offer.operatingHours || "Always available"}`));

    const chips = document.createElement("div");
    chips.className = "rail-chips";
    const railsList = offer.rails && offer.rails.length ? offer.rails : [offer.rail];
    for (const r of railsList) {
      if (!r) continue;
      const ch = document.createElement("span");
      ch.className = "chip";
      const label = offer.isCustomRail ? `CUSTOM: ${normalizeCustomRailName(r)}` : r;
      ch.appendChild(bdiNode(label));
      chips.appendChild(ch);
    }
    const depChip = document.createElement("span");
    depChip.className = "chip";
    depChip.appendChild(bdiNode(`${Math.round(Number(offer.depositBps || 1500) / 100)}%`));
    chips.appendChild(depChip);

    if (!offer.allowFirstBuyZeroDeposit) {
      const nz = document.createElement("span");
      nz.className = "chip";
      nz.textContent = tr("req_no_zero_dep", "Deposit required");
      chips.appendChild(nz);
    }
    if (Number(offer.protocolVersion || 1) < 2) {
      const lc = document.createElement("span");
      lc.className = "chip warn";
      lc.appendChild(bdiNode("Legacy v0.3.0-beta.1"));
      chips.appendChild(lc);
    }
    if (rep.fastSettler) {
      const fc = document.createElement("span");
      fc.className = "chip fast";
      fc.textContent = tr("badge_fast", "Fast Settler");
      chips.appendChild(fc);
    }
    for (const why of elig.reasons) {
      const wc = document.createElement("span");
      wc.className = "chip warn";
      wc.appendChild(bdiNode(why));
      chips.appendChild(wc);
    }

    card.append(top, mid, limLine, chips);
    if (elig.eligible) {
      card.onclick = () => startTakeWizard(offer);
    }
    list.appendChild(card);
    } catch (_) {
      continue;
    }
  }
}

async function refreshGlobalOrderBook() {
  const request = {};
  latestBookRequest = request;
  updateConnectivityBadge("connecting");
  try {
    const relays = relayList();
    const filter = buildGlobalOrderBookFilter({ currency: null, limit: 80 });
    const events = await fetchOffersOnceLowData({ relays, filter, verifyEvent: verifyNostrEvent, requireResponse: true });
    const offers = await mergeVerifiedOfferBook(events, { verifyEvent: verifyNostrEvent, limit: 80 });
    if (request !== latestBookRequest) return;
    cachedOffers = offers;
    bookOffline = false;
    relayConnected = true;
    updateConnectivityBadge("online");
    renderFilterDrawers();
    renderOfferBook();
    void refreshPeerReputations();
    void checkRemoteVersionPolicy();
  } catch (_) {
    if (request !== latestBookRequest) return;
    bookOffline = true;
    relayConnected = false;
    updateConnectivityBadge("offline");
    renderFilterDrawers();
    renderOfferBook();
  }
}

let pendingRepExtraPubkeys = null;
async function refreshPeerReputations(extraPubkeys = []) {
  if (repRefreshInFlight) {
    if (!pendingRepExtraPubkeys) pendingRepExtraPubkeys = new Set();
    for (const p of extraPubkeys || []) {
      if (p && /^[0-9a-f]{64}$/i.test(String(p))) pendingRepExtraPubkeys.add(String(p).toLowerCase());
    }
    return;
  }
  const relays = relayList();
  const lookupNodes = parseNodeList($("adv-node-a")?.value || "");
  const targets = new Set();
  if (nostrIdentityPubHex && /^[0-9a-f]{64}$/i.test(nostrIdentityPubHex)) {
    targets.add(nostrIdentityPubHex.toLowerCase());
  }
  for (const o of cachedOffers) {
    if (o?.pubkey && /^[0-9a-f]{64}$/i.test(o.pubkey)) targets.add(o.pubkey.toLowerCase());
  }
  for (const t of openTrades.values()) {
    if (t?.counterpartyPubHex && /^[0-9a-f]{64}$/i.test(t.counterpartyPubHex)) {
      targets.add(t.counterpartyPubHex.toLowerCase());
    }
  }
  for (const p of extraPubkeys || []) {
    if (p && /^[0-9a-f]{64}$/i.test(String(p))) targets.add(String(p).toLowerCase());
  }
  if (!targets.size || !relays.length) return;
  repRefreshInFlight = true;
  try {
    const filter = buildTradeReceiptFilter({ pubkeys: [...targets], limit: 120 });
    const fresh = await fetchOffersOnceLowData({ relays, filter, verifyEvent: verifyNostrEvent });
    const byId = new Map();
    for (const ev of [...cachedReceipts, ...fresh]) {
      if (ev && typeof ev.id === "string" && /^[0-9a-f]{64}$/i.test(ev.id)) {
        byId.set(ev.id.toLowerCase(), ev);
      }
    }
    cachedReceipts = [...byId.values()]
      .sort((a, b) => Number(b.created_at || 0) - Number(a.created_at || 0))
      .slice(0, 250);
    if (!cachedReceipts.length) return;
    if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
    const persistentRepDedupState = (globalThis.__msoukRepDedupState ??= {
      settledByTxid: new Map(),
      globalSeenContracts: new Map()
    });
    const { reputations } = await makerDeskMod.refreshVerifiedReputationMap({
      pubkeys: [...targets],
      receiptEvents: cachedReceipts,
      lookupNodes,
      proofCache: confirmedFeeProofCache,
      dedupState: persistentRepDedupState,
      verifyEvent: verifyNostrEvent,
      signer: ceremonySigner
    });
    for (const [pub, rep] of reputations.entries()) {
      peerRepCache.set(pub, rep);
    }
    if (nostrIdentityPubHex) {
      const myRep = peerRepCache.get(nostrIdentityPubHex.toLowerCase());
      if (myRep) {
        mergeLocalSignedAccounts(nostrIdentityPubHex, myRep.signedAccounts);
        if (myRep.settledTrades > settledTradesCount) {
          settledTradesCount = myRep.settledTrades;
          lsSet("xmr_settled_count", String(settledTradesCount));
        }
        if (myRep.firstSeenAt && (!firstTradeSettledAt || myRep.firstSeenAt < firstTradeSettledAt)) {
          firstTradeSettledAt = myRep.firstSeenAt;
          lsSet("xmr_first_settled_at", String(firstTradeSettledAt));
        }
      }
    }
    if (!$("view-see-offers")?.classList.contains("hidden")) renderOfferBook();
    if (!$("view-gear")?.classList.contains("hidden")) renderPaymentBucketsUI();
    if (!$("view-profile")?.classList.contains("hidden")) renderMyProfileContents();
    if (!$("view-peer-profile")?.classList.contains("hidden") && activePeerModalPubHex) {
      renderPeerProfileContents(activePeerModalPubHex);
    }
  } catch (_) {
  } finally {
    repRefreshInFlight = false;
    if (pendingRepExtraPubkeys && pendingRepExtraPubkeys.size) {
      const queued = [...pendingRepExtraPubkeys];
      pendingRepExtraPubkeys = null;
      await refreshPeerReputations(queued);
    }
  }
}

function renderRankHeroInto(container, prog) {
  if (!container) return;
  container.textContent = "";
  if (prog.rank.levels > 0) {
    const svg = renderRankBadgeSvg(prog.rank.key, prog.sublevel, 52);
    if (svg) {
      const img = document.createElement("img");
      img.width = 52;
      img.height = 52;
      img.alt = `${prog.rank.name} ${prog.roman}`;
      img.src = svgToDataUri(svg);
      container.appendChild(img);
    }
  }
  const meta = document.createElement("div");
  meta.className = "rank-hero-meta";
  const title = document.createElement("div");
  title.className = "rank-hero-title";
  const rankTitle = prog.rank.levels > 0 ? `${prog.rank.name} ${prog.roman}` : prog.rank.name;
  title.appendChild(bdiNode(`${rankTitle} · ${tr("prof_rank_cap", "Max per trade")}: ${formatRankCapText(prog.rank.maxXmr)}`));
  const sub = document.createElement("span");
  sub.className = "sub";
  if (prog.nextRank) {
    sub.appendChild(bdiNode(`${tr("prof_rank_next", "Next rank")}: ${prog.nextRank.name} (${formatRankCapText(prog.nextRank.maxXmr)}) · ${prog.completedTrades}/${prog.nextRank.trades} ${tr("prof_trades", "Trades")} · ${prog.activeDays}/${prog.nextRank.days}d`));
  } else {
    sub.appendChild(bdiNode(`${prog.rank.name} ${prog.roman} · ${formatRankCapText(prog.rank.maxXmr)}`));
  }
  meta.append(title, sub);
  container.appendChild(meta);
}

function renderEarnedBadgesInto(container, earned, showEmpty = true) {
  if (!container) return;
  container.textContent = "";
  if (!earned.length) {
    if (showEmpty) {
      const p = document.createElement("p");
      p.className = "sub";
      p.textContent = tr("prof_no_badges", "Complete your first verified trade to begin unlocking badges.");
      container.appendChild(p);
    }
    return;
  }
  for (const b of earned) {
    const pill = document.createElement("div");
    pill.className = "badge-earned-item";
    pill.title = b.description;
    const img = document.createElement("img");
    img.width = 32;
    img.height = 32;
    img.alt = b.name;
    img.src = svgToDataUri(b.svg);
    const lbl = document.createElement("strong");
    lbl.appendChild(bdiNode(b.name));
    pill.append(img, lbl);
    container.appendChild(pill);
  }
}

function renderPeerProfileContents(pubHex, displayName = null) {
  const cleanPub = String(pubHex || "").toLowerCase();
  if (displayName || !$("peer-prof-name").textContent) {
    $("peer-prof-name").textContent = displayName || formatAnonNym(cleanPub).humanName;
  }
  const rep = peerRepCache.get(cleanPub) || { settledTrades: 0, ageDays: 0, averageStars: null, medianReplySec: null, testimonials: [] };
  const peerProg = rankProgressForTrader({
    completedTrades: rep.settledTrades || 0,
    firstTradeSettledAtUnix: rep.firstSeenAt || null,
    ageDays: rep.ageDays || 0
  });
  renderRankHeroInto($("peer-prof-rank"), peerProg);
  const peerAch = evaluateTraderAchievements({
    selfPubkey: pubHex || "",
    trades: rep.tradeRecords || [],
    settledTrades: rep.settledTrades || 0,
    disputes: rep.disputes || 0,
    medianTurnSec: rep.medianReplySec ?? null,
    distinctPeers: rep.distinctPeers ?? null,
    currencies: rep.currencies || []
  });
  renderEarnedBadgesInto($("peer-prof-badges"), peerAch.earned, false);
  const box = $("peer-prof-stats");
  box.textContent = "";
  box.append(
    summaryRow(tr("prof_trades", "Trades"), String(rep.settledTrades)),
    summaryRow(tr("prof_days", "Days active"), `${rep.ageDays}d`),
    summaryRow(tr("prof_rating", "Rating"), rep.averageStars != null ? `★ ${rep.averageStars}` : "-"),
    summaryRow(tr("prof_reply", "Avg reply"), rep.medianReplySec != null ? `${Math.max(1, Math.round(rep.medianReplySec / 60))}m` : "-")
  );
  const tList = $("peer-prof-testimonials");
  tList.textContent = "";
  if (!rep.testimonials || !rep.testimonials.length) {
    const p = document.createElement("p");
    p.className = "sub";
    p.textContent = tr("prof_no_testimonials", "No endorsements yet. Endorsements appear after completed trades.");
    tList.appendChild(p);
  } else {
    for (const item of rep.testimonials) {
      const c = document.createElement("div");
      c.className = "subcard";
      const head = document.createElement("div");
      head.className = "offer-top";
      head.append(bdiNode(item.reviewerName), bdiNode(`${"★".repeat(item.stars)}`));
      const body = document.createElement("p");
      body.className = "sub";
      body.textContent = item.testimonial;
      c.append(head, body);
      tList.appendChild(c);
    }
  }
}

function openPeerProfileModal(pubHex, displayName) {
  activePeerModalPubHex = String(pubHex || "").toLowerCase();
  renderPeerProfileContents(activePeerModalPubHex, displayName);
  showView("view-peer-profile");
  if (activePeerModalPubHex) void refreshPeerReputations([activePeerModalPubHex]);
}

// TAKE OFFER WIZARD (One Window at a Time)
function showTakeStep(step) {
  takeStep = step;
  $("take-step-indicator").textContent = `${step} / 4`;
  for (let s = 1; s <= 4; s++) {
    $(`take-win-${s}`).classList.toggle("hidden", s !== step);
  }
}

let pendingTakeDraft = null;

function startTakeWizard(offer) {
  pendingTakeDraft = null;
  selectedOffer = offer;
  const rails = offer.rails && offer.rails.length ? offer.rails : [offer.rail];
  const role = offer.side === "MAKER_SELLS_XMR" ? "BUYER" : "SELLER";
  takeChosenRail = [...rails].sort((a, b) => {
    const ba = bestBucketForOffer(offer.currency, a, Boolean(offer.isCustomRail), role);
    const bb = bestBucketForOffer(offer.currency, b, Boolean(offer.isCustomRail), role);
    const ra = ba ? bucketTrustRank(ba, a, Boolean(offer.isCustomRail), role) : 3;
    const rb = bb ? bucketTrustRank(bb, b, Boolean(offer.isCustomRail), role) : 3;
    return ra - rb;
  })[0] || rails[0] || "";

  const box = $("take-rails-choices");
  box.textContent = "";
  for (const r of rails) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `choice-card${r === takeChosenRail ? " active" : ""}`;
    const st = document.createElement("strong");
    st.appendChild(bdiNode(offer.isCustomRail ? `CUSTOM: ${normalizeCustomRailName(r)}` : r));
    btn.appendChild(st);
    if (offer.isCustomRail && offer.customDetails) {
      const d = document.createElement("span");
      d.className = "sub";
      d.textContent = offer.customDetails;
      btn.appendChild(d);
    }
    btn.onclick = () => {
      pendingTakeDraft = null;
      takeChosenRail = r;
      for (const ch of box.children) ch.classList.remove("active");
      btn.classList.add("active");
      syncTakeBucketDropdown();
    };
    box.appendChild(btn);
  }
  syncTakeBucketDropdown();

  const { effRate } = offerXmrBounds(offer);
  const initBkt = loadPaymentBuckets().find((b) => b.id === $("sel-take-bucket")?.value) || null;
  const tp = twoPartyLimitForOffer(offer, 0.001, { buyerBucket: initBkt, railName: takeChosenRail });
  $("inp-take-xmr").max = String(tp.maxAllowedXmr);
  const maxFiatAllowed = tp.maxAllowedXmr * effRate;
  const rawDefaultFiat = offer.amountMin ? Number(offer.amountMin) + 0.37 : Math.min(65.37, maxFiatAllowed * 0.9);
  const clampedFiat = Math.max(0.01, Math.min(rawDefaultFiat, maxFiatAllowed > 0.5 ? maxFiatAllowed - 0.13 : maxFiatAllowed));
  $("inp-amount").value = String(Number(clampedFiat.toFixed(currencyMetaFor(offer.currency).decimals)));
  $("inp-take-xmr").value = String(Number(Math.min(tp.maxAllowedXmr, clampedFiat / effRate).toFixed(6)));
  $("wrap-take-tier0").classList.toggle("hidden", !(offer.allowFirstBuyZeroDeposit && settledTradesCount === 0 && offer.side === "MAKER_SELLS_XMR"));
  $("chk-tier0").checked = false;

  renderSavedWalletPills();
  updateTakeQuoteDisplay();
  showTakeStep(1);
  showView("view-take-wizard");
}

function syncTakeBucketDropdown(preferId = null) {
  const effTakeRail = selectedOffer?.isCustomRail ? `CUSTOM: ${takeChosenRail}` : takeChosenRail;
  const needBucket = requiresNamedPaymentBucket(effTakeRail);
  $("take-bucket-wrap").classList.toggle("hidden", !needBucket);
  $("take-win1-err").classList.add("hidden");
  if (!needBucket) return;
  const sel = $("sel-take-bucket");
  sel.textContent = "";
  const role = selectedOffer?.side === "MAKER_SELLS_XMR" ? "BUYER" : "SELLER";
  const cur = selectedOffer?.currency || "";
  const buckets = bestBucketsForOffer(cur, takeChosenRail, Boolean(selectedOffer?.isCustomRail), role);
  for (const b of buckets) {
    const opt = document.createElement("option");
    opt.value = b.id;
    let ageDays = 0;
    try { if (b.nameCommitment) ageDays = evaluateBankCommitmentAge(b.nameCommitment).ageDays; } catch (_) {}
    const tTxt = formatTrustLabel(bucketTrustStatus(b, takeChosenRail, Boolean(selectedOffer?.isCustomRail), role));
    const curTxt = Array.isArray(b.currencies) && b.currencies.length ? b.currencies.join("/") : (b.currency || cur || "ALL");
    opt.textContent = `${b.holderName} (${b.railId} \u00b7 ${curTxt}, ${ageDays}d${tTxt ? ` \u00b7 ${tTxt}` : ""})`;
    sel.appendChild(opt);
  }
  if (preferId && buckets.some((b) => b.id === preferId)) sel.value = preferId;
  else if (buckets.length) sel.value = buckets[0].id;
  const noteEl = $("take-multi-cur-note");
  const refreshNote = () => {
    if (!noteEl) return;
    const chosen = buckets.find((b) => b.id === sel.value) || null;
    if (chosen && Array.isArray(chosen.currencies) && chosen.currencies.length > 1) {
      noteEl.textContent = `Multi-currency ${chosen.railId} account (${chosen.currencies.join(", ")}). This trade uses ${cur} only.`;
      noteEl.classList.remove("hidden");
    } else {
      noteEl.textContent = "";
      noteEl.classList.add("hidden");
    }
  };
  sel.onchange = refreshNote;
  refreshNote();
}

function updateTakeQuoteDisplay() {
  if (!selectedOffer) return;
  const cur = selectedOffer.currency;
  const meta = currencyMetaFor(cur);
  const spot = spotRateFor(cur);
  const effRate = spot * (1 + Number(selectedOffer.marginBps || 0) / 10000);
  const xmr = Number($("inp-take-xmr").value || 0);
  const piconero = BigInt(Math.max(50_000_000, Math.round(xmr * 1e8) * 10_000));
  $("out-rate").textContent = `${formatFiat(effRate, meta.decimals)} ${cur} / XMR`;
  if (selectedOffer.side === "MAKER_BUYS_XMR") {
    const fiat = Number($("inp-amount").value);
    $("out-receive").textContent = `${fiat > 0 ? formatFiat(fiat, meta.decimals) : "--"} ${cur}`;
    return;
  }
  try {
    const escrow = computeDualDepositEscrow({
      principalPiconero: piconero,
      depositBps: Number(selectedOffer.depositBps || MIN_DEPOSIT_BPS),
      isTier0: Boolean($("chk-tier0").checked),
      buyerPayoutAddress: PROTOCOL_FEE_ADDRESS,
      sellerRefundAddress: PROTOCOL_FEE_ADDRESS
    });
    $("out-receive").textContent = `${fmtXmr12(escrow.plans.happyRelease.primaryAmount)} XMR`;
  } catch (_) {
    $("out-receive").textContent = "-- XMR";
  }
}

$("inp-amount").oninput = () => {
  pendingTakeDraft = null;
  if (!selectedOffer) return;
  const spot = spotRateFor(selectedOffer.currency);
  const effRate = spot * (1 + Number(selectedOffer.marginBps || 0) / 10000);
  const fiat = Number($("inp-amount").value || 0);
  if (fiat > 0 && effRate > 0) {
    $("inp-take-xmr").value = (fiat / effRate).toFixed(6);
  }
  updateTakeQuoteDisplay();
};

$("inp-take-xmr").oninput = () => {
  pendingTakeDraft = null;
  if (!selectedOffer) return;
  const meta = currencyMetaFor(selectedOffer.currency);
  const spot = spotRateFor(selectedOffer.currency);
  const effRate = spot * (1 + Number(selectedOffer.marginBps || 0) / 10000);
  const xmr = Number($("inp-take-xmr").value || 0);
  if (xmr > 0 && effRate > 0) {
    $("inp-amount").value = (xmr * effRate).toFixed(meta.decimals);
  }
  updateTakeQuoteDisplay();
};

function renderSavedWalletPills() {
  const box = $("take-saved-wallets");
  if (!box) return;
  box.textContent = "";
  const wallets = loadSavedWallets();
  if (wallets.length && !$("inp-dest").value) {
    $("inp-dest").value = wallets[0].address;
  }
  for (const w of wallets) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-ghost small";
    btn.appendChild(bdiNode(`${w.label}: ${w.address.slice(0, 8)}...${w.address.slice(-6)}`));
    btn.onclick = () => {
      $("inp-dest").value = w.address;
      void validateDestAddressUI();
    };
    box.appendChild(btn);
  }
}

async function validateDestAddressUI() {
  const addr = $("inp-dest").value.trim();
  const out = $("out-addr-status");
  if (!addr) { out.textContent = ""; return false; }
  if (addr === BLOCKED_DONATION_ADDRESS) {
    out.textContent = "Enter your own personal wallet address.";
    return false;
  }
  try {
    const check = await ceremonySigner("VALIDATE_ADDRESS", { net: 0, address: addr });
    out.textContent = check && check.valid ? "Valid Monero address" : "Invalid Monero address checksum";
    return Boolean(check && check.valid);
  } catch (_) {
    return false;
  }
}
$("inp-dest").oninput = () => { void validateDestAddressUI(); };

$("btn-take-back").onclick = () => {
  if (takeStep > 1) showTakeStep(takeStep - 1);
  else showView("view-see-offers");
};

$("btn-take-add-bucket").onclick = () => {
  returnToTakeAfterBucket = true;
  if (selectedOffer) prefillPaymentAccountForm(selectedOffer.currency, takeChosenRail, Boolean(selectedOffer.isCustomRail));
  $("shelf-payments").open = true;
  renderPaymentBucketsUI();
  showView("view-gear");
};

$("btn-take-next-1").onclick = () => {
  const err = $("take-win1-err");
  err.classList.add("hidden");
  const effTakeRail = selectedOffer?.isCustomRail ? `CUSTOM: ${takeChosenRail}` : takeChosenRail;
  if (requiresNamedPaymentBucket(effTakeRail) && !$("sel-take-bucket").value) {
    err.textContent = "Add and select a saved payment account for this method before continuing.";
    err.classList.remove("hidden");
    return;
  }
  const chosenBkt = loadPaymentBuckets().find((b) => b.id === $("sel-take-bucket").value) || null;
  const tp = twoPartyLimitForOffer(selectedOffer, 0.001, { buyerBucket: chosenBkt, railName: takeChosenRail });
  $("inp-take-xmr").max = String(tp.maxAllowedXmr);
  if (Number($("inp-take-xmr").value || 0) > tp.maxAllowedXmr) {
    const { effRate } = offerXmrBounds(selectedOffer);
    const clampedXmr = Math.max(0.001, Number((tp.maxAllowedXmr - 0.001).toFixed(6)));
    $("inp-take-xmr").value = String(clampedXmr);
    $("inp-amount").value = String(Number((clampedXmr * effRate).toFixed(currencyMetaFor(selectedOffer.currency).decimals)));
    updateTakeQuoteDisplay();
  }
  showTakeStep(2);
};

$("btn-take-next-2").onclick = () => {
  const err = $("take-win2-err");
  err.classList.add("hidden");
  try {
    const cur = selectedOffer.currency;
    const meta = currencyMetaFor(cur);
    const fiatAmt = Number($("inp-amount").value || 0);
    if (isWholeRoundFiatAmount(fiatAmt, meta.decimals)) {
      throw new Error("Choose a non-round amount (for example, add cents or odd units) to protect bank-statement privacy.");
    }
    const v = validateTradeXmrInput($("inp-take-xmr").value);
    const wantTier0 = Boolean($("chk-tier0")?.checked && selectedOffer?.side === "MAKER_SELLS_XMR");
    if (wantTier0 && v.piconero > TIER0_MAX_PICONERO) {
      throw new Error("First-buy 0% deposit starter trades are capped at 0.15 XMR. Enter 0.15 XMR or less, or untick 0% deposit.");
    }
    const { minXmr: offerMinXmr } = offerXmrBounds(selectedOffer);
    if (v.xmr + 1e-9 < offerMinXmr) {
      throw new Error(`Offer minimum is ${offerMinXmr} XMR.`);
    }
    const chosenBkt = loadPaymentBuckets().find((b) => b.id === $("sel-take-bucket").value) || null;
    const tp = twoPartyLimitForOffer(selectedOffer, v.xmr, { buyerBucket: chosenBkt, railName: takeChosenRail });
    if (!tp.allowed) {
      if (tp.limitingParty === "PAYMENT_ACCOUNT") {
        const t = tp.accountTrust;
        if (t?.status === "PURGATORY") {
          const dLeft = Math.max(1, Math.ceil(Number(t.remainingPurgatorySec || 0) / 86400));
          throw new Error(`Payment account in 7-day post-trade cooldown (${dLeft}d left). Max ${tp.maxAllowedXmr} XMR until cooldown ends.`);
        }
        throw new Error(`New or unsigned payment accounts are capped at ${tp.maxAllowedXmr} XMR. Complete 1 signed trade and wait 7 days post-trade to raise this account's limit.`);
      }
      if (tp.limitingParty === "TAKER_RANK") {
        throw new Error(`Your ${tp.takerRank.name} rank cap is ${tp.takerCapXmr} XMR per trade (effective trade limit: ${tp.maxAllowedXmr} XMR).`);
      }
      if (tp.limitingParty === "MAKER_RANK") {
        throw new Error(`Counterparty ${tp.makerRank.name} rank cap is ${tp.makerCapXmr} XMR per trade (effective trade limit: ${tp.maxAllowedXmr} XMR).`);
      }
      throw new Error(`Offer maximum is ${tp.offerMaxXmr} XMR.`);
    }
    showTakeStep(3);
  } catch (e) {
    err.textContent = friendlyXmrValidationError(e.message, MAX_PROTOCOL_TRADE_XMR);
    err.classList.remove("hidden");
  }
};

if ($("chk-tier0")) {
  $("chk-tier0").addEventListener("change", () => {
    if (!selectedOffer || !$("inp-take-xmr")) return;
    const chosenBkt = loadPaymentBuckets().find((b) => b.id === $("sel-take-bucket").value) || null;
    const tp = twoPartyLimitForOffer(selectedOffer, 0.001, { buyerBucket: chosenBkt, railName: takeChosenRail });
    const effMax = ($("chk-tier0").checked && selectedOffer.side === "MAKER_SELLS_XMR") ? Math.min(tp.maxAllowedXmr, 0.15) : tp.maxAllowedXmr;
    $("inp-take-xmr").max = String(effMax);
  });
}
$("btn-take-next-3").onclick = async () => {
  const err = $("take-win3-err");
  err.classList.add("hidden");
  const ok = await validateDestAddressUI();
  if (!ok) {
    err.textContent = "Enter a valid mainnet Monero address starting with 4 or 8.";
    err.classList.remove("hidden");
    return;
  }
  if ($("chk-save-take-wallet").checked) {
    rememberWallet($("inp-dest").value.trim());
  }
  {
    const dCur = selectedOffer.currency;
    const dMeta = currencyMetaFor(dCur);
    const dXmr = Number($("inp-take-xmr").value || 0);
    const dPic = BigInt(Math.round(dXmr * 1e8)) * 10_000n;
    const dEff = spotRateFor(dCur) * (1 + Number(selectedOffer.marginBps || 0) / 10000);
    const dBase = Number(((Number(dPic) / 1e12) * dEff).toFixed(dMeta.decimals));
    const rnd = new Uint8Array(3);
    crypto.getRandomValues(rnd);
    const dTid = (pendingTakeDraft && pendingTakeDraft.piconero === dPic && pendingTakeDraft.currency === dCur && pendingTakeDraft.rail === takeChosenRail)
      ? pendingTakeDraft.tradeId
      : ("TRD-" + bytesToHex(rnd).toUpperCase());
    const dRailObj = railMetaFor(dCur, takeChosenRail, Boolean(selectedOffer.isCustomRail));
    const dJitter = await computeCurrencyJitter({ tradeId: dTid, baseAmount: dBase, currencyMeta: dMeta, railMeta: dRailObj });
    pendingTakeDraft = { tradeId: dTid, currency: dCur, rail: takeChosenRail, piconero: dPic, baseFiat: dBase, jitter: dJitter, railObj: dRailObj };
  }
  // Build final review summary
  const box = $("take-review-summary");
  box.textContent = "";
  const cur = selectedOffer.currency;
  const meta = currencyMetaFor(cur);
  const fiatAmt = Number($("inp-amount").value || 0);
  const xmr = Number($("inp-take-xmr").value || 0);
  const piconero = BigInt(Math.round(xmr * 1e8)) * 10_000n;
  const exactReviewFiat = (typeof pendingTakeDraft === "object" && pendingTakeDraft && pendingTakeDraft.piconero === piconero)
    ? pendingTakeDraft.jitter.exactAmountToSend
    : fiatAmt;
  const depBps = Number(selectedOffer.depositBps || MIN_DEPOSIT_BPS);
  try {
    const escrow = computeDualDepositEscrow({
      principalPiconero: piconero,
      depositBps: depBps,
      isTier0: Boolean($("chk-tier0").checked),
      buyerPayoutAddress: $("inp-dest").value.trim(),
      sellerRefundAddress: PROTOCOL_FEE_ADDRESS
    });
    const peerName = selectedOffer.makerHumanName || formatAnonNym(selectedOffer.pubkey || "").humanName;
    const commitWinText = $("sel-commit-window").selectedOptions[0]?.textContent || "60 min";
    const isBuyer = selectedOffer.side === "MAKER_SELLS_XMR";
    const myDepBps = isBuyer ? escrow.buyerDepositBps : escrow.sellerDepositBps;
    const myDep = isBuyer ? escrow.buyerDepositAtomic : escrow.sellerDepositAtomic;

    box.append(
      summaryRow("Counterparty", peerName),
      summaryRow(tr("lbl_rail", "Payment Method"), takeChosenRail),
      summaryRow(tr("lbl_you_pay", "You send"), selectedOffer.side === "MAKER_SELLS_XMR" ? `${formatFiat(exactReviewFiat, meta.decimals)} ${cur}` : `${fmtXmrDisplay(escrow.sellerFundingAtomic)} XMR`),
      summaryRow(tr("lbl_you_get", "You receive"), selectedOffer.side === "MAKER_SELLS_XMR" ? `${fmtXmrDisplay(escrow.plans.happyRelease.primaryAmount)} XMR` : `${formatFiat(exactReviewFiat, meta.decimals)} ${cur}`),
      summaryRow(tr("lbl_sec_deposit", "Refundable Security Deposit"), `${fmtXmrDisplay(myDep)} XMR (${myDepBps / 100}%)`),
      summaryRow(tr("take_commit_lbl", "Response Window"), commitWinText),
      ...(escrow.isTier0 ? [summaryRow("Time to mark payment sent after funding", `${escrow.paymentWindowMins} min`)] : []),
      summaryRow("Wallet", `${$("inp-dest").value.trim().slice(0, 10)}...${$("inp-dest").value.trim().slice(-6)}`)
    );
    showTakeStep(4);
  } catch (e) {
    err.textContent = typeof friendlyXmrValidationError === "function"
      ? friendlyXmrValidationError(e.message, 10000)
      : String(e?.message || e);
    err.classList.remove("hidden");
  }
};

$("btn-start").onclick = async () => {
  try {
    if (versionGateHalted) throw new Error(versionGateAlert || tr("ver_update_req", "Update required before starting new trades."));
    if (!selectedOffer) throw new Error("Select an offer first.");
    assertDisjointNodeSets(parseNodeList($("adv-node-a").value), parseNodeList($("adv-node-b").value));
    const cur = selectedOffer.currency;
    const meta = currencyMetaFor(cur);
    const fiatAmt = Number($("inp-amount").value || 0);
    const xmr = Number($("inp-take-xmr").value || 0);
    const piconero = BigInt(Math.round(xmr * 1e8)) * 10_000n;
    const chosenBktStart = loadPaymentBuckets().find((b) => b.id === $("sel-take-bucket").value) || null;
    const tp = twoPartyLimitForOffer(selectedOffer, xmr, { buyerBucket: chosenBktStart, railName: takeChosenRail });
    if (!tp.allowed) {
      throw new Error(`Trade limit exceeded: max ${tp.maxAllowedXmr} XMR (${tp.limitingParty}).`);
    }

    const destAddr = $("inp-dest").value.trim();
    const isTier0 = Boolean($("chk-tier0").checked && selectedOffer.side === "MAKER_SELLS_XMR");
    if (isTier0 && piconero > TIER0_MAX_PICONERO) throw new Error("Exceeds 0.15 XMR starter limit.");

    const localRole = selectedOffer.side === "MAKER_SELLS_XMR" ? ROLE_INDEX.BUYER : ROLE_INDEX.SELLER;
    const depBps = Number(selectedOffer.depositBps || MIN_DEPOSIT_BPS);
    const escrow = computeDualDepositEscrow({
      principalPiconero: piconero,
      depositBps: depBps,
      isTier0,
      buyerPayoutAddress: localRole === ROLE_INDEX.BUYER ? destAddr : PROTOCOL_FEE_ADDRESS,
      sellerRefundAddress: localRole === ROLE_INDEX.SELLER ? destAddr : PROTOCOL_FEE_ADDRESS
    });

    const effStartRate = spotRateFor(cur) * (1 + Number(selectedOffer.marginBps || 0) / 10000);
    const useDraft = pendingTakeDraft
      && pendingTakeDraft.piconero === piconero
      && pendingTakeDraft.currency === cur
      && pendingTakeDraft.rail === takeChosenRail;
    let tradeId;
    let baseFiat;
    let railObj;
    let jitter;
    if (useDraft) {
      tradeId = pendingTakeDraft.tradeId;
      baseFiat = pendingTakeDraft.baseFiat;
      railObj = pendingTakeDraft.railObj;
      jitter = pendingTakeDraft.jitter;
    } else {
      const rnd = new Uint8Array(3);
      crypto.getRandomValues(rnd);
      tradeId = "TRD-" + bytesToHex(rnd).toUpperCase();
      baseFiat = Number(((Number(piconero) / 1e12) * effStartRate).toFixed(meta.decimals));
      railObj = railMetaFor(cur, takeChosenRail, Boolean(selectedOffer.isCustomRail));
      jitter = await computeCurrencyJitter({ tradeId, baseAmount: baseFiat, currencyMeta: meta, railMeta: railObj });
    }
    pendingTakeDraft = null;
    const effTakeRail = selectedOffer.isCustomRail ? `CUSTOM: ${takeChosenRail}` : takeChosenRail;
    const timingPolicy = getRailTimingPolicy(effTakeRail);
    const chosenBucket = loadPaymentBuckets().find((b) => b.id === $("sel-take-bucket").value) || null;
    const protocolBucketPayload = chosenBucket ? buildProtocolPaymentPayload({ bucket: chosenBucket, currency: cur }) : null;

    const rec = {
      tradeId,
      offerId: selectedOffer.offerId || selectedOffer.id || "",
      offerEventId: selectedOffer.id || selectedOffer.offerId,
      offerGroupId: selectedOffer.offerGroupId || null,
      counterpartyName: selectedOffer.makerHumanName || formatAnonNym(selectedOffer.pubkey || "").humanName,
      counterpartyPubHex: selectedOffer.pubkey || "",
      code: cur,
      rail: railObj,
      isCustomRail: Boolean(selectedOffer.isCustomRail),
      railTimingPolicy: timingPolicy,
      winMins: Math.round(timingPolicy.arrivalWindowSec / 60),
      takerCommitWindowMins: Math.min(1440, Math.max(15, Number($("sel-commit-window").value || 60))),
      arbiterId: PINNED_ARBITER.id,
      arbiterPubHex: PINNED_ARBITER.pubHex,
      arbiterFeeAddress: PINNED_ARBITER.feeAddress,
      side: selectedOffer.side,
      tipBps: PROTOCOL_FEE_BPS_NUM,
      principalPiconero: piconero.toString(),
      depositBps: escrow.sellerDepositBps,
      isTier0,
      protocolBucketPayload,
      escrowSummary: {
        principalAtomic: escrow.principalPiconero.toString(),
        sellerDepositAtomic: escrow.sellerDepositAtomic.toString(),
        buyerDepositAtomic: escrow.buyerDepositAtomic.toString(),
        sellerFundingAtomic: escrow.sellerFundingAtomic.toString(),
        buyerFundingAtomic: escrow.buyerFundingAtomic.toString(),
        totalEscrowAtomic: escrow.totalEscrowAtomic.toString(),
        protocolFeeAtomic: escrow.protocolFeeAtomic.toString(),
        minerFeePiconero: escrow.minerFeePiconero.toString(),
        happyBuyerNet: escrow.plans.happyRelease.primaryAmount.toString()
      },
      feeRouting: "PROTOCOL",
      disputed: false,
      verificationCode: null,
      baseFiat,
      jitter,
      receiveAddress: destAddr,
      localRoomSeedHex: deriveTwoKeyIdentitySplit().ephemeralTradeRoomSeedHex,
      state: "AWAITING_ONCHAIN_DEPOSIT",
      createdAtUnix: Math.floor(Date.now() / 1000),
      banner: null,
      ceremony: {
        role: localRole === ROLE_INDEX.BUYER ? "BUYER" : "SELLER",
        roleIndex: localRole,
        state: "OFFER_ACCEPTED",
        depositReady: false,
        peers: []
      }
    };

    const nowCreated = Math.floor(Date.now() / 1000);
    rec.createdAtUnix = nowCreated;
    rec.requestExpiresAtUnix = nowCreated + Math.max(5, Number(rec.takerCommitWindowMins || 60)) * 60;
    rec.peerLegacyOffer = Number(selectedOffer.protocolVersion || 1) < 2;

    if (!arbiterDeskMod) arbiterDeskMod = await import("./lib/arbiter_desk.mjs");
    const proposal = await arbiterDeskMod.buildContractProposal({
      activeTrade: rec,
      nostrPubHex: nostrIdentityPubHex,
      signer: ceremonySigner,
      signDigest: signWorkerDigest
    });
    if (!await journal.saveCheckpoint(tradeId, rec.state, rec, { createOnly: true })) throw new Error("TRADE_ALREADY_EXISTS");
    activeTrade = rec;
    openTrades.set(tradeId, rec);
    updateNavBadges();

    await syncBackgroundWatcher();
    if (proposal && /^[0-9a-f]{64}$/i.test(rec.counterpartyPubHex)) {
      try {
        const giftEv = await arbiterDeskMod.wrapGiftPacket({
          payload: proposal,
          toPubHex: rec.counterpartyPubHex,
          signer: ceremonySigner
        });
        const client = backgroundWatcher?.client || new NostrRelayClient({ relays: relayList() });
        try {
          await client.publish(giftEv);
          rec.banner = tr("room_waiting_maker", "Encrypted trade request sent. Waiting for counterparty to accept...");
        } finally {
          if (!backgroundWatcher?.client) client.close();
        }
      } catch (_) {}
    }

    await journal.saveCheckpoint(tradeId, rec.state, rec);
    renderRoom(rec);
    showView("view-room");
  } catch (err) {
    alert(err.message);
  }
};

// CREATE OFFER WIZARD (One Window at a Time, Zero Sliders)
function showMakeStep(step) {
  makeStep = step;
  $("make-step-indicator").textContent = `${step} / 6`;
  for (let s = 1; s <= 6; s++) {
    $(`make-win-${s}`).classList.toggle("hidden", s !== step);
  }
}

function startCreateOfferWizard(existing = null) {
  editingOfferId = existing ? existing.id : null;
  draftOfferId = existing ? existing.id : null;
  makeDirection = existing ? existing.side : "MAKER_SELLS_XMR";
  $("btn-mk-dir-sell").classList.toggle("active", makeDirection === "MAKER_SELLS_XMR");
  $("btn-mk-dir-buy").classList.toggle("active", makeDirection === "MAKER_BUYS_XMR");

  if (existing) {
    if ([...$("mk-currency").options].some((o) => o.value === existing.currency)) {
      $("mk-currency").value = existing.currency;
    } else {
      $("mk-currency").value = "OTHER";
      $("mk-custom-cur").value = existing.currency;
    }
  }
  if (typeof makerDeskMod !== "undefined" && makerDeskMod) makerDeskMod.refreshComboDisplay?.($("mk-currency"));
  syncMakeCurrencyRails(existing ? existing.rails : null);
  $("chk-mk-custom").checked = Boolean(existing?.isCustomRail);
  $("wrap-mk-custom-fields").classList.toggle("hidden", !existing?.isCustomRail);
  if (existing?.isCustomRail) {
    $("mk-custom-rail").value = existing.rails[0] || "";
    $("mk-custom-details").value = existing.customDetails || "";
  }

  const lifespan = $("mk-lifespan");
  const options = [...lifespan.options];
  const saved = options.find((option) => option.value === String(existing?.offerLifespanSec));
  lifespan.value = (saved || options.find((option) => option.defaultSelected))?.value || "604800";

  const hours = existing?.operatingHours;
  const always = !hours || hours === "Always available";
  $("chk-hours-always").checked = always;
  $("mk-hours-range").value = always ? $("mk-hours-range").defaultValue : hours;
  $("mk-timezone").value = always ? "UTC" : existing.timezone || "UTC";
  $("chk-hours-always").onchange();

  makeMarginBps = existing ? Number(existing.marginBps || 0) : 150;
  $("mk-pct-input").value = (makeMarginBps / 100).toFixed(1).replace(/\.0$/, "");
  syncNominalFromPct();

  const myRank = rankForTrader({ completedTrades: settledTradesCount, firstTradeSettledAtUnix: firstTradeSettledAt });
  $("mk-min-xmr").max = String(myRank.maxXmr);
  $("mk-max-xmr").max = String(myRank.maxXmr);
  if (existing) {
    $("mk-min-xmr").value = String(Math.min(myRank.maxXmr, Number(existing.minXmr || 0.0525)));
    $("mk-max-xmr").value = String(Math.min(myRank.maxXmr, Number(existing.maxXmr || myRank.maxXmr)));
    $("desk-deposit-bps").value = String(existing.depositBps || 1500);
    $("chk-no-newbies").checked = !existing.allowFirstBuyZeroDeposit;
    if ($("mk-min-trades")) $("mk-min-trades").value = String(Number(existing.minSettledTrades || 0));
    if ($("mk-min-age")) $("mk-min-age").value = String(Number(existing.minAccountAgeDays || 0));
  } else {
    const defMax = Number(Math.min(0.9845, myRank.maxXmr - 0.0015).toFixed(4));
    const defMin = Number(Math.min(0.1235, Math.max(0.0125, defMax * 0.25)).toFixed(4));
    $("mk-min-xmr").value = String(defMin);
    $("mk-max-xmr").value = String(defMax > defMin ? defMax : myRank.maxXmr);
    $("chk-no-newbies").checked = true;
    if ($("mk-min-trades")) $("mk-min-trades").value = "0";
    if ($("mk-min-age")) $("mk-min-age").value = "0";
  }

  $("mk-wallet-addr").value = existing ? String(existing.walletAddress || existing.payoutAddress || "").trim() : "";
  const wallets = loadSavedWallets();
  if (wallets.length && !$("mk-wallet-addr").value) {
    $("mk-wallet-addr").value = wallets[0].address;
  }
  updateMakeFiatItalics();
  showMakeStep(1);
  showView("view-create-offer");
}

function activeMakeCurrency() {
  const val = $("mk-currency").value;
  return (val === "OTHER" || val === "CUSTOM")
    ? (String($("mk-custom-cur").value || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12) || "CUSTOM")
    : val;
}

function syncMakeCurrencyRails(prechecked = null) {
  const raw = $("mk-currency").value;
  $("wrap-mk-custom-cur").classList.toggle("hidden", raw !== "OTHER" && raw !== "CUSTOM");
  const meta = currencyMetaFor(raw);
  const box = $("mk-rails-box");
  box.textContent = "";
  const sortedRails = [...railsForCurrency(meta)].sort((a, b) => a.name.localeCompare(b.name, "en"));
  for (const r of sortedRails) {
    const lbl = document.createElement("label");
    lbl.className = "chk-row";
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.value = r.name;
    chk.checked = prechecked ? prechecked.includes(r.name) : false;
    lbl.append(chk, bdiNode(r.name));
    box.appendChild(lbl);
  }
  syncNominalFromPct();
  updateMakeFiatItalics();
}

function updateMarginSentenceUI() {
  const el = $("out-margin-sentence");
  if (el) el.textContent = localizedMarginText(makeMarginBps);
}

function syncNominalFromPct() {
  const cur = activeMakeCurrency();
  const meta = currencyMetaFor(cur);
  const spot = spotRateFor(cur);
  const isSample = usingSampleRateFor(cur);
  $("mk-oracle-warn")?.classList.toggle("hidden", !isSample);
  $("make-win3-err")?.classList.add("hidden");
  const nom = spot * (1 + makeMarginBps / 10000);
  $("lbl-mk-nominal").textContent = `${tr("make_nominal_lbl", "Price per 1 XMR")} (${cur})`;
  $("mk-nominal-price").value = nom.toFixed(meta.decimals);
  updateMarginSentenceUI();
}

$("btn-pct-up").onclick = () => {
  makeMarginBps += 10;
  $("mk-pct-input").value = (makeMarginBps / 100).toFixed(1).replace(/\.0$/, "");
  syncNominalFromPct();
  updateMakeFiatItalics();
};
$("btn-pct-down").onclick = () => {
  makeMarginBps -= 10;
  $("mk-pct-input").value = (makeMarginBps / 100).toFixed(1).replace(/\.0$/, "");
  syncNominalFromPct();
  updateMakeFiatItalics();
};
$("mk-pct-input").oninput = () => {
  const pct = Number($("mk-pct-input").value || 0);
  if (Number.isFinite(pct)) {
    makeMarginBps = Math.round(pct * 100);
    syncNominalFromPct();
    updateMakeFiatItalics();
  }
};
$("mk-nominal-price").oninput = () => {
  const cur = activeMakeCurrency();
  const spot = spotRateFor(cur);
  const nom = Number($("mk-nominal-price").value || 0);
  if (nom > 0 && spot > 0) {
    makeMarginBps = Math.round(((nom / spot) - 1) * 10000);
    $("mk-pct-input").value = (makeMarginBps / 100).toFixed(1).replace(/\.0$/, "");
    updateMarginSentenceUI();
    updateMakeFiatItalics();
  }
};

// Enforce UPPERCASE on CUSTOM payment method naming
$("mk-custom-rail").oninput = () => {
  $("mk-custom-rail").value = $("mk-custom-rail").value.toUpperCase();
};
$("chk-mk-custom").onchange = () => {
  $("wrap-mk-custom-fields").classList.toggle("hidden", !$("chk-mk-custom").checked);
};
$("chk-hours-always").onchange = () => {
  $("wrap-mk-hours").classList.toggle("hidden", $("chk-hours-always").checked);
};

function updateMakeFiatItalics() {
  const cur = activeMakeCurrency();
  const meta = currencyMetaFor(cur);
  const spot = spotRateFor(cur);
  const eff = spot * (1 + makeMarginBps / 10000);
  const rawMin = String($("mk-min-xmr")?.value ?? "").trim();
  const rawMax = String($("mk-max-xmr")?.value ?? "").trim();
  const validFmt = (s) => /^\d+(?:\.\d{1,8})?$/.test(s);
  const minX = validFmt(rawMin) ? Number(rawMin) : 0;
  const maxX = validFmt(rawMax) ? Number(rawMax) : 0;
  const el = $("out-mk-fiat-italics");
  if (!el) return;
  el.textContent = "";
  if (minX > 0 && maxX >= minX && maxX <= MAX_PROTOCOL_TRADE_XMR && eff > 0) {
    const sampleTag = typeof usingSampleRateFor === "function" && usingSampleRateFor(cur) ? " (sample rate)" : "";
    el.appendChild(bdiNode(`~ ${formatFiat(minX * eff, meta.decimals)} - ${formatFiat(maxX * eff, meta.decimals)} ${cur}${sampleTag}`));
  }
}
$("mk-min-xmr").oninput = updateMakeFiatItalics;
$("mk-max-xmr").oninput = updateMakeFiatItalics;

$("btn-mk-dir-sell").onclick = () => {
  makeDirection = "MAKER_SELLS_XMR";
  $("btn-mk-dir-sell").classList.add("active");
  $("btn-mk-dir-buy").classList.remove("active");
};
$("btn-mk-dir-buy").onclick = () => {
  makeDirection = "MAKER_BUYS_XMR";
  $("btn-mk-dir-buy").classList.add("active");
  $("btn-mk-dir-sell").classList.remove("active");
};

$("btn-make-back").onclick = () => {
  if (publishInFlight) return;
  if (makeStep > 1) showMakeStep(makeStep - 1);
  else showView("view-home");
};
$("btn-make-next-1").onclick = () => showMakeStep(2);

function selectedMakeRails() {
  if ($("chk-mk-custom").checked) {
    return [normalizeCustomRailName($("mk-custom-rail").value)];
  }
  return [...$("mk-rails-box").querySelectorAll("input[type=checkbox]:checked")].map((i) => i.value);
}

$("btn-make-next-2").onclick = () => {
  const err = $("make-win2-err");
  err.classList.add("hidden");
  const dupBox = $("mk-dup-switch");
  if (dupBox) { dupBox.textContent = ""; dupBox.classList.add("hidden"); }
  try {
    const cur = activeMakeCurrency();
    const rails = selectedMakeRails();
    if (!rails.length) throw new Error("Tick at least one payment method (or CUSTOM).");
    if ($("chk-mk-custom").checked) {
      const catHit = findCatalogRailMatch(rails[0], railsForCurrency(currencyMetaFor(cur)));
      if (catHit) {
        if (dupBox) {
          const swBtn = document.createElement("button");
          swBtn.type = "button";
          swBtn.className = "btn-ghost small";
          swBtn.textContent = `Use ${catHit.name}`;
          swBtn.onclick = () => {
            $("chk-mk-custom").checked = false;
            $("wrap-mk-custom-fields")?.classList.add("hidden");
            $("mk-custom-rail").value = "";
            for (const chk of ($("mk-rails-box")?.querySelectorAll?.("input[type=checkbox]") || [])) {
              if (chk.value === catHit.name) chk.checked = true;
            }
            err.classList.add("hidden");
            dupBox.textContent = "";
            dupBox.classList.add("hidden");
          };
          dupBox.appendChild(swBtn);
          dupBox.classList.remove("hidden");
        }
        throw new Error(`${catHit.name} already exists for ${cur}. Select ${catHit.name} instead of creating a duplicate custom method.`);
      }
    }
    const myOffers = loadMyPostedOffers().filter((o) => !o.paused && o.id !== editingOfferId);
    for (const r of rails) {
      if (myOffers.some((o) => o.side === makeDirection && o.currency === cur && o.rails.some((er) => railsMatchForBucket(er, r)))) {
        throw new Error(`You already have an active ${cur} ${r} offer on this side. Edit your existing offer or pick another method.`);
      }
    }
    syncNominalFromPct();
    showMakeStep(3);
  } catch (e) {
    err.textContent = e.message;
    err.classList.remove("hidden");
  }
};

$("btn-make-next-3").onclick = async () => {
  const err = $("make-win3-err");
  err?.classList.add("hidden");
  const cur = activeMakeCurrency();
  if (usingSampleRateFor(cur)) {
    await refreshOracle();
    syncNominalFromPct();
    updateMakeFiatItalics();
  }
  if (usingSampleRateFor(cur)) {
    if (err) {
      err.textContent = `Live market rate unavailable for ${cur}. Reconnect or wait a moment before setting an offer price.`;
      err.classList.remove("hidden");
    }
    return;
  }
  showMakeStep(4);
};

$("btn-make-next-4").onclick = () => {
  const err = $("make-win4-err");
  err.classList.add("hidden");
  try {
    const cur = activeMakeCurrency();
    const meta = currencyMetaFor(cur);
    const eff = spotRateFor(cur) * (1 + makeMarginBps / 10000);
    const myRank = rankForTrader({ completedTrades: settledTradesCount, firstTradeSettledAtUnix: firstTradeSettledAt });
    const minCheck = validateTradeXmrInput($("mk-min-xmr").value, { spotFiatRate: eff, fiatDecimals: meta.decimals, maxXmr: MAX_PROTOCOL_TRADE_XMR, rejectWholeFiat: true });
    const maxCheck = validateTradeXmrInput($("mk-max-xmr").value, { spotFiatRate: eff, fiatDecimals: meta.decimals, maxXmr: MAX_PROTOCOL_TRADE_XMR, rejectWholeFiat: true });
    if (maxCheck.xmr < minCheck.xmr) throw new Error("Maximum XMR must be at least Minimum XMR.");
    if (maxCheck.xmr > myRank.maxXmr + 1e-9) {
      throw new Error(`${myRank.name} rank limit: your maximum offer size is ${formatRankCapText(myRank.maxXmr)}.`);
    }
    showMakeStep(5);
  } catch (e) {
    const rankCap = rankForTrader({ completedTrades: settledTradesCount, firstTradeSettledAtUnix: firstTradeSettledAt }).maxXmr;
    err.textContent = friendlyXmrValidationError(e.message, rankCap);
    err.classList.remove("hidden");
  }
};

$("btn-make-next-5").onclick = async () => {
  const err = $("make-win5-err");
  err.classList.add("hidden");
  try {
    const addr = $("mk-wallet-addr").value.trim();
    const chk = await ceremonySigner("VALIDATE_ADDRESS", { net: 0, address: addr });
    if (!addr || addr === BLOCKED_DONATION_ADDRESS || !chk?.valid) {
      throw new Error("Enter a valid mainnet Monero wallet address starting with 4 or 8.");
    }
    rememberWallet(addr);

    const cur = activeMakeCurrency();
    const meta = currencyMetaFor(cur);
    const eff = spotRateFor(cur) * (1 + makeMarginBps / 10000);
    const rails = selectedMakeRails();
    const minX = Number($("mk-min-xmr").value);
    const maxX = Number($("mk-max-xmr").value);
    const hours = $("chk-hours-always").checked ? tr("make_hours_always", "Always available") : `${$("mk-hours-range").value.trim()} (${$("mk-timezone").value.trim()})`;

    const prev = $("mk-final-preview");
    prev.textContent = "";
    prev.append(
      summaryRow("Action", makeDirection === "MAKER_SELLS_XMR" ? tr("side_sell", "Sell Monero") : tr("side_buy", "Buy Monero")),
      summaryRow(tr("lbl_currency", "Currency"), cur),
      summaryRow(tr("lbl_rail", "Payment Method"), rails.join(", ")),
      summaryRow(tr("make_nominal_lbl", "Price per 1 XMR"), `${formatFiat(eff, meta.decimals)} ${cur} (${localizedMarginText(makeMarginBps)})`),
      summaryRow("XMR Range", `${minX} - ${maxX} XMR`),
      summaryRow(tr("lbl_sec_deposit", "Security Deposit"), `${Math.round(Number($("desk-deposit-bps").value) / 100)}%`),
      summaryRow(tr("make_min_trades_lbl", "Minimum Counterparty Trades"), Number($("mk-min-trades")?.value || 0) > 0 ? `${Number($("mk-min-trades").value)}+` : "0"),
      summaryRow(tr("make_min_age_lbl", "Minimum Payment Account Age"), Number($("mk-min-age")?.value || 0) > 0 ? `${Number($("mk-min-age").value)}d+` : "0d"),
      summaryRow(tr("make_hours_lbl", "Operating Hours"), hours)
    );
    $("out-offer-status").textContent = "";
    showMakeStep(6);
  } catch (e) {
    err.textContent = e.message;
    err.classList.remove("hidden");
  }
};

$("btn-publish").onclick = async () => {
  if (publishInFlight) return;
  publishInFlight = true;
  $("btn-publish").disabled = true;
  const formControls = [...($("view-create-offer")?.querySelectorAll?.("input, select, textarea, button") || [])];
  for (const el of formControls) el.disabled = true;
  try {
    if (versionGateHalted) throw new Error(versionGateAlert || tr("ver_update_req", "Update required before starting new trades."));
    if (!nostrIdentityPubHex) throw new Error("Identity initializing. Try again in a moment.");
    const sideSnap = makeDirection;
    const marginBpsSnap = makeMarginBps;
    const cur = activeMakeCurrency();
    if (typeof usingSampleRateFor === "function" && usingSampleRateFor(cur)) {
      if (typeof refreshOracle === "function") await refreshOracle();
      if (usingSampleRateFor(cur)) {
        throw new Error(`Live market rate unavailable for ${cur}. Reconnect before publishing so your offer is not mispriced.`);
      }
    }
    const meta = currencyMetaFor(cur);
    const eff = spotRateFor(cur) * (1 + marginBpsSnap / 10000);
    const minXmr = Number($("mk-min-xmr").value);
    const maxXmr = Number($("mk-max-xmr").value);
    const amountMin = Number((minXmr * eff).toFixed(meta.decimals));
    const amountMax = Number((maxXmr * eff).toFixed(meta.decimals));
    const rails = [...selectedMakeRails()];
    const isCustomRail = $("chk-mk-custom").checked;
    if (isCustomRail && rails.length) {
      const catHit = findCatalogRailMatch(rails[0], railsForCurrency(currencyMetaFor(cur)));
      if (catHit) {
        throw new Error(`${catHit.name} already exists for ${cur}. Select ${catHit.name} instead of creating a duplicate custom method.`);
      }
    }
    const customDetails = isCustomRail ? $("mk-custom-details").value.trim() : "";
    const depBps = Number($("desk-deposit-bps").value || 1500);
    const allowZero = !$("chk-no-newbies").checked;
    const hours = $("chk-hours-always").checked ? "Always available" : $("mk-hours-range").value.trim();
    const tz = $("chk-hours-always").checked ? "UTC" : $("mk-timezone").value.trim();
    const lifespan = Number($("mk-lifespan").value || 604800);
    const minSettledTrades = Number($("mk-min-trades")?.value || 0);
    const minAccountAgeDays = Number($("mk-min-age")?.value || 0);
    const walletAddress = $("mk-wallet-addr").value.trim();
    if (!editingOfferId && !draftOfferId) {
      const rnd = new Uint8Array(4);
      crypto.getRandomValues(rnd);
      draftOfferId = `ORD-${cur}-${bytesToHex(rnd).toUpperCase()}`;
    }
    const offerId = editingOfferId || draftOfferId;
    const offerGroupId = `GRP-${offerId}`;

    const chk = await ceremonySigner("VALIDATE_ADDRESS", { net: 0, address: walletAddress });
    if (!walletAddress || walletAddress === BLOCKED_DONATION_ADDRESS || !chk?.valid) {
      throw new Error("Enter a valid mainnet Monero wallet address starting with 4 or 8.");
    }
    if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
    const activeMine = loadMyPostedOffers().filter((o) => !o.paused && o.id !== offerId);
    for (const r of rails) {
      if (activeMine.some((o) => o.side === sideSnap && o.currency === cur && o.rails.some((er) => railsMatchForBucket(er, r)))) {
        throw new Error(`You already have an active ${cur} ${r} offer on this side.`);
      }
    }

    const myRank = rankForTrader({ completedTrades: settledTradesCount, firstTradeSettledAtUnix: firstTradeSettledAt });
    if (maxXmr > myRank.maxXmr + 1e-9) {
      throw new Error(`${myRank.name} rank limit: up to ${formatRankCapText(myRank.maxXmr)} per offer.`);
    }
    const desk = new makerDeskMod.MakerLiquidityDesk({
      maxOpenXmr: Math.max(myRank.maxXmr, maxXmr),
      securityDepositBps: depBps,
      allowFirstBuyZeroDeposit: allowZero
    });
    desk.addRow({
      id: offerId,
      offerGroupId,
      side: sideSnap,
      currency: cur,
      rails,
      isCustomRail,
      customDetails,
      marginBps: marginBpsSnap,
      amountMin,
      amountMax,
      minXmr,
      maxXmr,
      minSettledTrades,
      minAccountAgeDays,
      operatingHours: hours,
      timezone: tz,
      offerLifespanSec: lifespan
    });

    const previousOffer = loadMyPostedOffers().find((o) => o.id === offerId) || null;
    const batch = desk.buildOrderTemplates({ arbiterPubHex: PINNED_ARBITER.pubHex, splitByRail: true });
    const newSlotIds = new Set(rails.length > 1 ? rails.map((_, i) => `${offerId}-R${i + 1}`) : [offerId]);
    let cancelTemplates = [];
    if (previousOffer && Array.isArray(previousOffer.rails) && previousOffer.rails.length) {
      const prevRails = previousOffer.rails;
      const prevSlots = prevRails.length > 1
        ? prevRails.map((r, i) => ({ slotId: `${offerId}-R${i + 1}`, rail: r }))
        : prevRails.map((r) => ({ slotId: offerId, rail: r }));
      cancelTemplates = prevSlots
        .filter((s) => !newSlotIds.has(s.slotId))
        .map((s) => buildNip69OrderTemplate({
          offerId: s.slotId,
          offerGroupId: previousOffer.offerGroupId || offerGroupId,
          side: previousOffer.side || sideSnap,
          currency: previousOffer.currency || cur,
          rails: [s.rail],
          isCustomRail: Boolean(previousOffer.isCustomRail),
          amountMin: previousOffer.amountMin,
          amountMax: previousOffer.amountMax,
          marginBps: previousOffer.marginBps,
          depositBps: previousOffer.depositBps,
          arbiterPubHex: PINNED_ARBITER.pubHex,
          status: "canceled"
        }));
    }
    await publishNostrTemplates([...batch.templates, ...cancelTemplates]);

    const list = loadMyPostedOffers().filter((o) => o.id !== offerId);
    list.unshift({
      id: offerId,
      offerGroupId,
      side: sideSnap,
      currency: cur,
      rails,
      isCustomRail,
      customDetails,
      marginBps: marginBpsSnap,
      minXmr,
      maxXmr,
      amountMin,
      amountMax,
      depositBps: depBps,
      allowFirstBuyZeroDeposit: allowZero,
      minSettledTrades,
      minAccountAgeDays,
      operatingHours: hours,
      timezone: tz,
      offerLifespanSec: Math.min(2592000, Math.max(300, Number(lifespan || 604800))),
      publishedAtUnix: Math.floor(Date.now() / 1000),
      walletAddress,
      expired: false,
      paused: false
    });
    saveMyPostedOffers(list);
    void syncBackgroundWatcher();
    renderMyOffersList();
    void refreshGlobalOrderBook();
    draftOfferId = null;
    editingOfferId = null;
    showView("view-my-offers");
  } catch (err) {
    $("out-offer-status").textContent = err.message;
  } finally {
    publishInFlight = false;
    $("btn-publish").disabled = false;
    for (const el of formControls) el.disabled = false;
  }
};

// MY OFFERS & MY TRADES VIEWS
function renderMyOffersList() {
  const box = $("desk-rows-list");
  if (!box) return;
  box.textContent = "";
  const list = loadMyPostedOffers();
  const nowSec = Math.floor(Date.now() / 1000);
  let expiredDirty = false;
  for (const item of list) {
    const pubAt = Number(item.publishedAtUnix || item.createdAtUnix || 0);
    const life = Math.min(2592000, Math.max(300, Number(item.offerLifespanSec || 2592000)));
    if (!item.paused && pubAt > 0 && nowSec > pubAt + life) {
      item.paused = true;
      item.expired = true;
      expiredDirty = true;
    }
  }
  if (expiredDirty) saveMyPostedOffers(list);
  if (!list.length) {
    const p = document.createElement("p");
    p.className = "sub";
    p.textContent = tr("offers_empty", "You have no posted offers yet.");
    box.appendChild(p);
    return;
  }
  for (const item of list) {
    const card = document.createElement("div");
    card.className = "subcard";
    const top = document.createElement("div");
    top.className = "offer-top";
    const title = document.createElement("strong");
    const dirLabel = item.side === "MAKER_SELLS_XMR" ? tr("side_sell", "Sell Monero") : tr("side_buy", "Buy Monero");
    title.appendChild(bdiNode(`${dirLabel} · ${item.currency} (${localizedMarginText(item.marginBps)})`));
    const statusChip = document.createElement("span");
    statusChip.className = `chip${item.paused ? " warn" : " fast"}`;
    const capStatus = (s) => { const t = String(s || "").trim(); return t ? t.charAt(0).toUpperCase() + t.slice(1) : ""; };
    statusChip.textContent = item.expired
      ? tr("status_expired", "Expired")
      : (item.paused ? capStatus(tr("arbiter_status_paused", "Paused")) : capStatus(tr("arbiter_status_active", "Active")));
    top.append(title, statusChip);

    const sub = document.createElement("span");
    sub.className = "sub";
    sub.appendChild(bdiNode(`${item.rails.join(", ")} · ${item.minXmr || "?"} - ${item.maxXmr || "?"} XMR`));

    const acts = document.createElement("div");
    acts.className = "actions";

    const pauseBtn = document.createElement("button");
    pauseBtn.type = "button";
    pauseBtn.className = "btn-ghost small";
    pauseBtn.textContent = item.paused ? tr("btn_resume", "Resume") : tr("btn_pause", "Pause");
    const { id, paused } = item;
    pauseBtn.onclick = async () => {
      const latest = loadMyPostedOffers();
      const item = latest.find(x => x.id === id);
      if (!item || item.paused !== paused) return renderMyOffersList();
      item.paused = !paused;
      if (!item.paused) {
        item.expired = false;
        item.publishedAtUnix = Math.floor(Date.now() / 1000);
      }
      saveMyPostedOffers(latest);
      renderMyOffersList();
      try {
        const templates = item.rails.map((r, i) => buildNip69OrderTemplate({
          offerId: item.rails.length > 1 ? `${item.id}-R${i + 1}` : item.id,
          offerGroupId: item.offerGroupId,
          side: item.side,
          currency: item.currency,
          rails: [r],
          isCustomRail: Boolean(item.isCustomRail),
          customDetails: item.customDetails || "",
          amountMin: item.amountMin,
          amountMax: item.amountMax,
          minXmr: item.minXmr,
          maxXmr: item.maxXmr,
          minSettledTrades: Number(item.minSettledTrades || 0),
          minAccountAgeDays: Number(item.minAccountAgeDays || 0),
          allowFirstBuyZeroDeposit: Boolean(item.allowFirstBuyZeroDeposit),
          operatingHours: item.operatingHours || "Always available",
          timezone: item.timezone || "UTC",
          offerLifespanSec: Math.min(2592000, Math.max(300, Number(item.offerLifespanSec || 604800))),
          marginBps: item.marginBps,
          depositBps: item.depositBps,
          arbiterPubHex: PINNED_ARBITER.pubHex,
          status: item.paused ? "canceled" : "pending"
        }));
        await publishNostrTemplates(templates);
      } catch (_) {}
    };

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn-ghost small";
    editBtn.textContent = tr("btn_edit", "Edit");
    editBtn.onclick = () => startCreateOfferWizard(item);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn-ghost small";
    delBtn.textContent = tr("btn_delete", "Delete");
    delBtn.onclick = async () => {
      const latest = loadMyPostedOffers();
      const item = latest.find(x => x.id === id);
      if (!item) return renderMyOffersList();
      const next = latest.filter((x) => x.id !== id);
      saveMyPostedOffers(next);
      renderMyOffersList();
      try {
        const templates = item.rails.map((r, i) => buildNip69OrderTemplate({
          offerId: item.rails.length > 1 ? `${item.id}-R${i + 1}` : item.id,
          offerGroupId: item.offerGroupId,
          side: item.side,
          currency: item.currency,
          rails: [r],
          amountMin: item.amountMin,
          amountMax: item.amountMax,
          marginBps: item.marginBps,
          depositBps: item.depositBps,
          arbiterPubHex: PINNED_ARBITER.pubHex,
          status: "canceled"
        }));
        await publishNostrTemplates(templates);
      } catch (_) {}
    };

    acts.append(pauseBtn, editBtn, delBtn);
    card.append(top, sub, acts);
    box.appendChild(card);
  }
}

function renderMyTradesList() {
  const box = $("my-trades-list");
  if (!box) return;
  box.textContent = "";
  for (const id of incompleteTrades) {
    const note = document.createElement("p");
    note.append(bdiNode(id), " Incomplete trade record. Keep this browser data. Do not fund a new address.");
    box.appendChild(note);
  }
  if (!openTrades.size && !incompleteTrades.size) {
    const p = document.createElement("p");
    p.className = "sub";
    p.textContent = tr("trades_empty", "You have no open trades.");
    box.appendChild(p);
    return;
  }
  for (const t of openTrades.values()) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "choice-card";
    const st = document.createElement("strong");
    const roleLabel = t.ceremony?.role === "BUYER" ? tr("side_buy", "Buy Monero") : tr("side_sell", "Sell Monero");
    st.appendChild(bdiNode(`${roleLabel} · ${t.jitter.exactAmountToSend} ${t.code}`));
    const sub = document.createElement("span");
    sub.className = "sub";
    const stLabel = humanTradeStateLabel(t);
    sub.appendChild(bdiNode(`${t.counterpartyName || "Peer"} · ${t.rail.name} · ${stLabel}`));
    btn.append(st, sub);
    const unread = Number(t.unreadCount || 0) + (t.awaitingMakerAccept ? 1 : 0);
    if (unread > 0) {
      const pill = document.createElement("span");
      pill.className = "unread-pill";
      pill.appendChild(bdiNode(String(unread)));
      btn.appendChild(pill);
    }
    btn.onclick = () => {
      activeTrade = t;
      renderRoom(t);
      showView("view-room");
    };
    box.appendChild(btn);
  }
}

// TRADE ROOM (One Active Task Card Per Step + Two-Timer Holds + Endorsements)
function humanTradeStateLabel(t) {
  if (!t) return "";
  if (t.awaitingMakerAccept) return tr("room_incoming_req", "Incoming trade request");
  if (t.state === "DECLINED_BY_MAKER") return tr("status_declined", "Declined");
  if (!t.ceremony?.depositReady) return tr("room_step1", "1. Match");
  if (t.state === "AWAITING_ONCHAIN_DEPOSIT") return tr("room_step2", "2. Lock XMR");
  if (t.state === "DEPOSIT_LOCKED_10_CONFS" || t.state === "FIAT_MARKED_SENT" || t.state === "FIAT_RECEIVED_HOLD_ACTIVE" || t.state === "FIAT_RECEIVED_READY_TO_RELEASE" || t.state === "PRE_PAYMENT_NAME_MISMATCH" || t.state === "EXPIRED_REFUND_UNLOCKED") {
    return tr("room_step3", "3. Payment");
  }
  if (t.state === "DISPUTED") return tr("arbiter_desk_dispute", "Dispute");
  return tr("room_step4", "4. Complete");
}

function formatCountdown(sec) {
  const s = Math.max(0, Math.floor(Number(sec || 0)));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const remS = s % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${String(remS).padStart(2, "0")}s`;
}

function roomStepNumber(rec, dkgDone) {
  if (rec.state === "RELEASED_2_OF_3" || rec.state === "REFUNDED_0_FEE") return 4;
  if (!dkgDone) return 1;
  return rec.state === "AWAITING_ONCHAIN_DEPOSIT" ? 2 : 3;
}

function updateLiveRoomTimers(rec = activeTrade) {
  if (!rec) return;
  const nowSec = Math.floor(Date.now() / 1000);
  const dkgDone = Boolean(rec.ceremony?.depositReady && rec.ceremony?.depositAddress);
  const g1 = $("room-step1-guide");
  if (g1 && !dkgDone) {
    const exp = Number(rec.requestExpiresAtUnix || (Number(rec.createdAtUnix || nowSec) + Number(rec.takerCommitWindowMins || 60) * 60));
    const rem = Math.max(0, exp - nowSec);
    if (rec.state === "DECLINED_BY_MAKER") {
      g1.textContent = "Counterparty passed on this request. Tap Cancel Trade Request below to remove it.";
    } else if (rec._dkgRunning) {
      g1.textContent = tr("room_deriving_escrow", "Accepted. Deriving 2-of-3 escrow address...");
    } else if (rec.awaitingMakerAccept) {
      g1.textContent = `${tr("room_incoming_req", "Incoming trade request")} (${formatCountdown(rem)} left). Tap Accept Trade to derive the 2-of-3 escrow address, or Pass.`;
    } else if (rem === 0) {
      g1.textContent = "Response window expired without acceptance. Tap Cancel Trade Request below to pick another offer.";
    } else {
      const legacyNote = rec.peerLegacyOffer ? " Note: this offer was posted from an older v0.3.0-beta.1 app and may not auto-respond until the maker updates." : "";
      g1.textContent = `${tr("room_waiting_maker", "Encrypted trade request sent. Waiting for counterparty to accept...")} (${formatCountdown(rem)} remaining). Do not send funds yet.${legacyNote}`;
    }
  }
  const g2 = $("room-deposit-timer");
  if (g2 && dkgDone && rec.state === "AWAITING_ONCHAIN_DEPOSIT") {
    const dExp = Number(rec.depositDeadlineUnix || (Number(rec.dkgCompletedAtUnix || rec.createdAtUnix || nowSec) + Number(rec.takerCommitWindowMins || 60) * 60));
    const rem = Math.max(0, dExp - nowSec);
    const sellerLegAlone = Boolean(rec.depositTxid) && !rec.buyerDepositTxid && !rec.isTier0
      && BigInt(rec.escrowSummary?.buyerFundingAtomic || 0) > 0n;
    if (sellerLegAlone) {
      g2.textContent = SELLER_LEG_RECORDED_TEXT;
      $("btn-abandon-unfunded")?.classList.add("hidden");
    } else if (rem > 0) {
      g2.textContent = `Deposit window: ${formatCountdown(rem)} remaining to lock Monero into the 2-of-3 escrow address and verify 10 confirmations.`;
      $("btn-abandon-unfunded")?.classList.add("hidden");
    } else {
      g2.textContent = "Deposit window expired without verified funding. If you have NOT sent Monero, you can close this unfunded trade.";
      $("btn-abandon-unfunded")?.classList.toggle("hidden", Boolean(rec.depositTxid));
    }
  }
  if (roomStepNumber(rec, dkgDone) === 3) {
    const gate = evaluateHoldAndDisputeGate(rec, nowSec);
    const payDl = Number(rec.arrivalDeadlineUnix ?? rec.paymentDeadlineUnix ?? 0);
    const canCancelUnpaidStep3 = !rec.cancelLocked && !gate.fundsReceived && (
      (rec.state === "DEPOSIT_LOCKED_10_CONFS" && payDl > 0 && nowSec > payDl)
      || rec.state === "EXPIRED_REFUND_UNLOCKED"
      || rec.state === "EXPIRED_UNPAID_CANCELABLE"
      || rec.state === "MUTUAL_REFUND_READY"
    );
    $("btn-step3-cancel-refund")?.classList.toggle("hidden", !canCancelUnpaidStep3);
    const refundBtn = $("btn-step3-cancel-refund");
    if (refundBtn) {
      const approved = rec.arbiterRuling?.planKind === "RETURN_DEPOSITS" && canOpenRefundDispute(rec);
      refundBtn.textContent = approved ? "Return Deposits (arbiter approved)" : "Cancel & Return Deposits";
    }
    const tBox = $("room-timer-box");
    let label;
    if (rec.arbiterRuling?.planKind === "RETURN_DEPOSITS" && canOpenRefundDispute(rec)) {
      label = "Arbiter approved the refund. Tap Return Deposits to sign it with the arbiter.";
    } else if (rec.refundRequestedAtUnix && canOpenRefundDispute(rec)) {
      label = "Refund request sent to the arbiter. Once they approve, tap Return Deposits to sign it.";
    } else if (rec.state === "PRE_PAYMENT_NAME_MISMATCH" && canOpenRefundDispute(rec)) {
      label = "The seller has not resolved the name mismatch. You may open a dispute to ask the arbiter to return the deposits.";
    } else if (rec.state === "PRE_PAYMENT_NAME_MISMATCH") {
      label = `Waiting for the seller to return the deposit or open a dispute (${formatCountdown(gate.timer1RemainingSec)} before you can ask the arbiter).`;
    } else if (rec.isTier0 && rec.ceremony.roleIndex === ROLE_INDEX.BUYER && rec.state === "DEPOSIT_LOCKED_10_CONFS" && !canCancelUnpaidStep3) {
      const left = rec.paymentDeadlineUnix - nowSec;
      $("btn-paid").disabled = left < 0;
      label = left < 0 ? "Payment window closed. Do not send payment."
        : `Send payment and mark it sent within ${formatCountdown(left)}.`;
    } else if (canCancelUnpaidStep3) {
      label = "Payment window expired without buyer marking payment sent. You may cancel and return deposits.";
    } else if (!gate.fundsReceived && gate.buyerSilenceEscalation) {
      label = "Funds arrival window elapsed with no seller confirmation. You may open a dispute.";
    } else if (!gate.fundsReceived) {
      label = `Timer 1 (Funds Arrival Window): ${formatCountdown(gate.timer1RemainingSec)} remaining for seller to receive funds.`;
    } else if (gate.holdActive) {
      label = `Timer 2 (4-Day Hold Window): ${formatCountdown(gate.timer2RemainingSec)} remaining before hold ends.`;
    } else {
      label = "Hold window complete. Ready for release.";
    }
    if (tBox.textContent !== label) tBox.textContent = label;

    const isSeller = rec.ceremony.roleIndex === ROLE_INDEX.SELLER;
    $("room-hold-notice").classList.toggle("hidden", !gate.holdActive);
    // Pre-fiat refund states: the zero-fee refund needs the arbiter as second signer,
    // so either party can reach the arbiter from here (ticket kind REFUND).
    // A trader who already asked the arbiter (dispute or refund request) and has no ruling
    // yet can ask again: the desk keeps one ticket per trade, so a re-send refreshes the row.
    const canResend = Boolean(rec.disputed) && !rec.arbiterRuling
      && (Boolean(rec.refundRequestedAtUnix) || rec.state === "DISPUTED");
    const canDispute = canResend || (!rec.disputed && (canOpenRefundDispute(rec)
      || (isSeller ? (rec.state === "FIAT_MARKED_SENT" || gate.fundsReceived) : gate.buyerCanOpenNonReleaseDispute)));
    const disputeBtn = $("btn-dispute");
    disputeBtn.classList.toggle("hidden", !canDispute);
    disputeBtn.textContent = canResend ? "Resend request to the arbiter" : tr("udl_open_dispute", "Open Dispute");
    return gate;
  }
}

let renderedRoomTradeId = null;
function isTradeChatReady(rec) {
  return Boolean(
    rec
    && !rec.awaitingMakerAccept
    && rec.state !== "DECLINED_BY_MAKER"
    && rec.contract
    && rec.contractDigestHex
    && rec.localRoomSeedHex
  );
}
function attachDisputeRulingWatcher(rec) {
  if (!rec || !rec.disputed || rec.arbiterRuling || rec._unsubRuling) return;
  if (!rec.localRoomSeedHex || !rec.localRoomPubHex || !rec.contract) return;
  void import("./lib/arbiter_desk.mjs").then((desk) => {
    if (!rec.disputed || rec.arbiterRuling || rec._unsubRuling) return;
    const rClient = new NostrRelayClient({ relays: relayList() });
    rec._unsubRuling = desk.subscribeArbiterRuling({
      client: rClient,
      tradeId: rec.tradeId,
      localRoomSeedHex: rec.localRoomSeedHex,
      localRoomPubHex: rec.localRoomPubHex,
      contract: rec.contract,
      contractDigestHex: rec.contractDigestHex,
      groupPubHex: rec.ceremony?.groupPubHex || null,
      depositAddress: rec.ceremony?.depositAddress || null,
      depositInputsHex: rec.depositInputsHex || null,
      signer: ceremonySigner,
      onRuling: async (ruling) => {
        rec.arbiterRuling = ruling;
        rec.updatedAtUnix = Math.floor(Date.now() / 1000);
        if (ruling?.planKind === "RETURN_DEPOSITS") {
          applyReturnDepositsRuling(rec, ruling, rec.updatedAtUnix);
          rec.banner = "Arbiter approved the refund. Tap Return Deposits to sign it.";
        }
        await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
        if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
      }
    });
  }).catch(() => {});
}
function renderRoom(rec) {
  if (!rec) return;
  if (renderedRoomTradeId !== rec.tradeId) {
    renderedRoomTradeId = rec.tradeId;
    if ($("chk-seller-name-match")) {
      $("chk-seller-name-match").checked = Boolean(rec.nameMatchConfirmed);
    }
  }
  $("room-onion-backup").classList.toggle("hidden", !isOnionHost);
  const c = rec.ceremony || {};
  const es = rec.escrowSummary;
  const dkgDone = Boolean(c.depositReady && c.depositAddress);
  const stepNum = roomStepNumber(rec, dkgDone);
  const isClosed = stepNum === 4;

  $("room-badge").textContent = `${stepNum} / 4`;
  for (let s = 1; s <= 4; s++) {
    const pill = $(`step-pill-${s}`);
    if (pill) {
      pill.classList.toggle("active", s === stepNum);
      pill.classList.toggle("done", s < stepNum || isClosed);
    }
    $(`room-card-${s}`).classList.toggle("hidden", s !== stepNum);
  }

  if (rec.banner) {
    $("room-pay").textContent = rec.banner;
    $("room-pay").classList.remove("hidden");
  } else {
    $("room-pay").classList.add("hidden");
  }

  // Step 1: Match
  const mBox = $("room-match-summary");
  mBox.textContent = "";
  mBox.append(
    summaryRow("Counterparty", rec.counterpartyName || "Peer"),
    summaryRow(tr("lbl_rail", "Payment Method"), rec.rail.name),
    summaryRow(tr("lbl_amount", "Amount"), `${rec.jitter.exactAmountToSend} ${rec.code}`),
    summaryRow(tr("lbl_sec_deposit", "Refundable Security Deposit"), rec.isTier0 ? "0% (First-buy zero deposit)" : `${Math.round(Number(rec.depositBps || 1500) / 100)}%`),
    summaryRow(tr("take_commit_lbl", "Commit Window"), `${rec.takerCommitWindowMins || 60} min`)
  );
  const chatReady = isTradeChatReady(rec);
  $("btn-toggle-chat")?.classList.toggle("hidden", !chatReady);
  $("room-chat-panel")?.classList.toggle("hidden", !chatReady || Boolean(rec.chatPanelCollapsed));
  if (chatReady && !rec.chatPanelCollapsed && Number(rec.unreadCount || 0) > 0) {
    rec.unreadCount = 0;
    void journal.saveCheckpoint(rec.tradeId, rec.state, rec);
  }
  $("room-maker-decision")?.classList.toggle("hidden", !Boolean(rec.awaitingMakerAccept && rec.pendingProposal));
  $("btn-decline-trade")?.classList.toggle("hidden", Boolean(rec.ceremony?.keysHex));
  $("btn-cancel-match")?.classList.toggle("hidden", Boolean(dkgDone || (rec.awaitingMakerAccept && rec.pendingProposal)));
  if (rec.outboundPacket) {
    $("out-handshake").textContent = JSON.stringify(rec.outboundPacket, null, 2);
  }
  const gate = updateLiveRoomTimers(rec);
  updateChatButtonBadge(rec);

  // Step 2: Lock Monero
  const eBox = $("room-escrow-dest");
  eBox.textContent = "";
  const myLockAtomic = c.roleIndex === ROLE_INDEX.SELLER ? es.sellerFundingAtomic : es.buyerFundingAtomic;
  eBox.append(
    summaryRow("Escrow Address", c.depositAddress || "..."),
    summaryRow("Your Monero to Lock", `${fmtXmr12(BigInt(myLockAtomic))} XMR`)
  );
  $("wrap-buyer-txid").classList.toggle("hidden", Boolean(rec.isTier0 || BigInt(es.buyerFundingAtomic) === 0n));
  const sellerTxidInput = $("inp-deposit-txid");
  if (sellerTxidInput && !String(sellerTxidInput.value || "").trim() && rec.depositTxid && !rec.buyerDepositTxid) {
    sellerTxidInput.value = rec.depositTxid;
  }

  // Step 3: Payment, Protocol-Delivered Bucket, Two Separate Timers & Name Match
  if (stepNum === 3) {
    const bBox = $("room-bucket-display");
    bBox.textContent = "";
    bBox.append(
      summaryRow(tr("lbl_you_pay", "Exact Payment"), `${rec.jitter.exactAmountToSend} ${rec.code}`),
      summaryRow(tr("lbl_rail", "Payment Method"), rec.rail.name)
    );
    if (rec.jitter.memoCode) {
      bBox.append(summaryRow("Reference Code", rec.jitter.memoCode));
    }
    const myBkt = rec.protocolBucketPayload;
    const peerBkt = rec.peerBucketPayload;
    const isLocalBuyer = c.roleIndex === ROLE_INDEX.BUYER;
    const buyerBkt = isLocalBuyer ? myBkt : peerBkt;
    const sellerBkt = isLocalBuyer ? peerBkt : myBkt;
    if (buyerBkt && buyerBkt.committedHolderName && (isLocalBuyer || buyerBkt.commitmentVerified)) {
      const bPub = isLocalBuyer ? nostrIdentityPubHex : rec.counterpartyPubHex;
      const tNote = formatTrustLabel(bucketTrustStatus(buyerBkt, rec.rail?.name, Boolean(rec.isCustomRail), "BUYER", bPub));
      bBox.append(summaryRow("Committed Buyer Name", `${buyerBkt.committedHolderName} (${buyerBkt.accountAgeDays || 0}d${tNote ? ` \u00b7 ${tNote}` : ""})`));
    }
    if (sellerBkt && sellerBkt.accountDetails) {
      if (isLocalBuyer && sellerBkt.committedHolderName && sellerBkt.commitmentVerified) {
        bBox.append(summaryRow("Recipient Name", sellerBkt.committedHolderName));
      }
      bBox.append(summaryRow("Payment Destination", sellerBkt.accountDetails));
    } else if (isLocalBuyer) {
      bBox.append(summaryRow("Payment Destination", "Confirm payment details with seller in Encrypted Chat"));
    }

    const isBuyer = c.roleIndex === ROLE_INDEX.BUYER;
    const isSeller = c.roleIndex === ROLE_INDEX.SELLER;
    const prePay = rec.state === "DEPOSIT_LOCKED_10_CONFS";
    const mismatchOpen = rec.state === "PRE_PAYMENT_NAME_MISMATCH";

    $("wrap-prepay-mismatch").classList.toggle("hidden", !prePay);
    $("wrap-seller-mismatch-resolve").classList.toggle("hidden", !(mismatchOpen && isSeller));
    $("btn-paid").classList.toggle("hidden", !(prePay && isBuyer));
    if (!rec.isTier0) $("btn-paid").disabled = false;

    const canSellerMarkRcvd = isSeller && (rec.state === "DEPOSIT_LOCKED_10_CONFS" || rec.state === "FIAT_MARKED_SENT") && !gate.fundsReceived;
    $("wrap-seller-receive").classList.toggle("hidden", !(canSellerMarkRcvd || (isSeller && rec.receiptPending && !rec.disputed)));
    const needNameChk = Boolean(rec.railTimingPolicy?.requiresNameMatch);
    $("wrap-name-match-guard").classList.toggle("hidden", !needNameChk);

    $("room-hold-notice").textContent = isSeller
      ? tr("room_hold_seller_warn")
      : tr("room_hold_buyer_note");

    const hasWinningRuling = Boolean(
      rec.disputed && rec.arbiterRuling && Array.isArray(rec.arbiterRuling.coalition)
      && rec.arbiterRuling.coalition.includes(rec.ceremony?.roleIndex)
      && rec.arbiterRuling.planKind !== "RETURN_DEPOSITS"
    );
    const canRelease = rec.disputed ? hasWinningRuling
      : (isBuyer && (rec.state === "FIAT_MARKED_SENT" || gate.fundsReceived)) || (isSeller && gate.fundsReceived);
    $("btn-release").classList.toggle("hidden", !canRelease);
  }

  // Step 4: Complete & Endorsement
  if (stepNum === 4) {
    const dBox = $("room-done-summary");
    dBox.textContent = "";
    dBox.append(
      summaryRow("Status", rec.state === "REFUNDED_0_FEE" ? "Deposits Returned" : "Monero Released"),
      summaryRow("Transaction", c.txidHex ? `${c.txidHex.slice(0, 14)}...` : "Confirmed")
    );
    $("wrap-review-form").classList.toggle("hidden", rec.state === "REFUNDED_0_FEE");
    if (rec.state === "RELEASED_2_OF_3") renderReviewForm(rec.tradeId);
  }

  if (chatReady) {
    void ensureTradeChatSession(rec);
  }
  if (rec.disputed && !rec.arbiterRuling) {
    attachDisputeRulingWatcher(rec);
  }
  renderChatLog(rec);
}

$("btn-toggle-chat").onclick = () => {
  const panel = $("room-chat-panel");
  panel.classList.toggle("hidden");
  if (activeTrade) {
    activeTrade.chatPanelCollapsed = panel.classList.contains("hidden");
    if (!activeTrade.chatPanelCollapsed) activeTrade.unreadCount = 0;
    void journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    updateNavBadges();
  }
};

$("btn-accept-trade").onclick = async () => {
  const rec = activeTrade;
  const button = $("btn-accept-trade");
  if (!rec?.pendingProposal || button.disabled) return;
  button.disabled = true;
  try {
    if (versionGateHalted) throw new Error(versionGateAlert || tr("ver_update_req", "Update required before starting new trades."));
    if (!arbiterDeskMod) arbiterDeskMod = await import("./lib/arbiter_desk.mjs");
    if (rec.outboundPacket?.format !== arbiterDeskMod.CONTRACT_SIGNED_FORMAT) {
      let addr = String(rec.receiveAddress || "").trim() || (loadSavedWallets()[0]?.address || "");
      if (!addr) {
        addr = String(globalThis.prompt("Enter your mainnet Monero wallet address (4... or 8...):") || "").trim();
      }
      const chk = await ceremonySigner("VALIDATE_ADDRESS", { net: 0, address: addr });
      if (!addr || addr === BLOCKED_DONATION_ADDRESS || !chk?.valid) {
        throw new Error("Valid mainnet Monero address required to accept trade.");
      }
      rec.receiveAddress = addr;
      rememberWallet(addr);
      rec.chatPanelCollapsed = false;
      rec.updatedAtUnix = Math.floor(Date.now() / 1000);
      rec.state = "AWAITING_ONCHAIN_DEPOSIT";
      rec.banner = tr("room_deriving_escrow", "Accepted. Deriving 2-of-3 escrow address...");
      await arbiterDeskMod.completeAndRunLiveDkg({
        activeTrade: rec,
        packet: rec.pendingProposal,
        nostrPubHex: nostrIdentityPubHex,
        signDigest: signWorkerDigest,
        signer: ceremonySigner,
        relays: relayList(),
        journal
      });
    }
    if (!rec.protocolBucketPayload) {
      const bktNow = bestBucketForOffer(
        rec.code,
        rec.rail?.name,
        Boolean(rec.isCustomRail),
        rec.ceremony?.roleIndex === ROLE_INDEX.BUYER ? "BUYER" : "SELLER"
      );
      if (bktNow) rec.protocolBucketPayload = buildProtocolPaymentPayload({ bucket: bktNow, currency: rec.code });
    }
    await journal.saveCheckpoint(rec.tradeId, rec.state, { ...rec, awaitingMakerAccept: true });
    rec.awaitingMakerAccept = false;
    await syncBackgroundWatcher(rec.tradeId);
    const initiatorRoomPub = rec.pendingProposal.initiatorRoomPubHex;
    if (initiatorRoomPub) {
      const replyPayload = {
        ...rec.outboundPacket,
        accepterBucketPayload: rec.protocolBucketPayload || null
      };
      const giftEv = await arbiterDeskMod.wrapGiftPacket({
        payload: replyPayload,
        toPubHex: initiatorRoomPub,
        signer: ceremonySigner
      });
      const client = backgroundWatcher?.client || new NostrRelayClient({ relays: relayList() });
      try {
        await client.publish(giftEv);
      } finally {
        if (!backgroundWatcher?.client) client.close();
      }
    }
    rec.pendingProposal = null;
    if (rec.ceremony?.depositReady && !rec.dkgCompletedAtUnix) {
      rec.dkgCompletedAtUnix = Math.floor(Date.now() / 1000);
      rec.depositDeadlineUnix = rec.dkgCompletedAtUnix + Math.max(15, Number(rec.takerCommitWindowMins || 60)) * 60;
    }
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
    updateNavBadges();
  } catch (err) {
    if (rec.pendingProposal) rec.awaitingMakerAccept = true;
    alert(err.message);
  } finally {
    button.disabled = false;
    if (activeTrade === rec) renderRoom(rec);
  }
};

$("btn-decline-trade").onclick = async () => {
  if (!activeTrade || activeTrade._dkgRunning || activeTrade.ceremony?.keysHex || $("btn-accept-trade").disabled) return;
  const tid = activeTrade.tradeId;
  const prop = activeTrade.pendingProposal;
  if (prop?.initiatorRoomPubHex) {
    try {
      if (!arbiterDeskMod) arbiterDeskMod = await import("./lib/arbiter_desk.mjs");
      const declinedAt = Math.floor(Date.now() / 1000);
      const bodyStr = JSON.stringify({ format: arbiterDeskMod.DECLINE_FORMAT, tradeId: tid, declinedAt });
      const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyStr));
      const sigHex = await signWorkerDigest(bytesToHex(new Uint8Array(digestBytes)));
      const giftEv = await arbiterDeskMod.wrapGiftPacket({
        payload: { format: arbiterDeskMod.DECLINE_FORMAT, tradeId: tid, declinedAt, sigHex },
        toPubHex: prop.initiatorRoomPubHex,
        signer: ceremonySigner
      });
      const client = backgroundWatcher?.client || new NostrRelayClient({ relays: relayList() });
      try { await client.publish(giftEv); } finally { if (!backgroundWatcher?.client) client.close(); }
    } catch (_) {}
  }
  openTrades.delete(tid);
  await journal.clearTrade(tid);
  activeTrade = null;
  await syncBackgroundWatcher();
  updateNavBadges();
  renderMyTradesList();
  showView("view-my-trades");
};

$("btn-cancel-match").onclick = async () => {
  if (!activeTrade) return;
  if (activeTrade.ceremony?.depositReady) return;
  const tid = activeTrade.tradeId;
  if (/^[0-9a-f]{64}$/i.test(activeTrade.counterpartyPubHex || "")) {
    try {
      if (!arbiterDeskMod) arbiterDeskMod = await import("./lib/arbiter_desk.mjs");
      const declinedAt = Math.floor(Date.now() / 1000);
      const bodyStr = JSON.stringify({ format: arbiterDeskMod.DECLINE_FORMAT, tradeId: tid, declinedAt });
      const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyStr));
      const sigHex = await signWorkerDigest(bytesToHex(new Uint8Array(digestBytes)));
      const giftEv = await arbiterDeskMod.wrapGiftPacket({
        payload: { format: arbiterDeskMod.DECLINE_FORMAT, tradeId: tid, declinedAt, sigHex },
        toPubHex: activeTrade.counterpartyPubHex,
        signer: ceremonySigner
      });
      const client = backgroundWatcher?.client || new NostrRelayClient({ relays: relayList() });
      try { await client.publish(giftEv); } finally { if (!backgroundWatcher?.client) client.close(); }
    } catch (_) {}
  }
  openTrades.delete(tid);
  await journal.clearTrade(tid);
  activeTrade = null;
  await syncBackgroundWatcher();
  updateNavBadges();
  renderOfferBook();
  showView("view-see-offers");
};

$("btn-abandon-unfunded").onclick = async () => {
  if (!activeTrade || activeTrade.depositTxid) return;
  const ok = typeof globalThis.confirm === "function"
    ? globalThis.confirm("Close this expired trade? Only confirm if you have NOT sent any Monero to the escrow address. If you already sent Monero, tap Cancel and use Cancel & Return Deposits instead.")
    : true;
  if (!ok) return;
  const tid = activeTrade.tradeId;
  openTrades.delete(tid);
  await journal.clearTrade(tid);
  activeTrade = null;
  await syncBackgroundWatcher();
  updateNavBadges();
  renderMyTradesList();
  showView("view-my-trades");
};
$("btn-copy-escrow-addr").onclick = () => {
  if (activeTrade?.ceremony?.depositAddress) navigator.clipboard?.writeText(activeTrade.ceremony.depositAddress);
};
$("btn-copy-escrow-amt").onclick = () => {
  if (!activeTrade) return;
  const es = activeTrade.escrowSummary;
  const amt = activeTrade.ceremony?.roleIndex === ROLE_INDEX.SELLER ? es.sellerFundingAtomic : es.buyerFundingAtomic;
  navigator.clipboard?.writeText(fmtXmr12(BigInt(amt)));
};

$("btn-flag-mismatch").onclick = async () => {
  if (!activeTrade) return;
  try {
    const flaggedAt = Math.floor(Date.now() / 1000);
    const peerRoomPub = activeTrade.ceremony?.roleIndex === ROLE_INDEX.BUYER
      ? activeTrade.contract?.sellerRoomPubHex
      : activeTrade.contract?.buyerRoomPubHex;
    if (peerRoomPub && /^[0-9a-f]{64}$/i.test(peerRoomPub)) {
      if (!arbiterDeskMod) arbiterDeskMod = await import("./lib/arbiter_desk.mjs");
      const bodyStr = JSON.stringify({
        format: "monerosouk-prepay-mismatch-v1",
        tradeId: activeTrade.tradeId,
        contractDigestHex: activeTrade.contractDigestHex || "",
        flaggedAt
      });
      const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyStr));
      const sigHex = await signWorkerDigest(bytesToHex(new Uint8Array(digestBytes)));
      const giftEv = await arbiterDeskMod.wrapGiftPacket({
        payload: {
          format: "monerosouk-prepay-mismatch-v1",
          tradeId: activeTrade.tradeId,
          contractDigestHex: activeTrade.contractDigestHex || "",
          flaggedAt,
          sigHex
        },
        toPubHex: peerRoomPub,
        signer: ceremonySigner
      });
      const client = backgroundWatcher?.client || new NostrRelayClient({ relays: relayList() });
      try {
        const pubRes = await client.publish(giftEv);
        if (pubRes && typeof pubRes.relaysSent === "number" && pubRes.relaysSent < 1) {
          throw new Error("Could not reach relays to notify seller. Check your connection and try again.");
        }
      } finally {
        if (!backgroundWatcher?.client) client.close();
      }
    }
    flagPrePaymentNameMismatch(activeTrade, flaggedAt, activeTrade.ceremony?.role || "BUYER");
    activeTrade.banner = "Name mismatch flagged and sent to seller. Waiting for seller to return deposit or open dispute.";
    activeTrade.updatedAtUnix = flaggedAt;
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) { alert(err.message); }
};
$("btn-return-dep").onclick = async () => {
  if (!activeTrade) return;
  resolvePrePaymentNameMismatch(activeTrade, Math.floor(Date.now() / 1000), "RETURN_DEPOSIT");
  await executeEscrowSettlement("CANCEL_REFUND");
};
$("btn-claim-dep").onclick = async () => {
  if (!activeTrade) return;
  resolvePrePaymentNameMismatch(activeTrade, Math.floor(Date.now() / 1000), "CLAIM_DEPOSIT");
  $("btn-dispute").click();
};

$("btn-funds-received").onclick = async () => {
  const rec = activeTrade;
  if (rec?.ceremony?.roleIndex !== ROLE_INDEX.SELLER || rec.disputed) return;
  const button = $("btn-funds-received");
  button.disabled = true;
  try {
    if (!rec.receiptPending) {
      const needName = Boolean(rec.railTimingPolicy?.requiresNameMatch);
      markFiatReceivedStartHold(rec, Math.floor(Date.now() / 1000), "SELLER", {
        nameMatchConfirmed: needName ? $("chk-seller-name-match").checked : true
      });
      rec.receiptPending = true;
    }
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
    if (!tradeChatMod) tradeChatMod = await import("./lib/trade_chat.mjs");
    if (!arbiterDeskMod) arbiterDeskMod = await import("./lib/arbiter_desk.mjs");
    const payload = await tradeChatMod.signFundsReceived(rec, signWorkerDigest);
    const gift = await arbiterDeskMod.wrapGiftPacket({
      payload, toPubHex: rec.contract.buyerRoomPubHex, signer: ceremonySigner
    });
    const shared = backgroundWatcher?.client;
    const client = shared || new NostrRelayClient({ relays: relayList() });
    try {
      await client.publish(gift);
    } finally {
      if (!shared) client.close();
    }
    rec.receiptPending = false;
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
  } catch (err) {
    alert(err.message === "SELLER_NAME_MATCH_CONFIRMATION_REQUIRED"
      ? "Tick the bank sender name-match confirmation box first, or open a dispute if the name does not match."
      : rec.receiptPending ? "Could not send confirmation. Tap Funds Received again to retry." : err.message);
  } finally {
    button.disabled = false;
    if (activeTrade === rec) renderRoom(rec);
  }
};

async function signWorkerDigest(msgHex) {
  const r = await callWorker("NOSTR_SIGN_DIGEST", { msgHex });
  if (!r || !r.ok || !r.sigHex) throw new Error((r && r.error) || "SIGN_DIGEST_FAILED");
  return r.sigHex;
}

$("btn-apply-packet").onclick = async () => {
  try {
    if (!activeTrade) throw new Error("No active trade.");
    const raw = ($("inp-peer-packet").value || "").trim();
    if (!raw) throw new Error("Paste the counterparty contract packet first.");
    const packet = JSON.parse(raw);
    if (versionGateHalted && packet?.format === "monerosouk-contract-proposal-v1") {
      throw new Error(versionGateAlert || tr("ver_update_req", "Update required before starting new trades."));
    }
    const desk = await import("./lib/arbiter_desk.mjs");
    if (!activeTrade.peerBucketPayload && (packet?.initiatorBucketPayload || packet?.accepterBucketPayload)) {
      try {
        activeTrade.peerBucketPayload = await verifyProtocolPaymentPayload(packet.accepterBucketPayload || packet.initiatorBucketPayload);
      } catch (_) {}
    }
    const res = await desk.completeAndRunLiveDkg({
      activeTrade,
      packet,
      nostrPubHex: nostrIdentityPubHex,
      signDigest: signWorkerDigest,
      signer: ceremonySigner,
      relays: relayList(),
      journal
    });
    if (res.status === "AWAITING_COUNTERPARTY_COSIGN" && activeTrade.outboundPacket && activeTrade.protocolBucketPayload) {
      activeTrade.outboundPacket = { ...activeTrade.outboundPacket, accepterBucketPayload: activeTrade.protocolBucketPayload };
    }
    activeTrade.banner = res.status === "AWAITING_COUNTERPARTY_COSIGN"
      ? "Half-signed. Share the updated packet back to finish key setup."
      : "Escrow address ready.";
    $("inp-peer-packet").value = "";
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) {
    alert(err.message);
    renderRoom(activeTrade);
  }
};

$("btn-conf").onclick = async () => {
  try {
    if (!activeTrade?.ceremony?.depositReady) throw new Error("Escrow address not derived yet.");
    const es = activeTrade.escrowSummary;
    const needBuyerLeg = !activeTrade.isTier0 && BigInt(es.buyerFundingAtomic) > 0n;
    const plan = resolveDepositVerificationPlan({
      needBuyerLeg,
      sellerTxid: $("inp-deposit-txid").value,
      buyerTxid: $("inp-buyer-deposit-txid").value,
      recordedSellerTxid: activeTrade.depositTxid,
      recordedBuyerTxid: activeTrade.buyerDepositTxid
    });
    if (plan.mode === "WAIT_BUYER_LEG") {
      activeTrade.banner = SELLER_LEG_RECORDED_TEXT;
      renderRoom(activeTrade);
      return;
    }

    const lookupNodes = parseNodeList($("adv-node-a").value);
    const sellerLegOnly = plan.mode === "SELLER_LEG_FIRST";
    const sellerLive = await prepareLiveDepositInput({
      txid: plan.sellerTxid,
      viewScalarHex: activeTrade.ceremony.viewScalarHex,
      spendPubHex: activeTrade.ceremony.groupPubHex,
      groupPubHex: activeTrade.ceremony.groupPubHex,
      lookupNodes,
      requiredAtomic: BigInt(plan.mode === "SINGLE_TX" ? es.totalEscrowAtomic : es.sellerFundingAtomic),
      minConfirmations: 10,
      signer: ceremonySigner
    });
    if (sellerLegOnly && BigInt(sellerLive.amountAtomic) < BigInt(es.totalEscrowAtomic)) {
      // The buyer's leg is not on chain yet. Record the seller's own leg so the trade
      // reads as funded (abandon hidden, 30-day sweep keeps it); the state stays
      // AWAITING_ONCHAIN_DEPOSIT and the payment window stays closed.
      recordSellerDepositLeg(activeTrade, sellerLive, Math.floor(Date.now() / 1000));
      activeTrade.banner = SELLER_LEG_RECORDED_TEXT;
      await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
      renderRoom(activeTrade);
      return;
    }
    if (plan.mode === "BOTH_LEGS") {
      const buyerLive = await prepareLiveDepositInput({
        txid: plan.buyerTxid,
        viewScalarHex: activeTrade.ceremony.viewScalarHex,
        spendPubHex: activeTrade.ceremony.groupPubHex,
        groupPubHex: activeTrade.ceremony.groupPubHex,
        lookupNodes,
        requiredAtomic: BigInt(es.buyerFundingAtomic),
        minConfirmations: 10,
        signer: ceremonySigner
      });
      const combined = combineLiveInputsHex([sellerLive.inputsHex, buyerLive.inputsHex]);
      activeTrade.depositTxid = sellerLive.txid;
      activeTrade.buyerDepositTxid = buyerLive.txid;
      activeTrade.depositInputsHex = combined.inputsHex;
      activeTrade.depositAmountAtomic = combined.totalAtomic.toString();
      activeTrade.depositConfirmations = Math.min(sellerLive.confirmations, buyerLive.confirmations);
    } else {
      activeTrade.depositTxid = sellerLive.txid;
      activeTrade.depositInputsHex = sellerLive.inputsHex;
      activeTrade.depositAmountAtomic = sellerLive.amountAtomic;
      activeTrade.depositConfirmations = sellerLive.confirmations;
    }

    if (isCurrentTransportOnion()) {
      activeTrade.usedOnion = true;
      lsSet(localStatsKey("xmr_used_onion"), "1");
    }
    activateTwoStagePaymentWindow(activeTrade, Math.floor(Date.now() / 1000), activeTrade.isCustomRail ? `CUSTOM: ${activeTrade.rail.name}` : activeTrade.rail.name);
    activeTrade.banner = null;
    const confirmedTrade = activeTrade;
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    if (confirmedTrade.ceremony.roleIndex === ROLE_INDEX.BUYER) {
      void syncBackgroundWatcher(confirmedTrade.tradeId);
    }
    if (activeTrade === confirmedTrade) renderRoom(confirmedTrade);
  } catch (err) {
    alert(err.message);
    renderRoom(activeTrade);
  }
};

$("btn-paid").onclick = async () => {
  try {
    if (!activeTrade) return;
    const roleIdx = activeTrade.ceremony?.roleIndex || activeTrade.roleIndex;
    markPaymentSentAndLockCancel(activeTrade, Math.floor(Date.now() / 1000), null, roleIdx);
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) { alert(err.message); }
};

const signingTrades = new Set();
async function executeEscrowSettlement(mode = null) {
  const trade = activeTrade;
  if (!trade || signingTrades.has(trade.tradeId) || ["RELEASED_2_OF_3", "REFUNDED_0_FEE"].includes(trade.state)) return;
  signingTrades.add(trade.tradeId);
  try {
    await settleTrade(trade, mode, () => trade === activeTrade);
  } finally {
    signingTrades.delete(trade.tradeId);
  }
}

async function settleTrade(activeTrade, mode, isCurrent) {
  if (mode !== "CANCEL_REFUND") {
    const gate = evaluateHoldAndDisputeGate(activeTrade, Math.floor(Date.now() / 1000));
    if (gate.sellerEarlyTrustWarning) {
      const ok = globalThis.confirm(
        "Warning: The 4-day clawback hold has not finished yet. MoneroSouk advises waiting out the full hold before releasing Monero. Release early on trust anyway?"
      );
      if (!ok) return;
    }
  }
  const check = await callWorker("SIGN_RELEASE_CHECK");
  if (!check.ok) return alert(`Signer unavailable: ${check.error || "failed"}`);
  try {
    const payoutReview = async (p) => {
      const lines = [
        "Confirm Monero Payout",
        `Recipient      : ${p.recipient}`,
        `Deposit Return : ${p.secondaryRecipient || "(none)"} (${fmtXmr12(p.secondaryAmount || 0)} XMR)`,
        `Service Fee    : ${fmtXmr12(p.feeAmount || 0)} XMR`,
        `Network Fee    : ${fmtXmr12(p.minerFee)} XMR`
      ].join("\n");
      if (isCurrent()) $("room-payout").textContent = lines;
      if (typeof globalThis.confirm === "function" && !globalThis.confirm(lines)) {
        throw new Error("PAYOUT_REVIEW_CANCELED");
      }
    };
    const desk = await import("./lib/arbiter_desk.mjs");
    const res = await desk.runRelease({
      activeTrade,
      signer: ceremonySigner,
      relays: relayList(),
      onPayoutReview: payoutReview,
      mode,
      journal
    });
    if (!res?.txidHex || !res?.txHex) return alert("Signing did not complete.");
    await broadcastSignedTx({
      txHex: res.txHex,
      txid: res.txidHex,
      broadcastNodes: parseNodeList($("adv-node-b").value),
      verifyNodes: parseNodeList($("adv-node-a").value),
      isOnion: isOnionHost
    });
    if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
    let feeTxKeyHex = null;
    if (mode !== "CANCEL_REFUND" && Array.isArray(res.txKeys) && res.txKeys.length) {
      const pAtom = BigInt(activeTrade.escrowSummary?.principalAtomic || activeTrade.principalPiconero || "0");
      const minFee = (pAtom * BigInt(PROTOCOL_FEE_BPS_NUM)) / 10_000n;
      feeTxKeyHex = await makerDeskMod.findFeeTxKeyHex({
        txHex: res.txHex,
        txKeys: res.txKeys,
        feeAddress: PROTOCOL_FEE_ADDRESS,
        minFeeAtomic: minFee > 0n ? minFee : 1n,
        signer: ceremonySigner
      });
    }
    activeTrade.feeTxKeyHex = feeTxKeyHex;
    let txClaimProofHex = null;
    if (feeTxKeyHex && Array.isArray(res?.txKeys) && res?.txHex && res?.txidHex && activeTrade.contract && activeTrade.contractDigestHex) {
      txClaimProofHex = await makerDeskMod.createTxClaimProofHex({
        txKeys: res.txKeys,
        txHex: res.txHex,
        feeTxKeyHex: feeTxKeyHex,
            txClaimProofHex: activeTrade.txClaimProofHex || null,
        settlementTxid: res.txidHex,
        contractDigestHex: activeTrade.contractDigestHex,
        buyerNostrPub: activeTrade.contract.buyerNostrPub,
        sellerNostrPub: activeTrade.contract.sellerNostrPub
      });
    }
    activeTrade.txClaimProofHex = txClaimProofHex;
    activeTrade.ceremony = {
      ...(activeTrade.ceremony || {}),
      state: "TX_SIGNED",
      txidHex: res.txidHex,
      txBytes: res.txBytes,
      minerFee: res.minerFee,
      feeTxKeyHex
    };
    activeTrade.state = mode === "CANCEL_REFUND" ? "REFUNDED_0_FEE" : "RELEASED_2_OF_3";
    if (mode !== "CANCEL_REFUND") {
      const nowUnix = Math.floor(Date.now() / 1000);
      settledTradesCount += 1;
      lsSet("xmr_settled_count", String(settledTradesCount));
      if (!firstTradeSettledAt) {
        firstTradeSettledAt = nowUnix;
        lsSet("xmr_first_settled_at", String(firstTradeSettledAt));
      }
      const usedOnion = Boolean(activeTrade.usedOnion || isCurrentTransportOnion());
      activeTrade.usedOnion = usedOnion;
      if (usedOnion) lsSet(localStatsKey("xmr_used_onion"), "1");
      const startRef = Number(activeTrade.confirmedAtUnix || activeTrade.createdAtUnix || nowUnix);
      const turnSec = Math.max(1, nowUnix - startRef);
      activeTrade.settledTurnSec = turnSec;
      if (feeTxKeyHex && activeTrade.contract && activeTrade.contractDigestHex && activeTrade.contractSignatures) {
        try {
          const baseTpl = makerDeskMod.buildSignedTradeReceiptTemplate({
            contractDigestHex: activeTrade.contractDigestHex,
            contractSignatures: activeTrade.contractSignatures,
            buyerNostrPub: activeTrade.contract.buyerNostrPub,
            sellerNostrPub: activeTrade.contract.sellerNostrPub,
            settlementTxid: res.txidHex,
            feeTxKeyHex,
            txClaimProofHex: activeTrade.txClaimProofHex || null,
            currency: activeTrade.code || null,
            makerSide: activeTrade.side || null,
            turnSec,
            referrerPub: lsGet("xmr_referred_by") || null,
            usedOnion,
            disputed: Boolean(activeTrade.disputed),
            arbiterRuling: activeTrade.disputed ? (activeTrade.arbiterRuling || null) : null,
            contract: (activeTrade.disputed && activeTrade.arbiterRuling) ? (activeTrade.contract || null) : null,
            signedBuyerAccountCommitmentHex: activeTrade.ceremony?.roleIndex === ROLE_INDEX.SELLER
              ? bucketAccountHash(activeTrade.peerBucketPayload)
              : null,
            accountSignedBySeller: Boolean(
              activeTrade.ceremony?.roleIndex === ROLE_INDEX.SELLER
              && !activeTrade.disputed
              && activeTrade.nameMatchConfirmed
              && bucketAccountHash(activeTrade.peerBucketPayload)
            )
          });
          const pubRes = await publishNostrTemplates([baseTpl]);
          if (pubRes?.events?.length) cachedReceipts.unshift(...pubRes.events);
        } catch (_) {}
      }
      const hist = loadLocalTradeHistory();
      if (!hist.some((h) => h.txid === res.txidHex)) {
        hist.push({
          txid: res.txidHex,
          settledAt: nowUnix,
          peerPub: activeTrade.counterpartyPubHex || "",
          currency: activeTrade.code || "USD",
          isBuyer: activeTrade.ceremony?.roleIndex === ROLE_INDEX.BUYER,
          turnSec,
          disputed: Boolean(activeTrade.disputed),
          usedOnion,
          isBeta: true
        });
        saveLocalTradeHistory(hist);
      }
      void refreshPeerReputations([nostrIdentityPubHex, activeTrade.counterpartyPubHex].filter(Boolean));
    }
    await journal.saveCheckpoint(activeTrade.tradeId, "CLOSED", activeTrade);
    if (isCurrent()) renderRoom(activeTrade);
    refreshNudgeBanner();
  } catch (err) {
    alert(err.message);
    if (isCurrent()) renderRoom(activeTrade);
  }
}

$("btn-release").onclick = () => {
  if (!$("btn-release").classList.contains("hidden")) void executeEscrowSettlement(null);
};
async function requestRefundRuling(rec) {
  try {
    const desk = await import("./lib/arbiter_desk.mjs");
    await desk.sendDisputeTicket({ activeTrade: rec, signer: ceremonySigner, relays: relayList(), signDigest: signWorkerDigest, requestKind: "REFUND" });
    rec.disputed = true;
    rec.refundRequestedAtUnix = Math.floor(Date.now() / 1000);
    rec.updatedAtUnix = rec.refundRequestedAtUnix;
    rec.banner = "Refund request sent to the arbiter. Once they approve, tap Return Deposits to sign it.";
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
    attachDisputeRulingWatcher(rec);
    if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
  } catch (err) {
    alert(err.message);
    if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
  }
}

$("btn-cancel-refund").onclick = async () => {
  if (!activeTrade) return;
  if (activeTrade.cancelLocked || activeTrade.state === "FIAT_MARKED_SENT") {
    return alert("Cancel is locked after payment is marked sent.");
  }
  const now = Math.floor(Date.now() / 1000);
  const payDl = Number(activeTrade.arrivalDeadlineUnix ?? activeTrade.paymentDeadlineUnix ?? 0);
  if (activeTrade.state === "DEPOSIT_LOCKED_10_CONFS" && payDl > 0 && now > payDl) {
    cancelExpiredUnpaidTrade(activeTrade, now);
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
  }
  if (canOpenRefundDispute(activeTrade) && !activeTrade.disputed) {
    await requestRefundRuling(activeTrade);
  }

  await executeEscrowSettlement("CANCEL_REFUND");
};
if ($("btn-step3-cancel-refund")) {
  $("btn-step3-cancel-refund").onclick = () => $("btn-cancel-refund").onclick();
}

$("btn-dispute").onclick = async () => {
  if (!activeTrade) return;
  if (canOpenRefundDispute(activeTrade)) {
    await requestRefundRuling(activeTrade);
    return;
  }
  const isResend = Boolean(activeTrade.disputed) && !activeTrade.arbiterRuling;
  const isBuyer = activeTrade.ceremony?.roleIndex === ROLE_INDEX.BUYER;
  if (isBuyer && !isResend) {
    const gate = evaluateHoldAndDisputeGate(activeTrade, Math.floor(Date.now() / 1000));
    if (!gate.buyerCanOpenNonReleaseDispute) {
      return alert("Disputes unlock once the seller confirms funds received and the 4-day hold ends, or once the funds arrival window elapses with no seller confirmation.");
    }
  }
  try {
    const desk = await import("./lib/arbiter_desk.mjs");
    await desk.sendDisputeTicket({ activeTrade, signer: ceremonySigner, relays: relayList(), signDigest: signWorkerDigest });
    activeTrade.feeRouting = "ARBITER";
    activeTrade.disputed = true;
    activeTrade.state = "DISPUTED";
    activeTrade.updatedAtUnix = Math.floor(Date.now() / 1000);
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    try {
      const chat = await ensureTradeChatSession(activeTrade);
      if (chat) await chat.escalateToDispute({ reason: "Dispute opened" });
    } catch (_) {}
    attachDisputeRulingWatcher(activeTrade);
    renderRoom(activeTrade);
  } catch (err) {
    alert(err.message);
    renderRoom(activeTrade);
  }
};

// Phase 4 Star Rating & 200-Char Endorsement
function renderReviewForm(tradeId) {
  let draft = reviewDrafts.get(tradeId);
  if (!draft) {
    draft = { ratingStars: 5, testimonial: "", status: "", pending: false };
    reviewDrafts.set(tradeId, draft);
  }
  for (const btn of document.querySelectorAll("#star-picker .star-btn")) {
    const stars = Number(btn.getAttribute("data-stars") || 5);
    btn.classList.toggle("active", stars <= draft.ratingStars);
    btn.onclick = () => {
      draft.ratingStars = stars;
      renderReviewForm(tradeId);
    };
  }
  const input = $("inp-testimonial");
  if (input.value !== draft.testimonial) input.value = draft.testimonial;
  input.oninput = () => {
    draft.testimonial = input.value;
    $("out-char-count").textContent = `${input.value.length} / 200`;
  };
  input.oninput();
  $("out-review-status").textContent = draft.status;
  $("btn-submit-review").disabled = draft.pending;
  $("btn-submit-review").onclick = () => submitReview(tradeId, draft);
}

async function submitReview(tradeId, draft) {
  const rec = activeTrade;
  if (rec?.tradeId !== tradeId || draft.pending) return;
  draft.pending = true;
  $("btn-submit-review").disabled = true;
  const { ratingStars, testimonial } = draft;
  try {
    if (!rec?.ceremony?.txidHex || !rec?.contractDigestHex || !rec?.contractSignatures) {
      throw new Error("Endorsement requires a completed on-chain settlement transaction.");
    }
    if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
    const tpl = makerDeskMod.buildSignedTradeReceiptTemplate({
      contractDigestHex: rec.contractDigestHex,
      contractSignatures: rec.contractSignatures,
      buyerNostrPub: rec.contract.buyerNostrPub,
      sellerNostrPub: rec.contract.sellerNostrPub,
      settlementTxid: rec.ceremony.txidHex,
      feeTxKeyHex: rec.ceremony?.feeTxKeyHex || rec.feeTxKeyHex || null,
      txClaimProofHex: rec.txClaimProofHex || null,
      currency: rec.code || null,
      makerSide: rec.side || null,
      turnSec: rec.settledTurnSec || null,
      makerReplySec: rec.settledTurnSec || null,
      referrerPub: lsGet("xmr_referred_by") || null,
      usedOnion: Boolean(rec.usedOnion),
      disputed: Boolean(rec.disputed),
      ratingStars,
      testimonial,
      signedBuyerAccountCommitmentHex: rec.ceremony?.roleIndex === ROLE_INDEX.SELLER
        ? bucketAccountHash(rec.peerBucketPayload)
        : null,
      accountSignedBySeller: Boolean(
        rec.ceremony?.roleIndex === ROLE_INDEX.SELLER
        && !rec.disputed
        && rec.nameMatchConfirmed
        && bucketAccountHash(rec.peerBucketPayload)
      )
    });
    const pubRes = await publishNostrTemplates([tpl]);
    if (pubRes?.events?.length) cachedReceipts.unshift(...pubRes.events);
    void refreshPeerReputations([rec.contract.buyerNostrPub, rec.contract.sellerNostrPub]);
    draft.status = "Endorsement published.";
  } catch (err) {
    draft.status = err.message;
  } finally {
    draft.pending = false;
    if (activeTrade?.tradeId === tradeId && reviewDrafts.get(tradeId) === draft) renderReviewForm(tradeId);
  }
}

$("btn-close-room").onclick = async () => {
  closeTradeChatSession();
  if (activeTrade) {
    openTrades.delete(activeTrade.tradeId);
    reviewDrafts.delete(activeTrade.tradeId);
    await journal.clearTrade(activeTrade.tradeId);
  }
  activeTrade = null;
  void syncBackgroundWatcher();
  updateNavBadges();
  showView("view-home");
};

// Encrypted Chat & EXIF-Stripped Receipt Handlers
function closeTradeChatSession() {
  if (activeChatSession) { activeChatSession.detach(); activeChatSession = null; }
  if (activeChatTransport) { try { activeChatTransport.close(); } catch (_) {} activeChatTransport = null; }
  stagedReceipt = null;
  for (const url of receiptBlobUrls.values()) { try { URL.revokeObjectURL(url); } catch (_) {} }
  receiptBlobUrls.clear();
}

function renderChatLog(rec) {
  const box = $("chat-log");
  if (!box) return;
  box.textContent = "";
  const msgs = Array.isArray(rec.chatMessages) ? rec.chatMessages : [];
  if (!msgs.length) {
    const empty = document.createElement("div");
    empty.className = "sub";
    empty.textContent = "Messages and receipt photos are end-to-end encrypted.";
    box.appendChild(empty);
    return;
  }
  const myRole = rec.ceremony?.roleIndex;
  for (const m of msgs) {
    const row = document.createElement("div");
    row.className = `chat-msg${m.role === myRole ? " self" : ""}${m.msgType === "escalate" ? " escalate" : ""}`;
    const meta = document.createElement("span");
    meta.className = "chat-meta";
    meta.textContent = m.role === 1 ? "Buyer" : m.role === 2 ? "Seller" : "Arbiter";
    row.appendChild(meta);
    if (m.text) {
      const body = document.createElement("div");
      body.textContent = m.text;
      row.appendChild(body);
    }
    if (m.msgType === "receipt" && m.attachmentB64 && tradeChatMod) {
      let url = receiptBlobUrls.get(m.msgId);
      if (!url) {
        const bytes = tradeChatMod.base64ToBytes(m.attachmentB64);
        url = URL.createObjectURL(new Blob([bytes], { type: "image/jpeg" }));
        receiptBlobUrls.set(m.msgId, url);
      }
      const img = document.createElement("img");
      img.className = "receipt-thumb";
      img.src = url;
      img.alt = "Receipt";
      row.appendChild(img);
    }
    box.appendChild(row);
  }
  box.scrollTop = box.scrollHeight;
}

async function ensureTradeChatSession(rec) {
  if (activeChatSession && activeChatSession.tradeId === rec.tradeId) {
    const arbPeerNow = rec.ceremony?.peers?.find((p) => Number(p.role) === 3) || null;
    if (arbPeerNow?.roomPubHex) activeChatSession.arbiterRoomPubHex = String(arbPeerNow.roomPubHex).toLowerCase();
    if (rec.disputed) activeChatSession.disputed = true;
    return activeChatSession;
  }
  closeTradeChatSession();
  const relays = relayList();
  if (!relays.length || !rec.contract || !rec.contractDigestHex || !rec.localRoomSeedHex) return null;
  if (!tradeChatMod) tradeChatMod = await import("./lib/trade_chat.mjs");
  const arbPeer = rec.ceremony?.peers?.find((p) => Number(p.role) === 3) || null;
  activeChatTransport = new NostrRelayClient({ relays });
  activeChatSession = new tradeChatMod.TradeChatSession({
    tradeId: rec.tradeId,
    role: rec.ceremony.roleIndex,
    contract: rec.contract,
    contractDigestHex: rec.contractDigestHex,
    localRoomSeedHex: rec.localRoomSeedHex,
    arbiterRoomPubHex: arbPeer ? arbPeer.roomPubHex : null,
    disputed: Boolean(rec.disputed),
    signer: ceremonySigner,
    transport: activeChatTransport,
    onMessage: (msg, all) => {
      const target = openTrades.get(rec.tradeId) || rec;
      const prevCount = Array.isArray(target.chatMessages) ? target.chatMessages.length : 0;
      target.chatMessages = all.map((x) => ({ ...x }));
      const isNewPeerMsg = all.length > prevCount && Number(msg?.role) !== Number(target.ceremony?.roleIndex);
      const chatVisible = activeTrade?.tradeId === target.tradeId
        && !$("view-room")?.classList.contains("hidden")
        && !$("room-chat-panel")?.classList.contains("hidden")
        && !document.hidden;
      if (isNewPeerMsg && !chatVisible) {
        target.unreadCount = Number(target.unreadCount || 0) + 1;
        notifyUserTradeEvent("MoneroSouk", `New encrypted message (${target.tradeId})`, target.tradeId);
      }
      void journal.saveCheckpoint(target.tradeId, target.state, target);
      updateNavBadges();
      if (activeTrade && activeTrade.tradeId === target.tradeId) {
        renderChatLog(activeTrade);
      }
    }
  });
  if (Array.isArray(rec.chatMessages) && rec.chatMessages.length) {
    await activeChatSession.restoreMessages(rec.chatMessages);
  }
  await activeChatSession.attach();
  return activeChatSession;
}

$("btn-chat-send").onclick = async () => {
  if (!activeTrade) return;
  const text = ($("inp-chat-text").value || "").trim();
  if (!text) return;
  const chat = await ensureTradeChatSession(activeTrade);
  if (chat) {
    await chat.sendText(text);
    $("inp-chat-text").value = "";
  }
};
$("inp-receipt").onchange = async (ev) => {
  try {
    const file = ev.target.files?.[0];
    if (!file || !activeTrade) return;
    const code = $("inp-verify-code").value.trim().toUpperCase() || activeTrade.verificationCode || null;
    stagedReceipt = await watermarkAndCompressReceiptImage(file, activeTrade.tradeId, { verificationCode: code });
    $("out-watermark").textContent = `Ready (${(stagedReceipt.byteLength / 1024).toFixed(1)} KB)`;
    $("btn-send-receipt").classList.remove("hidden");
  } catch (err) {
    stagedReceipt = null;
    $("out-watermark").textContent = err.message;
  }
};
$("btn-send-receipt").onclick = async () => {
  if (!activeTrade || !stagedReceipt) return;
  const chat = await ensureTradeChatSession(activeTrade);
  if (chat) {
    await chat.sendReceipt({ jpegBytes: stagedReceipt.bytes, stamp: stagedReceipt.stamp, caption: "Receipt" });
    stagedReceipt = null;
    $("btn-send-receipt").classList.add("hidden");
  }
};
$("btn-receipt-code").onclick = async () => {
  if (!activeTrade) return;
  const r = await callWorker("RECEIPT_CODE", { tradeId: activeTrade.tradeId });
  if (r.ok) {
    activeTrade.verificationCode = formatFiatVerificationCode(r.code);
    $("inp-verify-code").value = activeTrade.verificationCode;
    renderRoom(activeTrade);
  }
};

// SETTINGS SHELF 1: Payment Buckets (Salted Name Aging) & Saved Wallets
function currenciesForMultiFamily(familyKey) {
  if (!catalog || !familyKey) return [];
  const out = [];
  for (const [code, meta] of Object.entries(catalog.currencies || {})) {
    if ((meta.rails || []).some((r) => getMultiCurrencyFamily(r.name) === familyKey || getMultiCurrencyFamily(r.id) === familyKey)) {
      out.push(code);
    }
  }
  return out.sort();
}

function normBucketDetailsKey(details) {
  return String(details || "").toUpperCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim().slice(0, 160);
}

function migratePaymentBucketsOnBoot() {
  if (!catalog) return { changed: false, notes: [] };
  const orig = loadPaymentBuckets();
  if (!orig.length) return { changed: false, notes: [] };
  let changed = false;
  const notes = [];
  const upgraded = [];

  for (const raw of orig) {
    if (!raw || typeof raw !== "object") continue;
    const b = { ...raw };
    const isCustom = /^(?:CUSTOM|OTHER)\s*:/i.test(String(b.railId || ""));
    if (isCustom) {
      const catHit = findCatalogRailMatch(b.railId, railsForCurrency(currencyMetaFor(b.currency)));
      if (catHit) {
        b.railId = catHit.name;
        b.label = catHit.name;
        changed = true;
        notes.push(catHit.name);
      }
    }
    const fam = getMultiCurrencyFamily(b.railId);
    if (fam) {
      const canonicalName = MULTI_CURRENCY_FAMILIES[fam];
      if (b.railId !== canonicalName) {
        b.railId = canonicalName;
        b.label = canonicalName;
        changed = true;
      }
      const curList = Array.isArray(b.currencies) && b.currencies.length
        ? [...new Set(b.currencies.map((c) => String(c || "").toUpperCase().trim()).filter(Boolean))].sort()
        : (b.currency ? [String(b.currency).toUpperCase().trim()] : []);
      if (!Array.isArray(b.currencies) || b.currencies.length !== curList.length) {
        b.currencies = curList;
        changed = true;
      }
    }
    upgraded.push(b);
  }

  // Merge duplicate Wise/Revolut buckets ONLY when holderName + normalized details are identical (preserving signed/oldest salt & hash)
  const out = [];
  const famGroups = new Map();
  for (const b of upgraded) {
    const fam = getMultiCurrencyFamily(b.railId);
    if (!fam) {
      out.push(b);
      continue;
    }
    const gKey = `${fam}|${String(b.holderName || "").toUpperCase()}|${normBucketDetailsKey(b.accountDetails)}`;
    if (!famGroups.has(gKey)) famGroups.set(gKey, []);
    famGroups.get(gKey).push(b);
  }
  for (const grp of famGroups.values()) {
    if (grp.length === 1) {
      out.push(grp[0]);
      continue;
    }
    changed = true;
    grp.sort((a, b) => {
      const sa = signedAtForAccountHash(a.accountCommitmentHex || a.nameCommitment?.commitmentHex) ? 0 : 1;
      const sb = signedAtForAccountHash(b.accountCommitmentHex || b.nameCommitment?.commitmentHex) ? 0 : 1;
      if (sa !== sb) return sa - sb;
      return Number(a.createdAt || 0) - Number(b.createdAt || 0);
    });
    const primary = { ...grp[0] };
    const allCurs = new Set();
    for (const item of grp) {
      const cs = Array.isArray(item.currencies) && item.currencies.length ? item.currencies : (item.currency ? [item.currency] : []);
      for (const c of cs) allCurs.add(String(c).toUpperCase().trim());
    }
    primary.currencies = [...allCurs].filter(Boolean).sort();
    primary.currency = primary.currency || primary.currencies[0] || "";
    notes.push(primary.railId);
    out.push(primary);
  }

  if (changed) {
    savePaymentBuckets(out);
  }
  return { changed, notes: [...new Set(notes)] };
}

function renderPaymentBucketsUI() {
  const list = $("pm-buckets-list");
  if (!list) return;
  list.textContent = "";
  const buckets = loadPaymentBuckets();
  for (const b of buckets) {
    const row = document.createElement("div");
    row.className = "subcard";
    const top = document.createElement("div");
    top.className = "offer-top";
    let ageDays = 0;
    try { if (b.nameCommitment) ageDays = evaluateBankCommitmentAge(b.nameCommitment).ageDays; } catch (_) {}
    const st = document.createElement("strong");
    const curLabel = Array.isArray(b.currencies) && b.currencies.length ? b.currencies.join(", ") : (b.currency || "ALL");
    st.appendChild(bdiNode(`${b.railId} (${curLabel})`));
    const bTrust = bucketTrustStatus(b, b.railId, b.railId.toUpperCase().startsWith("CUSTOM:"), "BUYER");
    const tLbl = formatTrustLabel(bTrust);
    const badge = document.createElement("span");
    badge.className = `chip ${bTrust.status === "VERIFIED" || !b.holderName ? "fast" : "warn"}`;
    badge.appendChild(bdiNode(b.holderName ? `${b.holderName} \u00b7 ${ageDays}d${tLbl ? ` \u00b7 ${tLbl}` : ""}` : "Anonymous"));
    top.append(st, badge);

    const del = document.createElement("button");
    del.type = "button";
    del.className = "btn-ghost small";
    del.textContent = tr("btn_delete", "Delete");
    del.onclick = () => {
      savePaymentBuckets(buckets.filter((x) => x.id !== b.id));
      renderPaymentBucketsUI();
    };
    row.append(top, del);
    list.appendChild(row);
  }

  const wList = $("saved-wallets-list");
  wList.textContent = "";
  const wallets = loadSavedWallets();
  for (const w of wallets) {
    const row = document.createElement("div");
    row.className = "offer-top";
    row.appendChild(bdiNode(`${w.label}: ${w.address.slice(0, 10)}...${w.address.slice(-6)}`));
    const del = document.createElement("button");
    del.type = "button";
    del.className = "btn-ghost small";
    del.textContent = tr("btn_delete", "Delete");
    del.onclick = () => {
      saveWalletsList(wallets.filter((x) => x.address !== w.address));
      renderPaymentBucketsUI();
    };
    row.appendChild(del);
    wList.appendChild(row);
  }
}

function prefillPaymentAccountForm(currency, railName, isCustom = false) {
  const curUp = String(currency || "").toUpperCase().trim();
  const curSel = $("pm-currency");
  if ([...curSel.options].some((o) => o.value === curUp)) {
    curSel.value = curUp;
    $("pm-custom-cur").value = "";
  } else {
    curSel.value = "OTHER";
    $("pm-custom-cur").value = curUp;
  }
  makerDeskMod?.refreshComboDisplay?.(curSel);
  syncPmRailsSelect();
  const railSel = $("pm-rail");
  const hit = !isCustom ? [...railSel.options].find((o) => o.value !== "OTHER" && railsMatchForBucket(o.value, railName)) : null;
  if (hit) {
    railSel.value = hit.value;
    $("pm-custom-rail").value = "";
  } else {
    railSel.value = "OTHER";
    $("pm-custom-rail").value = String(railName || "").replace(/^CUSTOM:\s*/i, "").toUpperCase();
  }
  makerDeskMod?.refreshComboDisplay?.(railSel);
  syncPmNamedFields();
}

function syncPmRailsSelect() {
  if (!catalog) return;
  const curVal = $("pm-currency").value;
  $("wrap-pm-custom-cur")?.classList.toggle("hidden", curVal !== "OTHER");
  const sel = $("pm-rail");
  sel.textContent = "";
  const otherOpt = document.createElement("option");
  otherOpt.value = "OTHER";
  otherOpt.textContent = "Other (Custom)";
  sel.appendChild(otherOpt);
  const sorted = [...railsForCurrency(currencyMetaFor(curVal))].sort((a, b) => a.name.localeCompare(b.name, "en"));
  for (const r of sorted) {
    const opt = document.createElement("option");
    opt.value = r.name;
    opt.textContent = r.name;
    sel.appendChild(opt);
  }
  if (sorted.length) sel.value = sorted[0].name;
  makerDeskMod?.refreshComboDisplay?.(sel);
  syncPmNamedFields();
}
function syncPmMultiCurrencyUI(railVal) {
  const wrap = $("wrap-pm-multi-cur");
  const box = $("pm-multi-cur-box");
  if (!wrap || !box) return;
  const fam = getMultiCurrencyFamily(railVal);
  if (!fam) {
    wrap.classList.add("hidden");
    box.textContent = "";
    return;
  }
  const activeCur = $("pm-currency")?.value || "EUR";
  const supported = currenciesForMultiFamily(fam);
  const prevChecked = new Set(box.dataset.family === fam
    ? [...(box.querySelectorAll?.("input[type=checkbox]:checked") || [])].map((i) => i.value)
    : []);
  box.dataset.family = fam;
  box.textContent = "";
  for (const code of supported) {
    const lbl = document.createElement("label");
    lbl.className = "chk-row";
    const chk = document.createElement("input");
    chk.type = "checkbox";
    chk.value = code;
    chk.checked = code === activeCur || prevChecked.has(code);
    chk.disabled = code === activeCur;
    lbl.append(chk, bdiNode(code));
    box.appendChild(lbl);
  }
  wrap.classList.remove("hidden");
}

function syncPmNamedFields() {
  const railVal = $("pm-rail").value;
  $("wrap-pm-custom-rail")?.classList.toggle("hidden", railVal !== "OTHER");
  const dupBox = $("pm-dup-switch");
  if (dupBox) { dupBox.textContent = ""; dupBox.classList.add("hidden"); }
  syncPmMultiCurrencyUI(railVal);
  const kind = classifyPaymentRailForNameWarning(railVal);
  const showNamed = kind !== "ANON";
  $("wrap-pm-holder").classList.toggle("hidden", !showNamed);
  $("wrap-pm-fraud-warn").classList.toggle("hidden", !showNamed);
  const warnEl = $("pm-fraud-warn-text");
  if (warnEl) warnEl.textContent = kind === "CUSTOM" ? PAYMENT_CUSTOM_NAME_WARNING : tr("pm_fraud_warn", PAYMENT_NAME_MATCH_WARNING);
}
$("pm-currency").onchange = syncPmRailsSelect;
$("pm-rail").onchange = syncPmNamedFields;
if ($("pm-custom-rail")) $("pm-custom-rail").oninput = () => { $("pm-custom-rail").value = $("pm-custom-rail").value.toUpperCase(); };
if ($("pm-custom-cur")) $("pm-custom-cur").oninput = () => { $("pm-custom-cur").value = $("pm-custom-cur").value.toUpperCase(); };

$("btn-save-pm").onclick = async () => {
  const dupBox = $("pm-dup-switch");
  if (dupBox) { dupBox.textContent = ""; dupBox.classList.add("hidden"); }
  try {
    const rawCur = $("pm-currency").value;
    const cur = rawCur === "OTHER" ? String($("pm-custom-cur").value || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12) : rawCur;
    if (!cur || cur.length < 2) throw new Error("Enter a custom currency ticker (e.g. THB, CZK, USD).");
    const rawRail = $("pm-rail").value;
    if (rawRail === "OTHER") {
      const catHit = findCatalogRailMatch($("pm-custom-rail").value, railsForCurrency(currencyMetaFor(cur)));
      if (catHit) {
        if (dupBox) {
          const swBtn = document.createElement("button");
          swBtn.type = "button";
          swBtn.className = "btn-ghost small";
          swBtn.textContent = `Use ${catHit.name}`;
          swBtn.onclick = () => {
            $("pm-rail").value = catHit.name;
            $("pm-custom-rail").value = "";
            makerDeskMod?.refreshComboDisplay?.($("pm-rail"));
            syncPmNamedFields();
            $("out-pm-status").textContent = "";
          };
          dupBox.appendChild(swBtn);
          dupBox.classList.remove("hidden");
        }
        throw new Error(`${catHit.name} already exists for ${cur}. Select ${catHit.name} instead of creating a duplicate custom method.`);
      }
    }
    const fam = rawRail === "OTHER" ? null : getMultiCurrencyFamily(rawRail);
    const railName = rawRail === "OTHER"
      ? `CUSTOM: ${normalizeCustomRailName($("pm-custom-rail").value)}`
      : (fam ? MULTI_CURRENCY_FAMILIES[fam] : rawRail);
    const checkedMulti = fam
      ? [...($("pm-multi-cur-box")?.querySelectorAll?.("input[type=checkbox]:checked") || [])].map((i) => i.value)
      : [];
    const selectedCurs = fam
      ? [...new Set([cur, ...checkedMulti].map((c) => String(c || "").toUpperCase().trim()).filter(Boolean))].sort()
      : [cur];

    const list = loadPaymentBuckets();
    let cleanHolderCheck = "";
    try { cleanHolderCheck = normalizeAccountHolderName($("inp-bank-holder").value); } catch (_) {}
    const normDetCheck = normBucketDetailsKey($("inp-pm-details").value);
    const existingSame = list.find((b) =>
      canonicalRailMatchKey(b.railId) === canonicalRailMatchKey(railName)
      && String(b.holderName || "") === cleanHolderCheck
      && normBucketDetailsKey(b.accountDetails) === normDetCheck
      && (fam || String(b.currency || "").toUpperCase() === cur)
    ) || null;

    if (existingSame) {
      const mergedCurs = [...new Set([
        ...(Array.isArray(existingSame.currencies) ? existingSame.currencies : (existingSame.currency ? [existingSame.currency] : [])),
        ...selectedCurs
      ])].filter(Boolean).sort();
      existingSame.railId = railName;
      existingSame.label = railName;
      if (fam || mergedCurs.length > 1) existingSame.currencies = mergedCurs;
      savePaymentBuckets(list);
      $("out-pm-status").textContent = `Updated existing ${railName} account (${mergedCurs.join(", ")}) while keeping your verification status.`;
      renderPaymentBucketsUI();
      if (returnToTakeAfterBucket) {
        returnToTakeAfterBucket = false;
        syncTakeBucketDropdown(existingSame.id);
        showView("view-take-wizard");
      }
      return;
    }

    const saltBytes = new Uint8Array(16);
    crypto.getRandomValues(saltBytes);
    const saltHex = (nostrIdentityPubHex && /^[0-9a-f]{64}$/i.test(nostrIdentityPubHex))
      ? nostrIdentityPubHex.slice(0, 32) + bytesToHex(saltBytes)
      : bytesToHex(saltBytes) + bytesToHex(saltBytes);

    const bucket = await createPaymentBucket({
      railId: railName,
      currency: cur,
      currencies: selectedCurs,
      holderName: $("inp-bank-holder").value,
      accountDetails: $("inp-pm-details").value,
      acknowledgeNameMatchWarning: $("chk-pm-ack").checked,
      saltHex
    });
    list.unshift(bucket);
    savePaymentBuckets(list);

    // Publish irreversible salted hash commitment (0 PII) to anchor account age on relays
    if (bucket.nameCommitment && nostrIdentityPubHex) {
      try {
        await publishNostrTemplates([{
          kind: 30078,
          tags: [
            ["d", `monerosouk-v1:paycommit:${bucket.nameCommitment.commitmentHex.slice(0, 24)}`],
            ["t", "monerosouk-v1"]
          ],
          content: JSON.stringify({ commitmentHex: bucket.nameCommitment.commitmentHex })
        }]);
      } catch (_) {}
    }

    $("inp-bank-holder").value = "";
    $("inp-pm-details").value = "";
    $("chk-pm-ack").checked = false;
    $("out-pm-status").textContent = "Saved.";
    renderPaymentBucketsUI();
    if ($("pm-custom-rail")) $("pm-custom-rail").value = "";
    if ($("pm-custom-cur")) $("pm-custom-cur").value = "";
    if (returnToTakeAfterBucket) {
      returnToTakeAfterBucket = false;
      syncTakeBucketDropdown(bucket.id);
      showView("view-take-wizard");
    }
  } catch (err) {
    $("out-pm-status").textContent = err.message === "PAYMENT_BUCKET_NAME_WARNING_ACK_REQUIRED"
      ? "Confirm the account-name match checkbox first."
      : err.message;
  }
};

$("btn-save-wallet").onclick = async () => {
  const addr = $("inp-wallet-save").value.trim();
  const lbl = $("inp-wallet-label").value.trim() || "Monero Wallet";
  try {
    const chk = await ceremonySigner("VALIDATE_ADDRESS", { net: 0, address: addr });
    if (!addr || addr === BLOCKED_DONATION_ADDRESS || !chk?.valid) {
      throw new Error("Invalid mainnet Monero address.");
    }
    rememberWallet(addr, lbl);
    $("inp-wallet-save").value = "";
    $("inp-wallet-label").value = "";
    $("out-wallet-save").textContent = "Address saved.";
    renderPaymentBucketsUI();
  } catch (err) {
    $("out-wallet-save").textContent = err.message;
  }
};

// SETTINGS SHELF 3 & 4: Tor Proxy & Custom Clearnet/.onion Monero Node
function applyAndroidProxySelection() {
  if (typeof globalThis.MoneroSoukAndroid?.setTorProxy !== "function") return;
  const wantProxy = $("adv-net").value === "tor_vpn";
  const uri = wantProxy ? (($("adv-proxy-uri")?.value || "socks5://127.0.0.1:9050").trim()) : "";
  const ok = globalThis.MoneroSoukAndroid.setTorProxy(uri);
  if (wantProxy && !ok) {
    $("adv-net").value = "clearnet";
    alert("Use a localhost proxy URI such as socks5://127.0.0.1:9050.");
  }
}
function reconnectWatchersAfterProxyChange() {
  if (backgroundWatcher) {
    try { backgroundWatcher.close(); } catch (_) {}
    backgroundWatcher = null;
  }
  relayConnected = false;
  updateConnectivityBadge("connecting");
  void syncBackgroundWatcher();
}
$("adv-net").onchange = () => {
  applyAndroidProxySelection();
  reconnectWatchersAfterProxyChange();
  refreshNudgeBanner();
};
$("adv-proxy-uri").onchange = () => {
  if ($("adv-net").value === "tor_vpn") {
    applyAndroidProxySelection();
    reconnectWatchersAfterProxyChange();
  }
};

$("btn-apply-custom-node").onclick = () => {
  const raw = ($("inp-custom-node").value || "").trim();
  if (!/^https?:\/\/[^\s]+$/i.test(raw)) {
    $("out-custom-node").textContent = "Enter a valid http:// (.onion) or https:// Monero node URL.";
    return;
  }
  const existingA = parseNodeList($("adv-node-a").value).filter((u) => u !== raw);
  $("adv-node-a").value = [raw, ...existingA.slice(0, 2)].join(", ");
  if (raw.includes(".onion")) {
    $("adv-net").value = "tor_vpn";
    if (typeof applyAndroidProxySelection === "function") applyAndroidProxySelection();
  }
  updateConnectivityBadge(relayConnected ? "online" : "offline");
  $("out-custom-node").textContent = `Custom lookup node active: ${raw}`;
};

// PROFILE & 24-WORD BACKUP HANDLERS
function renderMyProfileContents() {
  const myRep = peerRepCache.get(String(nostrIdentityPubHex || "").toLowerCase()) || {
    settledTrades: 0,
    disputes: 0,
    ageDays: 0,
    firstSeenAt: null,
    averageStars: null,
    medianReplySec: null,
    testimonials: [],
    tradeRecords: [],
    referrals: []
  };
  const effTrades = Math.max(settledTradesCount, Number(myRep.settledTrades || 0));
  const effFirstAt = firstTradeSettledAt || myRep.firstSeenAt || null;
  const prog = rankProgressForTrader({
    completedTrades: effTrades,
    firstTradeSettledAtUnix: effFirstAt,
    ageDays: myRep.ageDays || null
  });
  renderRankHeroInto($("prof-rank-card"), prog);

  $("prof-stat-trades").textContent = "";
  $("prof-stat-trades").appendChild(bdiNode(String(effTrades)));
  $("prof-stat-days").textContent = "";
  $("prof-stat-days").appendChild(bdiNode(`${Math.max(prog.activeDays, Number(myRep.ageDays || 0))}d`));
  $("prof-stat-rating").textContent = "";
  $("prof-stat-rating").appendChild(bdiNode(myRep.averageStars != null ? `★ ${myRep.averageStars}` : "-"));
  $("prof-stat-reply").textContent = "";
  $("prof-stat-reply").appendChild(bdiNode(myRep.medianReplySec != null ? `${Math.max(1, Math.round(myRep.medianReplySec / 60))}m` : "-"));

  const mergedTrades = [...loadLocalTradeHistory()];
  for (const rt of myRep.tradeRecords || []) {
    if (rt && rt.txid && !mergedTrades.some((x) => x.txid === rt.txid)) mergedTrades.push(rt);
  }
  const matrixJoinedAt = Number(lsGet(localStatsKey("xmr_matrix_joined_at")) || 0) || null;
  const usedOnion = lsGet(localStatsKey("xmr_used_onion")) === "1";
  const persisted = loadPersistedBadgeUnlocks();
  const ach = evaluateTraderAchievements({
    selfPubkey: nostrIdentityPubHex || "",
    trades: mergedTrades,
    settledTrades: effTrades,
    disputes: myRep.disputes || 0,
    medianTurnSec: myRep.medianReplySec ?? null,
    referrals: myRep.referrals || [],
    matrixJoinedAt,
    usedOnionNodeOrRelay: usedOnion,
    persistedUnlocks: persisted
  });
  savePersistedBadgeUnlocks(ach.nextUnlocks);
  renderEarnedBadgesInto($("prof-earned-badges"), ach.earned, true);

  const lockedBox = $("prof-locked-badges");
  if (lockedBox) {
    lockedBox.textContent = "";
    for (const b of ach.locked) {
      const row = document.createElement("div");
      row.className = "badge-roadmap-row";
      const img = document.createElement("img");
      img.width = 36;
      img.height = 36;
      img.alt = b.name;
      img.src = svgToDataUri(b.svg);
      const meta = document.createElement("div");
      meta.className = "badge-roadmap-meta";
      const st = document.createElement("strong");
      st.appendChild(bdiNode(b.name));
      const req = document.createElement("span");
      req.className = "sub";
      req.appendChild(bdiNode(b.requirement));
      meta.append(st, req);
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.appendChild(bdiNode(b.progressText));
      row.append(img, meta, chip);
      lockedBox.appendChild(row);
    }
  }

  const ladderBox = $("prof-rank-ladder");
  if (ladderBox) {
    ladderBox.textContent = "";
    for (const r of TRADE_RANKS) {
      const isCurrent = r.index === prog.rank.index;
      const isUnlocked = r.index <= prog.rank.index;
      const row = document.createElement("div");
      row.className = `badge-roadmap-row${isCurrent ? " current" : isUnlocked ? " unlocked" : ""}`;
      if (r.levels > 0) {
        const lv = isCurrent ? prog.sublevel : (isUnlocked ? r.levels : 1);
        const svg = renderRankBadgeSvg(r.key, lv, 36);
        const img = document.createElement("img");
        img.width = 36;
        img.height = 36;
        img.alt = r.name;
        img.src = svgToDataUri(svg);
        row.appendChild(img);
      }
      const meta = document.createElement("div");
      meta.className = "badge-roadmap-meta";
      const st = document.createElement("strong");
      const subNote = r.levels > 0 ? ` (${r.levels} levels)` : "";
      st.appendChild(bdiNode(`${r.name}${subNote} · ${formatRankCapText(r.maxXmr)}`));
      const req = document.createElement("span");
      req.className = "sub";
      req.appendChild(bdiNode(`${r.trades} ${tr("prof_trades", "Trades")} · ${r.days}d`));
      meta.append(st, req);
      row.appendChild(meta);
      ladderBox.appendChild(row);
    }
  }

  const tBox = $("prof-testimonials-list");
  tBox.textContent = "";
  if (!myRep.testimonials?.length) {
    const p = document.createElement("p");
    p.className = "sub";
    p.textContent = tr("prof_no_testimonials");
    tBox.appendChild(p);
  } else {
    for (const item of myRep.testimonials) {
      const c = document.createElement("div");
      c.className = "subcard";
      c.textContent = `${"★".repeat(item.stars)} ${item.testimonial} (${item.reviewerName})`;
      tBox.appendChild(c);
    }
  }
}

function openMyProfile() {
  renderMyProfileContents();
  showView("view-profile");
  if (nostrIdentityPubHex) void refreshPeerReputations([nostrIdentityPubHex]);
}

$("btn-export-nym").onclick = async () => {
  try {
    const res = await callWorker("EXPORT_BACKUP");
    if (!res.ok) throw new Error(res.error || "EXPORT_FAILED");
    const passphrase = globalThis.prompt("Set a backup passphrase (min 8 characters):");
    if (!passphrase || passphrase.length < 8) throw new Error("Passphrase must be at least 8 characters.");
    const { encryptNymBackup } = await import("./lib/seed_backup.mjs");
    const box = await encryptNymBackup({ seedHex: res.seedHex, pubHex: nostrIdentityPubHex || "", passphrase });
    const slug = formatAnonNym(nostrIdentityPubHex || "").handle;
    const saved = await saveJsonDownload(`monerosouk-${slug}.backup.json`, JSON.stringify(box, null, 2) + "\n");
    if (!saved) {
      $("out-nym-backup").textContent = "Backup export canceled.";
      return;
    }
    lsSet("xmr_seed_backed_up", "1");
    $("out-nym-backup").textContent = "Backup exported.";
  } catch (err) {
    $("out-nym-backup").textContent = err.message;
  }
};
$("btn-import-nym").onclick = async () => {
  try {
    const raw = ($("inp-import-nym").value || "").trim();
    if (!raw) throw new Error("Paste your encrypted backup JSON first.");
    const passphrase = globalThis.prompt("Enter backup passphrase:");
    if (!passphrase) throw new Error("Passphrase required.");
    const { decryptNymBackup } = await import("./lib/seed_backup.mjs");
    const { seedHex } = await decryptNymBackup({ backup: raw, passphrase });
    const res = await callWorker("RESTORE_SEED", { seedHex });
    if (!res.ok) throw new Error(res.error || "Restore failed.");
    await loadNostrIdentity();
    $("inp-import-nym").value = "";
    $("out-nym-backup").textContent = `Restored: ${formatAnonNym(nostrIdentityPubHex).humanName}`;
  } catch (err) {
    $("out-nym-backup").textContent = err.message;
  }
};
$("btn-reveal-words").onclick = async () => {
  const res = await callWorker("EXPORT_BACKUP");
  if (res.ok) {
    const { seedHexToMnemonic } = await import("./lib/seed_backup.mjs");
    const mnemonic = await seedHexToMnemonic(res.seedHex);
    lsSet("xmr_seed_backed_up", "1");
    $("box-words").textContent = mnemonic;
    $("box-words").classList.toggle("hidden");
  }
};
$("btn-restore-seed").onclick = async () => {
  try {
    const { mnemonicToSeedHex } = await import("./lib/seed_backup.mjs");
    const seedHex = await mnemonicToSeedHex($("inp-restore-words").value);
    const res = await callWorker("RESTORE_SEED", { seedHex });
    if (!res.ok) throw new Error(res.error || "Restore failed.");
    await loadNostrIdentity();
    $("inp-restore-words").value = "";
    $("box-words").textContent = `Restored: ${formatAnonNym(nostrIdentityPubHex).humanName}`;
    $("box-words").classList.remove("hidden");
  } catch (err) {
    $("box-words").textContent = err.message;
    $("box-words").classList.remove("hidden");
  }
};

// Onion trade backup
$("btn-export-room-backup").onclick = async () => {
  if (!activeTrade) return;
  const passphrase = globalThis.prompt("Set a backup passphrase (min 8 characters):");
  if (!passphrase || passphrase.length < 8) return;
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" }, baseKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const serialized = JSON.stringify(activeTrade, (_, v) => (typeof v === "bigint" ? v.toString() : v));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(serialized));
  saveJsonDownload(`monerosouk-trade-${activeTrade.tradeId}.json`, JSON.stringify({
    format: "monerosouk-trade-backup-v1",
    salt: bytesToHex(salt),
    iv: bytesToHex(iv),
    ciphertext: bytesToHex(new Uint8Array(ct))
  }));
};

// Top, Home & Bottom Navigation Bindings
$("btn-brand-home").onclick = () => showView("view-home");
$("nav-home").onclick = () => showView("view-home");
$("nav-trades").onclick = () => { renderMyTradesList(); showView("view-my-trades"); };
$("nav-offers").onclick = () => { renderMyOffersList(); showView("view-my-offers"); };
$("home-active-banner").onclick = () => { renderMyTradesList(); showView("view-my-trades"); };

$("card-see-offers").onclick = () => {
  renderFilterDrawers();
  renderOfferBook();
  showView("view-see-offers");
};
$("card-create-offer").onclick = () => startCreateOfferWizard(null);
$("btn-see-create-offer").onclick = () => {
  const cur = selectedCurrencies.size ? [...selectedCurrencies][0] : null;
  const preRails = selectedRails.size ? [...selectedRails] : null;
  const makerSide = browseSide === "MAKER_SELLS_XMR" ? "MAKER_BUYS_XMR" : "MAKER_SELLS_XMR";
  startCreateOfferWizard(null);
  makeDirection = makerSide;
  $("btn-mk-dir-sell").classList.toggle("active", makeDirection === "MAKER_SELLS_XMR");
  $("btn-mk-dir-buy").classList.toggle("active", makeDirection === "MAKER_BUYS_XMR");
  if (cur && [...$("mk-currency").options].some((o) => o.value === cur)) {
    $("mk-currency").value = cur;
    makerDeskMod?.refreshComboDisplay?.($("mk-currency"));
  }
  syncMakeCurrencyRails(preRails);
};
$("btn-my-offers-new").onclick = () => startCreateOfferWizard(null);
$("btn-back-trades").onclick = () => { renderMyTradesList(); showView("view-my-trades"); };

$("nym-pill").onclick = openMyProfile;
if ($("btn-prof-matrix")) {
  $("btn-prof-matrix").addEventListener("click", () => {
    if (!lsGet(localStatsKey("xmr_matrix_joined_at"))) {
      lsSet(localStatsKey("xmr_matrix_joined_at"), String(Math.floor(Date.now() / 1000)));
    }
    setTimeout(() => {
      if (!$("view-profile")?.classList.contains("hidden")) openMyProfile();
    }, 50);
  });
}
if ($("btn-prof-copy-ref")) {
  $("btn-prof-copy-ref").onclick = async () => {
    if (!nostrIdentityPubHex) return;
    const base = isOnionHost
      ? "http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/app/"
      : "https://monerosouk.com/app/";
    const link = `${base}#ref=${nostrIdentityPubHex}`;
    try { await navigator.clipboard?.writeText(link); } catch (_) {}
    if ($("out-prof-ref")) $("out-prof-ref").textContent = link;
  };
}
$("btn-profile-close").onclick = () => showView("view-home");
$("btn-peer-close").onclick = () => showView("view-see-offers");
$("btn-gear").onclick = () => { renderPaymentBucketsUI(); showView("view-gear"); };
$("btn-gear-close").onclick = () => showView("view-home");

$("sel-lang").onchange = () => { void loadLocale($("sel-lang").value); };
$("mk-currency").onchange = () => syncMakeCurrencyRails(null);
$("btn-refresh-offers").onclick = () => { void refreshGlobalOrderBook(); };

$("btn-side-buy").onclick = () => {
  browseSide = "MAKER_SELLS_XMR";
  $("btn-side-buy").classList.add("active");
  $("btn-side-sell").classList.remove("active");
  renderFilterDrawers();
  renderOfferBook();
};
$("btn-side-sell").onclick = () => {
  browseSide = "MAKER_BUYS_XMR";
  $("btn-side-sell").classList.add("active");
  $("btn-side-buy").classList.remove("active");
  renderFilterDrawers();
  renderOfferBook();
};

async function initSignerWasm() {
  if (typeof WebAssembly === "undefined") {
    $("out-wasm").textContent = "WebAssembly is disabled. Enable it in browser security settings to sign escrows.";
    return;
  }
  try {
    const res = await fetch("./monero_2of3.wasm");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const bytes = await res.arrayBuffer();
    await ensureSignerAbi(bytes.slice(0));
    const st = await callWorker("INIT_WASM", { bytes });
    $("out-wasm").textContent = st && st.ready
      ? `ready ${st.threshold}-of-${st.participants} (${Math.round(st.rawBytes / 1024)} KB)`
      : "unavailable";
  } catch (err) {
    $("out-wasm").textContent = `unavailable: ${err.message}`;
  }
}

function populateStaticCurrencySelects() {
  const codes = Object.keys(catalog.currencies).sort((a, b) => a.localeCompare(b, "en"));
  for (const sel of [$("mk-currency"), $("pm-currency")]) {
    sel.textContent = "";
    const otherOpt = document.createElement("option");
    otherOpt.value = "OTHER";
    otherOpt.textContent = "Other (Custom)";
    sel.appendChild(otherOpt);
    for (const c of codes) {
      const opt = document.createElement("option");
      opt.value = c;
      opt.textContent = c;
      sel.appendChild(opt);
    }
  }
  if (catalog.currencies.USD) {
    $("mk-currency").value = "USD";
    $("pm-currency").value = "USD";
  }
  syncPmRailsSelect();
  syncMakeCurrencyRails(null);
  import("./lib/maker_desk.mjs").then((m) => {
    makerDeskMod = m;
    m.enhanceSearchableSelect($("mk-currency"), "Type currency (e.g. THB, USD)...");
    m.enhanceSearchableSelect($("pm-currency"), "Type currency (e.g. THB, USD)...");
    m.enhanceSearchableSelect($("pm-rail"), "Type payment method...");
  }).catch(() => {});
}

async function handleIncomingMakerProposal(packet) {
  if (packet && packet.format === "monerosouk-trade-decline-v1" && packet.tradeId) {
    const existing = openTrades.get(String(packet.tradeId));
    if (existing?.awaitingMakerAccept && !existing.ceremony?.keysHex && /^[0-9a-f]{128}$/i.test(String(packet.sigHex || ""))) {
      const bodyStr = JSON.stringify({ format: "monerosouk-trade-decline-v1", tradeId: existing.tradeId, declinedAt: Number(packet.declinedAt || 0) });
      const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyStr));
      const ok = await ceremonySigner("BIP340_VERIFY", {
        pubHex: String(existing.counterpartyPubHex || "").toLowerCase(),
        msgHex: bytesToHex(new Uint8Array(digestBytes)),
        sigHex: String(packet.sigHex).toLowerCase()
      });
      if (ok && ok.valid) {
        openTrades.delete(existing.tradeId);
        await journal.clearTrade(existing.tradeId);
        if (activeTrade?.tradeId === existing.tradeId) {
          activeTrade = null;
          showView("view-my-trades");
        }
        updateNavBadges();
        renderMyTradesList();
      }
    }
    return;
  }
  if (!packet || packet.format !== "monerosouk-contract-proposal-v1" || !nostrIdentityPubHex) return;
  const tid = String(packet.tradeId || "").trim();
  if (!tid || openTrades.has(tid) || seenProposalTradeIds.has(tid)) return;

  const claimedSender = String(packet.initiatorNostrPub || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(claimedSender) || claimedSender === nostrIdentityPubHex.toLowerCase()) return;
  const nowSec = Math.floor(Date.now() / 1000);
  let earlyPendingCount = 0;
  for (const [k, existing] of openTrades.entries()) {
    if (existing.awaitingMakerAccept || existing.state === "AWAITING_MAKER_DECISION") {
      const exp = Number(existing.requestExpiresAtUnix || (Number(existing.createdAtUnix || 0) + 3600));
      if (nowSec > exp) {
        openTrades.delete(k);
        await journal.clearTrade(k);
      } else {
        earlyPendingCount += 1;
      }
    }
  }
  if (openTrades.size >= 24 || earlyPendingCount >= 12) return;

  if (!arbiterDeskMod) arbiterDeskMod = await import("./lib/arbiter_desk.mjs");
  const { core, verifiedBucket } = await arbiterDeskMod.verifyContractProposal({
    packet,
    signer: ceremonySigner,
    requireSignature: true
  });
  if (core.initiatorNostrPub === nostrIdentityPubHex.toLowerCase()) return;
  if (core.arbiterNostrPub !== PINNED_ARBITER.pubHex.toLowerCase()) return;

  const nowMs = Date.now();
  for (const [pk, entry] of proposalSenderCounts.entries()) {
    if (nowMs - entry.ts >= 600000) proposalSenderCounts.delete(pk);
  }
  const sRec = proposalSenderCounts.get(core.initiatorNostrPub);
  if (sRec && sRec.count >= 3) return;
  if (!sRec && proposalSenderCounts.size >= 128) {
    const oldestPk = proposalSenderCounts.keys().next().value;
    if (oldestPk !== undefined) proposalSenderCounts.delete(oldestPk);
  }
  proposalSenderCounts.set(core.initiatorNostrPub, {
    count: sRec ? sRec.count + 1 : 1,
    ts: sRec ? sRec.ts : nowMs
  });

  const myOffers = loadMyPostedOffers().filter((o) => !o.paused);
  const expectedSide = core.initiatorRole === 1 ? "MAKER_SELLS_XMR" : "MAKER_BUYS_XMR";
  const matchedOffer = myOffers.find((o) =>
    o.side === expectedSide
    && o.currency === core.currency
    && (
      (core.offerId && (o.id === core.offerId || core.offerId.startsWith(`${o.id}-R`)))
      || (packet.offerGroupId && o.offerGroupId === packet.offerGroupId)
      || !core.offerId
    )
  );
  if (!matchedOffer) return;

  const offerRails = Array.isArray(matchedOffer.rails) && matchedOffer.rails.length
    ? matchedOffer.rails.map((r) => String(r || "").trim()).filter(Boolean)
    : [String(matchedOffer.rail || "").trim()].filter(Boolean);
  const matchedRail = offerRails.find((r) => railsMatchForBucket(r, core.railName));
  if (!matchedRail) return;

  const expectedDepositBps = Number(matchedOffer.depositBps || MIN_DEPOSIT_BPS);
  if (Number(core.depositBps) !== expectedDepositBps) return;

  const xmr = Number(BigInt(core.amountAtomic)) / 1e12;
  if (matchedOffer.minXmr && xmr + 1e-9 < Number(matchedOffer.minXmr)) return;
  if (((core.initiatorRole === 1 && xmr > 0.2 + 1e-9) || Number(matchedOffer.minAccountAgeDays || 0) > 0 || Number(matchedOffer.minSettledTrades ?? matchedOffer.minPeerTrades ?? 0) > 0) && !peerRepCache.has(core.initiatorNostrPub)) {
    await refreshPeerReputations([core.initiatorNostrPub]);
  }
  const peerRep = peerRepCache.get(core.initiatorNostrPub) || { settledTrades: 0, firstSeenAt: null, ageDays: 0 };
  if (core.isTier0) {
    const allowZero = Boolean(matchedOffer.allowFirstBuyZeroDeposit)
      && matchedOffer.side === "MAKER_SELLS_XMR"
      && Number(peerRep.settledTrades || 0) === 0
      && BigInt(core.amountAtomic) <= TIER0_MAX_PICONERO;
    if (!allowZero) return;
  }
  if (Number(matchedOffer.minSettledTrades ?? matchedOffer.minPeerTrades ?? 0) > Number(peerRep.settledTrades || 0)) return;
  let incomingBuyerAcctCap = null;
  if (core.initiatorRole === 1) {
    const bHash = bucketAccountHash(verifiedBucket);
    const bTrust = evaluatePaymentAccountTrust({
      railId: matchedRail,
      isCustomRail: Boolean(matchedOffer.isCustomRail),
      role: "BUYER",
      accountCommitmentHex: bHash,
      signedAtUnix: signedAtForAccountHash(bHash, core.initiatorNostrPub)
    });
    if (bTrust.status === "UNSIGNED" || bTrust.status === "PURGATORY") incomingBuyerAcctCap = bTrust.maxXmr;
  }
  const tp = evaluateTwoPartyTradeLimit({
    amountXmr: xmr,
    offerMaxXmr: matchedOffer.maxXmr || MAX_PROTOCOL_TRADE_XMR,
    makerTrades: settledTradesCount,
    makerFirstTradeAtUnix: firstTradeSettledAt,
    takerTrades: peerRep.settledTrades || 0,
    takerFirstTradeAtUnix: peerRep.firstSeenAt || null,
    takerAgeDays: peerRep.ageDays ?? null,
    buyerAccountCapXmr: incomingBuyerAcctCap
  });
  if (!tp.allowed) return;

  const railName = matchedRail;
  const effMakerRail = matchedOffer.isCustomRail ? `CUSTOM: ${railName}` : railName;
  const timingPolicy = getRailTimingPolicy(effMakerRail);
  if (timingPolicy.requiresNameMatch && Number(matchedOffer.minAccountAgeDays || 0) > 0) {
    const authedSignedAt = signedAtForAccountHash(bucketAccountHash(verifiedBucket), core.initiatorNostrPub);
    const authedAgeDays = authedSignedAt ? Math.max(0, Math.floor((nowSec - Number(authedSignedAt)) / 86400)) : 0;
    if (!verifiedBucket?.commitmentVerified || !authedSignedAt || authedAgeDays < Number(matchedOffer.minAccountAgeDays)) {
      return;
    }
  }

  const makerRole = core.initiatorRole === 1 ? ROLE_INDEX.SELLER : ROLE_INDEX.BUYER;
  const cur = matchedOffer.currency;
  const meta = currencyMetaFor(cur);
  const railObj = railMetaFor(cur, railName, Boolean(matchedOffer.isCustomRail));
  const spot = spotRateFor(cur);
  const eff = matchedOffer.nominalPrice && Number(matchedOffer.nominalPrice) > 0
    ? Number(matchedOffer.nominalPrice)
    : spot * (1 + Number(matchedOffer.marginBps || 0) / 10000);
  const makerRefBase = Number((xmr * eff).toFixed(meta.decimals));
  const hasSignedBase = core.baseFiat != null && Number.isFinite(Number(core.baseFiat)) && Number(core.baseFiat) > 0;
  const baseFiat = hasSignedBase ? Number(Number(core.baseFiat).toFixed(meta.decimals)) : makerRefBase;
  const maxDrift = Math.max(meta.decimals === 0 ? 50 : 0.5, makerRefBase * (hasSignedBase ? 0.02 : 0.03));
  if (hasSignedBase) {
    if (Math.abs(baseFiat - makerRefBase) > maxDrift) return;
  } else if (Number(core.fiatAmount) > 0 && Math.abs(Number(core.fiatAmount) - makerRefBase) > Math.max(1, makerRefBase * 0.03)) {
    return;
  }
  const jitter = await computeCurrencyJitter({ tradeId: tid, baseAmount: baseFiat, currencyMeta: meta, railMeta: railObj });
  if (hasSignedBase) {
    if (!(Number(core.fiatAmount) > 0) || Math.abs(jitter.exactAmountToSend - Number(core.fiatAmount)) > 1e-6) return;
  } else if (Number(core.fiatAmount) > 0) {
    jitter.exactAmountToSend = Number(Number(core.fiatAmount).toFixed(meta.decimals));
  }

  const commitWinMins = Math.min(1440, Math.max(15, Number(core.takerCommitWindowMins || 60)));
  const walletAddr = matchedOffer.walletAddress || loadSavedWallets()[0]?.address || "";
  const escrow = computeDualDepositEscrow({
    principalPiconero: BigInt(core.amountAtomic),
    depositBps: expectedDepositBps,
    isTier0: core.isTier0,
    buyerPayoutAddress: makerRole === ROLE_INDEX.BUYER ? (walletAddr || PROTOCOL_FEE_ADDRESS) : core.initiatorAddress,
    sellerRefundAddress: makerRole === ROLE_INDEX.SELLER ? (walletAddr || PROTOCOL_FEE_ADDRESS) : core.initiatorAddress
  });

  const matchingBucket = bestBucketForOffer(
    cur,
    railName,
    Boolean(matchedOffer.isCustomRail),
    makerRole === ROLE_INDEX.BUYER ? "BUYER" : "SELLER"
  );
  const myBucketPayload = matchingBucket ? buildProtocolPaymentPayload({ bucket: matchingBucket, currency: cur }) : null;
  const split = deriveTwoKeyIdentitySplit();
  const roomPub = String((await ceremonySigner("SECP_XONLY_PUB", { skHex: split.ephemeralTradeRoomSeedHex })).pubHex).toLowerCase();

  const rec = {
    tradeId: tid,
    offerId: matchedOffer.id,
    offerEventId: core.offerEventId || matchedOffer.id,
    offerGroupId: matchedOffer.offerGroupId || null,
    counterpartyName: formatAnonNym(core.initiatorNostrPub).humanName,
    counterpartyPubHex: core.initiatorNostrPub,
    code: cur,
    rail: railObj,
    isCustomRail: Boolean(matchedOffer.isCustomRail),
    railTimingPolicy: timingPolicy,
    winMins: Math.round(timingPolicy.arrivalWindowSec / 60),
    takerCommitWindowMins: commitWinMins,
    arbiterId: PINNED_ARBITER.id,
    arbiterPubHex: PINNED_ARBITER.pubHex,
    arbiterFeeAddress: PINNED_ARBITER.feeAddress,
    side: matchedOffer.side,
    tipBps: PROTOCOL_FEE_BPS_NUM,
    principalPiconero: core.amountAtomic,
    depositBps: escrow.sellerDepositBps,
    isTier0: core.isTier0,
    protocolBucketPayload: myBucketPayload,
    peerBucketPayload: verifiedBucket,
    pendingProposal: packet,
    awaitingMakerAccept: true,
    unreadCount: 0,
    escrowSummary: {
      principalAtomic: escrow.principalPiconero.toString(),
      sellerDepositAtomic: escrow.sellerDepositAtomic.toString(),
      buyerDepositAtomic: escrow.buyerDepositAtomic.toString(),
      sellerFundingAtomic: escrow.sellerFundingAtomic.toString(),
      buyerFundingAtomic: escrow.buyerFundingAtomic.toString(),
      totalEscrowAtomic: escrow.totalEscrowAtomic.toString(),
      protocolFeeAtomic: escrow.protocolFeeAtomic.toString(),
      minerFeePiconero: escrow.minerFeePiconero.toString(),
      happyBuyerNet: escrow.plans.happyRelease.primaryAmount.toString()
    },
    feeRouting: "PROTOCOL",
    disputed: false,
    verificationCode: null,
    baseFiat,
    jitter,
    receiveAddress: walletAddr,
    localRoomSeedHex: split.ephemeralTradeRoomSeedHex,
    localRoomPubHex: roomPub,
    state: "AWAITING_MAKER_DECISION",
    createdAtUnix: Math.floor(Date.now() / 1000),
    requestExpiresAtUnix: nowSec + commitWinMins * 60,
    banner: tr("room_incoming_req", "Incoming trade request"),
    ceremony: {
      role: makerRole === ROLE_INDEX.BUYER ? "BUYER" : "SELLER",
      roleIndex: makerRole,
      state: "PROPOSAL_RECEIVED",
      depositReady: false,
      peers: []
    }
  };

  if (await journal.loadCheckpoint(tid)) return;
  const nowCommitSec = Math.floor(Date.now() / 1000);
  const pendingPropIds = [];
  for (const [k, existing] of openTrades.entries()) {
    if (existing.awaitingMakerAccept || existing.state === "AWAITING_MAKER_DECISION") {
      const exp = Number(existing.requestExpiresAtUnix || (Number(existing.createdAtUnix || 0) + 3600));
      if (nowCommitSec > exp) {
        openTrades.delete(k);
        await journal.clearTrade(k);
      } else {
        pendingPropIds.push(existing);
      }
    }
  }
  const sameSenderPending = pendingPropIds
    .filter((x) => x.counterpartyPubHex === core.initiatorNostrPub)
    .sort((a, b) => Number(a.createdAtUnix || 0) - Number(b.createdAtUnix || 0));
  if (sameSenderPending.length >= 2 || (pendingPropIds.length >= 12 && sameSenderPending.length >= 1)) {
    const ownOld = sameSenderPending[0];
    openTrades.delete(ownOld.tradeId);
    await journal.clearTrade(ownOld.tradeId);
    const idx = pendingPropIds.indexOf(ownOld);
    if (idx >= 0) pendingPropIds.splice(idx, 1);
  }
  if (openTrades.has(tid) || seenProposalTradeIds.has(tid) || pendingPropIds.length >= 12 || openTrades.size >= 24) return;
  if (!await journal.saveCheckpoint(tid, rec.state, rec, { createOnly: true })) return;
  if (seenProposalTradeIds.size >= 512) {
    const oldestTid = seenProposalTradeIds.values().next().value;
    if (oldestTid !== undefined) seenProposalTradeIds.delete(oldestTid);
  }
  seenProposalTradeIds.add(tid);
  openTrades.set(tid, rec);
  await syncBackgroundWatcher();
  updateNavBadges();
  if (!$("view-my-trades")?.classList.contains("hidden")) renderMyTradesList();
  const nowChimeMs = Date.now();
  if (!globalThis.__msoukLastPropChimeMs || nowChimeMs - globalThis.__msoukLastPropChimeMs >= 15000) {
    globalThis.__msoukLastPropChimeMs = nowChimeMs;
    notifyUserTradeEvent("MoneroSouk", `${tr("room_incoming_req", "Incoming trade request")} (${tid})`, tid);
  }
}

async function handleWatchedRoomPacket(rec, msg, ev) {
  if (!rec || !msg || typeof msg !== "object") return;
  if (!arbiterDeskMod) arbiterDeskMod = await import("./lib/arbiter_desk.mjs");

  if (msg.format === tradeChatMod?.FUNDS_RECEIVED_FORMAT) {
    rec.unreadCount = Number(rec.unreadCount || 0) + 1;
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
    updateNavBadges();
    notifyUserTradeEvent("MoneroSouk", `Seller confirmed receipt (${rec.tradeId})`, rec.tradeId);
    if (activeTrade === rec) renderRoom(rec);
    return;
  }

  if (msg.format === arbiterDeskMod.DECLINE_FORMAT && String(msg.tradeId) === rec.tradeId) {
    if (!/^[0-9a-f]{64}$/i.test(rec.counterpartyPubHex) || !/^[0-9a-f]{128}$/i.test(String(msg.sigHex || ""))) return;
    const bodyStr = JSON.stringify({ format: arbiterDeskMod.DECLINE_FORMAT, tradeId: rec.tradeId, declinedAt: Number(msg.declinedAt || 0) });
    const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyStr));
    const ok = await ceremonySigner("BIP340_VERIFY", {
      pubHex: rec.counterpartyPubHex.toLowerCase(),
      msgHex: bytesToHex(new Uint8Array(digestBytes)),
      sigHex: String(msg.sigHex).toLowerCase()
    });
    if (!ok || !ok.valid) return;
    rec.state = "DECLINED_BY_MAKER";
    rec.banner = "Counterparty passed on this trade request.";
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
    notifyUserTradeEvent("MoneroSouk", `Trade update (${rec.tradeId})`, rec.tradeId);
    if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
    return;
  }

  if (msg.format === "monerosouk-prepay-mismatch-v1" && String(msg.tradeId) === rec.tradeId) {
    if (rec.state !== "DEPOSIT_LOCKED_10_CONFS" || rec.cancelLocked || rec.ceremony?.roleIndex !== ROLE_INDEX.SELLER) return;
    if (!/^[0-9a-f]{64}$/i.test(rec.counterpartyPubHex) || !/^[0-9a-f]{128}$/i.test(String(msg.sigHex || ""))) return;
    const bodyStr = JSON.stringify({
      format: "monerosouk-prepay-mismatch-v1",
      tradeId: rec.tradeId,
      contractDigestHex: rec.contractDigestHex || "",
      flaggedAt: Number(msg.flaggedAt || 0)
    });
    const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyStr));
    const ok = await ceremonySigner("BIP340_VERIFY", {
      pubHex: rec.counterpartyPubHex.toLowerCase(),
      msgHex: bytesToHex(new Uint8Array(digestBytes)),
      sigHex: String(msg.sigHex).toLowerCase()
    });
    if (!ok || !ok.valid) return;
    flagPrePaymentNameMismatch(rec, Number(msg.flaggedAt || Math.floor(Date.now() / 1000)), "BUYER");
    rec.updatedAtUnix = Math.floor(Date.now() / 1000);
    rec.unreadCount = Number(rec.unreadCount || 0) + 1;
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
    updateNavBadges();
    notifyUserTradeEvent("MoneroSouk", `Name mismatch flagged (${rec.tradeId})`, rec.tradeId);
    if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
    return;
  }

  if (msg.format === arbiterDeskMod.CONTRACT_SIGNED_FORMAT && msg.contract?.tradeId === rec.tradeId) {
    if (rec.awaitingMakerAccept || rec._dkgRunning || rec.ceremony?.depositReady) return;
    if (msg.accepterBucketPayload && !rec.peerBucketPayload) {
      try {
        rec.peerBucketPayload = await verifyProtocolPaymentPayload(msg.accepterBucketPayload);
      } catch (_) {}
    }
    rec._dkgRunning = true;
    rec.chatPanelCollapsed = false;
    rec.updatedAtUnix = Math.floor(Date.now() / 1000);
    rec.banner = tr("room_deriving_escrow", "Accepted. Deriving 2-of-3 escrow address...");
    if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
    try {
      await arbiterDeskMod.completeAndRunLiveDkg({
        activeTrade: rec,
        packet: msg,
        nostrPubHex: nostrIdentityPubHex,
        signDigest: signWorkerDigest,
        signer: ceremonySigner,
        relays: relayList(),
        journal,
        onContractAccepted: (t) => {
          if (activeTrade?.tradeId === t.tradeId) renderRoom(t);
        }
      });
      rec.dkgCompletedAtUnix = Math.floor(Date.now() / 1000);
      rec.depositDeadlineUnix = rec.dkgCompletedAtUnix + Math.max(15, Number(rec.takerCommitWindowMins || 60)) * 60;
      if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
      cachedOffers = makerDeskMod.collapseOfferGroupFromBook(cachedOffers, { offerId: rec.offerId, offerGroupId: rec.offerGroupId, pubkey: rec.counterpartyPubHex });
      rec.banner = "Escrow address ready.";
      await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
      notifyUserTradeEvent("MoneroSouk", `Escrow address ready (${rec.tradeId})`, rec.tradeId);
      if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
      if (!$("view-my-trades")?.classList.contains("hidden")) renderMyTradesList();
    } catch (err) {
      rec.banner = `Key setup error: ${err.message}`;
      if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
    } finally {
      rec._dkgRunning = false;
    }
    return;
  }

  if (msg.format === arbiterDeskMod.RULING_FORMAT && String(msg.tradeId) === rec.tradeId && rec.contract) {
    if (String(ev?.pubkey || "").toLowerCase() !== String(rec.contract.arbiterNostrPub || "").toLowerCase()) return;
    await arbiterDeskMod.verifyArbiterRuling({
      ruling: msg,
      contract: rec.contract,
      contractDigestHex: rec.contractDigestHex,
      groupPubHex: rec.ceremony?.groupPubHex || null,
      depositAddress: rec.ceremony?.depositAddress || null,
      depositInputsHex: rec.depositInputsHex || null,
      signer: ceremonySigner
    });
    rec.arbiterRuling = msg;
    rec.unreadCount = Number(rec.unreadCount || 0) + 1;
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
    updateNavBadges();
    notifyUserTradeEvent("MoneroSouk", `Arbiter ruling received (${rec.tradeId})`, rec.tradeId);
    if (activeTrade?.tradeId === rec.tradeId) renderRoom(rec);
  }
}

async function syncBackgroundWatcher(refreshTradeId = null) {
  try {
    if (!tradeChatMod) tradeChatMod = await import("./lib/trade_chat.mjs");
    if (!backgroundWatcher) {
      backgroundWatcher = new tradeChatMod.MultiRoomTradeWatcher({
        signer: ceremonySigner,
        decryptInbox: async (peerPubHex, ciphertext) => {
          const r = await callWorker("NOSTR_NIP44_DECRYPT", { peerPubHex, ciphertext });
          return r && r.ok ? r.plaintext : null;
        },
        onProposalEvent: (pkt) => handleIncomingMakerProposal(pkt),
        onChatMessage: async (rec, message) => {
          if (activeChatSession && activeChatSession.tradeId === rec.tradeId) {
            activeChatSession._recordVerified(message);
            return;
          }
          const isSelf = Number(message.role) === Number(rec.ceremony?.roleIndex);
          if (!isSelf) {
            rec.unreadCount = Number(rec.unreadCount || 0) + 1;
            notifyUserTradeEvent("MoneroSouk", `New encrypted message (${rec.tradeId})`, rec.tradeId);
          }
          await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
          updateNavBadges();
          if (activeTrade?.tradeId === rec.tradeId) renderChatLog(activeTrade);
          if (!$("view-my-trades")?.classList.contains("hidden")) renderMyTradesList();
        },
        onRoomPacket: (rec, pkt, ev) => handleWatchedRoomPacket(rec, pkt, ev)
      });
    }
    await backgroundWatcher.sync({
      relays: relayList(),
      identityPubHex: nostrIdentityPubHex || "",
      trades: openTrades,
      refreshTradeId
    });
  } catch (_) {}
}

if ($("chk-sound-alerts")) {
  $("chk-sound-alerts").checked = lsGet("xmr_sound_alerts", "1") !== "0";
  $("chk-sound-alerts").onchange = () => {
    lsSet("xmr_sound_alerts", $("chk-sound-alerts").checked ? "1" : "0");
  };
}
if ($("btn-enable-notifs")) {
  $("btn-enable-notifs").onclick = async () => {
    if (isAndroidApk) {
      syncAndroidTradeGuard(openTrades.size, loadMyPostedOffers().filter((o) => !o.paused).length);
      if ($("out-notif-status")) $("out-notif-status").textContent = tr("notif_enabled", "Trade alerts active");
      return;
    }
    if (typeof globalThis.Notification === "function") {
      const perm = await Notification.requestPermission();
      if ($("out-notif-status")) {
        $("out-notif-status").textContent = perm === "granted" ? tr("notif_enabled", "Trade alerts active") : perm;
      }
    }
  };
}
if ($("btn-battery-opt")) {
  $("btn-battery-opt").onclick = () => {
    try { globalThis.MoneroSoukAndroid?.requestBatteryUnrestricted?.(); } catch (_) {}
    setTimeout(refreshAndroidBatteryPrompt, 1500);
  };
}
if ($("adv-relays")) {
  $("adv-relays").onchange = () => { void syncBackgroundWatcher(); };
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) {
    refreshAndroidBatteryPrompt();
    if (activeTrade && !$("view-room")?.classList.contains("hidden")) {
      updateLiveRoomTimers(activeTrade);
      if (!$("room-chat-panel")?.classList.contains("hidden")) {
        activeTrade.unreadCount = 0;
        updateNavBadges();
      }
    }
  }
});

async function checkRemoteVersionPolicy() {
  try {
    const relays = relayList();
    if (!relays.length) return;
    const evs = await fetchOffersOnceLowData({
      relays,
      filter: buildVersionPolicyFilter(),
      verifyEvent: verifyNostrEvent
    });
    const policy = await evaluateVerifiedVersionPolicy({
      events: evs,
      currentVersion: APP_CLIENT_VERSION,
      verifyEvent: verifyNostrEvent
    });
    const banner = $("version-gate-banner");
    const txt = $("version-gate-text");
    const lnk = $("version-gate-link");
    if (!banner || !txt || !lnk) return;
    if (policy.active && (policy.mustUpdate || policy.updateAvailable)) {
      versionGateHalted = Boolean(policy.mustUpdate);
      versionGateAlert = policy.alertText
        || (policy.mustUpdate
          ? `${tr("ver_update_req", "Update required before starting new trades.")} (v${policy.minAllowedVersion}+)`
          : `MoneroSouk v${policy.latestVersion} is available.`);
      txt.textContent = versionGateAlert;
      lnk.href = isOnionHost
        ? "http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/releases/"
        : policy.downloadUrl;
      banner.classList.remove("hidden");
    } else {
      versionGateHalted = false;
      versionGateAlert = "";
      banner.classList.add("hidden");
    }
  } catch (_) {}
}

let appBooted = false;
let roomTimerInterval = null;
async function bootApp() {
  if (appBooted) return;
  appBooted = true;
  await initSignerWasm();
  await ensureSignerAbi();
  await loadNostrIdentity();
  void checkRemoteVersionPolicy();
  await refreshOracle();
  void refreshGlobalOrderBook();
  if (!roomTimerInterval) {
    roomTimerInterval = setInterval(() => {
      if (!document.hidden && activeTrade && !$("view-room")?.classList.contains("hidden")) {
        updateLiveRoomTimers(activeTrade);
      }
    }, 1000);
  }
  const recoverable = await journal.listActiveTrades();
  const nowBootSec = Math.floor(Date.now() / 1000);
  const validSnaps = [];
  for (const entry of recoverable) {
    const snap = entry?.snapshot;
    if (!snap || !snap.tradeId) continue;
    if (snap.recoveryOnly || (snap.ceremony?.keysHex && !snap.ceremony.depositReady)) {
      incompleteTrades.add(snap.tradeId);
      continue;
    }
    delete snap._dkgRunning;
    if (snap.state === "RELEASED_2_OF_3" || snap.state === "REFUNDED_0_FEE") continue;
    if (!snap.ceremony?.keysHex && (snap.awaitingMakerAccept || snap.state === "AWAITING_MAKER_DECISION") && nowBootSec > Number(snap.requestExpiresAtUnix || (Number(snap.createdAtUnix || 0) + 3600))) {
      await journal.clearTrade(snap.tradeId);
      continue;
    }
    const lastChatTs = Array.isArray(snap.chatMessages) && snap.chatMessages.length
      ? Math.max(...snap.chatMessages.map((m) => Number(m?.createdAt || 0)))
      : 0;
    const lastActSec = Math.max(Number(snap.updatedAtUnix || 0), Number(snap.dkgCompletedAtUnix || 0), Number(snap.createdAtUnix || 0), lastChatTs);
    const isUnfunded = !snap.depositTxid && !snap.buyerDepositTxid && (
      snap.state === "AWAITING_ONCHAIN_DEPOSIT"
      || snap.state === "DECLINED_BY_MAKER"
      || snap.awaitingMakerAccept
    );
    if (!snap.ceremony?.keysHex && isUnfunded && lastActSec > 0 && nowBootSec - lastActSec > OFFER_MAX_LIFESPAN_SEC) {
      await journal.clearTrade(snap.tradeId);
      continue;
    }
    validSnaps.push(snap);
  }
  validSnaps.sort((a, b) => {
    const aPend = a.awaitingMakerAccept ? 1 : 0;
    const bPend = b.awaitingMakerAccept ? 1 : 0;
    if (aPend !== bPend) return aPend - bPend;
    return Number(b.createdAtUnix || 0) - Number(a.createdAtUnix || 0);
  });
  for (const snap of validSnaps.slice(0, 24)) {
    openTrades.set(snap.tradeId, snap);
  }
  updateNavBadges();
  void syncBackgroundWatcher();
}

function enterApp() {
  gateDismissed = true;
  $("view-warn").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  showView("view-home");
  void bootApp();
}
$("btn-warn-continue").onclick = enterApp;

(async () => {
  if (isOnionHost || isAndroidApk) {
    $("view-warn").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
  } else {
    $("view-warn").classList.remove("hidden");
  }
  const nodeSets = nodeSetsForHost(location.hostname);
  $("adv-node-a").value = nodeSets.lookup.map((n) => n.url).join(", ");
  $("adv-node-b").value = nodeSets.broadcast.map((n) => n.url).join(", ");
  $("adv-relays").value = relayDefaultsForHost(location.hostname).join("\n");
  $("adv-net").value = isOnionHost ? "tor_vpn" : "clearnet";
  if (isAndroidApk && typeof globalThis.MoneroSoukAndroid?.getTorProxy === "function") {
    const savedProxy = globalThis.MoneroSoukAndroid.getTorProxy();
    if (savedProxy) {
      $("adv-net").value = "tor_vpn";
      $("adv-proxy-uri").value = savedProxy;
    }
  }
  updateConnectivityBadge("connecting");
  const railsRes = await fetch("./data/rails.json");
  catalog = await railsRes.json();
  const mig = migratePaymentBucketsOnBoot();
  if (mig.changed && $("out-pm-status")) {
    $("out-pm-status").textContent = `Upgraded saved payment accounts (${mig.notes.join(", ")}) while keeping your verification status.`;
  }
  await loadLocale(lsGet("xmr_lang", "en") || "en");
  populateStaticCurrencySelects();
  updateNavBadges();
  if (isOnionHost || isAndroidApk) {
    enterApp();
  }
})();
