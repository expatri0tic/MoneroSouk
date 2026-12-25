import {
  fmtXmr12,
  computeDualDepositEscrow,
  PROTOCOL_FEE_BPS_NUM,
  PROTOCOL_FEE_ADDRESS,
  MAX_BETA_TRADE_XMR,
  TIER0_MAX_PICONERO,
  MIN_DEPOSIT_BPS,
  enforceBetaTradeCap,
  computeCurrencyJitter,
  evaluateDelayedPrivacyNudges,
  normalizeCustomRailName,
  formatMarginSentence,
  isWholeRoundFiatAmount,
  validateTradeXmrInput,
  evaluateBisqTradeLimit,
  getRailTimingPolicy,
  activateTwoStagePaymentWindow,
  flagPrePaymentNameMismatch,
  resolvePrePaymentNameMismatch,
  markPaymentSentAndLockCancel,
  markFiatReceivedStartHold,
  evaluateHoldAndDisputeGate,
  cancelExpiredUnpaidTrade,
  sortCurrenciesByOfferCount,
  sortRailsByOfferCount
} from "./lib/protocol.mjs";
import {
  buildGlobalOrderBookFilter,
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
  requiresNamedPaymentBucket,
  createPaymentBucket,
  evaluateBankCommitmentAge,
  buildProtocolPaymentPayload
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

try {
  if ("serviceWorker" in navigator) {
    let swReloading = false;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (swReloading) return;
      swReloading = true;
      location.reload();
    });
    navigator.serviceWorker.register("./sw.js").then((reg) => {
      const activateWaiting = (w) => {
        try { if (w) w.postMessage("SKIP_WAITING"); } catch (_) {}
      };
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
let cachedReceipts = [];
const peerRepCache = new Map();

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
let makerDeskMod = null;

// Concurrent Active Trades State (supports Buy + Sell arbitrage & multiple trades)
const openTrades = new Map();
let activeTrade = null;
let selectedRatingStars = 5;

// Encrypted Trade Chat State
let tradeChatMod = null;
let activeChatSession = null;
let activeChatTransport = null;
let stagedReceipt = null;
const receiptBlobUrls = new Map();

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

const isOnionHost = location.hostname.endsWith(".onion");
const isAndroidApk = location.hostname === "appassets.androidplatform.net" || typeof globalThis.MoneroSoukAndroid === "object";
if (isAndroidApk) document.body.classList.add("is-apk");

const BLOCKED_DONATION_ADDRESS = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
const PINNED_ARBITER = Object.freeze({
  id: "sentinel",
  pubHex: DEFAULT_SENTINEL_PUBKEY,
  feeAddress: PROTOCOL_FEE_ADDRESS
});

const $ = (id) => document.getElementById(id);
const tr = (key, fallback = "") => strings[key] || fallback || key;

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

function saveJsonDownload(filename, text) {
  if (typeof globalThis.MoneroSoukAndroid?.saveBackupFile === "function") {
    globalThis.MoneroSoukAndroid.saveBackupFile(filename, text);
    return;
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
}

worker.onmessage = (e) => {
  const fn = pendingWorker.get(e.data.id);
  if (fn) {
    pendingWorker.delete(e.data.id);
    fn(e.data);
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

function updateNavBadges() {
  const tCount = openTrades.size;
  const oCount = loadMyPostedOffers().filter((o) => !o.paused).length;
  if ($("badge-trades-count")) {
    $("badge-trades-count").textContent = String(tCount);
    $("badge-trades-count").classList.toggle("hidden", tCount === 0);
  }
  if ($("badge-offers-count")) {
    $("badge-offers-count").textContent = String(oCount);
    $("badge-offers-count").classList.toggle("hidden", oCount === 0);
  }
  const banner = $("home-active-banner");
  if (banner) {
    if (tCount > 0) {
      banner.textContent = `${tr("home_active_trades", "Open trades in progress")}: ${tCount}`;
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }
  }
}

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
  } else {
    $("top-nym-text").textContent = tr("status_offline", "Offline");
    $("out-nym").textContent = tr("status_offline", "Offline");
    $("out-identity").textContent = "unavailable";
  }
}

async function loadLocale(lang) {
  currentLang = lang;
  const res = await fetch(`./i18n/${lang}.json`);
  strings = await res.json();
  applyDocumentDirection(document, lang);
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

function maxAgedBucketDaysForRails(rails = []) {
  const buckets = loadPaymentBuckets();
  let best = 0;
  for (const r of rails) {
    if (!requiresNamedPaymentBucket(r)) return 9999;
    for (const b of buckets) {
      if (b.railId.toLowerCase() === String(r).toLowerCase() && b.nameCommitment) {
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
    const viewerAge = maxAgedBucketDaysForRails(rails);
    if (viewerAge < minAge) {
      reasons.push(tr("req_aged_acct", "Account {days}d+").replace("{days}", String(minAge)));
    }
  }
  return { eligible: reasons.length === 0, reasons };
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

  if (!filtered.length) {
    const empty = document.createElement("p");
    empty.className = "sub";
    empty.textContent = tr("empty_offers", "No matching offers right now.");
    list.appendChild(empty);
    return;
  }

  for (const offer of filtered) {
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

    const rep = peerRepCache.get(offer.pubkey) || { settledTrades: 0, ageDays: 0, averageStars: null, fastSettler: false, medianReplySec: null };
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
  }
}

async function refreshGlobalOrderBook() {
  updateConnectivityBadge("connecting");
  try {
    const relays = relayList();
    const filter = buildGlobalOrderBookFilter({ currency: null, limit: 80 });
    const events = await fetchOffersOnceLowData({ relays, filter, verifyEvent: verifyNostrEvent });
    cachedOffers = await mergeVerifiedOfferBook(events, { verifyEvent: verifyNostrEvent, limit: 80 });
    relayConnected = true;
    updateConnectivityBadge("online");
    renderFilterDrawers();
    renderOfferBook();
  } catch (_) {
    relayConnected = false;
    updateConnectivityBadge("offline");
    renderFilterDrawers();
    renderOfferBook();
  }
}

function openPeerProfileModal(pubHex, displayName) {
  $("peer-prof-name").textContent = displayName || formatAnonNym(pubHex || "").humanName;
  const rep = peerRepCache.get(pubHex) || { settledTrades: 0, ageDays: 0, averageStars: null, medianReplySec: null, testimonials: [] };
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
  showView("view-peer-profile");
}

// TAKE OFFER WIZARD (One Window at a Time)
function showTakeStep(step) {
  takeStep = step;
  $("take-step-indicator").textContent = `${step} / 4`;
  for (let s = 1; s <= 4; s++) {
    $(`take-win-${s}`).classList.toggle("hidden", s !== step);
  }
}

function startTakeWizard(offer) {
  selectedOffer = offer;
  const rails = offer.rails && offer.rails.length ? offer.rails : [offer.rail];
  takeChosenRail = rails[0] || "";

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
      takeChosenRail = r;
      for (const ch of box.children) ch.classList.remove("active");
      btn.classList.add("active");
      syncTakeBucketDropdown();
    };
    box.appendChild(btn);
  }
  syncTakeBucketDropdown();

  const spot = spotRateFor(offer.currency);
  const effRate = spot * (1 + Number(offer.marginBps || 0) / 10000);
  const defaultFiat = offer.amountMin ? Number(offer.amountMin) + 0.37 : 65.37;
  $("inp-amount").value = String(Number(defaultFiat.toFixed(currencyMetaFor(offer.currency).decimals)));
  $("inp-take-xmr").value = String(Number((defaultFiat / effRate).toFixed(6)));
  $("wrap-take-tier0").classList.toggle("hidden", !(offer.allowFirstBuyZeroDeposit && settledTradesCount === 0 && offer.side === "MAKER_SELLS_XMR"));
  $("chk-tier0").checked = false;

  renderSavedWalletPills();
  updateTakeQuoteDisplay();
  showTakeStep(1);
  showView("view-take-wizard");
}

function syncTakeBucketDropdown() {
  const needBucket = requiresNamedPaymentBucket(takeChosenRail);
  $("take-bucket-wrap").classList.toggle("hidden", !needBucket);
  $("take-win1-err").classList.add("hidden");
  if (!needBucket) return;
  const sel = $("sel-take-bucket");
  sel.textContent = "";
  const buckets = loadPaymentBuckets().filter(
    (b) => b.railId.toLowerCase() === takeChosenRail.toLowerCase() || !b.railId
  );
  for (const b of buckets) {
    const opt = document.createElement("option");
    opt.value = b.id;
    let ageDays = 0;
    try { if (b.nameCommitment) ageDays = evaluateBankCommitmentAge(b.nameCommitment).ageDays; } catch (_) {}
    opt.textContent = `${b.holderName} (${b.railId}, ${ageDays}d)`;
    sel.appendChild(opt);
  }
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
  try {
    const escrow = computeDualDepositEscrow({
      principalPiconero: piconero,
      depositBps: Number(selectedOffer.depositBps || MIN_DEPOSIT_BPS),
      isTier0: Boolean($("chk-tier0").checked),
      buyerPayoutAddress: PROTOCOL_FEE_ADDRESS,
      sellerRefundAddress: PROTOCOL_FEE_ADDRESS
    });
    $("out-receive").textContent = `${fmtXmr12(escrow.plans.happyRelease.primaryAmount).slice(0, 10)} XMR`;
  } catch (_) {
    $("out-receive").textContent = "-- XMR";
  }
}

$("inp-amount").oninput = () => {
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
  $("shelf-payments").open = true;
  showView("view-gear");
};

$("btn-take-next-1").onclick = () => {
  const err = $("take-win1-err");
  err.classList.add("hidden");
  if (requiresNamedPaymentBucket(takeChosenRail) && !$("sel-take-bucket").value) {
    err.textContent = "Add and select a saved payment account for this method before continuing.";
    err.classList.remove("hidden");
    return;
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
    const usdRate = spotRateFor("USD");
    const bisq = evaluateBisqTradeLimit({
      amountXmr: v.xmr,
      xmrUsdRate: usdRate,
      settledTradesCount,
      firstTradeSettledAtUnix: firstTradeSettledAt
    });
    if (!bisq.allowed) {
      if (bisq.reason === "FIRST_TRADE_CAP_EXCEEDED") {
        throw new Error(`First-trade limit: up to ${bisq.maxAllowedXmr} XMR (about $50-$80 USD) before your 7-day account aging completes.`);
      }
      if (bisq.reason === "SEVEN_DAY_AGING_ACTIVE") {
        const daysLeft = Math.ceil((bisq.remainingWaitSec || 0) / 86400);
        throw new Error(`Account aging in progress (${daysLeft}d remaining before full 1 XMR limit). Max now: ${bisq.maxAllowedXmr} XMR.`);
      }
      throw new Error("Amount exceeds the 1 XMR beta cap.");
    }
    showTakeStep(3);
  } catch (e) {
    err.textContent = e.message;
    err.classList.remove("hidden");
  }
};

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
  // Build final review summary
  const box = $("take-review-summary");
  box.textContent = "";
  const cur = selectedOffer.currency;
  const meta = currencyMetaFor(cur);
  const fiatAmt = Number($("inp-amount").value || 0);
  const xmr = Number($("inp-take-xmr").value || 0);
  const piconero = BigInt(Math.round(xmr * 1e8)) * 10_000n;
  const depBps = Number(selectedOffer.depositBps || MIN_DEPOSIT_BPS);
  const escrow = computeDualDepositEscrow({
    principalPiconero: piconero,
    depositBps: depBps,
    isTier0: Boolean($("chk-tier0").checked),
    buyerPayoutAddress: $("inp-dest").value.trim(),
    sellerRefundAddress: PROTOCOL_FEE_ADDRESS
  });
  const peerName = selectedOffer.makerHumanName || formatAnonNym(selectedOffer.pubkey || "").humanName;
  const commitWinText = $("sel-commit-window").selectedOptions[0]?.textContent || "60 min";
  const myDep = selectedOffer.side === "MAKER_SELLS_XMR" ? escrow.buyerDepositAtomic : escrow.sellerDepositAtomic;

  box.append(
    summaryRow("Counterparty", peerName),
    summaryRow(tr("lbl_rail", "Payment Method"), takeChosenRail),
    summaryRow(tr("lbl_you_pay", "You send"), selectedOffer.side === "MAKER_SELLS_XMR" ? `${formatFiat(fiatAmt, meta.decimals)} ${cur}` : `${fmtXmr12(escrow.sellerFundingAtomic).slice(0, 8)} XMR`),
    summaryRow(tr("lbl_you_get", "You receive"), selectedOffer.side === "MAKER_SELLS_XMR" ? `${fmtXmr12(escrow.plans.happyRelease.primaryAmount).slice(0, 8)} XMR` : `${formatFiat(fiatAmt, meta.decimals)} ${cur}`),
    summaryRow(tr("lbl_sec_deposit", "Refundable Security Deposit"), `${fmtXmr12(myDep).slice(0, 8)} XMR (${Math.round(depBps / 100)}%)`),
    summaryRow(tr("take_commit_lbl", "Response Window"), commitWinText),
    summaryRow("Wallet", `${$("inp-dest").value.trim().slice(0, 10)}...${$("inp-dest").value.trim().slice(-6)}`)
  );
  showTakeStep(4);
};

$("btn-start").onclick = async () => {
  try {
    if (!selectedOffer) throw new Error("Select an offer first.");
    assertDisjointNodeSets(parseNodeList($("adv-node-a").value), parseNodeList($("adv-node-b").value));
    const cur = selectedOffer.currency;
    const meta = currencyMetaFor(cur);
    const fiatAmt = Number($("inp-amount").value || 0);
    const xmr = Number($("inp-take-xmr").value || 0);
    const piconero = BigInt(Math.round(xmr * 1e8)) * 10_000n;
    enforceBetaTradeCap({ principalPiconero: piconero });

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

    const rnd = new Uint8Array(3);
    crypto.getRandomValues(rnd);
    const tradeId = "TRD-" + bytesToHex(rnd).toUpperCase();
    const railObj = { id: takeChosenRail, name: takeChosenRail, tier: "INSTANT_PUSH", supportsMemo: true };
    const jitter = await computeCurrencyJitter({ tradeId, baseAmount: fiatAmt, currencyMeta: meta, railMeta: railObj });
    const timingPolicy = getRailTimingPolicy(takeChosenRail);
    const chosenBucket = loadPaymentBuckets().find((b) => b.id === $("sel-take-bucket").value) || null;
    const protocolBucketPayload = chosenBucket ? buildProtocolPaymentPayload({ bucket: chosenBucket }) : null;

    const rec = {
      tradeId,
      offerEventId: selectedOffer.id || selectedOffer.offerId,
      offerGroupId: selectedOffer.offerGroupId || null,
      counterpartyName: selectedOffer.makerHumanName || formatAnonNym(selectedOffer.pubkey || "").humanName,
      counterpartyPubHex: selectedOffer.pubkey || "",
      code: cur,
      rail: railObj,
      railTimingPolicy: timingPolicy,
      winMins: Math.round(timingPolicy.arrivalWindowSec / 60),
      takerCommitWindowMins: Number($("sel-commit-window").value || 60),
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

    if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
    cachedOffers = makerDeskMod.collapseOfferGroupFromBook(cachedOffers, selectedOffer);

    activeTrade = rec;
    openTrades.set(tradeId, rec);
    updateNavBadges();

    try {
      const desk = await import("./lib/arbiter_desk.mjs");
      await desk.buildContractProposal({ activeTrade: rec, nostrPubHex: nostrIdentityPubHex, signer: ceremonySigner });
    } catch (_) {}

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
  makeDirection = existing ? existing.side : "MAKER_SELLS_XMR";
  $("btn-mk-dir-sell").classList.toggle("active", makeDirection === "MAKER_SELLS_XMR");
  $("btn-mk-dir-buy").classList.toggle("active", makeDirection === "MAKER_BUYS_XMR");

  if (existing && [...$("mk-currency").options].some((o) => o.value === existing.currency)) {
    $("mk-currency").value = existing.currency;
  }
  syncMakeCurrencyRails(existing ? existing.rails : null);
  $("chk-mk-custom").checked = Boolean(existing?.isCustomRail);
  $("wrap-mk-custom-fields").classList.toggle("hidden", !existing?.isCustomRail);
  if (existing?.isCustomRail) {
    $("mk-custom-rail").value = existing.rails[0] || "";
    $("mk-custom-details").value = existing.customDetails || "";
  }

  makeMarginBps = existing ? Number(existing.marginBps || 0) : 150;
  $("mk-pct-input").value = (makeMarginBps / 100).toFixed(1).replace(/\.0$/, "");
  syncNominalFromPct();

  if (existing) {
    $("mk-min-xmr").value = String(existing.minXmr || 0.1235);
    $("mk-max-xmr").value = String(existing.maxXmr || 0.9845);
    $("desk-deposit-bps").value = String(existing.depositBps || 1500);
    $("chk-no-newbies").checked = !existing.allowFirstBuyZeroDeposit;
  } else {
    $("chk-no-newbies").checked = true;
  }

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
  return val === "CUSTOM"
    ? String($("mk-custom-cur").value || "CUSTOM").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12)
    : val;
}

function syncMakeCurrencyRails(prechecked = null) {
  const raw = $("mk-currency").value;
  $("wrap-mk-custom-cur").classList.toggle("hidden", raw !== "CUSTOM");
  const meta = currencyMetaFor(raw);
  const box = $("mk-rails-box");
  box.textContent = "";
  for (const r of railsForCurrency(meta)) {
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
  const minX = Number($("mk-min-xmr").value || 0);
  const maxX = Number($("mk-max-xmr").value || 0);
  const el = $("out-mk-fiat-italics");
  if (!el) return;
  el.textContent = "";
  if (minX > 0 && maxX >= minX && eff > 0) {
    el.appendChild(bdiNode(`~ ${formatFiat(minX * eff, meta.decimals)} - ${formatFiat(maxX * eff, meta.decimals)} ${cur}`));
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
  try {
    const cur = activeMakeCurrency();
    const rails = selectedMakeRails();
    if (!rails.length) throw new Error("Tick at least one payment method (or CUSTOM).");
    const myOffers = loadMyPostedOffers().filter((o) => !o.paused && o.id !== editingOfferId);
    for (const r of rails) {
      if (myOffers.some((o) => o.side === makeDirection && o.currency === cur && o.rails.some((er) => er.toUpperCase() === r.toUpperCase()))) {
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

$("btn-make-next-3").onclick = () => showMakeStep(4);

$("btn-make-next-4").onclick = () => {
  const err = $("make-win4-err");
  err.classList.add("hidden");
  try {
    const cur = activeMakeCurrency();
    const meta = currencyMetaFor(cur);
    const eff = spotRateFor(cur) * (1 + makeMarginBps / 10000);
    const minCheck = validateTradeXmrInput($("mk-min-xmr").value, { spotFiatRate: eff, fiatDecimals: meta.decimals, rejectWholeFiat: true });
    const maxCheck = validateTradeXmrInput($("mk-max-xmr").value, { spotFiatRate: eff, fiatDecimals: meta.decimals, rejectWholeFiat: true });
    if (maxCheck.xmr < minCheck.xmr) throw new Error("Maximum XMR must be at least Minimum XMR.");
    showMakeStep(5);
  } catch (e) {
    err.textContent = e.message === "WHOLE_FIAT_AMOUNT_BAD_FOR_PRIVACY"
      ? "Avoid XMR amounts that equal whole round fiat numbers (bad for privacy). Adjust the last decimal slightly."
      : e.message;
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
  try {
    if (!nostrIdentityPubHex) throw new Error("Identity initializing. Try again in a moment.");
    if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
    const cur = activeMakeCurrency();
    const meta = currencyMetaFor(cur);
    const eff = spotRateFor(cur) * (1 + makeMarginBps / 10000);
    const minXmr = Number($("mk-min-xmr").value);
    const maxXmr = Number($("mk-max-xmr").value);
    const amountMin = Number((minXmr * eff).toFixed(meta.decimals));
    const amountMax = Number((maxXmr * eff).toFixed(meta.decimals));
    const rails = selectedMakeRails();
    const isCustomRail = $("chk-mk-custom").checked;
    const customDetails = isCustomRail ? $("mk-custom-details").value.trim() : "";
    const depBps = Number($("desk-deposit-bps").value || 1500);
    const allowZero = !$("chk-no-newbies").checked;
    const hours = $("chk-hours-always").checked ? "Always available" : $("mk-hours-range").value.trim();
    const tz = $("chk-hours-always").checked ? "UTC" : $("mk-timezone").value.trim();
    const lifespan = Number($("mk-lifespan").value || 604800);

    const rnd = new Uint8Array(4);
    crypto.getRandomValues(rnd);
    const offerId = editingOfferId || `ORD-${cur}-${bytesToHex(rnd).toUpperCase()}`;
    const offerGroupId = `GRP-${offerId}`;

    const desk = new makerDeskMod.MakerLiquidityDesk({
      maxOpenXmr: 1,
      securityDepositBps: depBps,
      allowFirstBuyZeroDeposit: allowZero
    });
    desk.addRow({
      id: offerId,
      offerGroupId,
      side: makeDirection,
      currency: cur,
      rails,
      isCustomRail,
      customDetails,
      marginBps: makeMarginBps,
      amountMin,
      amountMax,
      minSettledTrades: Number($("mk-min-trades").value || 0),
      minAccountAgeDays: Number($("mk-min-age").value || 0),
      operatingHours: hours,
      timezone: tz,
      offerLifespanSec: lifespan
    });

    const batch = desk.buildOrderTemplates({ arbiterPubHex: PINNED_ARBITER.pubHex, splitByRail: true });
    const res = await publishNostrTemplates(batch.templates);

    const list = loadMyPostedOffers().filter((o) => o.id !== offerId);
    list.unshift({
      id: offerId,
      offerGroupId,
      side: makeDirection,
      currency: cur,
      rails,
      isCustomRail,
      customDetails,
      marginBps: makeMarginBps,
      minXmr,
      maxXmr,
      amountMin,
      amountMax,
      depositBps: depBps,
      allowFirstBuyZeroDeposit: allowZero,
      operatingHours: hours,
      timezone: tz,
      paused: false
    });
    saveMyPostedOffers(list);
    renderMyOffersList();
    void refreshGlobalOrderBook();
    showView("view-my-offers");
  } catch (err) {
    $("out-offer-status").textContent = err.message;
  }
};

// MY OFFERS & MY TRADES VIEWS
function renderMyOffersList() {
  const box = $("desk-rows-list");
  if (!box) return;
  box.textContent = "";
  const list = loadMyPostedOffers();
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
    statusChip.textContent = item.paused ? tr("btn_pause", "Paused") : tr("status_online", "Active");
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
    pauseBtn.onclick = async () => {
      item.paused = !item.paused;
      saveMyPostedOffers(list);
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
      const next = list.filter((x) => x.id !== item.id);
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
  if (!openTrades.size) {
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
    sub.appendChild(bdiNode(`${t.counterpartyName || "Peer"} · ${t.rail.name} · ${t.state}`));
    btn.append(st, sub);
    btn.onclick = () => {
      activeTrade = t;
      renderRoom(t);
      showView("view-room");
    };
    box.appendChild(btn);
  }
}

// TRADE ROOM (One Active Task Card Per Step + Two-Timer Holds + Endorsements)
function formatCountdown(sec) {
  const s = Math.max(0, Math.floor(Number(sec || 0)));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

function renderRoom(rec) {
  if (!rec) return;
  $("room-onion-backup").classList.toggle("hidden", !isOnionHost);
  const c = rec.ceremony || {};
  const es = rec.escrowSummary;
  const dkgDone = Boolean(c.depositReady && c.depositAddress);
  const isClosed = rec.state === "RELEASED_2_OF_3" || rec.state === "REFUNDED_0_FEE";

  const stepNum = isClosed
    ? 4
    : !dkgDone
      ? 1
      : rec.state === "AWAITING_ONCHAIN_DEPOSIT"
        ? 2
        : 3;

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
    summaryRow(tr("take_commit_lbl", "Commit Window"), `${rec.takerCommitWindowMins || 60} min`)
  );
  if (rec.outboundPacket) {
    $("out-handshake").textContent = JSON.stringify(rec.outboundPacket, null, 2);
  }

  // Step 2: Lock Monero
  const eBox = $("room-escrow-dest");
  eBox.textContent = "";
  const myLockAtomic = c.roleIndex === ROLE_INDEX.SELLER ? es.sellerFundingAtomic : es.buyerFundingAtomic;
  eBox.append(
    summaryRow("Escrow Address", c.depositAddress || "..."),
    summaryRow("Your Monero to Lock", `${fmtXmr12(BigInt(myLockAtomic)).slice(0, 10)} XMR`)
  );
  $("wrap-buyer-txid").classList.toggle("hidden", Boolean(rec.isTier0 || BigInt(es.buyerFundingAtomic) === 0n));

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
    const pBucket = rec.protocolBucketPayload;
    if (pBucket && pBucket.committedHolderName) {
      bBox.append(
        summaryRow("Committed Account Name", `${pBucket.committedHolderName} (${pBucket.accountAgeDays}d)`),
        summaryRow("Account Details", pBucket.accountDetails || "-")
      );
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const gate = evaluateHoldAndDisputeGate(rec, nowSec);
    const tBox = $("room-timer-box");
    if (!gate.fundsReceived) {
      tBox.textContent = `Timer 1 (Funds Arrival Window): ${formatCountdown(gate.timer1RemainingSec)} remaining for seller to receive funds.`;
    } else if (gate.holdActive) {
      tBox.textContent = `Timer 2 (4-Day Hold Window): ${formatCountdown(gate.timer2RemainingSec)} remaining before hold ends.`;
    } else {
      tBox.textContent = "Hold window complete. Ready for release.";
    }

    const isBuyer = c.roleIndex === ROLE_INDEX.BUYER;
    const isSeller = c.roleIndex === ROLE_INDEX.SELLER;
    const prePay = rec.state === "DEPOSIT_LOCKED_10_CONFS";
    const mismatchOpen = rec.state === "PRE_PAYMENT_NAME_MISMATCH";

    $("wrap-prepay-mismatch").classList.toggle("hidden", !prePay);
    $("wrap-seller-mismatch-resolve").classList.toggle("hidden", !(mismatchOpen && isSeller));
    $("btn-paid").classList.toggle("hidden", !(prePay && isBuyer));

    const canSellerMarkRcvd = isSeller && (rec.state === "DEPOSIT_LOCKED_10_CONFS" || rec.state === "FIAT_MARKED_SENT") && !gate.fundsReceived;
    $("wrap-seller-receive").classList.toggle("hidden", !canSellerMarkRcvd);
    const needNameChk = Boolean(rec.railTimingPolicy?.requiresNameMatch);
    $("wrap-name-match-guard").classList.toggle("hidden", !needNameChk);

    const holdNote = $("room-hold-notice");
    if (gate.holdActive) {
      holdNote.textContent = isSeller
        ? tr("room_hold_seller_warn")
        : tr("room_hold_buyer_note");
      holdNote.classList.remove("hidden");
    } else {
      holdNote.classList.add("hidden");
    }

    const hasWinningRuling = Boolean(
      rec.disputed && rec.arbiterRuling && Array.isArray(rec.arbiterRuling.coalition)
      && rec.arbiterRuling.coalition.includes(rec.ceremony?.roleIndex)
    );
    $("btn-release").classList.toggle("hidden", !((isSeller && gate.fundsReceived) || hasWinningRuling));
    const canDispute = !rec.disputed && (isSeller ? (rec.state === "FIAT_MARKED_SENT" || gate.fundsReceived) : gate.buyerCanOpenNonReleaseDispute);
    $("btn-dispute").classList.toggle("hidden", !canDispute);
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
  }

  if (dkgDone && rec.contract && rec.contractDigestHex) {
    void ensureTradeChatSession(rec);
  }
  renderChatLog(rec);
}

$("btn-toggle-chat").onclick = () => {
  $("room-chat-panel").classList.toggle("hidden");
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
    flagPrePaymentNameMismatch(activeTrade, Math.floor(Date.now() / 1000), activeTrade.ceremony?.role || "BUYER");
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
  if (!activeTrade) return;
  try {
    const needName = Boolean(activeTrade.railTimingPolicy?.requiresNameMatch);
    markFiatReceivedStartHold(activeTrade, Math.floor(Date.now() / 1000), "SELLER", {
      nameMatchConfirmed: needName ? $("chk-seller-name-match").checked : true
    });
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) {
    alert(err.message === "SELLER_NAME_MATCH_CONFIRMATION_REQUIRED"
      ? "Tick the bank sender name-match confirmation box first, or open a dispute if the name does not match."
      : err.message);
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
    const desk = await import("./lib/arbiter_desk.mjs");
    const res = await desk.completeAndRunLiveDkg({
      activeTrade,
      packet,
      nostrPubHex: nostrIdentityPubHex,
      signDigest: signWorkerDigest,
      signer: ceremonySigner,
      relays: relayList()
    });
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
    const sellerTxid = ($("inp-deposit-txid").value || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(sellerTxid)) throw new Error("Paste a valid 64-character Monero transaction ID.");
    const needBuyerLeg = !activeTrade.isTier0 && BigInt(activeTrade.escrowSummary.buyerFundingAtomic) > 0n;
    const buyerTxid = needBuyerLeg ? ($("inp-buyer-deposit-txid").value || "").trim().toLowerCase() : "";
    if (needBuyerLeg && buyerTxid && !/^[0-9a-f]{64}$/.test(buyerTxid)) {
      throw new Error("Paste a valid 64-character buyer deposit transaction ID.");
    }
    if (needBuyerLeg && buyerTxid && buyerTxid === sellerTxid) {
      throw new Error("Buyer and seller deposit transaction IDs must be distinct.");
    }

    const lookupNodes = parseNodeList($("adv-node-a").value);
    if (needBuyerLeg && buyerTxid) {
      const sellerLive = await prepareLiveDepositInput({
        txid: sellerTxid,
        viewScalarHex: activeTrade.ceremony.viewScalarHex,
        spendPubHex: activeTrade.ceremony.groupPubHex,
        groupPubHex: activeTrade.ceremony.groupPubHex,
        lookupNodes,
        requiredAtomic: BigInt(activeTrade.escrowSummary.sellerFundingAtomic),
        minConfirmations: 10,
        signer: ceremonySigner
      });
      const buyerLive = await prepareLiveDepositInput({
        txid: buyerTxid,
        viewScalarHex: activeTrade.ceremony.viewScalarHex,
        spendPubHex: activeTrade.ceremony.groupPubHex,
        groupPubHex: activeTrade.ceremony.groupPubHex,
        lookupNodes,
        requiredAtomic: BigInt(activeTrade.escrowSummary.buyerFundingAtomic),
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
      const sellerLive = await prepareLiveDepositInput({
        txid: sellerTxid,
        viewScalarHex: activeTrade.ceremony.viewScalarHex,
        spendPubHex: activeTrade.ceremony.groupPubHex,
        groupPubHex: activeTrade.ceremony.groupPubHex,
        lookupNodes,
        requiredAtomic: BigInt(activeTrade.escrowSummary.totalEscrowAtomic),
        minConfirmations: 10,
        signer: ceremonySigner
      });
      activeTrade.depositTxid = sellerLive.txid;
      activeTrade.depositInputsHex = sellerLive.inputsHex;
      activeTrade.depositAmountAtomic = sellerLive.amountAtomic;
      activeTrade.depositConfirmations = sellerLive.confirmations;
    }

    activateTwoStagePaymentWindow(activeTrade, Math.floor(Date.now() / 1000), activeTrade.rail.name);
    activeTrade.banner = null;
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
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

async function executeEscrowSettlement(mode = null) {
  if (!activeTrade) return;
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
      $("room-payout").textContent = lines;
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
      mode
    });
    if (!res?.txidHex || !res?.txHex) return alert("Signing did not complete.");
    await broadcastSignedTx({
      txHex: res.txHex,
      txid: res.txidHex,
      broadcastNodes: parseNodeList($("adv-node-b").value),
      verifyNodes: parseNodeList($("adv-node-a").value),
      isOnion: isOnionHost
    });
    activeTrade.ceremony = {
      ...(activeTrade.ceremony || {}),
      state: "TX_SIGNED",
      txidHex: res.txidHex,
      txBytes: res.txBytes,
      minerFee: res.minerFee
    };
    activeTrade.state = mode === "CANCEL_REFUND" ? "REFUNDED_0_FEE" : "RELEASED_2_OF_3";
    if (mode !== "CANCEL_REFUND") {
      settledTradesCount += 1;
      lsSet("xmr_settled_count", String(settledTradesCount));
      if (!firstTradeSettledAt) {
        firstTradeSettledAt = Math.floor(Date.now() / 1000);
        lsSet("xmr_first_settled_at", String(firstTradeSettledAt));
      }
    }
    await journal.saveCheckpoint(activeTrade.tradeId, "CLOSED", activeTrade);
    renderRoom(activeTrade);
    refreshNudgeBanner();
  } catch (err) {
    alert(err.message);
    renderRoom(activeTrade);
  }
}

$("btn-release").onclick = () => { void executeEscrowSettlement(null); };
$("btn-cancel-refund").onclick = async () => {
  if (!activeTrade) return;
  if (activeTrade.cancelLocked || activeTrade.state === "FIAT_MARKED_SENT") {
    return alert("Cancel is locked after payment is marked sent.");
  }
  const now = Math.floor(Date.now() / 1000);
  if (activeTrade.state === "DEPOSIT_LOCKED_10_CONFS" && Number.isFinite(Number(activeTrade.paymentDeadlineUnix)) && now > activeTrade.paymentDeadlineUnix) {
    cancelExpiredUnpaidTrade(activeTrade, now);
  }
  await executeEscrowSettlement("CANCEL_REFUND");
};

$("btn-dispute").onclick = async () => {
  if (!activeTrade) return;
  const isBuyer = activeTrade.ceremony?.roleIndex === ROLE_INDEX.BUYER;
  if (isBuyer) {
    const gate = evaluateHoldAndDisputeGate(activeTrade, Math.floor(Date.now() / 1000));
    if (!gate.buyerCanOpenNonReleaseDispute) {
      return alert("Disputes unlock after the 4-day hold timer finishes.");
    }
  }
  try {
    activeTrade.feeRouting = "ARBITER";
    activeTrade.disputed = true;
    activeTrade.state = "DISPUTED";
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    const desk = await import("./lib/arbiter_desk.mjs");
    await desk.sendDisputeTicket({ activeTrade, signer: ceremonySigner, relays: relayList(), signDigest: signWorkerDigest });
    const chat = await ensureTradeChatSession(activeTrade);
    if (chat) await chat.escalateToDispute({ reason: "Dispute opened" });
    if (activeTrade.localRoomSeedHex && activeTrade.localRoomPubHex && activeTrade.contract) {
      const rClient = new NostrRelayClient({ relays: relayList() });
      if (activeTrade._unsubRuling) { try { activeTrade._unsubRuling(); } catch (_) {} }
      activeTrade._unsubRuling = desk.subscribeArbiterRuling({
        client: rClient,
        tradeId: activeTrade.tradeId,
        localRoomSeedHex: activeTrade.localRoomSeedHex,
        localRoomPubHex: activeTrade.localRoomPubHex,
        contract: activeTrade.contract,
        contractDigestHex: activeTrade.contractDigestHex,
        groupPubHex: activeTrade.ceremony?.groupPubHex || null,
        depositAddress: activeTrade.ceremony?.depositAddress || null,
        depositInputsHex: activeTrade.depositInputsHex || null,
        signer: ceremonySigner,
        onRuling: async (ruling) => {
          activeTrade.arbiterRuling = ruling;
          await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
          renderRoom(activeTrade);
        }
      });
    }
    renderRoom(activeTrade);
  } catch (err) {
    alert(err.message);
    renderRoom(activeTrade);
  }
};

// Phase 4 Star Rating & 200-Char Endorsement
for (const btn of document.querySelectorAll("#star-picker .star-btn")) {
  btn.onclick = () => {
    selectedRatingStars = Number(btn.getAttribute("data-stars") || 5);
    for (const b of document.querySelectorAll("#star-picker .star-btn")) {
      b.classList.toggle("active", Number(b.getAttribute("data-stars")) <= selectedRatingStars);
    }
  };
}
$("inp-testimonial").oninput = () => {
  $("out-char-count").textContent = `${$("inp-testimonial").value.length} / 200`;
};
$("btn-submit-review").onclick = async () => {
  try {
    if (!activeTrade?.ceremony?.txidHex || !activeTrade?.contractDigestHex || !activeTrade?.contractSignatures) {
      throw new Error("Endorsement requires a completed on-chain settlement transaction.");
    }
    if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
    const tpl = makerDeskMod.buildSignedTradeReceiptTemplate({
      contractDigestHex: activeTrade.contractDigestHex,
      contractSignatures: activeTrade.contractSignatures,
      buyerNostrPub: activeTrade.contract.buyerNostrPub,
      sellerNostrPub: activeTrade.contract.sellerNostrPub,
      principalAtomic: activeTrade.escrowSummary.principalAtomic,
      settlementTxid: activeTrade.ceremony.txidHex,
      disputed: Boolean(activeTrade.disputed),
      ratingStars: selectedRatingStars,
      testimonial: $("inp-testimonial").value
    });
    await publishNostrTemplates([tpl]);
    $("out-review-status").textContent = "Endorsement published.";
  } catch (err) {
    $("out-review-status").textContent = err.message;
  }
};

$("btn-close-room").onclick = async () => {
  closeTradeChatSession();
  if (activeTrade) {
    openTrades.delete(activeTrade.tradeId);
    await journal.clearTrade(activeTrade.tradeId);
  }
  activeTrade = null;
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
  if (activeChatSession && activeChatSession.tradeId === rec.tradeId) return activeChatSession;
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
    onMessage: (_msg, all) => {
      if (!activeTrade || activeTrade.tradeId !== rec.tradeId) return;
      activeTrade.chatMessages = all.map((x) => ({ ...x }));
      void journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
      renderChatLog(activeTrade);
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
    st.appendChild(bdiNode(`${b.railId} (${b.currency || "ALL"})`));
    const badge = document.createElement("span");
    badge.className = "chip fast";
    badge.appendChild(bdiNode(b.holderName ? `${b.holderName} · ${ageDays}d` : "Anonymous"));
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

function syncPmRailsSelect() {
  if (!catalog) return;
  const meta = currencyMetaFor($("pm-currency").value);
  $("pm-rail").textContent = "";
  for (const r of railsForCurrency(meta)) {
    const opt = document.createElement("option");
    opt.value = r.name;
    opt.textContent = r.name;
    $("pm-rail").appendChild(opt);
  }
  syncPmNamedFields();
}
function syncPmNamedFields() {
  const named = requiresNamedPaymentBucket($("pm-rail").value);
  $("wrap-pm-holder").classList.toggle("hidden", !named);
  $("wrap-pm-fraud-warn").classList.toggle("hidden", !named);
}
$("pm-currency").onchange = syncPmRailsSelect;
$("pm-rail").onchange = syncPmNamedFields;

$("btn-save-pm").onclick = async () => {
  try {
    const railName = $("pm-rail").value;
    const cur = $("pm-currency").value;
    const saltBytes = new Uint8Array(16);
    crypto.getRandomValues(saltBytes);
    const saltHex = (nostrIdentityPubHex && /^[0-9a-f]{64}$/i.test(nostrIdentityPubHex))
      ? nostrIdentityPubHex.slice(0, 32) + bytesToHex(saltBytes)
      : bytesToHex(saltBytes) + bytesToHex(saltBytes);

    const bucket = await createPaymentBucket({
      railId: railName,
      currency: cur,
      holderName: $("inp-bank-holder").value,
      accountDetails: $("inp-pm-details").value,
      acknowledgeNameMatchWarning: $("chk-pm-ack").checked,
      saltHex
    });
    const list = loadPaymentBuckets();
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
    if (returnToTakeAfterBucket) {
      returnToTakeAfterBucket = false;
      syncTakeBucketDropdown();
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
$("adv-net").onchange = () => {
  applyAndroidProxySelection();
  updateConnectivityBadge(relayConnected ? "online" : "offline");
  refreshNudgeBanner();
};
$("adv-proxy-uri").onchange = () => {
  if ($("adv-net").value === "tor_vpn") applyAndroidProxySelection();
};

$("btn-apply-custom-node").onclick = () => {
  const raw = ($("inp-custom-node").value || "").trim();
  if (!/^https?:\/\/[^\s]+$/i.test(raw)) {
    $("out-custom-node").textContent = "Enter a valid http:// (.onion) or https:// Monero node URL.";
    return;
  }
  const existingA = parseNodeList($("adv-node-a").value).filter((u) => u !== raw);
  $("adv-node-a").value = [raw, ...existingA.slice(0, 2)].join(", ");
  if (raw.includes(".onion")) $("adv-net").value = "tor_vpn";
  updateConnectivityBadge(relayConnected ? "online" : "offline");
  $("out-custom-node").textContent = `Custom lookup node active: ${raw}`;
};

// PROFILE & 24-WORD BACKUP HANDLERS
function openMyProfile() {
  $("prof-stat-trades").textContent = "";
  $("prof-stat-trades").appendChild(bdiNode(String(settledTradesCount)));
  const myRep = peerRepCache.get(nostrIdentityPubHex) || { ageDays: 0, averageStars: null, medianReplySec: null, testimonials: [] };
  $("prof-stat-days").textContent = "";
  $("prof-stat-days").appendChild(bdiNode(`${myRep.ageDays}d`));
  $("prof-stat-rating").textContent = "";
  $("prof-stat-rating").appendChild(bdiNode(myRep.averageStars != null ? `★ ${myRep.averageStars}` : "-"));
  $("prof-stat-reply").textContent = "";
  $("prof-stat-reply").appendChild(bdiNode(myRep.medianReplySec != null ? `${Math.max(1, Math.round(myRep.medianReplySec / 60))}m` : "-"));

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
  showView("view-profile");
}

$("btn-export-nym").onclick = async () => {
  try {
    const res = await callWorker("EXPORT_BACKUP");
    if (!res.ok) throw new Error(res.error || "EXPORT_FAILED");
    const passphrase = globalThis.prompt("Set a backup passphrase (min 8 characters):");
    if (!passphrase || passphrase.length < 8) throw new Error("Passphrase must be at least 8 characters.");
    const { encryptNymBackup } = await import("./lib/seed_backup.mjs");
    const box = await encryptNymBackup({ seedHex: res.seedHex, pubHex: nostrIdentityPubHex || "", passphrase });
    lsSet("xmr_seed_backed_up", "1");
    const slug = formatAnonNym(nostrIdentityPubHex || "").handle;
    saveJsonDownload(`monerosouk-${slug}.backup.json`, JSON.stringify(box, null, 2) + "\n");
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
$("btn-my-offers-new").onclick = () => startCreateOfferWizard(null);
$("btn-back-trades").onclick = () => { renderMyTradesList(); showView("view-my-trades"); };

$("nym-pill").onclick = openMyProfile;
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
  const codes = Object.keys(catalog.currencies);
  for (const sel of [$("mk-currency"), $("pm-currency")]) {
    sel.textContent = "";
    for (const c of codes) {
      const opt = document.createElement("option");
      opt.value = c;
      opt.textContent = c;
      sel.appendChild(opt);
    }
    if (sel.id === "mk-currency") {
      const customOpt = document.createElement("option");
      customOpt.value = "CUSTOM";
      customOpt.textContent = "CUSTOM";
      sel.appendChild(customOpt);
    }
  }
  if (catalog.currencies.USD) {
    $("mk-currency").value = "USD";
    $("pm-currency").value = "USD";
  }
  syncPmRailsSelect();
  syncMakeCurrencyRails(null);
}

let appBooted = false;
async function bootApp() {
  if (appBooted) return;
  appBooted = true;
  await initSignerWasm();
  await ensureSignerAbi();
  await loadNostrIdentity();
  await refreshOracle();
  void refreshGlobalOrderBook();
  const recoverable = await journal.listActiveTrades();
  for (const entry of recoverable) {
    if (entry.snapshot && entry.snapshot.tradeId) {
      openTrades.set(entry.snapshot.tradeId, entry.snapshot);
    }
  }
  updateNavBadges();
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
  await loadLocale("en");
  populateStaticCurrencySelects();
  updateNavBadges();
  if (isOnionHost || isAndroidApk) {
    enterApp();
  }
})();
