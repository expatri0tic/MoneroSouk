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
  enforceNpubStarterLimit,
  activatePaymentWindow,
  markPaymentSentAndLockCancel,
  cancelExpiredUnpaidTrade,
  evaluateDelayedPrivacyNudges
} from "./lib/protocol.mjs";
import {
  buildGlobalOrderBookFilter,
  fetchOffersOnceLowData,
  mergeVerifiedOfferBook,
  deriveTwoKeyIdentitySplit,
  DEFAULT_SENTINEL_PUBKEY
} from "./lib/nostr_client.mjs";
import {
  NostrRelayClient,
  relayDefaultsForHost,
  verifyNostrEvent as verifySignedNostrEvent
} from "./lib/nostr_transport.mjs";
import { formatAnonNym } from "./lib/identity.mjs";
import {
  formatFiatVerificationCode,
  createBankNameCommitment,
  evaluateBankCommitmentAge,
  verifyBankSenderAgainstCommitment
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
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("./sw.js").catch(() => {});
} catch (_) {}

const worker = new Worker("./vault-worker.js", { type: "module" });
const journal = new CrashSafeJournal();
const pendingWorker = new Map();
let workerSeq = 0;
let catalog = null;
let strings = {};
let side = "MAKER_SELLS_XMR";
let activeTrade = null;
let nostrIdentityPubHex = null;
let cachedOffers = [];
let selectedOffer = null;
let makerDeskMod = null;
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
let gateDismissed = false;
let priceOracle = null;
let recalcSeq = 0;
const isOnionHost = location.hostname.endsWith(".onion");
const isAndroidApk = location.hostname === "appassets.androidplatform.net" || typeof globalThis.MoneroSoukAndroid === "object";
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
const BLOCKED_DONATION_ADDRESS = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
const PINNED_ARBITER = Object.freeze({
  id: "expatri0tic",
  pubHex: DEFAULT_SENTINEL_PUBKEY,
  feeAddress: PROTOCOL_FEE_ADDRESS
});

const $ = (id) => document.getElementById(id);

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

async function publishNostrTemplates(templates) {
  const relays = relayList();
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  const signedEvents = [];
  for (const template of templates) {
    const signed = await callWorker("NOSTR_SIGN_EVENT", { event: template });
    if (!signed.ok || !signed.event) throw new Error(signed.error || "NOSTR_SIGN_FAILED");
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
    return { events: signedEvents, relaysSent: sent, relaysTotal: total };
  } finally {
    client.close();
  }
}

async function loadNostrIdentity() {
  const r = await callWorker("NOSTR_IDENTITY");
  if (r.ok) {
    nostrIdentityPubHex = r.pubHex;
    const nym = formatAnonNym(r.pubHex);
    $("nym-pill").textContent = nym.display;
    $("nym-pill").title = `${nym.display} (${r.pubHex})`;
    $("out-nym").textContent = nym.display;
    $("out-identity").textContent = r.pubHex;
  } else {
    $("nym-pill").textContent = "vault-offline";
    $("out-nym").textContent = "unavailable";
    $("out-identity").textContent = `unavailable: ${r.error || "unknown"}`;
  }
}

const UNIVERSAL_RAILS = [
  { id: "GIFT_CARD", name: "Gift Card (Prepaid)", tier: "INSTANT_PUSH", supportsMemo: false },
  { id: "CASH_IN_PERSON", name: "Cash in Person", tier: "CASH_IN_PERSON", supportsMemo: false },
  { id: "CASH_BY_MAIL", name: "Cash by Mail (Tracked)", tier: "CASH_BY_MAIL", supportsMemo: false },
  { id: "GOODS_SERVICES", name: "Goods / Services", tier: "CASH_IN_PERSON", supportsMemo: false },
  { id: "CUSTOM", name: "Custom Payment Method...", tier: "INSTANT_PUSH", supportsMemo: true }
];

function cleanTicker(v) {
  return String(v || "").toUpperCase().replace(/[^A-Z0-9_-]/g, "").slice(0, 12) || "CUSTOM";
}
function cleanCustomRail(v) {
  return String(v || "").replace(/[\r\n\t]+/g, " ").trim().slice(0, 64);
}
function railsForCurrency(meta) {
  const base = (meta && Array.isArray(meta.rails)) ? [...meta.rails] : [];
  const seen = new Set(base.map((r) => r.id));
  const tiers = new Set(base.map((r) => r.tier));
  for (const u of UNIVERSAL_RAILS) {
    if (seen.has(u.id)) continue;
    if ((u.id === "CASH_IN_PERSON" || u.id === "CASH_BY_MAIL") && tiers.has(u.tier)) continue;
    base.push(u);
  }
  return base;
}
function currencyMetaFor(code) {
  if (catalog.currencies[code]) return catalog.currencies[code];
  const usd = catalog.currencies.USD;
  return { region: "GLOBAL", decimals: 2, jitterMode: "CENTS_01_89", sampleRate: usd ? usd.sampleRate : 260, starterLimit: 1e9, minTrade: 0.0001, maxTrade: 1e9, rails: [], custom: true };
}
function activeTakeCurrency() {
  const raw = $("sel-currency").value;
  return raw === "CUSTOM" ? cleanTicker($("inp-custom-cur")?.value) : raw;
}
function activeTakeRail(meta) {
  const list = railsForCurrency(meta);
  const railId = $("sel-rail").value;
  if (railId === "CUSTOM") {
    const label = cleanCustomRail($("inp-custom-rail")?.value) || "Custom Method";
    return { id: `CUSTOM:${label}`, name: label, tier: "INSTANT_PUSH", supportsMemo: true };
  }
  return list.find((r) => r.id === railId) || list[0];
}
function toggleCustomInputs() {
  const takeCur = $("sel-currency").value === "CUSTOM";
  const takeRail = $("sel-rail").value === "CUSTOM";
  $("wrap-custom-cur").classList.toggle("hidden", !takeCur);
  $("wrap-custom-rail").classList.toggle("hidden", !takeRail);
  $("wrap-custom-take").classList.toggle("hidden", !takeCur && !takeRail);
  $("wrap-custom-rate").classList.toggle("hidden", !takeCur);
  const mkCur = $("mk-currency").value === "CUSTOM";
  $("wrap-mk-custom-cur").classList.toggle("hidden", !mkCur);
  $("wrap-custom-make").classList.remove("hidden");
}

function renderOfferBook() {
  const list = $("offer-list");
  list.textContent = "";
  const curFilter = $("flt-currency").value;
  const sideFilter = $("flt-side").value;
  const railQuery = ($("flt-rail").value || "").trim().toLowerCase();
  const filtered = cachedOffers.filter((o) => {
    if (curFilter !== "ALL" && o.currency !== curFilter) return false;
    if (sideFilter !== "ALL" && o.side !== sideFilter) return false;
    if (railQuery) {
      const hay = [...(o.rails || []), o.rail || ""].join(" ").toLowerCase();
      if (!hay.includes(railQuery)) return false;
    }
    return true;
  });
  if (!filtered.length) {
    const empty = document.createElement("div");
    empty.className = "sub";
    empty.textContent = cachedOffers.length
      ? "No orders match the current filters."
      : "No live orders on relays yet. Post liquidity on the Liquidity Desk tab (0 XMR locked).";
    list.appendChild(empty);
    return;
  }
  for (const offer of filtered) {
    const card = document.createElement("div");
    card.className = "offer-card";
    const top = document.createElement("div");
    top.className = "offer-top";
    const takerAction = String(offer.side).includes("BUY") ? "SELL XMR" : "BUY XMR";
    const title = document.createElement("strong");
    const min = offer.amountMin == null ? "?" : offer.amountMin;
    const max = offer.amountMax == null ? "?" : offer.amountMax;
    const marginPct = ((Number(offer.marginBps || 0)) / 100).toFixed(2);
    title.textContent = `${takerAction} | ${offer.currency} ${min}-${max} (${Number(offer.marginBps || 0) >= 0 ? "+" : ""}${marginPct}%)`;
    const nymEl = document.createElement("span");
    nymEl.className = "sub mono";
    nymEl.textContent = offer.makerNym || formatAnonNym(offer.pubkey || "").display;
    top.append(title, nymEl);

    const chips = document.createElement("div");
    chips.className = "rail-chips";
    for (const r of (offer.rails && offer.rails.length ? offer.rails : [offer.rail])) {
      if (!r) continue;
      const c = document.createElement("span");
      c.className = "chip";
      c.textContent = r;
      chips.appendChild(c);
    }
    const depChip = document.createElement("span");
    depChip.className = "chip";
    depChip.textContent = `${Math.round(Number(offer.depositBps || 1500) / 100)}% deposit`;
    chips.appendChild(depChip);
    if (offer.allowFirstBuyZeroDeposit) {
      const t0 = document.createElement("span");
      t0.className = "chip tier0";
      t0.textContent = "0% First-Buy <=0.15 XMR";
      chips.appendChild(t0);
    }

    const bot = document.createElement("div");
    bot.className = "offer-top";
    const feeNote = document.createElement("span");
    feeNote.className = "sub";
    feeNote.textContent = "0.50% fee on principal";
    const use = document.createElement("button");
    use.className = "btn-primary small";
    use.type = "button";
    use.textContent = takerAction === "BUY XMR" ? "Buy XMR" : "Sell XMR";
    use.onclick = () => applyOffer(offer);
    bot.append(feeNote, use);

    card.append(top, chips, bot);
    list.appendChild(card);
  }
}

async function refreshGlobalOrderBook() {
  const list = $("offer-list");
  try {
    const relays = relayList();
    const cur = $("flt-currency").value;
    const filter = buildGlobalOrderBookFilter({ currency: cur === "ALL" ? null : cur, limit: 50 });
    if (!cachedOffers.length) {
      list.textContent = `Querying ${relays.length} Nostr relay(s) for live NIP-69 orders...`;
    }
    const events = await fetchOffersOnceLowData({ relays, filter, verifyEvent: verifyNostrEvent });
    cachedOffers = await mergeVerifiedOfferBook(events, { verifyEvent: verifyNostrEvent, limit: 50 });
    renderOfferBook();
  } catch (err) {
    list.textContent = `Order book fetch failed: ${String(err && err.message ? err.message : err)}`;
  }
}

function applyOffer(offer) {
  selectedOffer = offer;
  side = String(offer.side || "").includes("BUY") ? "MAKER_BUYS_XMR" : "MAKER_SELLS_XMR";
  $("btn-side-buy").classList.toggle("active", side === "MAKER_SELLS_XMR");
  $("btn-side-sell").classList.toggle("active", side === "MAKER_BUYS_XMR");
  const curCode = String(offer.currency || "").toUpperCase();
  if ([...$("sel-currency").options].some((o) => o.value === curCode)) {
    $("sel-currency").value = curCode;
  } else if (curCode) {
    $("sel-currency").value = "CUSTOM";
    $("inp-custom-cur").value = cleanTicker(curCode);
  }
  syncTakeCurrency();
  const railVal = String((offer.rails && offer.rails[0]) || offer.rail || "");
  if ([...$("sel-rail").options].some((o) => o.value === railVal)) {
    $("sel-rail").value = railVal;
  } else if (railVal) {
    $("sel-rail").value = "CUSTOM";
    $("inp-custom-rail").value = cleanCustomRail(railVal.replace(/^CUSTOM:/, ""));
  }
  if (offer.depositBps && [...$("sel-deposit-bps").options].some((o) => Number(o.value) === Number(offer.depositBps))) {
    $("sel-deposit-bps").value = String(offer.depositBps);
  }
  $("chk-tier0").checked = Boolean(offer.allowFirstBuyZeroDeposit && settledTradesCount === 0 && side === "MAKER_SELLS_XMR");
  toggleCustomInputs();
  const amount = offer.amountMin ?? offer.amountMax;
  if (amount != null) $("inp-amount").value = String(amount);
  const bar = $("picked-offer-bar");
  bar.textContent = `Selected order ${offer.offerId} from ${offer.makerNym} | Rails: ${(offer.rails || [offer.rail]).join(", ")}`;
  bar.classList.remove("hidden");
  void recalcQuote();
}

let wasmInfo = null;
function renderWasmStatus(st) {
  wasmInfo = st;
  const el = $("out-wasm");
  if (!el) return;
  if (st && st.ready) {
    el.textContent = `ready ${st.threshold}-of-${st.participants} | ABI v7 | fee ${st.feeBps} bps | ${Math.round(st.rawBytes / 1024)} KB`;
  } else {
    el.textContent = `unavailable: ${st && st.error ? st.error : "unknown"}`;
  }
}
async function initSignerWasm() {
  if (typeof WebAssembly === "undefined") {
    $("out-wasm").textContent = "WebAssembly is disabled. Enable it (or use Standard Tor Browser security) to use the signer.";
    return;
  }
  try {
    const res = await fetch("./monero_2of3.wasm");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const bytes = await res.arrayBuffer();
    await ensureSignerAbi(bytes.slice(0));
    const st = await callWorker("INIT_WASM", { bytes });
    renderWasmStatus(st);
  } catch (err) {
    renderWasmStatus({ ready: false, error: String(err && err.message ? err.message : err) });
  }
}

function showView(viewId) {
  for (const id of ["view-take", "view-room", "view-make", "view-gear"]) {
    $(id).classList.toggle("hidden", id !== viewId);
  }
  $("tab-take").classList.toggle("active", viewId === "view-take");
  $("tab-make").classList.toggle("active", viewId === "view-make");
}

async function loadLocale(lang) {
  const res = await fetch(`./i18n/${lang}.json`);
  strings = await res.json();
  applyDocumentDirection(document, lang);
  const bind = [
    ["btn-gear-close", "close_label"],
    ["btn-reveal-words", "backup_show"],
    ["t-adv-privacy", "adv_privacy"], ["t-adv-relays", "adv_relays"], ["t-adv-node-a", "adv_node_a"], ["t-adv-node-b", "adv_node_b"],
    ["opt-clearnet", "adv_clearnet"], ["opt-tor", "adv_tor"],
    ["btn-side-buy", "side_buy"], ["btn-side-sell", "side_sell"],
    ["t-currency", "lbl_currency"], ["t-rail", "lbl_rail"],
    ["t-amount", "lbl_amount"], ["t-dest", "lbl_dest"],
    ["t-rate", "lbl_rate"], ["t-window", "lbl_window"],
    ["t-gear-title", "gear_title"]
  ];
  for (const [elId, key] of bind) {
    if ($(elId) && strings[key]) $(elId).textContent = strings[key];
  }
  refreshNudgeBanner();
}

function refreshNudgeBanner() {
  if (!catalog) return;
  const cur = $("sel-currency").value || "USD";
  const meta = catalog.currencies[cur];
  const nudges = evaluateDelayedPrivacyNudges({
    accountAgeHours: settledTradesCount >= 2 ? 36 : 1,
    completedTrades: settledTradesCount,
    tradeAmount: Number($("inp-amount").value || 0),
    starterLimit: meta ? meta.starterLimit : 9000,
    isTorOrVpn: $("adv-net").value === "tor_vpn",
    hasBackedUpSeed: lsGet("xmr_seed_backed_up") === "1"
  });
  if (nudges.includes("WARN_CLEARNET_DELAYED")) {
    $("nudge-bar").textContent = strings.warn_clearnet || "";
    $("nudge-bar").classList.remove("hidden");
  } else if (nudges.includes("WARN_MEMO_DELAYED")) {
    $("nudge-bar").textContent = strings.warn_memo || "";
    $("nudge-bar").classList.remove("hidden");
  } else {
    $("nudge-bar").classList.add("hidden");
  }
}

function populateCurrencies() {
  const codes = Object.keys(catalog.currencies);
  $("flt-currency").textContent = "";
  const allOpt = document.createElement("option");
  allOpt.value = "ALL";
  allOpt.textContent = "All Currencies";
  $("flt-currency").appendChild(allOpt);
  for (const c of codes) {
    const o = document.createElement("option");
    o.value = c;
    o.textContent = c;
    $("flt-currency").appendChild(o);
  }
  for (const sel of [$("sel-currency"), $("mk-currency")]) {
    sel.textContent = "";
    for (const c of codes) {
      const o = document.createElement("option");
      o.value = c;
      o.textContent = c;
      sel.appendChild(o);
    }
    const other = document.createElement("option");
    other.value = "CUSTOM";
    other.textContent = "Other Currency / Asset...";
    sel.appendChild(other);
  }
  syncTakeCurrency();
  syncMakeCurrency();
}

function syncTakeCurrency() {
  const raw = $("sel-currency").value;
  const meta = currencyMetaFor(raw);
  $("sel-rail").textContent = "";
  for (const r of railsForCurrency(meta)) {
    const o = document.createElement("option");
    o.value = r.id;
    o.textContent = r.name;
    $("sel-rail").appendChild(o);
  }
  if (!meta.custom) $("inp-amount").value = String(Math.min(meta.starterLimit, meta.maxTrade));
  toggleCustomInputs();
  void recalcQuote();
}

function syncMakeCurrency() {
  const meta = currencyMetaFor($("mk-currency").value);
  const box = $("mk-rails-box");
  box.textContent = "";
  const rails = railsForCurrency(meta).filter((r) => r.id !== "CUSTOM");
  rails.forEach((r, idx) => {
    const lbl = document.createElement("label");
    lbl.className = "chk-row";
    const inp = document.createElement("input");
    inp.type = "checkbox";
    inp.value = r.name;
    inp.checked = idx < 2;
    const sp = document.createElement("span");
    sp.textContent = r.name;
    lbl.append(inp, sp);
    box.appendChild(lbl);
  });
  toggleCustomInputs();
}

async function refreshOracle() {
  if (!gateDismissed) return null;
  const snap = await getPriceOracle();
  priceOracle = snap;
  return snap;
}
function piconeroForFiat(amountFiat, rateFiatPerXmr) {
  const amt = Number(amountFiat);
  const rate = Number(rateFiatPerXmr);
  const xmr = amt > 0 && rate > 0 ? amt / rate : 0;
  return BigInt(Math.max(50_000_000, Math.round(xmr * 1e6) * 1_000_000));
}
function quoteRateFor(code, meta) {
  const live = rateForCurrency(priceOracle, code);
  if (live && live.rate > 0) return { ...live, fallback: false };
  const manual = Number($("inp-custom-rate")?.value || 0);
  if (meta.custom && manual > 0) return { rate: manual, sources: ["manual"], fxSource: null, fallback: true };
  return { rate: Number(meta.sampleRate), sources: [], fxSource: null, fallback: true };
}
function formatRate(rate) {
  const n = Number(rate);
  if (!(n > 0)) return "--";
  return n >= 1000 ? n.toFixed(2) : n >= 1 ? n.toFixed(4) : n.toFixed(8);
}
function renderOracleNote(rateInfo) {
  const el = $("out-oracle");
  if (!el) return;
  if (!gateDismissed) {
    el.textContent = `Price feed starts after Continue; manual fallback (max ${MAX_BETA_TRADE_XMR} XMR/trade).`;
    return;
  }
  if (rateInfo.fallback) {
    const why = priceOracle && !priceOracle.ok ? priceOracle.reason : "live feed unavailable";
    el.textContent = `Manual sample rate (${why}) | max ${MAX_BETA_TRADE_XMR} XMR/trade`;
    return;
  }
  const stamp = priceOracle && priceOracle.timestamp
    ? new Date(priceOracle.timestamp).toISOString().slice(11, 19) + " UTC"
    : "--";
  const fx = rateInfo.fxSource ? `FX ${rateInfo.fxSource}` : "FX n/a";
  el.textContent = `Live ${rateInfo.sources.join(", ")} | ${fx} | ${stamp}`;
}

async function recalcQuote() {
  const seq = ++recalcSeq;
  if (gateDismissed) {
    await refreshOracle();
    if (seq !== recalcSeq) return;
  }
  const raw = $("sel-currency").value;
  const code = activeTakeCurrency();
  const meta = currencyMetaFor(raw);
  const rail = activeTakeRail(meta);
  const tier = catalog.tiers[rail.tier];
  const amt = Number($("inp-amount").value || 0);
  const rateInfo = quoteRateFor(code, meta);
  const piconero = piconeroForFiat(amt, rateInfo.rate);
  const wantTier0 = Boolean($("chk-tier0").checked && side === "MAKER_SELLS_XMR");
  const depBps = Number($("sel-deposit-bps").value || MIN_DEPOSIT_BPS);
  const probeAddr = $("inp-dest").value.trim() || PROTOCOL_FEE_ADDRESS;
  try {
    const escrow = computeDualDepositEscrow({
      principalPiconero: piconero,
      depositBps: depBps,
      isTier0: wantTier0,
      buyerPayoutAddress: probeAddr,
      sellerRefundAddress: PROTOCOL_FEE_ADDRESS
    });
    const winMins = wantTier0 ? escrow.paymentWindowMins : tier.defaultWindowMinutes;
    $("out-window").textContent = winMins >= 1440 ? `${Math.round(winMins / 1440)} days` : `${winMins} min`;
    $("out-rate").textContent = `${formatRate(rateInfo.rate)} ${code}/XMR`;
    $("out-deposit-split").textContent = `Seller ${fmtXmr12(escrow.sellerFundingAtomic).slice(0, 8)} XMR | Buyer ${fmtXmr12(escrow.buyerFundingAtomic).slice(0, 8)} XMR`;
    $("out-receive").textContent = `${fmtXmr12(escrow.plans.happyRelease.primaryAmount).slice(0, 10)} XMR`;
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    $("out-rate").textContent = `${formatRate(rateInfo.rate)} ${code}/XMR`;
    $("out-deposit-split").textContent = msg.includes("TIER0") ? "Exceeds 0.15 XMR Tier-0 cap" : "Exceeds 1.00 XMR beta cap";
    $("out-receive").textContent = "0.000000 XMR";
  }
  renderOracleNote(rateInfo);
  refreshNudgeBanner();
}

// Lazy Maker Liquidity Desk state
function loadSavedDeskState() {
  try {
    const raw = lsGet("xmr_maker_desk_v1", "");
    if (!raw) return { maxOpenXmr: 1.0, securityDepositBps: 1500, allowFirstBuyZeroDeposit: true, rows: [] };
    const p = JSON.parse(raw);
    return {
      maxOpenXmr: Number(p.maxOpenXmr || 1.0),
      securityDepositBps: Number(p.securityDepositBps || 1500),
      allowFirstBuyZeroDeposit: p.allowFirstBuyZeroDeposit !== false,
      rows: Array.isArray(p.rows) ? p.rows : []
    };
  } catch (_) {
    return { maxOpenXmr: 1.0, securityDepositBps: 1500, allowFirstBuyZeroDeposit: true, rows: [] };
  }
}
let deskConfig = loadSavedDeskState();
function saveDeskState() {
  deskConfig.maxOpenXmr = Math.max(0.05, Number($("desk-max-xmr").value || 1.0));
  deskConfig.securityDepositBps = Number($("desk-deposit-bps").value || 1500);
  deskConfig.allowFirstBuyZeroDeposit = Boolean($("desk-tier0").checked);
  lsSet("xmr_maker_desk_v1", JSON.stringify(deskConfig));
}
function renderMakerDeskRows() {
  $("out-desk-pool").textContent = `Locked upfront: 0.000000000000 XMR | Pool capacity: ${deskConfig.maxOpenXmr.toFixed(2)} XMR | Deposit: ${Math.round(deskConfig.securityDepositBps / 100)}%`;
  const list = $("desk-rows-list");
  list.textContent = "";
  if (!deskConfig.rows.length) {
    const sub = document.createElement("div");
    sub.className = "sub";
    sub.textContent = "No corridors staged yet. Configure a currency and rails above, then click + Add Corridor or Publish.";
    list.appendChild(sub);
    return;
  }
  deskConfig.rows.forEach((row, idx) => {
    const card = document.createElement("div");
    card.className = "offer-card";
    const top = document.createElement("div");
    top.className = "offer-top";
    const label = document.createElement("strong");
    label.textContent = `${row.side === "MAKER_BUYS_XMR" ? "BUY XMR" : "SELL XMR"} | ${row.currency} ${row.amountMin}-${row.amountMax} (${row.marginBps} bps)`;
    const rm = document.createElement("button");
    rm.className = "btn-ghost small";
    rm.type = "button";
    rm.textContent = "Remove";
    rm.onclick = () => {
      deskConfig.rows.splice(idx, 1);
      saveDeskState();
      renderMakerDeskRows();
    };
    top.append(label, rm);
    const railsLine = document.createElement("span");
    railsLine.className = "sub";
    railsLine.textContent = `Rails: ${row.rails.join(", ")}`;
    card.append(top, railsLine);
    list.appendChild(card);
  });
}
function collectCorridorFromForm() {
  const min = Number($("mk-min").value || 0);
  const max = Number($("mk-max").value || 0);
  if (!(min > 0) || !(max >= min)) throw new Error("INVALID_OFFER_RANGE");
  const cur = $("mk-currency").value === "CUSTOM" ? cleanTicker($("mk-custom-cur").value) : $("mk-currency").value;
  const checked = [...$("mk-rails-box").querySelectorAll("input[type=checkbox]:checked")].map((i) => i.value);
  const extra = ($("mk-custom-rail").value || "")
    .split(",")
    .map((s) => cleanCustomRail(s))
    .filter(Boolean);
  const rails = [...new Set([...checked, ...extra])];
  if (!rails.length) throw new Error("SELECT_AT_LEAST_ONE_PAYMENT_RAIL");
  const rnd = new Uint8Array(4);
  crypto.getRandomValues(rnd);
  return {
    id: `ORD-${cur}-${bytesToHex(rnd).toUpperCase()}`,
    side: $("mk-side").value,
    currency: cur,
    rails,
    marginBps: Number($("mk-margin").value || 0),
    pricingMode: $("mk-mode").value,
    floorPriceFiat: $("mk-floor").value ? Number($("mk-floor").value) : null,
    amountMin: min,
    amountMax: max
  };
}

function renderRoom(rec) {
  $("room-badge").textContent = `State: ${rec.state}`;
  $("room-onion-backup").classList.toggle("hidden", !isOnionHost);
  const c = rec.ceremony || {};
  $("room-ceremony").textContent = [
    `Ceremony Role  : ${c.role || "-"} (slot ${c.roleIndex || "-"})`,
    `Ceremony State : ${c.state || "OFFER_ACCEPTED"}`,
    `DKG Group Key  : ${c.groupPubHex ? c.groupPubHex.slice(0, 24) + "..." : "not derived"}`,
    `Escrow Address : ${c.depositAddress || "unlocks after 3-party DKG"}`,
    `Signed Tx      : ${c.txidHex ? c.txidHex.slice(0, 24) + "..." : "not built"} (${c.txBytes || 0} B)`,
    `Arbiter Slot #3: ${PINNED_ARBITER.id}`
  ].join("\n");

  const es = rec.escrowSummary;
  $("room-summary").textContent = [
    `Trade ID       : ${rec.tradeId}`,
    `Principal (P)  : ${fmtXmr12(es.principalAtomic)} XMR`,
    `Seller Locks   : ${fmtXmr12(es.sellerFundingAtomic)} XMR (P + ${Math.round(rec.depositBps / 100)}% deposit)`,
    `Buyer Locks    : ${fmtXmr12(es.buyerFundingAtomic)} XMR (${rec.isTier0 ? "Tier-0 0% first-buy" : Math.round(rec.depositBps / 100) + "% deposit"})`,
    `Total in Escrow: ${fmtXmr12(es.totalEscrowAtomic)} XMR`,
    `Protocol Fee   : ${fmtXmr12(es.protocolFeeAtomic)} XMR (0.50% of P -> ${PROTOCOL_FEE_ADDRESS.slice(0, 14)}...)`
  ].join("\n");

  $("room-payout").textContent = [
    "Dual-Deposit Settlement Rules (enforced by ABI v7 WASM)",
    `Happy Release  : Buyer gets ${fmtXmr12(es.happyBuyerNet)} XMR | Seller gets ${fmtXmr12(es.sellerDepositAtomic)} XMR deposit back`,
    `Dispute Slash  : Winner gets 100% of loser deposit | 0.50% of P protocol fee`,
    `Pre-Fiat Cancel: Full deposits refunded | 0% protocol fee (requires Slot #3)`
  ].join("\n");

  if (rec.verificationCode) {
    $("room-verify").textContent = `Fiat receipt code: ${rec.verificationCode}`;
    $("room-verify").classList.remove("hidden");
  } else {
    $("room-verify").classList.add("hidden");
  }

  const dkgDone = Boolean(c.depositReady && c.depositAddress);
  const awaitDeposit = rec.state === "AWAITING_ONCHAIN_DEPOSIT";
  const canReceipt = ["DEPOSIT_LOCKED_10_CONFS", "FIAT_MARKED_SENT", "DISPUTED"].includes(rec.state);
  const canRelease = rec.state === "FIAT_MARKED_SENT" || rec.state === "DISPUTED";
  const isReceiver = rec.side === "MAKER_BUYS_XMR";

  $("room-handshake").classList.toggle("hidden", dkgDone || !awaitDeposit);
  if (rec.outboundPacket) {
    $("out-handshake").textContent = JSON.stringify(rec.outboundPacket, null, 2);
  }
  $("wrap-deposit-txid").classList.toggle("hidden", !dkgDone || !awaitDeposit);
  $("wrap-buyer-txid").classList.toggle("hidden", Boolean(rec.isTier0 || BigInt(es.buyerFundingAtomic) === 0n));
  $("btn-conf").classList.toggle("hidden", !dkgDone || !awaitDeposit);
  $("btn-cancel-refund").classList.toggle("hidden", rec.state !== "DEPOSIT_LOCKED_10_CONFS");
  $("btn-paid").classList.toggle("hidden", rec.state !== "DEPOSIT_LOCKED_10_CONFS");
  $("room-chat-panel").classList.toggle("hidden", !dkgDone);
  $("chat-mode-badge").textContent = rec.disputed
    ? "3-Way Dispute Room (Buyer + Seller + expatri0tic)"
    : "2-Way E2E NIP-44 Trade Chat (Arbiter Offline)";
  renderChatLog(rec);
  if (dkgDone && rec.contract && rec.contractDigestHex) {
    void ensureTradeChatSession(rec);
  }
  const stepNum = !dkgDone
    ? 1
    : awaitDeposit
      ? 2
      : rec.state === "DEPOSIT_LOCKED_10_CONFS"
        ? 3
        : 4;
  for (let s = 1; s <= 4; s++) {
    const pill = $(`step-pill-${s}`);
    if (pill) {
      pill.classList.toggle("active", s === stepNum);
      pill.classList.toggle("done", s < stepNum || rec.state === "RELEASED_2_OF_3" || rec.state === "REFUNDED_0_FEE");
    }
  }
  const guide = $("room-human-guide");
  if (guide) {
    guide.textContent = stepNum === 1
      ? "Step 1: Exchange the contract JSON below with your counterparty so all 3 keys derive your 2-of-3 Monero escrow address."
      : stepNum === 2
        ? `Step 2: Fund the 2-of-3 escrow address (${c.depositAddress}) from your Monero wallet, then paste the funding TXID(s) after 10 confirmations.`
        : rec.state === "DEPOSIT_LOCKED_10_CONFS"
          ? `Step 3: Escrow is locked on-chain. Buyer sends ${rec.jitter.exactAmountToSend} ${rec.code} via ${rec.rail.name}, then clicks I Have Paid Fiat.`
          : rec.state === "RELEASED_2_OF_3" || rec.state === "REFUNDED_0_FEE"
            ? "Complete: 2-of-3 RingCT settlement transaction signed and broadcast."
            : "Step 4: Confirm fiat receipt (and sender name match on bank rails), then co-sign the 2-of-3 Monero release.";
  }
  if ($("wrap-bank-check")) $("wrap-bank-check").classList.toggle("hidden", !canReceipt);
  $("wrap-receipt").classList.toggle("hidden", !canReceipt);
  $("btn-send-receipt").classList.toggle("hidden", !(canReceipt && stagedReceipt));
  $("btn-receipt-code").classList.toggle("hidden", !(isReceiver && canReceipt));
  $("btn-dispute").classList.toggle("hidden", !(rec.state === "FIAT_MARKED_SENT" && !rec.disputed));
  $("btn-release").classList.toggle("hidden", !canRelease);
  $("btn-release").textContent = rec.disputed
    ? "3. Co-Sign Slashed Dispute Settlement"
    : "3. Co-Sign 3-Output Dual-Deposit Release";

  if (rec.banner) {
    $("room-pay").textContent = rec.banner;
    $("room-pay").classList.remove("hidden");
  } else {
    $("room-pay").classList.add("hidden");
  }
}

$("sel-lang").onchange = () => loadLocale($("sel-lang").value);
$("nym-pill").onclick = () => showView("view-gear");
$("tab-take").onclick = () => showView("view-take");
$("tab-make").onclick = () => {
  $("desk-max-xmr").value = String(deskConfig.maxOpenXmr);
  $("desk-deposit-bps").value = String(deskConfig.securityDepositBps);
  $("desk-tier0").checked = Boolean(deskConfig.allowFirstBuyZeroDeposit);
  renderMakerDeskRows();
  showView("view-make");
};
$("btn-gear").onclick = () => showView("view-gear");
$("btn-gear-close").onclick = () => showView("view-take");

$("flt-currency").onchange = () => { void refreshGlobalOrderBook(); };
$("flt-side").onchange = renderOfferBook;
$("flt-rail").oninput = renderOfferBook;
$("btn-refresh-offers").onclick = () => { void refreshGlobalOrderBook(); };

$("sel-currency").onchange = syncTakeCurrency;
$("sel-rail").onchange = () => { toggleCustomInputs(); void recalcQuote(); };
$("sel-deposit-bps").onchange = () => { void recalcQuote(); };
$("chk-tier0").onchange = () => { void recalcQuote(); };
$("mk-currency").onchange = syncMakeCurrency;
$("inp-custom-cur").oninput = () => { void recalcQuote(); };
$("inp-custom-rate").oninput = () => { void recalcQuote(); };
$("inp-amount").oninput = () => { void recalcQuote(); };
function applyAndroidProxySelection() {
  if (typeof globalThis.MoneroSoukAndroid?.setTorProxy !== "function") return;
  const wantProxy = $("adv-net").value === "tor_vpn";
  const uri = wantProxy ? (($("adv-proxy-uri")?.value || "socks5://127.0.0.1:9050").trim()) : "";
  const ok = globalThis.MoneroSoukAndroid.setTorProxy(uri);
  if (wantProxy && !ok) {
    $("adv-net").value = "clearnet";
    alert("Proxy override rejected: use a localhost URI (socks5://127.0.0.1:9050 or http://127.0.0.1:8118) on a WebView supporting PROXY_OVERRIDE.");
  }
}
$("adv-net").onchange = () => {
  applyAndroidProxySelection();
  refreshNudgeBanner();
};
if ($("adv-proxy-uri")) {
  $("adv-proxy-uri").onchange = () => {
    if ($("adv-net").value === "tor_vpn") applyAndroidProxySelection();
  };
}

function renderBankCommitmentStatus() {
  const out = $("out-bank-commit");
  if (!out) return;
  try {
    const raw = lsGet("xmr_bank_commit_v1", "");
    if (!raw) {
      out.textContent = "Not committed yet (optional local anti-triangle-fraud guard).";
      return;
    }
    const age = evaluateBankCommitmentAge(JSON.parse(raw));
    out.textContent = `Local commitment ${age.commitmentHex.slice(0, 14)}... | ${age.ageTier} (${age.ageDays}d) | 0 B sent to relays`;
  } catch (_) {
    out.textContent = "Stored commitment invalid; save a fresh local commitment.";
  }
}
if ($("btn-commit-bank")) {
  $("btn-commit-bank").onclick = async () => {
    try {
      const holderName = ($("inp-bank-holder")?.value || "").trim();
      const saltBytes = new Uint8Array(16);
      crypto.getRandomValues(saltBytes);
      const saltHex = (nostrIdentityPubHex && /^[0-9a-f]{64}$/i.test(nostrIdentityPubHex))
        ? nostrIdentityPubHex.slice(0, 32) + bytesToHex(saltBytes)
        : bytesToHex(saltBytes) + bytesToHex(saltBytes);
      const rec = await createBankNameCommitment({ holderName, saltHex });
      lsSet("xmr_bank_commit_v1", JSON.stringify(rec));
      if ($("inp-bank-holder")) $("inp-bank-holder").value = "";
      renderBankCommitmentStatus();
    } catch (err) {
      if ($("out-bank-commit")) $("out-bank-commit").textContent = `Commitment failed: ${String(err && err.message ? err.message : err)}`;
    }
  };
}
if ($("btn-verify-sender")) {
  $("btn-verify-sender").onclick = async () => {
    const out = $("out-sender-check");
    if (!out) return;
    try {
      const raw = lsGet("xmr_bank_commit_v1", "");
      if (!raw) throw new Error("NO_LOCAL_COMMITMENT_SAVED_IN_SETTINGS");
      const res = await verifyBankSenderAgainstCommitment({
        commitment: JSON.parse(raw),
        observedSenderName: ($("inp-sender-check")?.value || "").trim()
      });
      out.textContent = res.match
        ? `MATCH VERIFIED (${res.ageTier}, hash ${res.commitmentHex.slice(0, 12)}...)`
        : "MISMATCH: Sender does not match committed holder. Do NOT release escrow to third-party bank transfers.";
    } catch (err) {
      out.textContent = `Check error: ${String(err && err.message ? err.message : err)}`;
    }
  };
}

$("desk-max-xmr").oninput = () => { saveDeskState(); renderMakerDeskRows(); };
$("desk-deposit-bps").onchange = () => { saveDeskState(); renderMakerDeskRows(); };
$("desk-tier0").onchange = () => { saveDeskState(); renderMakerDeskRows(); };

$("btn-side-buy").onclick = () => {
  side = "MAKER_SELLS_XMR";
  $("btn-side-buy").classList.add("active");
  $("btn-side-sell").classList.remove("active");
  void recalcQuote();
};
$("btn-side-sell").onclick = () => {
  side = "MAKER_BUYS_XMR";
  $("chk-tier0").checked = false;
  $("btn-side-sell").classList.add("active");
  $("btn-side-buy").classList.remove("active");
  void recalcQuote();
};
async function updateVaultFingerprint() {
  const addr = $("inp-dest").value.trim();
  const label = strings.vault_fp || "Airgapped Vault Fingerprint";
  if (!addr) {
    $("out-vault").textContent = `${label}: (enter your 4... or 8... address)`;
    return;
  }
  const r = await callWorker("FINGERPRINT_ADDR", { address: addr });
  if (r.ok) $("out-vault").textContent = `${label}: ${r.fingerprint}`;
}
$("inp-dest").oninput = () => { void updateVaultFingerprint(); };

$("btn-start").onclick = async () => {
  try {
    assertDisjointNodeSets(parseNodeList($("adv-node-a").value), parseNodeList($("adv-node-b").value));
    const raw = $("sel-currency").value;
    const code = activeTakeCurrency();
    const meta = currencyMetaFor(raw);
    const rail = activeTakeRail(meta);
    if ($("sel-rail").value === "CUSTOM" && !cleanCustomRail($("inp-custom-rail").value)) {
      throw new Error("ENTER_CUSTOM_PAYMENT_METHOD");
    }
    const amt = Number($("inp-amount").value);
    enforceNpubStarterLimit({ amount: amt, currencyMeta: meta, takerSettledTrades: settledTradesCount });
    await refreshOracle();
    const rateInfo = quoteRateFor(code, meta);
    const piconero = piconeroForFiat(amt, rateInfo.rate);
    enforceBetaTradeCap({ principalPiconero: piconero });

    const destAddr = $("inp-dest").value.trim();
    if (!destAddr) throw new Error("ENTER_YOUR_MONERO_ADDRESS");
    if (destAddr === BLOCKED_DONATION_ADDRESS) throw new Error("ENTER_YOUR_OWN_MONERO_ADDRESS");
    const addrCheck = await ceremonySigner("VALIDATE_ADDRESS", { net: 0, address: destAddr });
    if (!addrCheck || !addrCheck.valid) throw new Error("BAD_MAINNET_ADDRESS_CHECKSUM");

    const isTier0 = Boolean($("chk-tier0").checked && side === "MAKER_SELLS_XMR");
    if (isTier0 && piconero > TIER0_MAX_PICONERO) {
      throw new Error("TIER0_CAP_EXCEEDED: max 0.15 XMR for 0% buyer deposit.");
    }
    const depositBps = Number($("sel-deposit-bps").value || MIN_DEPOSIT_BPS);
    const localRole = side === "MAKER_SELLS_XMR" ? ROLE_INDEX.BUYER : ROLE_INDEX.SELLER;
    const escrow = computeDualDepositEscrow({
      principalPiconero: piconero,
      depositBps,
      isTier0,
      buyerPayoutAddress: localRole === ROLE_INDEX.BUYER ? destAddr : PROTOCOL_FEE_ADDRESS,
      sellerRefundAddress: localRole === ROLE_INDEX.SELLER ? destAddr : PROTOCOL_FEE_ADDRESS
    });

    const rnd = new Uint8Array(3);
    crypto.getRandomValues(rnd);
    const tradeId = "TRD-" + bytesToHex(rnd).toUpperCase();
    const jitter = await computeCurrencyJitter({ tradeId, baseAmount: amt, currencyMeta: meta, railMeta: rail });
    const winMins = isTier0 ? escrow.paymentWindowMins : catalog.tiers[rail.tier].defaultWindowMinutes;

    activeTrade = {
      tradeId,
      offerEventId: selectedOffer ? (selectedOffer.id || selectedOffer.offerId) : tradeId,
      code,
      rail,
      winMins,
      arbiterId: PINNED_ARBITER.id,
      arbiterPubHex: PINNED_ARBITER.pubHex,
      arbiterFeeAddress: PINNED_ARBITER.feeAddress,
      side,
      tipBps: PROTOCOL_FEE_BPS_NUM,
      principalPiconero: piconero.toString(),
      depositBps: escrow.sellerDepositBps,
      isTier0,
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
      banner: null,
      ceremony: {
        role: localRole === ROLE_INDEX.BUYER ? "BUYER" : "SELLER",
        roleIndex: localRole,
        state: "OFFER_ACCEPTED",
        depositReady: false,
        peers: []
      }
    };

    try {
      const desk = await import("./lib/arbiter_desk.mjs");
      await desk.buildContractProposal({ activeTrade, nostrPubHex: nostrIdentityPubHex, signer: ceremonySigner });
      activeTrade.banner = "Share your v2 dual-deposit contract packet with your counterparty. Escrow address unlocks after dual-sign + 3-party DKG.";
    } catch (err) {
      activeTrade.banner = `Handshake setup failed: ${String(err && err.message ? err.message : err)}`;
    }
    await journal.saveCheckpoint(tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
    showView("view-room");
  } catch (err) {
    alert(err.message);
  }
};

async function signWorkerDigest(msgHex) {
  const r = await callWorker("NOSTR_SIGN_DIGEST", { msgHex });
  if (!r || !r.ok || !r.sigHex) throw new Error((r && r.error) || "NOSTR_SIGN_DIGEST_FAILED");
  return r.sigHex;
}

$("btn-apply-packet").onclick = async () => {
  try {
    if (!activeTrade) throw new Error("NO_ACTIVE_TRADE");
    const raw = ($("inp-peer-packet").value || "").trim();
    if (!raw) throw new Error("PASTE_PEER_PACKET_REQUIRED");
    const packet = JSON.parse(raw);
    activeTrade.banner = "Co-signing v2 dual-deposit contract and running 3-party DKG over live Nostr relays...";
    renderRoom(activeTrade);
    const desk = await import("./lib/arbiter_desk.mjs");
    const res = await desk.completeAndRunLiveDkg({
      activeTrade,
      packet,
      nostrPubHex: nostrIdentityPubHex,
      signDigest: signWorkerDigest,
      signer: ceremonySigner,
      relays: relayList()
    });
    if (res.status === "AWAITING_COUNTERPARTY_COSIGN") {
      activeTrade.banner = "Contract half-signed. Send the updated JSON above back to your counterparty to start 3-party DKG.";
    } else {
      activeTrade.banner = `3-party DKG finalized. Fund escrow address: ${res.ceremony.depositAddress}`;
    }
    $("inp-peer-packet").value = "";
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) {
    alert(`Contract / DKG failed: ${String(err && err.message ? err.message : err)}`);
    renderRoom(activeTrade);
  }
};

$("btn-conf").onclick = async () => {
  try {
    if (!activeTrade || !activeTrade.ceremony || !activeTrade.ceremony.depositReady) {
      throw new Error("DKG_NOT_FINALIZED");
    }
    const sellerTxid = ($("inp-deposit-txid").value || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(sellerTxid)) throw new Error("ENTER_64_HEX_SELLER_DEPOSIT_TXID");
    const needBuyerLeg = !activeTrade.isTier0 && BigInt(activeTrade.escrowSummary.buyerFundingAtomic) > 0n;
    const buyerTxid = needBuyerLeg ? ($("inp-buyer-deposit-txid").value || "").trim().toLowerCase() : "";
    if (needBuyerLeg && buyerTxid && !/^[0-9a-f]{64}$/.test(buyerTxid)) {
      throw new Error("ENTER_64_HEX_BUYER_DEPOSIT_TXID");
    }
    if (needBuyerLeg && buyerTxid && buyerTxid === sellerTxid) {
      throw new Error("BUYER_AND_SELLER_TXIDS_MUST_BE_DISTINCT");
    }

    activeTrade.banner = "Verifying 10/10 mainnet confirmations and building 16-member RingCT inputs via Lookup Set A...";
    renderRoom(activeTrade);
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

    activatePaymentWindow(activeTrade, Math.floor(Date.now() / 1000), activeTrade.winMins);
    const memoPart = activeTrade.jitter.memoCode
      ? `Reference Code: [${activeTrade.jitter.memoCode}]`
      : "No memo needed (verify via native receipt ID)";
    activeTrade.banner = `Escrow collateral locked (${activeTrade.depositConfirmations} confs, ${fmtXmr12(BigInt(activeTrade.depositAmountAtomic))} XMR). Buyer sends EXACT ${activeTrade.jitter.exactAmountToSend} ${activeTrade.code} via ${activeTrade.rail.name} | ${memoPart}`;
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) {
    alert(`Deposit verification failed: ${String(err && err.message ? err.message : err)}`);
    renderRoom(activeTrade);
  }
};


function closeTradeChatSession() {
  if (activeChatSession) {
    activeChatSession.detach();
    activeChatSession = null;
  }
  if (activeChatTransport) {
    try { activeChatTransport.close(); } catch (_) {}
    activeChatTransport = null;
  }
  stagedReceipt = null;
  for (const url of receiptBlobUrls.values()) {
    try { URL.revokeObjectURL(url); } catch (_) {}
  }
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
    empty.textContent = "No messages yet. Payment instructions and <= 48 KB watermarked receipts stay E2E encrypted.";
    box.appendChild(empty);
    return;
  }
  const myRole = rec.ceremony && rec.ceremony.roleIndex;
  for (const m of msgs) {
    const row = document.createElement("div");
    row.className = `chat-msg${m.role === myRole ? " self" : ""}${m.msgType === "escalate" ? " escalate" : ""}`;
    const meta = document.createElement("span");
    meta.className = "chat-meta mono";
    const who = m.role === 1 ? "BUYER" : m.role === 2 ? "SELLER" : "ARBITER";
    const ts = new Date(m.createdAt * 1000).toISOString().slice(11, 19);
    meta.textContent = `${who} | ${ts} UTC | sig ${String(m.sigHex || "").slice(0, 10)}...`;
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
      img.alt = m.stamp || "Watermarked JPEG receipt";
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
  const arbPeer = (rec.ceremony && Array.isArray(rec.ceremony.peers))
    ? rec.ceremony.peers.find((p) => Number(p.role) === 3)
    : null;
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
  renderChatLog(rec);
  return activeChatSession;
}

$("btn-chat-send").onclick = async () => {
  try {
    if (!activeTrade) return;
    const text = ($("inp-chat-text").value || "").trim();
    if (!text) return;
    const chat = await ensureTradeChatSession(activeTrade);
    if (!chat) throw new Error("CHAT_ROOM_NOT_READY");
    await chat.sendText(text);
    $("inp-chat-text").value = "";
  } catch (err) {
    alert(`Chat send failed: ${String(err && err.message ? err.message : err)}`);
  }
};
$("inp-chat-text").onkeydown = (ev) => {
  if (ev.key === "Enter") {
    ev.preventDefault();
    $("btn-chat-send").click();
  }
};

$("inp-receipt").onchange = async (ev) => {
  try {
    const file = ev.target.files && ev.target.files[0];
    if (!file || !activeTrade) return;
    const code = $("inp-verify-code").value.trim().toUpperCase() || activeTrade.verificationCode || null;
    const res = await watermarkAndCompressReceiptImage(file, activeTrade.tradeId, { verificationCode: code });
    stagedReceipt = res;
    $("out-watermark").textContent = `EXIF stripped & watermarked (${(res.byteLength / 1024).toFixed(1)} KB <= 48 KB): ${res.stamp}`;
    $("btn-send-receipt").classList.remove("hidden");
  } catch (err) {
    stagedReceipt = null;
    $("out-watermark").textContent = `Receipt rejected: ${String(err && err.message ? err.message : err)}`;
  }
};

$("btn-send-receipt").onclick = async () => {
  try {
    if (!activeTrade || !stagedReceipt) return;
    const chat = await ensureTradeChatSession(activeTrade);
    if (!chat) throw new Error("CHAT_ROOM_NOT_READY");
    await chat.sendReceipt({
      jpegBytes: stagedReceipt.bytes,
      stamp: stagedReceipt.stamp,
      caption: `Receipt (${(stagedReceipt.byteLength / 1024).toFixed(1)} KB)`
    });
    stagedReceipt = null;
    $("btn-send-receipt").classList.add("hidden");
  } catch (err) {
    alert(`Receipt send failed: ${String(err && err.message ? err.message : err)}`);
  }
};

$("btn-paid").onclick = async () => {
  try {
    if (!activeTrade) return;
    const roleIdx = activeTrade.ceremony?.roleIndex || activeTrade.roleIndex;
    markPaymentSentAndLockCancel(activeTrade, Math.floor(Date.now() / 1000), null, roleIdx);
    activeTrade.banner = "Fiat marked sent. Pre-fiat cancel is now LOCKED.";
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) {
    alert(`Cannot mark payment sent: ${String(err && err.message ? err.message : err)}`);
  }
};

async function executeEscrowSettlement(mode = null) {
  const check = await callWorker("SIGN_RELEASE_CHECK");
  if (!check.ok) {
    return alert(`2-of-3 wasm signer unavailable: ${check.error || "self-test failed"}`);
  }
  try {
    const payoutReview = async (p) => {
      const lines = [
        "Pre-sign ABI v7 Escrow Payout Review",
        `Trade ID       : ${p.tradeId}`,
        `Primary Out    : ${p.recipient}`,
        `Secondary Out  : ${p.secondaryRecipient || "(none)"} (${fmtXmr12(p.secondaryAmount || 0)} XMR)`,
        `Protocol Fee   : ${fmtXmr12(p.feeAmount || 0)} XMR (${p.feeBps} bps on principal)`,
        `Miner Fee      : ${fmtXmr12(p.minerFee)} XMR`,
        `txLockDigest   : ${p.txLockDigestHex}`
      ].join("\n");
      $("room-payout").textContent = lines;
      if (typeof globalThis.confirm === "function" && !globalThis.confirm(lines)) {
        throw new Error("PAYOUT_REVIEW_REJECTED");
      }
    };
    activeTrade.banner = mode === "CANCEL_REFUND"
      ? "Co-signing 0-fee pre-fiat refund with Slot #3 sentinel over Nostr..."
      : "Co-signing 2-of-3 dual-deposit settlement over live Nostr relays...";
    renderRoom(activeTrade);
    const t0 = Date.now();
    const desk = await import("./lib/arbiter_desk.mjs");
    const res = await desk.runRelease({
      activeTrade,
      signer: ceremonySigner,
      relays: relayList(),
      onPayoutReview: payoutReview,
      mode
    });
    if (!res || !res.txidHex || !res.txHex) {
      return alert("2-of-3 ceremony did not produce a signed transaction");
    }
    const bc = await broadcastSignedTx({
      txHex: res.txHex,
      txid: res.txidHex,
      broadcastNodes: parseNodeList($("adv-node-b").value),
      verifyNodes: parseNodeList($("adv-node-a").value),
      isOnion: isOnionHost
    });
    activeTrade.ceremony = {
      ...(activeTrade.ceremony || {}),
      state: "TX_SIGNED",
      groupPubHex: res.groupPubHex,
      depositAddress: res.depositAddress,
      txidHex: res.txidHex,
      txBytes: res.txBytes,
      minerFee: res.minerFee,
      txKeyHex: (res.txKeys && res.txKeys[0]) || null
    };
    activeTrade.state = mode === "CANCEL_REFUND" ? "REFUNDED_0_FEE" : "RELEASED_2_OF_3";
    activeTrade.banner = `Broadcast (${bc.mode}, ${Date.now() - t0} ms): txid ${res.txidHex.slice(0, 18)}... via ${bc.broadcastNode}.`;
    if (mode !== "CANCEL_REFUND") {
      settledTradesCount += 1;
      lsSet("xmr_settled_count", String(settledTradesCount));
    }
    await journal.saveCheckpoint(activeTrade.tradeId, "CLOSED", activeTrade);
    renderRoom(activeTrade);
    refreshNudgeBanner();
  } catch (err) {
    alert(`Ceremony failed: ${String(err && err.message ? err.message : err)}`);
    renderRoom(activeTrade);
  }
}

$("btn-release").onclick = () => { void executeEscrowSettlement(null); };
$("btn-cancel-refund").onclick = async () => {
  try {
    if (!activeTrade) return;
    if (activeTrade.cancelLocked || activeTrade.state === "FIAT_MARKED_SENT") {
      return alert("Pre-fiat cancel is locked after Buyer marks fiat sent. Use Release or Open Dispute.");
    }
    const now = Math.floor(Date.now() / 1000);
    if (activeTrade.state === "DEPOSIT_LOCKED_10_CONFS" && Number.isFinite(Number(activeTrade.paymentDeadlineUnix)) && now > activeTrade.paymentDeadlineUnix) {
      cancelExpiredUnpaidTrade(activeTrade, now);
      await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    }
    await executeEscrowSettlement("CANCEL_REFUND");
  } catch (err) {
    alert(`Cancel refund blocked: ${String(err && err.message ? err.message : err)}`);
  }
};

$("btn-dispute").onclick = async () => {
  try {
    if (!activeTrade) return;
    activeTrade.feeRouting = "ARBITER";
    activeTrade.disputed = true;
    activeTrade.state = "DISPUTED";
    activeTrade.banner = "Dispute opened: loser security deposit will be slashed 100% to winner; 0.50% of principal routes to protocol fee.";
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    try {
      const desk = await import("./lib/arbiter_desk.mjs");
      await desk.sendDisputeTicket({ activeTrade, signer: ceremonySigner, relays: relayList(), signDigest: signWorkerDigest });
      const chat = await ensureTradeChatSession(activeTrade);
      if (chat) {
        const esc = await chat.escalateToDispute({ reason: "Dispute opened: 3-way room active with expatri0tic" });
        activeTrade.banner += ` Forwarded ${esc.forwardedCount} signed chat/receipt message(s) to Slot #3.`;
      }
    } catch (err) {
      activeTrade.banner += ` Ticket/chat escalation failed: ${String(err && err.message ? err.message : err)}`;
    }
    renderRoom(activeTrade);
  } catch (err) {
    alert(`Dispute failed: ${String(err && err.message ? err.message : err)}`);
  }
};

$("btn-receipt-code").onclick = async () => {
  try {
    if (!activeTrade) return;
    const r = await callWorker("RECEIPT_CODE", { tradeId: activeTrade.tradeId });
    if (!r.ok) throw new Error(r.error || "RECEIPT_CODE_FAILED");
    activeTrade.verificationCode = formatFiatVerificationCode(r.code);
    $("inp-verify-code").value = activeTrade.verificationCode;
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) {
    alert(`Receipt code failed: ${String(err && err.message ? err.message : err)}`);
  }
};

$("btn-close-room").onclick = async () => {
  closeTradeChatSession();
  if (activeTrade) await journal.clearTrade(activeTrade.tradeId);
  activeTrade = null;
  showView("view-take");
};

// Maker Liquidity Desk handlers
$("btn-add-corridor").onclick = () => {
  try {
    const row = collectCorridorFromForm();
    deskConfig.rows.push(row);
    saveDeskState();
    renderMakerDeskRows();
    $("out-offer-status").textContent = `Added ${row.currency} (${row.rails.join(", ")}) to Liquidity Desk.`;
  } catch (err) {
    $("out-offer-status").textContent = `Add corridor failed: ${String(err && err.message ? err.message : err)}`;
  }
};

$("btn-publish").onclick = async () => {
  try {
    if (!nostrIdentityPubHex) throw new Error("NOSTR_IDENTITY_NOT_READY");
    saveDeskState();
    if (!deskConfig.rows.length) {
      deskConfig.rows.push(collectCorridorFromForm());
      saveDeskState();
      renderMakerDeskRows();
    }
    if (!makerDeskMod) makerDeskMod = await import("./lib/maker_desk.mjs");
    const desk = new makerDeskMod.MakerLiquidityDesk({
      maxOpenXmr: deskConfig.maxOpenXmr,
      securityDepositBps: deskConfig.securityDepositBps,
      allowFirstBuyZeroDeposit: deskConfig.allowFirstBuyZeroDeposit,
      rows: deskConfig.rows
    });
    const batch = desk.buildOrderTemplates({ arbiterPubHex: PINNED_ARBITER.pubHex });
    const res = await publishNostrTemplates(batch.templates);
    $("out-offer-status").textContent = `Published ${res.events.length} NIP-69 order(s) (0 XMR locked) to ${res.relaysSent}/${res.relaysTotal} relays under ${formatAnonNym(nostrIdentityPubHex).display}.`;
    void refreshGlobalOrderBook();
  } catch (err) {
    $("out-offer-status").textContent = `Desk publish failed: ${String(err && err.message ? err.message : err)}`;
  }
};

// Encrypted Nym Backup + 24-Word Seed Backup
$("btn-export-nym").onclick = async () => {
  try {
    const res = await callWorker("EXPORT_BACKUP");
    if (!res.ok) throw new Error(res.error || "EXPORT_FAILED");
    const passphrase = globalThis.prompt("Set a passphrase for your encrypted Nym backup (min 8 chars):");
    if (!passphrase || passphrase.length < 8) throw new Error("PASSPHRASE_TOO_SHORT");
    const { encryptNymBackup } = await import("./lib/seed_backup.mjs");
    const box = await encryptNymBackup({ seedHex: res.seedHex, pubHex: nostrIdentityPubHex || "", passphrase });
    lsSet("xmr_seed_backed_up", "1");
    const nymSlug = formatAnonNym(nostrIdentityPubHex || "").handle;
    const fileName = `monerosouk-${nymSlug}.nym.json`;
    saveJsonDownload(fileName, JSON.stringify(box, null, 2) + "\n");
    $("out-nym-backup").textContent = `Exported ${fileName}`;
  } catch (err) {
    $("out-nym-backup").textContent = `Export failed: ${String(err && err.message ? err.message : err)}`;
  }
};

$("btn-import-nym").onclick = async () => {
  try {
    const raw = ($("inp-import-nym").value || "").trim();
    if (!raw) throw new Error("PASTE_NYM_JSON_REQUIRED");
    const passphrase = globalThis.prompt("Enter passphrase to unlock Nym backup:");
    if (!passphrase) throw new Error("PASSPHRASE_REQUIRED");
    const { decryptNymBackup } = await import("./lib/seed_backup.mjs");
    const { seedHex } = await decryptNymBackup({ backup: raw, passphrase });
    const res = await callWorker("RESTORE_SEED", { seedHex });
    if (!res.ok) throw new Error(res.error || "RESTORE_FAILED");
    await loadNostrIdentity();
    $("inp-import-nym").value = "";
    $("out-nym-backup").textContent = `Restored vault nym: ${formatAnonNym(nostrIdentityPubHex).display}`;
  } catch (err) {
    $("out-nym-backup").textContent = `Import failed: ${String(err && err.message ? err.message : err)}`;
  }
};

$("btn-reveal-words").onclick = async () => {
  const res = await callWorker("EXPORT_BACKUP");
  if (res.ok) {
    const { seedHexToMnemonic } = await import("./lib/seed_backup.mjs");
    const mnemonic = await seedHexToMnemonic(res.seedHex);
    lsSet("xmr_seed_backed_up", "1");
    $("box-words").textContent = `24 Words: ${mnemonic}\nVault Nym: ${formatAnonNym(nostrIdentityPubHex || "").display}`;
    $("box-words").classList.toggle("hidden");
  }
};

$("btn-restore-seed").onclick = async () => {
  try {
    const { mnemonicToSeedHex } = await import("./lib/seed_backup.mjs");
    const seedHex = await mnemonicToSeedHex($("inp-restore-words").value);
    const res = await callWorker("RESTORE_SEED", { seedHex });
    if (!res.ok) throw new Error(res.error || "RESTORE_FAILED");
    await loadNostrIdentity();
    $("box-words").textContent = `Restored Vault Nym: ${formatAnonNym(nostrIdentityPubHex).display}`;
    $("box-words").classList.remove("hidden");
    $("inp-restore-words").value = "";
  } catch (err) {
    $("box-words").textContent = `Restore failed: ${String(err && err.message ? err.message : err)}`;
    $("box-words").classList.remove("hidden");
  }
};

async function encryptTradeBackup(payload, passphrase) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const serialized = JSON.stringify(payload, (_, v) => (typeof v === "bigint" ? v.toString() : v));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(serialized));
  return {
    format: "monerosouk-trade-backup-v1",
    kdf: "PBKDF2-SHA256",
    iterations: 210000,
    salt: bytesToHex(salt),
    iv: bytesToHex(iv),
    ciphertext: bytesToHex(new Uint8Array(ciphertext))
  };
}
$("btn-export-room-backup").onclick = async () => {
  try {
    if (!activeTrade) throw new Error("NO_ACTIVE_TRADE");
    const passphrase = globalThis.prompt("Set a backup passphrase (min 8 characters):");
    if (!passphrase || passphrase.length < 8) throw new Error("BACKUP_PASSPHRASE_TOO_SHORT");
    const checkpoint = await journal.loadCheckpoint(activeTrade.tradeId);
    const box = await encryptTradeBackup({
      exportedAt: new Date().toISOString(),
      tradeId: activeTrade.tradeId,
      trade: activeTrade,
      checkpoint
    }, passphrase);
    const fileName = `monerosouk-trade-${activeTrade.tradeId}.backup.json`;
    saveJsonDownload(fileName, JSON.stringify(box));
    $("out-room-backup").textContent = `Encrypted backup exported: ${fileName}`;
  } catch (err) {
    $("out-room-backup").textContent = `Backup failed: ${String(err && err.message ? err.message : err)}`;
  }
};

let appBooted = false;
async function bootApp() {
  if (appBooted) return;
  appBooted = true;
  await initSignerWasm();
  await ensureSignerAbi();
  await loadNostrIdentity();
  void refreshGlobalOrderBook();
  await updateVaultFingerprint();
  const recoverable = await journal.listActiveTrades();
  if (recoverable.length > 0) {
    activeTrade = recoverable[0].snapshot;
    renderRoom(activeTrade);
    showView("view-room");
  }
}
function enterApp() {
  gateDismissed = true;
  $("view-warn").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  showView("view-take");
  void bootApp();
  void recalcQuote();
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
      if ($("adv-proxy-uri")) $("adv-proxy-uri").value = savedProxy;
    }
  }
  renderBankCommitmentStatus();
  const railsRes = await fetch("./data/rails.json");
  catalog = await railsRes.json();
  await loadLocale("en");
  populateCurrencies();
  if (isOnionHost || isAndroidApk) {
    enterApp();
    return;
  }
})();
