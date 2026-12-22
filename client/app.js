import {
  PICONERO,
  fmtXmr12,
  computeProtocolSplit,
  computeArbiterDisputeSplit,
  PROTOCOL_FEE_BPS_NUM,
  PROTOCOL_FEE_ADDRESS,
  MAX_BETA_TRADE_XMR,
  enforceBetaTradeCap,
  isMainnetAddress,
  computeCurrencyJitter,
  enforceNpubStarterLimit,
  activatePaymentWindow,
  markPaymentSentAndLockCancel,
  evaluateDelayedPrivacyNudges
} from "./lib/protocol.mjs";
import {
  buildLowDataOfferFilter,
  fetchOffersOnceLowData,
  mergeOfferBook,
  mergeVerifiedOfferBook,
  deriveTwoKeyIdentitySplit,
  parseArbiterProfileEvent,
  filterVouchedArbiters,
  BOOTSTRAP_OWNER_PUBKEY
} from "./lib/nostr_client.mjs";
import {
  NostrRelayClient,
  relayDefaultsForHost,
  buildOfferEventTemplate,
  buildArbiterProfileTemplate,
  verifyNostrEvent as verifySignedNostrEvent
} from "./lib/nostr_transport.mjs";
import { evaluateArbiterOnboarding } from "./lib/badges.mjs";
import { formatFiatVerificationCode } from "./lib/receipt.mjs";
import { getPriceOracle, rateForCurrency } from "./lib/price_oracle.mjs";
import { assertDisjointNodeSets } from "./lib/rpc_guard.mjs";
import { prepareLiveDepositInput, broadcastSignedTx } from "./lib/chain_sync.mjs";
import { nodeSetsForHost, parseNodeList } from "./lib/node_pools.mjs";
import { CrashSafeJournal } from "./lib/storage_idb.mjs";
import {
  ROLE_INDEX
} from "./lib/trade_room.mjs";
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
let arbiterDirectory = [];
const isOnionHost = location.hostname.endsWith(".onion");
const BLOCKED_DONATION_ADDRESS = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
const OWNER_DEFAULT_ARBITER = Object.freeze({
  id: "expatri0tic",
  label: "expatri0tic (temporary default)",
  pubHex: BOOTSTRAP_OWNER_PUBKEY,
  currencies: ["*"],
  languages: ["*"],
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
function relayList() {
  return $("adv-relays").value
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 5);
}
async function publishNostrTemplate(template) {
  const relays = relayList();
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  const signed = await callWorker("NOSTR_SIGN_EVENT", { event: template });
  if (!signed.ok || !signed.event) throw new Error(signed.error || "NOSTR_SIGN_FAILED");
  const client = new NostrRelayClient({ relays });
  try {
    const res = await client.publish(signed.event);
    return { event: signed.event, relaysSent: res.relaysSent, relaysTotal: res.relaysTotal };
  } finally {
    client.close();
  }
}
async function loadNostrIdentity() {
  const r = await callWorker("NOSTR_IDENTITY");
  if (r.ok) {
    nostrIdentityPubHex = r.pubHex;
    $("out-identity").textContent = `${r.pubHex.slice(0, 16)}...`;
    $("out-identity").title = r.pubHex;
  } else {
    $("out-identity").textContent = `unavailable: ${r.error || "unknown"}`;
  }
  renderOnboarding();
}
function onboardingState() {
  const vouches = Number(lsGet("xmr_vouch_count") || 0);
  const wot = Number(lsGet("xmr_wot_score") || 0);
  const state = evaluateArbiterOnboarding({
    hasPersistentIdentity: Boolean(nostrIdentityPubHex),
    settledTrades: settledTradesCount,
    signedVouches: vouches,
    wotScore: wot
  });
  return { vouches, wot, state };
}
function renderOnboarding() {
  if (!$("ob-summary")) return;
  const { vouches, wot, state } = onboardingState();
  $("ob-summary").textContent = [
    `Identity      : ${nostrIdentityPubHex ? nostrIdentityPubHex.slice(0, 20) + "..." : "not ready"}`,
    `Beta trades   : ${settledTradesCount}`,
    `Vouches / WoT : ${vouches} / ${wot}`,
    `Eligible      : ${state.eligible ? "yes" : "no"}`,
    `Missing       : ${state.missing.length ? state.missing.join(", ") : "none"}`,
    `NIP-58 medal  : ${state.medal || "not yet"}`
  ].join("\n");
  $("btn-arbiter-profile").disabled = !state.eligible;
}
function renderOfferBook(offers) {
  const list = $("offer-list");
  list.textContent = "";
  if (!offers.length) {
    const empty = document.createElement("div");
    empty.textContent = "No resting offers returned (or relays unreachable).";
    list.appendChild(empty);
    return;
  }
  for (const offer of offers) {
    const row = document.createElement("div");
    const text = document.createElement("span");
    const min = offer.amountMin == null ? "?" : offer.amountMin;
    const max = offer.amountMax == null ? "?" : offer.amountMax;
    text.textContent = `${offer.side} | ${offer.currency} ${min}-${max} | ${offer.rail} | ${offer.fee} | ${String(offer.pubkey || "").slice(0, 12)}...`;
    const use = document.createElement("button");
    use.className = "btn-ghost small";
    use.type = "button";
    use.textContent = "Use";
    use.onclick = () => applyOffer(offer);
    row.append(text, use);
    list.appendChild(row);
  }
}
const UNIVERSAL_RAILS = [
  { id: "GIFT_CARD", name: "Gift Card (Amazon / Apple / Steam / Prepaid)", tier: "INSTANT_PUSH", supportsMemo: false },
  { id: "CASH_IN_PERSON", name: "Cash in Person (Local Meetup)", tier: "CASH_IN_PERSON", supportsMemo: false },
  { id: "CASH_BY_MAIL", name: "Cash by Mail (Tracked)", tier: "CASH_BY_MAIL", supportsMemo: false },
  { id: "GOODS_SERVICES", name: "Goods / Services / Barter", tier: "CASH_IN_PERSON", supportsMemo: false },
  { id: "CUSTOM", name: "Custom / Other Payment Method...", tier: "INSTANT_PUSH", supportsMemo: true }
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
  if ($("wrap-custom-cur")) $("wrap-custom-cur").classList.toggle("hidden", !takeCur);
  if ($("wrap-custom-rail")) $("wrap-custom-rail").classList.toggle("hidden", !takeRail);
  if ($("wrap-custom-take")) $("wrap-custom-take").classList.toggle("hidden", !takeCur && !takeRail);
  if ($("wrap-custom-rate")) $("wrap-custom-rate").classList.toggle("hidden", !takeCur);
  const mkCur = $("mk-currency").value === "CUSTOM";
  const mkRail = $("mk-rail").value === "CUSTOM";
  if ($("wrap-mk-custom-cur")) $("wrap-mk-custom-cur").classList.toggle("hidden", !mkCur);
  if ($("wrap-mk-custom-rail")) $("wrap-mk-custom-rail").classList.toggle("hidden", !mkRail);
  if ($("wrap-custom-make")) $("wrap-custom-make").classList.toggle("hidden", !mkCur && !mkRail);
}
function applyOffer(offer) {
  side = String(offer.side || "").includes("BUY") ? "MAKER_BUYS_XMR" : "MAKER_SELLS_XMR";
  $("btn-side-buy").classList.toggle("active", side === "MAKER_SELLS_XMR");
  $("btn-side-sell").classList.toggle("active", side === "MAKER_BUYS_XMR");
  const curCode = String(offer.currency || "").toUpperCase();
  if ([...$("sel-currency").options].some((o) => o.value === curCode)) {
    $("sel-currency").value = curCode;
  } else if (curCode) {
    $("sel-currency").value = "CUSTOM";
    if ($("inp-custom-cur")) $("inp-custom-cur").value = cleanTicker(curCode);
  }
  syncTakeCurrency();
  const railVal = String(offer.rail || "");
  if ([...$("sel-rail").options].some((o) => o.value === railVal)) {
    $("sel-rail").value = railVal;
  } else if (railVal) {
    $("sel-rail").value = "CUSTOM";
    if ($("inp-custom-rail")) $("inp-custom-rail").value = cleanCustomRail(railVal.replace(/^CUSTOM:/, ""));
  }
  toggleCustomInputs();
  const amount = offer.amountMax ?? offer.amountMin;
  if (amount != null) $("inp-amount").value = String(amount);
  recalcQuote();
}
let wasmInfo = null;
function renderWasmStatus(st) {
  wasmInfo = st;
  const el = $("out-wasm");
  if (!el) return;
  if (st && st.ready) {
    el.textContent = `ready ${st.threshold}-of-${st.participants} | fee ${st.feeBps} bps | self-test ${st.signSelfTest} (${st.selfTestMs} ms) | ${Math.round(st.rawBytes / 1024)} KB`;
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
  for (const id of ["view-take", "view-room", "view-make", "view-gear", "view-arbiter"]) {
    $(id).classList.toggle("hidden", id !== viewId);
  }
  $("tab-take").classList.toggle("active", viewId === "view-take");
  $("tab-make").classList.toggle("active", viewId === "view-make");
}
function arbiterPool() {
  const rows = [
    OWNER_DEFAULT_ARBITER,
    ...arbiterDirectory.map((p) => ({
      id: p.arbiterId,
      label: `${p.handle || p.arbiterId} [${p.pubHex.slice(0, 12)}]`,
      pubHex: p.pubHex,
      currencies: ["*"],
      languages: p.languages,
      feeAddress: p.feeAddress || p.moneroAddress
    }))
  ];
  const seen = new Set();
  return rows.filter((a) => {
    if (seen.has(a.id)) return false;
    seen.add(a.id);
    return true;
  });
}
function findArbiter(id) {
  return arbiterPool().find((a) => a.id === id)
    || (catalog?.defaultArbiters || []).find((a) => a.id === id)
    || null;
}
async function loadLocale(lang) {
  const res = await fetch(`./i18n/${lang}.json`);
  strings = await res.json();
  applyDocumentDirection(document, lang);
  const bind = [
    ["btn-arbiter-login", "arbiter_login"], ["btn-gear-close", "close_label"], ["btn-arbiter-close", "close_label"],
    ["btn-reveal-words", "backup_show"], ["t-arbiter-title", "arbiter_portal"],
    ["t-adv-privacy", "adv_privacy"], ["t-adv-relays", "adv_relays"], ["t-adv-node-a", "adv_node_a"], ["t-adv-node-b", "adv_node_b"],
    ["opt-clearnet", "adv_clearnet"], ["opt-tor", "adv_tor"],
    ["tab-take", "tab_take"], ["tab-make", "tab_make"],
    ["btn-side-buy", "side_buy"], ["btn-side-sell", "side_sell"],
    ["t-currency", "lbl_currency"], ["t-rail", "lbl_rail"], ["t-arbiter", "lbl_arbiter"],
    ["t-amount", "lbl_amount"], ["t-dest", "lbl_dest"],
    ["t-rate", "lbl_rate"], ["t-fee", "lbl_fee"], ["t-window", "lbl_window"], ["t-receive", "lbl_receive"],
    ["btn-start", "btn_start"], ["btn-conf", "btn_conf"], ["btn-paid", "btn_paid"],
    ["btn-release", "btn_release"], ["btn-publish", "btn_publish"], ["t-gear-title", "gear_title"]
  ];
  for (const [elId, key] of bind) {
    if ($(elId) && strings[key]) $(elId).textContent = strings[key];
  }
  refreshNudgeBanner();
}
function refreshNudgeBanner() {
  if (!catalog) return;
  const cur = $("sel-currency").value || "THB";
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
  const code = activeTakeCurrency();
  const meta = currencyMetaFor(raw);
  $("sel-rail").textContent = "";
  for (const r of railsForCurrency(meta)) {
    const o = document.createElement("option");
    o.value = r.id;
    o.textContent = r.name;
    $("sel-rail").appendChild(o);
  }
  const selected = $("sel-arbiter").value;
  $("sel-arbiter").textContent = "";
  const pool = arbiterPool();
  const matched = pool.filter((a) => a.currencies.includes("*") || a.currencies.includes(code));
  for (const a of (matched.length ? matched : pool)) {
    const o = document.createElement("option");
    o.value = a.id;
    o.textContent = `${a.label} [${a.id}]`;
    $("sel-arbiter").appendChild(o);
  }
  if ([...$("sel-arbiter").options].some((o) => o.value === selected)) $("sel-arbiter").value = selected;
  if (!meta.custom) $("inp-amount").value = String(Math.min(meta.starterLimit, meta.maxTrade));
  toggleCustomInputs();
  recalcQuote();
}
function syncMakeCurrency() {
  const meta = currencyMetaFor($("mk-currency").value);
  $("mk-rail").textContent = "";
  for (const r of railsForCurrency(meta)) {
    const o = document.createElement("option");
    o.value = r.id;
    o.textContent = r.name;
    $("mk-rail").appendChild(o);
  }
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
  const winMins = tier.defaultWindowMinutes;
  $("out-window").textContent = winMins >= 1440 ? `${Math.round(winMins / 1440)} days` : `${winMins} min`;
  const amt = Number($("inp-amount").value || 0);
  const rateInfo = quoteRateFor(code, meta);
  const piconero = piconeroForFiat(amt, rateInfo.rate);
  try {
    enforceBetaTradeCap({ principalPiconero: piconero });
    const split = computeProtocolSplit({
      side,
      principalPiconero: piconero,
      recipientAddr: $("inp-dest").value.trim() || PROTOCOL_FEE_ADDRESS,
      feeAddress: PROTOCOL_FEE_ADDRESS
    });
    $("out-rate").textContent = `${formatRate(rateInfo.rate)} ${code}/XMR (max ${MAX_BETA_TRADE_XMR} XMR; starter <= ${meta.starterLimit})`;
    $("out-receive").textContent = `${fmtXmr12(split.outputs[0].amount).slice(0, 10)} XMR`;
  } catch {
    $("out-rate").textContent = `${formatRate(rateInfo.rate)} ${code}/XMR (max ${MAX_BETA_TRADE_XMR} XMR)`;
    $("out-receive").textContent = "0.000000 XMR";
  }
  renderOracleNote(rateInfo);
  refreshNudgeBanner();
}
function renderRoom(rec) {
  $("room-badge").textContent = `State: ${rec.state}`;
  const backupBox = $("room-onion-backup");
  if (backupBox) backupBox.classList.toggle("hidden", !isOnionHost);
  if ($("room-ceremony")) {
    const c = rec.ceremony || {};
    const lines = [
      `Ceremony Role  : ${c.role || "-"} (index ${c.roleIndex || "-"})`,
      `Ceremony State : ${c.state || "OFFER_ACCEPTED"}`,
      `DKG Group Key  : ${c.groupPubHex ? c.groupPubHex.slice(0, 24) + "..." : "not derived"}`,
      `Deposit Addr   : ${c.depositAddress || "not derived"}`,
      `Signed Tx      : ${c.txidHex ? c.txidHex.slice(0, 24) + "..." : "not built"} (${c.txBytes || 0} B)`,
      `Pre-sign tx_key: ${c.txKeyHex ? c.txKeyHex.slice(0, 16) + "..." : "-"}`,
      `Peers Online   : ${(c.peers || []).length}/2`
    ];
    if (c.sigHex) lines.push(`Last CLSAG     : ${c.sigHex.slice(0, 32)}...`);
    if (c.note) lines.push(c.note);
    $("room-ceremony").textContent = lines.join("\n");
  }
  const feeOut = rec.split.outputs.find((o) => o.role === "PROTOCOL_FEE" || o.role === "ARBITER_FEE");
  const payoutOut = rec.split.outputs.find((o) => o.role === "BUYER_RECIPIENT" || o.role === "MAKER_RECIPIENT");
  const feeRouting = rec.feeRouting === "ARBITER" ? "ARBITER" : "PROTOCOL";
  const feeRoutingLabel = feeRouting === "ARBITER" ? "Arbiter 50 bps dispute fee" : "Protocol 50 bps fee";
  $("room-summary").textContent = [
    `Trade ID       : ${rec.tradeId}`,
    `Topology       : 2-of-3 (Pluggable Arbiter ${rec.arbiterId})`,
    `Fee Rule       : 0.50% (${PROTOCOL_FEE_BPS_NUM} bps, taker pays, 0% maker)`,
    `Fee Routing    : ${feeRouting} (single 50 bps output)`,
    `Deposit Needed : ${fmtXmr12(rec.split.depositRequiredPiconero)} XMR`,
    `Recipient Out  : ${fmtXmr12(payoutOut ? payoutOut.amount : 0n)} XMR`,
    `Fee Amount     : ${fmtXmr12(feeOut ? feeOut.amount : 0n)} XMR`
  ].join("\n");
  if ($("room-payout") && feeOut && payoutOut) {
    const sideRule = rec.side === "MAKER_BUYS_XMR"
      ? "Maker buys XMR / Taker sells XMR: taker deposits P + fee + miner; maker gets exact P"
      : "Maker sells XMR / Taker buys XMR: maker deposits P; taker gets P - fee - miner";
    $("room-payout").textContent = [
      "Pre-sign payout breakdown",
      sideRule,
      `Fee Routing    : ${feeRoutingLabel}`,
      `Fee Amount     : ${fmtXmr12(feeOut.amount)} XMR (${PROTOCOL_FEE_BPS_NUM} bps, taker pays, 0% maker)`,
      `Fee Destination: ${feeOut.address}`,
      `Recipient Out  : ${fmtXmr12(payoutOut.amount)} XMR -> ${payoutOut.address}`,
      `Deposit Needed : ${fmtXmr12(rec.split.depositRequiredPiconero)} XMR`,
      `Miner Fee      : ${fmtXmr12(rec.split.minerFeePiconero)} XMR`
    ].join("\n");
  }
  if ($("room-verify")) {
    if (rec.verificationCode) {
      $("room-verify").textContent = [
        `Fiat receipt code : ${rec.verificationCode}`,
        "Receiver-generated per-trade handshake marker; not payment proof."
      ].join("\n");
      $("room-verify").classList.remove("hidden");
    } else {
      $("room-verify").textContent = "";
      $("room-verify").classList.add("hidden");
    }
  }
  const dkgDone = Boolean(rec.ceremony && rec.ceremony.depositReady && rec.ceremony.depositAddress);
  const awaitDeposit = rec.state === "AWAITING_ONCHAIN_DEPOSIT";
  const canReceipt = ["DEPOSIT_LOCKED_10_CONFS", "FIAT_MARKED_SENT", "DISPUTED"].includes(rec.state);
  const canRelease = rec.state === "FIAT_MARKED_SENT" || rec.state === "DISPUTED";
  const isReceiver = rec.side === "MAKER_BUYS_XMR";
  if ($("room-handshake")) {
    $("room-handshake").classList.toggle("hidden", dkgDone || !awaitDeposit);
    if ($("out-handshake") && rec.outboundPacket) {
      $("out-handshake").textContent = JSON.stringify(rec.outboundPacket, null, 2);
    }
  }
  if ($("wrap-deposit-txid")) $("wrap-deposit-txid").classList.toggle("hidden", !dkgDone || !awaitDeposit);
  $("btn-conf").classList.toggle("hidden", !dkgDone || !awaitDeposit);
  $("btn-paid").classList.toggle("hidden", rec.state !== "DEPOSIT_LOCKED_10_CONFS");
  $("wrap-receipt").classList.toggle("hidden", !canReceipt);
  $("btn-receipt-code").classList.toggle("hidden", !(isReceiver && canReceipt));
  $("btn-dispute").classList.toggle("hidden", !(rec.state === "FIAT_MARKED_SENT" && !rec.disputed));
  $("btn-release").classList.toggle("hidden", !canRelease);
  $("btn-release").textContent = feeRouting === "ARBITER"
    ? "3. Co-Sign 2-of-3 Arbiter Release"
    : "3. Co-Sign 2-of-3 Release";
  if (rec.banner) {
    $("room-pay").textContent = rec.banner;
    $("room-pay").classList.remove("hidden");
  } else {
    $("room-pay").classList.add("hidden");
  }
}
$("sel-lang").onchange = () => loadLocale($("sel-lang").value);
$("tab-take").onclick = () => showView("view-take");
$("tab-make").onclick = () => { showView("view-make"); renderOnboarding(); };
$("btn-gear").onclick = () => showView("view-gear");
$("btn-gear-close").onclick = () => showView("view-take");
$("sel-currency").onchange = syncTakeCurrency;
$("sel-rail").onchange = () => { toggleCustomInputs(); recalcQuote(); };
$("mk-currency").onchange = syncMakeCurrency;
$("mk-rail").onchange = toggleCustomInputs;
if ($("inp-custom-cur")) $("inp-custom-cur").oninput = recalcQuote;
if ($("inp-custom-rate")) $("inp-custom-rate").oninput = recalcQuote;
$("inp-amount").oninput = recalcQuote;
$("adv-net").onchange = refreshNudgeBanner;
$("btn-side-buy").onclick = () => {
  side = "MAKER_SELLS_XMR";
  $("btn-side-buy").classList.add("active");
  $("btn-side-sell").classList.remove("active");
  recalcQuote();
};
$("btn-side-sell").onclick = () => {
  side = "MAKER_BUYS_XMR";
  $("btn-side-sell").classList.add("active");
  $("btn-side-buy").classList.remove("active");
  recalcQuote();
};
$("inp-dest").oninput = async () => {
  const r = await callWorker("FINGERPRINT_ADDR", { address: $("inp-dest").value.trim() });
  if (r.ok) $("out-vault").textContent = `${strings.vault_fp || "Airgapped Vault Fingerprint"}: ${r.fingerprint}`;
};
$("btn-start").onclick = async () => {
  try {
    assertDisjointNodeSets(parseNodeList($("adv-node-a").value), parseNodeList($("adv-node-b").value));
    const raw = $("sel-currency").value;
    const code = activeTakeCurrency();
    const meta = currencyMetaFor(raw);
    const rail = activeTakeRail(meta);
    if ($("sel-rail").value === "CUSTOM" && !cleanCustomRail($("inp-custom-rail")?.value)) {
      throw new Error("ENTER_CUSTOM_PAYMENT_METHOD");
    }
    const amt = Number($("inp-amount").value);
    enforceNpubStarterLimit({
      amount: amt,
      currencyMeta: meta,
      takerSettledTrades: settledTradesCount
    });
    await refreshOracle();
    const rateInfo = quoteRateFor(code, meta);
    const piconero = piconeroForFiat(amt, rateInfo.rate);
    enforceBetaTradeCap({ principalPiconero: piconero });
    const tipBps = PROTOCOL_FEE_BPS_NUM;
    const destAddr = $("inp-dest").value.trim();
    if (!destAddr) throw new Error("ENTER_YOUR_MONERO_ADDRESS");
    if (destAddr === BLOCKED_DONATION_ADDRESS) throw new Error("ENTER_YOUR_OWN_MONERO_ADDRESS");
    const addrCheck = await ceremonySigner("VALIDATE_ADDRESS", { net: 0, address: destAddr });
    if (!addrCheck || !addrCheck.valid) throw new Error("BAD_MAINNET_ADDRESS_CHECKSUM");
    const split = computeProtocolSplit({
      side,
      principalPiconero: piconero,
      recipientAddr: destAddr,
      feeAddress: PROTOCOL_FEE_ADDRESS
    });
    const rnd = new Uint8Array(3);
    crypto.getRandomValues(rnd);
    const tradeId = "TRD-" + bytesToHex(rnd).toUpperCase();
    const arbiterId = $("sel-arbiter").value;
    const arbiter = findArbiter(arbiterId) || arbiterPool()[0];
    const localRole = side === "MAKER_SELLS_XMR" ? ROLE_INDEX.BUYER : ROLE_INDEX.SELLER;
    const receiveAddress = $("inp-dest").value.trim();
    const jitter = await computeCurrencyJitter({
      tradeId,
      baseAmount: amt,
      currencyMeta: meta,
      railMeta: rail
    });
    activeTrade = {
      tradeId,
      code,
      rail,
      winMins: catalog.tiers[rail.tier].defaultWindowMinutes,
      arbiterId: arbiter.id,
      arbiterPubHex: arbiter.pubHex,
      arbiterFeeAddress: arbiter.feeAddress || PROTOCOL_FEE_ADDRESS,
      side,
      tipBps,
      principalPiconero: piconero,
      feeRouting: "PROTOCOL",
      disputed: false,
      verificationCode: null,
      split,
      jitter,
      receiveAddress,
      buyerAddress: localRole === ROLE_INDEX.BUYER ? receiveAddress : "",
      sellerAddress: localRole === ROLE_INDEX.SELLER ? receiveAddress : "",
      localRoomSeedHex: deriveTwoKeyIdentitySplit().ephemeralTradeRoomSeedHex,
      state: "AWAITING_ONCHAIN_DEPOSIT",
      banner: null
    };
    activeTrade.ceremony = {
      role: side === "MAKER_SELLS_XMR" ? "BUYER" : "SELLER",
      roleIndex: localRole,
      state: "OFFER_ACCEPTED",
      depositReady: false,
      peers: []
    };
    try {
      const desk = await import("./lib/arbiter_desk.mjs");
      await desk.buildContractProposal({ activeTrade, nostrPubHex: nostrIdentityPubHex, signer: ceremonySigner });
      activeTrade.banner = "Share your handshake packet with your counterparty. Deposit address unlocks after dual-signed contract + 3-party DKG.";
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
if ($("btn-apply-packet")) {
  $("btn-apply-packet").onclick = async () => {
    try {
      if (!activeTrade) throw new Error("NO_ACTIVE_TRADE");
      const raw = ($("inp-peer-packet").value || "").trim();
      if (!raw) throw new Error("PASTE_PEER_PACKET_REQUIRED");
      const packet = JSON.parse(raw);
      activeTrade.banner = "Co-signing contract and running 3-party DKG over live Nostr relays...";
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
        activeTrade.banner = "Contract half-signed. Send the updated JSON above back to your counterparty to finish co-signing and start DKG.";
      } else {
        activeTrade.banner = `3-party DKG finalized. Fund mainnet deposit address: ${res.ceremony.depositAddress}`;
      }
      $("inp-peer-packet").value = "";
      await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
      renderRoom(activeTrade);
    } catch (err) {
      alert(`Contract / DKG failed: ${String(err && err.message ? err.message : err)}`);
      renderRoom(activeTrade);
    }
  };
}
$("btn-conf").onclick = async () => {
  try {
    if (!activeTrade || !activeTrade.ceremony || !activeTrade.ceremony.depositReady) {
      throw new Error("DKG_NOT_FINALIZED");
    }
    const txid = ($("inp-deposit-txid") ? $("inp-deposit-txid").value : "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error("ENTER_64_HEX_DEPOSIT_TXID");
    activeTrade.banner = "Verifying 10/10 mainnet confirmations and building 16-member RingCT input via Lookup Set A...";
    renderRoom(activeTrade);
    const live = await prepareLiveDepositInput({
      txid,
      viewScalarHex: activeTrade.ceremony.viewScalarHex,
      spendPubHex: activeTrade.ceremony.groupPubHex,
      groupPubHex: activeTrade.ceremony.groupPubHex,
      lookupNodes: parseNodeList($("adv-node-a").value),
      requiredAtomic: activeTrade.split.depositRequiredPiconero,
      minConfirmations: 10,
      signer: ceremonySigner
    });
    activeTrade.depositTxid = live.txid;
    activeTrade.depositInputsHex = live.inputsHex;
    activeTrade.depositAmountAtomic = live.amountAtomic;
    activeTrade.depositConfirmations = live.confirmations;
    activatePaymentWindow(activeTrade, Math.floor(Date.now() / 1000), activeTrade.winMins);
    const memoPart = activeTrade.jitter.memoCode
      ? `Reference Code: [${activeTrade.jitter.memoCode}]`
      : "No memo needed (verify via native receipt ID)";
    activeTrade.banner = `Deposit verified (${live.confirmations} confs, ${fmtXmr12(BigInt(live.amountAtomic))} XMR). Send EXACT ${activeTrade.jitter.exactAmountToSend} ${activeTrade.code} via ${activeTrade.rail.name} | ${memoPart}`;
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
  } catch (err) {
    alert(`Deposit verification failed: ${String(err && err.message ? err.message : err)}`);
    renderRoom(activeTrade);
  }
};
$("inp-receipt").onchange = async (ev) => {
  const file = ev.target.files && ev.target.files[0];
  if (!file || !activeTrade) return;
  const code = $("inp-verify-code").value.trim().toUpperCase() || activeTrade.verificationCode || null;
  const res = await watermarkAndCompressReceiptImage(file, activeTrade.tradeId, {
    verificationCode: code
  });
  $("out-watermark").textContent = `Watermarked (${Math.round(res.byteLength / 1024)} KB): ${res.stamp}`;
};
$("btn-paid").onclick = async () => {
  markPaymentSentAndLockCancel(activeTrade, Math.floor(Date.now() / 1000));
  activeTrade.banner = "Payment marked sent. Seller timeout cancel is now LOCKED.";
  await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
  renderRoom(activeTrade);
};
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
$("btn-release").onclick = async () => {
  const check = await callWorker("SIGN_RELEASE_CHECK");
  if (!check.ok) {
    return alert(`2-of-3 wasm signer unavailable: ${check.error || "self-test failed"}`);
  }
  try {
    const payoutReview = async (p) => {
      const label = p.feeRouting === "ARBITER" ? "ARBITER (50 bps dispute fee)" : "PROTOCOL (50 bps fee)";
      const lines = [
        "Pre-sign payout review (fee destination locked in txLockDigest v2)",
        `Trade ID       : ${p.tradeId}`,
        `Signer Role    : ${p.role}`,
        `Fee Routing    : ${label}`,
        `Fee Amount     : ${fmtXmr12(p.feeAmount)} XMR (${p.feeBps} bps)`,
        `Fee Destination: ${p.feeAddress}`,
        `Recipient      : ${p.recipient}`,
        `Principal      : ${fmtXmr12(p.principal)} XMR`,
        `Miner Fee      : ${fmtXmr12(p.minerFee)} XMR`,
        `txLockDigest   : ${p.txLockDigestHex}`
      ].join("\n");
      $("room-payout").textContent = lines;
      if (typeof globalThis.confirm === "function" && !globalThis.confirm(lines)) {
        throw new Error("PAYOUT_REVIEW_REJECTED");
      }
    };
    const isDispute = activeTrade.feeRouting === "ARBITER";
    activeTrade.banner = isDispute
      ? "Running Slot #3 DKG and signed release over live Nostr relays (chosen party + ARBITER)…"
      : "Running Slot #3 DKG and signed release over live Nostr relays (BUYER + SELLER; ARBITER offline)…";
    renderRoom(activeTrade);
    const t0 = Date.now();
    const desk = await import("./lib/arbiter_desk.mjs");
    const res = await desk.runRelease({
      activeTrade,
      signer: ceremonySigner,
      relays: relayList(),
      onPayoutReview: payoutReview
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
      txKeyHex: (res.txKeys && res.txKeys[0]) || null,
      ms: Date.now() - t0,
      note: `Broadcast via ${bc.broadcastNode} (${bc.mode}, ${Date.now() - t0} ms).`
    };
    activeTrade.state = "RELEASED_2_OF_3";
    activeTrade.banner = `2-of-3 tx broadcast (${bc.mode}): ${res.txBytes} B, txid ${res.txidHex.slice(0, 16)}... via ${bc.broadcastNode}.`;
    settledTradesCount += 1;
    lsSet("xmr_settled_count", String(settledTradesCount));
    await journal.saveCheckpoint(activeTrade.tradeId, "CLOSED", activeTrade);
    renderRoom(activeTrade);
    refreshNudgeBanner();
    renderOnboarding();
  } catch (err) {
    alert(`Ceremony failed: ${String(err && err.message ? err.message : err)}`);
    renderRoom(activeTrade);
  }
};
$("btn-close-room").onclick = async () => {
  if (activeTrade) await journal.clearTrade(activeTrade.tradeId);
  activeTrade = null;
  showView("view-take");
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
    const blob = new Blob([JSON.stringify(box)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `monerosouk-trade-${activeTrade.tradeId}.backup.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    $("out-room-backup").textContent = `Encrypted backup exported: ${anchor.download}`;
  } catch (err) {
    $("out-room-backup").textContent = `Backup failed: ${String(err && err.message ? err.message : err)}`;
  }
};
$("btn-dispute").onclick = async () => {
  try {
    if (!activeTrade) return;
    const principal = activeTrade.principalPiconero;
    if (!principal) throw new Error("MISSING_PRINCIPAL_PICONERO");
    const payoutOut = activeTrade.split.outputs.find((o) => o.role === "BUYER_RECIPIENT" || o.role === "MAKER_RECIPIENT");
    if (!payoutOut) throw new Error("MISSING_RECIPIENT_ADDRESS");
    const arb = findArbiter(activeTrade.arbiterId);
    const arbiterFeeAddress = (arb && arb.feeAddress) || PROTOCOL_FEE_ADDRESS;
    activeTrade.split = computeArbiterDisputeSplit({
      side: activeTrade.side,
      principalPiconero: principal,
      recipientAddr: payoutOut.address,
      arbiterFeeAddress
    });
    activeTrade.feeRouting = "ARBITER";
    activeTrade.disputed = true;
    activeTrade.state = "DISPUTED";
    activeTrade.banner = `Dispute opened: disputed release routes the full 0.50% fee directly to arbiter ${activeTrade.arbiterId}. Release now requires the arbiter co-sign.`;
    await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
    try {
      const desk = await import("./lib/arbiter_desk.mjs");
      await desk.sendDisputeTicket({ activeTrade, signer: ceremonySigner, relays: relayList(), signDigest: signWorkerDigest });
    } catch (err) {
      activeTrade.banner += ` Ticket send failed: ${String(err && err.message ? err.message : err)}`;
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
$("btn-publish").onclick = async () => {
  try {
    if (!nostrIdentityPubHex) throw new Error("NOSTR_IDENTITY_NOT_READY");
    const min = Number($("mk-min").value || 0);
    const max = Number($("mk-max").value || 0);
    if (!(min > 0) || !(max >= min)) throw new Error("INVALID_OFFER_RANGE");
    const arb = findArbiter($("sel-arbiter").value) || arbiterPool()[0];
    const rnd = new Uint8Array(6);
    crypto.getRandomValues(rnd);
    const mkCur = $("mk-currency").value === "CUSTOM" ? cleanTicker($("mk-custom-cur")?.value) : $("mk-currency").value;
    const mkCustomRail = cleanCustomRail($("mk-custom-rail")?.value);
    if ($("mk-rail").value === "CUSTOM" && !mkCustomRail) throw new Error("ENTER_CUSTOM_PAYMENT_METHOD");
    const mkRail = $("mk-rail").value === "CUSTOM" ? `CUSTOM:${mkCustomRail}` : $("mk-rail").value;
    const template = buildOfferEventTemplate({
      offerId: "OFF-" + bytesToHex(rnd).toUpperCase(),
      side: $("mk-side").value,
      currency: mkCur,
      rail: mkRail,
      amountMin: min,
      amountMax: max,
      arbiterPubHex: arb ? arb.pubHex : ""
    });
    const res = await publishNostrTemplate(template);
    $("out-offer-status").textContent = `Offer ${res.event.id.slice(0, 16)}... sent to ${res.relaysSent}/${res.relaysTotal} relay sockets.`;
  } catch (err) {
    $("out-offer-status").textContent = `Offer publish failed: ${String(err && err.message ? err.message : err)}`;
  }
};
$("btn-arbiter-profile").onclick = async () => {
  try {
    if (!nostrIdentityPubHex) throw new Error("NOSTR_IDENTITY_NOT_READY");
    const { state } = onboardingState();
    if (!state.eligible) throw new Error(`ONBOARDING_INCOMPLETE: ${state.missing.join(", ")}`);
    const fee = $("ob-fee-address").value.trim() || PROTOCOL_FEE_ADDRESS;
    if (!isMainnetAddress(fee)) throw new Error("BAD_ARBITER_FEE_ADDRESS");
    const feeCheck = await ceremonySigner("VALIDATE_ADDRESS", { net: 0, address: fee });
    if (!feeCheck || !feeCheck.valid) throw new Error("BAD_ARBITER_FEE_ADDRESS");
    const template = buildArbiterProfileTemplate({
      arbiterId: "arb-" + nostrIdentityPubHex.slice(0, 8),
      pubHex: nostrIdentityPubHex,
      networks: ["mainnet"],
      bondPolicy: "none-beta",
      rails: ["*"],
      feeAddress: fee
    });
    const res = await publishNostrTemplate(template);
    $("out-arbiter-profile").textContent = `Profile ${res.event.id.slice(0, 16)}... sent to ${res.relaysSent}/${res.relaysTotal} relay sockets. Medal preview: ${state.medal || "none yet"}.`;
  } catch (err) {
    $("out-arbiter-profile").textContent = `Profile publish failed: ${String(err && err.message ? err.message : err)}`;
  }
};
$("btn-reveal-words").onclick = async () => {
  const res = await callWorker("EXPORT_BACKUP");
  if (res.ok) {
    const { seedHexToMnemonic } = await import("./lib/seed_backup.mjs");
    const mnemonic = await seedHexToMnemonic(res.seedHex);
    lsSet("xmr_seed_backed_up", "1");
    $("box-words").textContent = `24 Words: ${mnemonic}\nPublic ID: ${res.repPubHex}`;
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
    $("box-words").textContent = `Restored Vault: ${res.repPubHex}\nVault Fingerprint: ${res.vaultFingerprint}`;
    $("box-words").classList.remove("hidden");
    $("inp-restore-words").value = "";
  } catch (err) {
    $("box-words").textContent = `Restore failed: ${String(err && err.message ? err.message : err)}`;
    $("box-words").classList.remove("hidden");
  }
};
$("btn-refresh-offers").onclick = async () => {
  try {
    const relays = relayList();
    const filter = buildLowDataOfferFilter({ currency: activeTakeCurrency(), limit: 50 });
    $("offer-list").textContent = `Querying ${relays.length} relay(s), limit ${filter.limit}, closes on EOSE...`;
    const events = await fetchOffersOnceLowData({ relays, filter, verifyEvent: verifyNostrEvent });
    const offers = await mergeVerifiedOfferBook(events, { verifyEvent: verifyNostrEvent, limit: 50 });
    renderOfferBook(offers);
  } catch (err) {
    $("offer-list").textContent = `Offer fetch failed: ${String(err && err.message ? err.message : err)}`;
  }
};
let appBooted = false;
async function verifyNostrEvent(ev) {
  return verifySignedNostrEvent(ev, ceremonySigner);
}
async function loadArbiterDirectory() {
  const relays = relayList();
  if (!relays.length) return;
  const client = new NostrRelayClient({ relays });
  try {
    const profileEvents = await client.queryOnce({
      filter: { kinds: [30078], "#t": ["monerosouk-v1"], limit: 50 },
      timeoutMs: 2500
    });
    const vouchEvents = await client.queryOnce({
      filter: { authors: [BOOTSTRAP_OWNER_PUBKEY], kinds: [8, 30008], limit: 50 },
      timeoutMs: 2500
    });
    const minListCreatedAt = Number(lsGet("xmr_arbiter_list_ts") || 0);
    const profiles = await filterVouchedArbiters({
      profiles: profileEvents,
      events: vouchEvents,
      verifyEvent: verifyNostrEvent,
      minListCreatedAt
    });
    const maxAllowedTs = Math.floor(Date.now() / 1000) + 600;
    let maxListTs = minListCreatedAt;
    for (const ev of vouchEvents) {
      if (
        ev &&
        ev.kind === 30008 &&
        String(ev.pubkey || "").toLowerCase() === BOOTSTRAP_OWNER_PUBKEY &&
        Number(ev.created_at || 0) <= maxAllowedTs &&
        Number(ev.created_at || 0) > maxListTs &&
        (await verifyNostrEvent(ev))
      ) {
        maxListTs = Number(ev.created_at);
      }
    }
    if (maxListTs > minListCreatedAt) lsSet("xmr_arbiter_list_ts", String(maxListTs));
    arbiterDirectory = profiles;
    syncTakeCurrency();
  } catch (_) {
  } finally {
    client.close();
  }
}
let arbiterPortalMod = null;
async function openArbiterRoute() {
  const hash = location.hash || "";
  if (!gateDismissed || !hash.startsWith("#arbiter")) return;
  if (!arbiterPortalMod) arbiterPortalMod = await import("./lib/arbiter_portal.mjs");
  showView("view-arbiter");
  await arbiterPortalMod.mountArbiterPortal({
    root: $("arbiter-root"),
    route: hash,
    signer: ceremonySigner,
    derivePubkey: async (skHex) => (await ceremonySigner("SECP_XONLY_PUB", { skHex })).pubHex,
    ensureSigner: async () => {
      if (!wasmInfo || !wasmInfo.ready) await initSignerWasm();
      return wasmInfo;
    },
    relays: relayList,
    verifyEvent: verifyNostrEvent,
    t: (key, fallback) => strings[key] || fallback || key,
    verifyDeposit: async ({ trade, contract, ticket }) => {
      const txid = String(ticket.depositTxid || "").trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(txid)) throw new Error("DISPUTE_DEPOSIT_TXID_REQUIRED");
      const live = await prepareLiveDepositInput({
        txid,
        viewScalarHex: trade.ceremony.viewScalarHex,
        spendPubHex: trade.ceremony.groupPubHex,
        groupPubHex: trade.ceremony.groupPubHex,
        lookupNodes: parseNodeList($("adv-node-a").value),
        requiredAtomic: BigInt(contract.amountAtomic),
        minConfirmations: 10,
        signer: ceremonySigner
      });
      return { ...live, contractDigestHex: trade.contractDigestHex };
    },
    broadcastTx: ({ txHex, txid }) => broadcastSignedTx({
      txHex,
      txid,
      broadcastNodes: parseNodeList($("adv-node-b").value),
      verifyNodes: parseNodeList($("adv-node-a").value),
      isOnion: isOnionHost
    }),
    onPublished: () => { void loadArbiterDirectory(); }
  });
}
async function bootApp() {
  if (appBooted) return;
  appBooted = true;
  await initSignerWasm();
  await ensureSignerAbi();
  await loadNostrIdentity();
  void loadArbiterDirectory();
  const fp = await callWorker("FINGERPRINT_ADDR", { address: $("inp-dest").value.trim() });
  if (fp.ok) $("out-vault").textContent = `${strings.vault_fp || "Airgapped Vault Fingerprint"}: ${fp.fingerprint}`;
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
  if (location.hash.startsWith("#arbiter")) void openArbiterRoute();
}
$("btn-warn-continue").onclick = enterApp;
$("btn-arbiter-login").onclick = () => {
  if (location.hash === "#arbiter") void openArbiterRoute();
  else location.hash = "#arbiter";
};
$("btn-arbiter-close").onclick = () => {
  history.replaceState(null, "", location.pathname + location.search);
  showView("view-take");
};
window.addEventListener("hashchange", () => {
  if (location.hash.startsWith("#arbiter")) void openArbiterRoute();
});
(async () => {
  if (isOnionHost) {
    $("view-warn").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
  }
  const nodeSets = nodeSetsForHost(location.hostname);
  $("adv-node-a").value = nodeSets.lookup.map((n) => n.url).join(", ");
  $("adv-node-b").value = nodeSets.broadcast.map((n) => n.url).join(", ");
  $("adv-relays").value = relayDefaultsForHost(location.hostname).join("\n");
  $("adv-net").value = isOnionHost ? "tor_vpn" : "clearnet";
  const railsRes = await fetch("./data/rails.json");
  catalog = await railsRes.json();
  await loadLocale("en");
  populateCurrencies();
  if (isOnionHost) {
    enterApp();
    return;
  }
})();
