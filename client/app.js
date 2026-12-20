// Zero-Dependency 3-Screen Mobile Controller (strict textContent, IndexedDB-resumable)
import {
  PICONERO,
  fmtXmr12,
  computeProtocolSplit,
  PROTOCOL_FEE_BPS_NUM,
  PROTOCOL_FEE_ADDRESS,
  computeCurrencyJitter,
  enforceNpubStarterLimit,
  activatePaymentWindow,
  markPaymentSentAndLockCancel,
  Pluggable2of3Session,
  evaluateDelayedPrivacyNudges
} from "./lib/protocol.mjs";
import { buildLowDataOfferFilter, fetchOffersOnceLowData, deriveTwoKeyIdentitySplit } from "./lib/nostr_client.mjs";
import { NostrRelayClient, relayDefaultsForHost } from "./lib/nostr_transport.mjs";
import { assertDisjointNodeSets } from "./lib/rpc_guard.mjs";
import { nodeSetsForHost, parseNodeList } from "./lib/node_pools.mjs";
import { CrashSafeJournal } from "./lib/storage_idb.mjs";
import {
  runThreePartyTxCeremony,
  ROLE_INDEX
} from "./lib/trade_room.mjs";
import { watermarkAndCompressReceiptImage } from "./lib/watermark.mjs";
import { bytesToHex } from "./lib/ed25519.mjs";

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("./sw.js").catch(() => {});
}

const worker = new Worker("./vault-worker.js", { type: "module" });
const journal = new CrashSafeJournal();
const pendingWorker = new Map();
let workerSeq = 0;

let catalog = null;
let strings = {};
let side = "MAKER_SELLS_XMR";
let activeSession = null;
let activeTrade = null;
let settledTradesCount = Number(localStorage.getItem("xmr_settled_count") || 0);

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

// Main thread fetches the wasm bytes (the worker has fetch deleted on boot)
// and hands them over; instantiate + self-test run inside the airgapped worker.
async function initSignerWasm() {
  try {
    const res = await fetch("./monero_2of3.wasm");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const bytes = await res.arrayBuffer();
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
  const bind = [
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
    hasBackedUpSeed: localStorage.getItem("xmr_seed_backed_up") === "1"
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
  }
  syncTakeCurrency();
  syncMakeCurrency();
}

function syncTakeCurrency() {
  const code = $("sel-currency").value;
  const meta = catalog.currencies[code];
  $("sel-rail").textContent = "";
  for (const r of meta.rails) {
    const o = document.createElement("option");
    o.value = r.id;
    o.textContent = r.name;
    $("sel-rail").appendChild(o);
  }
  $("sel-arbiter").textContent = "";
  const matchingArbs = catalog.defaultArbiters.filter((a) => a.currencies.includes(code));
  for (const a of matchingArbs) {
    const o = document.createElement("option");
    o.value = a.id;
    o.textContent = `${a.label} [${a.id}]`;
    $("sel-arbiter").appendChild(o);
  }
  $("inp-amount").value = String(Math.min(meta.starterLimit, meta.maxTrade));
  recalcQuote();
}

function syncMakeCurrency() {
  const meta = catalog.currencies[$("mk-currency").value];
  $("mk-rail").textContent = "";
  for (const r of meta.rails) {
    const o = document.createElement("option");
    o.value = r.id;
    o.textContent = r.name;
    $("mk-rail").appendChild(o);
  }
}

function recalcQuote() {
  const code = $("sel-currency").value;
  const meta = catalog.currencies[code];
  const railId = $("sel-rail").value;
  const rail = meta.rails.find((r) => r.id === railId) || meta.rails[0];
  const tier = catalog.tiers[rail.tier];
  const winMins = tier.defaultWindowMinutes;
  $("out-window").textContent = winMins >= 1440 ? `${Math.round(winMins / 1440)} days` : `${winMins} min`;

  const amt = Number($("inp-amount").value || 0);
  const xmrFloat = amt > 0 ? amt / meta.sampleRate : 0;
  const piconero = BigInt(Math.max(50_000_000, Math.round(xmrFloat * 1e6) * 1_000_000));

  try {
    const split = computeProtocolSplit({
      side,
      principalPiconero: piconero,
      recipientAddr: $("inp-dest").value.trim(),
      feeAddress: PROTOCOL_FEE_ADDRESS
    });
    $("out-rate").textContent = `${meta.sampleRate} ${code}/XMR (Starter <= ${meta.starterLimit})`;
    $("out-receive").textContent = `${fmtXmr12(split.outputs[0].amount).slice(0, 10)} XMR`;
  } catch {
    $("out-receive").textContent = "0.000000 XMR";
  }
  refreshNudgeBanner();
}

function renderRoom(rec) {
  $("room-badge").textContent = `State: ${rec.state}`;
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
  const feeOut = rec.split.outputs.find((o) => o.role === "PROTOCOL_FEE");
  const payoutOut = rec.split.outputs.find((o) => o.role !== "PROTOCOL_FEE");
  const feeRouting = rec.feeRouting === "ARBITER" ? "ARBITER" : "PROTOCOL";
  const feeRoutingLabel = feeRouting === "ARBITER" ? "Arbiter 50 bps dispute fee" : "Protocol 50 bps fee";
  $("room-summary").textContent = [
    `Trade ID       : ${rec.tradeId}`,
    `Topology       : 2-of-3 (Pluggable Arbiter ${rec.arbiterId})`,
    `Protocol Fee   : 0.50% (${PROTOCOL_FEE_BPS_NUM} bps, taker pays, 0% maker)`,
    `Fee Routing    : ${feeRouting} (single 50 bps output)`,
    `Deposit Needed : ${fmtXmr12(rec.split.depositRequiredPiconero)} XMR`,
    `Recipient Out  : ${fmtXmr12(rec.split.outputs[0].amount)} XMR`,
    `Protocol Fee   : ${fmtXmr12(rec.split.protocolFeePiconero)} XMR`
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

  $("btn-conf").classList.toggle("hidden", rec.state !== "AWAITING_ONCHAIN_DEPOSIT");
  $("btn-paid").classList.toggle("hidden", rec.state !== "DEPOSIT_LOCKED_10_CONFS");
  $("wrap-receipt").classList.toggle("hidden", rec.state !== "DEPOSIT_LOCKED_10_CONFS");
  $("btn-release").classList.toggle("hidden", rec.state !== "FIAT_MARKED_SENT");

  if (rec.banner) {
    $("room-pay").textContent = rec.banner;
    $("room-pay").classList.remove("hidden");
  } else {
    $("room-pay").classList.add("hidden");
  }
}

$("sel-lang").onchange = () => loadLocale($("sel-lang").value);
$("tab-take").onclick = () => showView("view-take");
$("tab-make").onclick = () => showView("view-make");
$("btn-gear").onclick = () => showView("view-gear");
$("btn-gear-close").onclick = () => showView("view-take");
$("sel-currency").onchange = syncTakeCurrency;
$("sel-rail").onchange = recalcQuote;
$("mk-currency").onchange = syncMakeCurrency;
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
  if (r.ok) $("out-vault").textContent = `Airgapped Vault Fingerprint: ${r.fingerprint}`;
};

$("btn-start").onclick = async () => {
  try {
    assertDisjointNodeSets(parseNodeList($("adv-node-a").value), parseNodeList($("adv-node-b").value));
    const code = $("sel-currency").value;
    const meta = catalog.currencies[code];
    const rail = meta.rails.find((r) => r.id === $("sel-rail").value) || meta.rails[0];
    const amt = Number($("inp-amount").value);

    enforceNpubStarterLimit({
      amount: amt,
      currencyMeta: meta,
      takerSettledTrades: settledTradesCount
    });

    const piconero = BigInt(Math.round((amt / meta.sampleRate) * 1e6)) * 1_000_000n;
    const tipBps = PROTOCOL_FEE_BPS_NUM;
    const split = computeProtocolSplit({
      side,
      principalPiconero: piconero,
      recipientAddr: $("inp-dest").value.trim(),
      feeAddress: PROTOCOL_FEE_ADDRESS
    });

    const rnd = new Uint8Array(3);
    crypto.getRandomValues(rnd);
    const tradeId = "TRD-" + bytesToHex(rnd).toUpperCase();
    const arbiterId = $("sel-arbiter").value;
    activeSession = new Pluggable2of3Session(tradeId, arbiterId);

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
      arbiterId,
      side,
      tipBps,
      feeRouting: "PROTOCOL",
      split,
      jitter,
      // Fresh per-trade room key, separate from the persistent reputation key.
      ephemeralRoomSeedHex: deriveTwoKeyIdentitySplit().ephemeralTradeRoomSeedHex,
      state: "AWAITING_ONCHAIN_DEPOSIT",
      banner: null
    };

    // First pass: the browser tab is one role; peer room keys arrive over the
    // relay once OFFER_ACCEPTED exchanges them. Until then the room shows
    // OFFER_ACCEPTED and the local ceremony demo is available.
    activeTrade.ceremony = {
      role: side === "MAKER_SELLS_XMR" ? "BUYER" : "SELLER",
      roleIndex: side === "MAKER_SELLS_XMR" ? ROLE_INDEX.BUYER : ROLE_INDEX.SELLER,
      state: "OFFER_ACCEPTED",
      peers: []
    };

    await journal.saveCheckpoint(tradeId, activeTrade.state, activeTrade);
    renderRoom(activeTrade);
    showView("view-room");
  } catch (err) {
    alert(err.message);
  }
};

$("btn-conf").onclick = async () => {
  activatePaymentWindow(activeTrade, Math.floor(Date.now() / 1000), activeTrade.winMins);
  const memoPart = activeTrade.jitter.memoCode
    ? `Reference Code: [${activeTrade.jitter.memoCode}]`
    : "No memo needed (verify via native receipt ID)";
  activeTrade.banner = `Send EXACT ${activeTrade.jitter.exactAmountToSend} ${activeTrade.code} via ${activeTrade.rail.name} | ${memoPart}`;
  await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
  renderRoom(activeTrade);
};

$("inp-receipt").onchange = async (ev) => {
  const file = ev.target.files && ev.target.files[0];
  if (!file || !activeTrade) return;
  const res = await watermarkAndCompressReceiptImage(file, activeTrade.tradeId);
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
  const liveTransports = [];
  try {
    const payoutReview = async (p) => {
      const label = p.feeRouting === "ARBITER" ? "ARBITER (50 bps dispute fee)" : "PROTOCOL (50 bps fee)";
      const lines = [
        "Pre-sign payout review — fee destination locked in txLockDigest v2",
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
    activeTrade.banner = "Running 2-of-3 DKG, address encoding, tx build + CLSAG over live Nostr relays (BUYER + SELLER; ARBITER offline)…";
    renderRoom(activeTrade);
    const t0 = Date.now();
    const recipient = activeTrade.split.outputs.find((o) => o.role !== "PROTOCOL_FEE")?.address;
    if (!recipient) throw new Error("MISSING_RECIPIENT_ADDRESS");
    const relays = $("adv-relays").value.split(/\s+/).map((s) => s.trim()).filter(Boolean).slice(0, 5);
    const useLive = relays.length > 0 && typeof WebSocket === "function";
    const res = await runThreePartyTxCeremony({
      signer: ceremonySigner,
      tradeId: activeTrade.tradeId,
      coalition: [ROLE_INDEX.BUYER, ROLE_INDEX.SELLER],
      recipient,
      tipBps: PROTOCOL_FEE_BPS_NUM,
      tip: PROTOCOL_FEE_ADDRESS,
      feeRouting: activeTrade.feeRouting || "PROTOCOL",
      inputSeed: Date.now(),
      onPayoutReview: payoutReview,
      transportFactory: useLive
        ? () => {
            const t = new NostrRelayClient({ relays });
            liveTransports.push(t);
            return t;
          }
        : null
    });
    if (!res.groupPubsAgree || !res.txidAgree || !res.depositAddressesAgree) {
      return alert("2-of-3 ceremony produced mismatched groups or txids");
    }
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
      note: `Live Nostr 3-party demo over synthetic ring (${Date.now() - t0} ms). Not broadcastable: needs chain get_outs + a local scan for live inputs.`
    };
    activeTrade.state = "RELEASED_2_OF_3";
    activeTrade.banner = `2-of-3 signed tx assembled: ${res.txBytes} B, txid ${res.txidHex.slice(0, 16)}..., ${Date.now() - t0} ms. Real broadcast still needs chain-supplied inputs.`;
    settledTradesCount += 1;
    localStorage.setItem("xmr_settled_count", String(settledTradesCount));
    await journal.saveCheckpoint(activeTrade.tradeId, "CLOSED", activeTrade);
    renderRoom(activeTrade);
    refreshNudgeBanner();
  } catch (err) {
    alert(`Ceremony failed: ${String(err && err.message ? err.message : err)}`);
    renderRoom(activeTrade);
  } finally {
    for (const t of liveTransports) t.close();
  }
};

$("btn-close-room").onclick = async () => {
  if (activeTrade) await journal.clearTrade(activeTrade.tradeId);
  activeTrade = null;
  showView("view-take");
};

$("btn-publish").onclick = async () => {
  const payload = {
    side: $("mk-side").value,
    currency: $("mk-currency").value,
    rail: $("mk-rail").value,
    pricingMode: $("mk-mode").value,
    marginBps: Number($("mk-margin").value || 0),
    floorOrCeiling: $("mk-floor").value ? Number($("mk-floor").value) : null
  };
  const sig = await callWorker("SIGN_TRANSCRIPT", { canonicalJson: JSON.stringify(payload) });
  if (sig.ok) {
    alert(`Signed resting offer locally (0 XMR locked, 0.50% taker-pays protocol fee at match; 0% maker fee). Key: ${sig.repPubHex.slice(0, 16)}...`);
    showView("view-take");
  }
};

$("btn-reveal-words").onclick = async () => {
  const res = await callWorker("EXPORT_BACKUP");
  if (res.ok) {
    localStorage.setItem("xmr_seed_backed_up", "1");
    $("box-words").textContent = `12 Words: ${res.recoveryWords12}\nPublic ID: ${res.repPubHex}`;
    $("box-words").classList.toggle("hidden");
  }
};

$("btn-refresh-offers").onclick = async () => {
  try {
    const relays = $("adv-relays").value.split(/\s+/).map((s) => s.trim()).filter(Boolean).slice(0, 5);
    const filter = buildLowDataOfferFilter({ currency: $("sel-currency").value, limit: 50 });
    $("offer-list").textContent = `Querying ${relays.length} relay(s), limit ${filter.limit}, closes on EOSE...`;
    const events = await fetchOffersOnceLowData({ relays, filter });
    if (!events.length) {
      $("offer-list").textContent = "No resting offers returned (or relays unreachable).";
      return;
    }
    const lines = events.slice(0, 10).map((ev) => {
      const when = new Date((ev.created_at || 0) * 1000).toISOString().slice(0, 16);
      return `${ev.kind} ${String(ev.pubkey || "").slice(0, 12)}.. ${when} ${String(ev.id || "").slice(0, 10)}..`;
    });
    $("offer-list").textContent = `${events.length} offer event(s):\n` + lines.join("\n");
  } catch (err) {
    $("offer-list").textContent = `Offer fetch failed: ${String(err && err.message ? err.message : err)}`;
  }
};

let appBooted = false;

async function bootApp() {
  if (appBooted) return;
  appBooted = true;
  await initSignerWasm();

  const fp = await callWorker("FINGERPRINT_ADDR", { address: $("inp-dest").value.trim() });
  if (fp.ok) $("out-vault").textContent = `Airgapped Vault Fingerprint: ${fp.fingerprint}`;

  const recoverable = await journal.listActiveTrades();
  if (recoverable.length > 0) {
    activeTrade = recoverable[0].snapshot;
    renderRoom(activeTrade);
    showView("view-room");
  }
}

function enterApp() {
  $("view-warn").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  showView("view-take");
  void bootApp();
}

$("btn-warn-continue").onclick = enterApp;

(async () => {
  const nodeSets = nodeSetsForHost(location.hostname);
  $("adv-node-a").value = nodeSets.lookup.map((n) => n.url).join(", ");
  $("adv-node-b").value = nodeSets.broadcast.map((n) => n.url).join(", ");
  $("adv-relays").value = relayDefaultsForHost(location.hostname).join("\n");
  const railsRes = await fetch("./data/rails.json");
  catalog = await railsRes.json();
  await loadLocale("en");
  populateCurrencies();

  if (location.hostname.endsWith(".onion")) {
    enterApp();
    return;
  }
})();
