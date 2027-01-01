import { sha256, bytesToHex, utf8Bytes } from "./ed25519.mjs";
export const OFFER_NAMESPACE = "monerosouk-v1";
export const KIND_RESTING_OFFER = 30078;
export const KIND_P2P_ORDER = 38383;
export const KIND_ARBITER_PROFILE = 30078;
export const CLEARNET_RELAYS = [
  "wss://transport.monerosouk.com",
  "wss://relay.monostr.com",
  "wss://relay.primal.net",
  "wss://nos.lol",
  "wss://relay.damus.io"
];
export const TOR_RELAYS = [
  "ws://i3shdwlvnapgyl4vd4g3qm35tbmteor3khwcjhbfejpfvtuanketjiid.onion",
  "wss://transport.monerosouk.com",
  "wss://relay.monostr.com",
  "wss://relay.primal.net",
  "wss://nos.lol",
  "wss://relay.damus.io"
];
export function relayDefaultsForHost(hostname = "") {
  return String(hostname).toLowerCase().endsWith(".onion") ? TOR_RELAYS : CLEARNET_RELAYS;
}
function randomHex32() {
  const b = new Uint8Array(32);
  globalThis.crypto.getRandomValues(b);
  return bytesToHex(b);
}
export async function signNostrEvent({ event, skHex, signer }) {
  if (!signer) throw new Error("NOSTR_SIGNER_REQUIRED");
  if (!event || typeof event.kind !== "number" || typeof event.content !== "string") {
    throw new Error("NOSTR_BAD_EVENT");
  }
  const tags = Array.isArray(event.tags) ? event.tags : [];
  const created_at = Number.isInteger(event.created_at)
    ? event.created_at
    : Math.floor(Date.now() / 1000);
  const pubkey = event.pubkey || (await signer("SECP_XONLY_PUB", { skHex })).pubHex;
  const id = bytesToHex(
    await sha256(utf8Bytes(JSON.stringify([0, pubkey, created_at, event.kind, tags, event.content])))
  );
  const sig = (await signer("BIP340_SIGN", {
    skHex,
    msgHex: id,
    auxHex: randomHex32()
  })).sigHex;
  return { ...event, pubkey, created_at, tags, id, sig };
}
export async function computeNostrEventId(ev) {
  if (!ev || typeof ev !== "object") throw new Error("NOSTR_BAD_EVENT");
  const pubkey = String(ev.pubkey || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pubkey)) throw new Error("NOSTR_BAD_PUBKEY");
  if (!Number.isInteger(ev.created_at) || !Number.isInteger(ev.kind)) throw new Error("NOSTR_BAD_EVENT");
  if (!Array.isArray(ev.tags) || typeof ev.content !== "string") throw new Error("NOSTR_BAD_EVENT");
  return bytesToHex(
    await sha256(utf8Bytes(JSON.stringify([0, pubkey, ev.created_at, ev.kind, ev.tags, ev.content])))
  );
}
export async function verifyNostrEvent(ev, signer) {
  try {
    if (!ev || typeof signer !== "function") return false;
    const id = String(ev.id || "").toLowerCase();
    const pubkey = String(ev.pubkey || "").toLowerCase();
    const sig = String(ev.sig || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(id) || !/^[0-9a-f]{64}$/.test(pubkey) || !/^[0-9a-f]{128}$/.test(sig)) {
      return false;
    }
    const expectedId = await computeNostrEventId({ ...ev, pubkey });
    if (expectedId !== id) return false;
    const r = await signer("BIP340_VERIFY", { pubHex: pubkey, msgHex: expectedId, sigHex: sig });
    return Boolean(r && r.valid === true);
  } catch (_) {
    return false;
  }
}
export function buildOfferEventTemplate({
  offerId,
  side,
  currency,
  rail,
  amountMin,
  amountMax,
  arbiterPubHex,
  fee = "1.00% taker / 0% maker"
}) {
  if (!offerId || !side || !currency) throw new Error("OFFER_MISSING_FIELDS");
  return {
    kind: KIND_RESTING_OFFER,
    tags: [
      ["d", `${OFFER_NAMESPACE}:offer:${offerId}`],
      ["t", OFFER_NAMESPACE],
      ["type", "offer"],
      ["s", String(side)],
      ["side", String(side)],
      ["c", String(currency).toUpperCase()],
      ["rail", String(rail || "")],
      ["min", String(amountMin || "")],
      ["max", String(amountMax || "")],
      ["arbiter", String(arbiterPubHex || "")],
      ["fee", fee]
    ],
    content: JSON.stringify({ offerId, side, currency, rail, amountMin, amountMax, arbiterPubHex, fee })
  };
}
export function buildNip69OrderTemplate({
  offerId,
  side,
  currency,
  rails = [],
  amountMin,
  amountMax,
  minXmr = null,
  maxXmr = null,
  marginBps = 0,
  pricingMode = "FLOATING_SPOT",
  floorPriceFiat = null,
  ceilingPriceFiat = null,
  depositBps = 1500,
  allowFirstBuyZeroDeposit = false,
  offerGroupId = null,
  isCustomRail = false,
  customDetails = "",
  minSettledTrades = 0,
  minAccountAgeDays = 0,
  operatingHours = "Always available",
  timezone = "UTC",
  offerLifespanSec = 604800,
  arbiterPubHex,
  status = "pending",
  clientVersion = "0.3.0-beta.6",
  protocolVersion = 2,
  fee = "1.00% taker / 0% maker"
}) {
  if (!offerId || !side || !currency) throw new Error("OFFER_MISSING_FIELDS");
  const dep = Number(depositBps);
  if (!Number.isInteger(dep) || dep < 1500 || dep > 3000) throw new Error("DEPOSIT_BPS_OUT_OF_RANGE");
  const cur = String(currency).toUpperCase();
  const pmList = [...new Set((Array.isArray(rails) ? rails : [rails]).map((r) => String(r || "").trim()).filter(Boolean))];
  if (!pmList.length) throw new Error("OFFER_MISSING_RAIL");
  const kSide = String(side).includes("BUY") ? "buy" : "sell";
  const premiumPct = (Number(marginBps || 0) / 100).toFixed(2);
  const tags = [
    ["d", `${OFFER_NAMESPACE}:order:${offerId}`],
    ["t", OFFER_NAMESPACE],
    ["z", "order"],
    ["y", "monerosouk"],
    ["k", kSide],
    ["f", cur],
    ["s", String(status || "pending")],
    ["amt", "0"],
    ["fa", String(amountMin || 0), String(amountMax || 0)],
    ["pm", ...pmList],
    ["premium", premiumPct],
    ["network", "mainnet"],
    ["layer", "onchain"],
    ["asset", "XMR"],
    ["bond", String(dep)],
    ["tier0", allowFirstBuyZeroDeposit ? "1" : "0"],
    ...(offerGroupId ? [["og", String(offerGroupId)]] : []),
    ["arbiter", String(arbiterPubHex || "")],
    ["ver", String(clientVersion || "0.3.0-beta.3")],
    ["pv", String(protocolVersion || 2)],
    ["fee", fee]
  ];
  return {
    kind: KIND_P2P_ORDER,
    tags,
    content: JSON.stringify({
      offerId,
      side: kSide === "buy" ? "MAKER_BUYS_XMR" : "MAKER_SELLS_XMR",
      currency: cur,
      rails: pmList,
      rail: pmList[0],
      amountMin: Number(amountMin),
      amountMax: Number(amountMax),
      minXmr: minXmr != null && Number.isFinite(Number(minXmr)) && Number(minXmr) > 0 ? Number(minXmr) : null,
      maxXmr: maxXmr != null && Number.isFinite(Number(maxXmr)) && Number(maxXmr) > 0 ? Number(maxXmr) : null,
      marginBps: Number(marginBps || 0),
      pricingMode,
      floorPriceFiat: floorPriceFiat != null && floorPriceFiat !== "" ? Number(floorPriceFiat) : null,
      ceilingPriceFiat: ceilingPriceFiat != null && ceilingPriceFiat !== "" ? Number(ceilingPriceFiat) : null,
      depositBps: dep,
      allowFirstBuyZeroDeposit: Boolean(allowFirstBuyZeroDeposit),
      offerGroupId: offerGroupId ? String(offerGroupId) : null,
      isCustomRail: Boolean(isCustomRail),
      customDetails: String(customDetails || "").slice(0, 500),
      minSettledTrades: Math.max(0, Number(minSettledTrades || 0)),
      minAccountAgeDays: Math.max(0, Number(minAccountAgeDays || 0)),
      operatingHours: String(operatingHours || "Always available").slice(0, 80),
      timezone: String(timezone || "UTC").slice(0, 40),
      offerLifespanSec: Math.min(2592000, Math.max(300, Number(offerLifespanSec || 604800))),
      arbiterPubHex: String(arbiterPubHex || "").toLowerCase(),
      status: String(status || "pending"),
      clientVersion: String(clientVersion || "0.3.0-beta.3").slice(0, 32),
      protocolVersion: Number(protocolVersion || 2),
      fee
    })
  };
}
export function buildArbiterProfileTemplate({
  arbiterId,
  pubHex,
  networks = ["mainnet"],
  bondPolicy = "unspecified",
  rails = ["*"],
  feeAddress = null
}) {
  if (!arbiterId || !pubHex) throw new Error("ARBITER_PROFILE_MISSING_FIELDS");
  const tags = [
    ["d", `${OFFER_NAMESPACE}:arbiter:${arbiterId}`],
    ["t", OFFER_NAMESPACE],
    ["type", "arbiter-profile"],
    ["p", pubHex],
    ["net", networks.join(",")],
    ["bond", bondPolicy]
  ];
  if (feeAddress) tags.push(["fee_address", String(feeAddress)]);
  return {
    kind: KIND_ARBITER_PROFILE,
    tags,
    content: JSON.stringify({ arbiterId, pubHex, networks, bondPolicy, rails, feeAddress })
  };
}
export class NostrRelayClient {
  constructor({
    relays = CLEARNET_RELAYS,
    WebSocketImpl = globalThis.WebSocket,
    reconnectBaseMs = 500,
    reconnectMaxMs = 10000,
    onNotice = null
  } = {}) {
    if (typeof WebSocketImpl !== "function") throw new Error("WEBSOCKET_UNAVAILABLE");
    this.relays = [...new Set((relays || []).filter(Boolean))];
    if (this.relays.length === 0) throw new Error("NO_RELAYS");
    this.WebSocketImpl = WebSocketImpl;
    this.reconnectBaseMs = reconnectBaseMs;
    this.reconnectMaxMs = reconnectMaxMs;
    this.onNotice = onNotice;
    this.states = new Map();
    this.subscriptions = new Map();
    this.okStatus = new Map();
    this.publishedIds = new Set();
    this.closed = false;
    for (const url of this.relays) this._connect(url);
  }
  _connect(url) {
    if (this.closed) return;
    let state = this.states.get(url);
    if (!state) {
      state = {
        url,
        ws: null,
        open: false,
        attempt: 0,
        timer: null,
        openWaiters: []
      };
      this.states.set(url, state);
    }
    if (state.open) return;
    let ws;
    try {
      ws = new this.WebSocketImpl(url);
    } catch (_) {
      this._scheduleReconnect(state);
      return;
    }
    state.ws = ws;
    ws.onopen = () => {
      if (this.closed) return;
      state.open = true;
      state.attempt = 0;
      const waiters = state.openWaiters;
      state.openWaiters = [];
      for (const resolve of waiters) resolve(true);
      for (const sub of this.subscriptions.values()) {
        this._sendRaw(state, ["REQ", sub.subId, sub.filter]);
      }
    };
    ws.onmessage = (ev) => this._onMessage(state, ev && ev.data);
    ws.onerror = () => {
      this._releaseWaiters(state, false);
    };
    ws.onclose = () => {
      state.open = false;
      state.ws = null;
      this._releaseWaiters(state, false);
      this._scheduleReconnect(state);
    };
  }
  _releaseWaiters(state, value) {
    const waiters = state.openWaiters;
    state.openWaiters = [];
    for (const resolve of waiters) resolve(value);
  }
  _scheduleReconnect(state) {
    if (this.closed || state.timer) return;
    state.attempt = Math.min(state.attempt + 1, 12);
    const delay = Math.min(
      this.reconnectMaxMs,
      this.reconnectBaseMs * Math.pow(2, Math.max(0, state.attempt - 1))
    );
    state.timer = setTimeout(() => {
      state.timer = null;
      if (!this.closed) this._connect(state.url);
    }, delay);
    if (state.timer && typeof state.timer.unref === "function") state.timer.unref();
  }
  _sendRaw(state, payload) {
    try {
      if (!state.ws || !state.open) return false;
      state.ws.send(JSON.stringify(payload));
      return true;
    } catch (_) {
      return false;
    }
  }
  _onMessage(state, raw) {
    const rawStr = typeof raw === "string" ? raw : String(raw || "");
    if (rawStr.length > 262144) return;
    let msg;
    try {
      msg = JSON.parse(rawStr);
    } catch (_) {
      return;
    }
    if (!Array.isArray(msg) || msg.length < 2) return;
    const type = msg[0];
    if (type === "EVENT" && msg[2] && typeof msg[2].id === "string") {
      const rawEv = msg[2];
      const canonicalId = String(rawEv.id || "").toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(canonicalId)) return;
      if (typeof rawEv.content === "string" && rawEv.content.length > 131072) return;
      const sub = this.subscriptions.get(msg[1]);
      if (!sub) return;
      if (sub.seenIds.has(canonicalId)) return;
      const authorPub = typeof rawEv.pubkey === "string" ? rawEv.pubkey.toLowerCase() : "";
      const canonicalSig = typeof rawEv.sig === "string" ? rawEv.sig.toLowerCase() : "";
      if (typeof sub.verifyEvent === "function" && (!/^[0-9a-f]{64}$/.test(authorPub) || !/^[0-9a-f]{128}$/.test(canonicalSig))) {
        return;
      }
      const sigKey = `${canonicalId}:${canonicalSig}`;
      const pendingKeys = (sub.pendingVerifyKeys ??= new Set());
      if (sub.inFlight.has(sigKey) || pendingKeys.has(sigKey)) return;
      const vQueue = (sub.verifyQueue ??= []);
      if (vQueue.length >= 256) return;
      const ev = { ...rawEv, id: canonicalId };
      pendingKeys.add(sigKey);
      vQueue.push({ ev, canonicalId, authorPub, sigKey });

      const pumpVerifyQueue = () => {
        while (vQueue.length > 0 && (sub.verifyingCount || 0) < 16) {
          const item = vQueue.shift();
          sub.verifyingCount = (sub.verifyingCount || 0) + 1;
          Promise.resolve()
            .then(async () => {
              let verified = true;
              try {
                if (typeof sub.verifyEvent === "function") {
                  verified = Boolean(await sub.verifyEvent(item.ev));
                }
              } finally {
                pendingKeys.delete(item.sigKey);
                sub.verifyingCount = Math.max(0, (sub.verifyingCount || 1) - 1);
                pumpVerifyQueue();
              }
              if (!verified || sub.seenIds.has(item.canonicalId) || sub.inFlight.has(item.sigKey)) return;
              const byAuthor = (sub.inFlightByAuthor ??= new Map());
              const aCur = byAuthor.get(item.authorPub) || 0;
              if (aCur >= 16 || sub.inFlight.size >= 64) return;
              sub.inFlight.add(item.sigKey);
              byAuthor.set(item.authorPub, aCur + 1);
              try {
                const accepted = await sub.handler(item.ev);
                if (accepted === false) return;
                sub.seenIds.add(item.canonicalId);
                if (sub.seenIds.size > 10000) {
                  const first = sub.seenIds.values().next().value;
                  sub.seenIds.delete(first);
                }
              } finally {
                sub.inFlight.delete(item.sigKey);
                const rem = (byAuthor.get(item.authorPub) || 1) - 1;
                if (rem <= 0) byAuthor.delete(item.authorPub);
                else byAuthor.set(item.authorPub, rem);
              }
            })
            .catch(() => {});
        }
      };
      pumpVerifyQueue();
    } else if (type === "OK" && typeof msg[1] === "string") {
      if (!this.publishedIds.has(msg[1])) return;
      this.okStatus.set(msg[1], { accepted: msg[2] === true, message: String(msg[3] || "").slice(0, 256) });
      if (this.okStatus.size > 256) {
        const first = this.okStatus.keys().next().value;
        this.okStatus.delete(first);
      }
    } else if (type === "NOTICE") {
      if (typeof this.onNotice === "function") {
        try { this.onNotice(msg[1], state.url); } catch (_) {}
      }
    }
  }
  subscribe(pubHex, handler, { filter = null, subId = null, verifyEvent = null } = {}) {
    if (!pubHex || typeof handler !== "function") throw new Error("BAD_SUBSCRIPTION");
    const id = subId || `xmr-sub-${Math.random().toString(36).slice(2, 10)}`;
    const resolvedFilter = filter || {
      kinds: [1059],
      "#p": [String(pubHex)],
      limit: 50
    };
    const sub = { subId: id, filter: resolvedFilter, handler, verifyEvent, seenIds: new Set(), inFlight: new Set() };
    this.subscriptions.set(id, sub);
    for (const state of this.states.values()) {
      if (state.open) this._sendRaw(state, ["REQ", id, resolvedFilter]);
    }
    return () => {
      const cur = this.subscriptions.get(id);
      if (!cur) return;
      this.subscriptions.delete(id);
      for (const state of this.states.values()) {
        if (state.open) this._sendRaw(state, ["CLOSE", id]);
      }
    };
  }
  _waitForOpen(state, timeoutMs = 5000) {
    if (state.open) return Promise.resolve(true);
    return new Promise((resolve) => {
      let settled = false;
      const done = (v) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(v);
      };
      const waiter = (v) => done(v);
      state.openWaiters.push(waiter);
      const timer = setTimeout(() => done(false), timeoutMs);
      if (timer && typeof timer.unref === "function") timer.unref();
    });
  }
  async publish(event) {
    if (!event || !event.id || !event.sig || !event.pubkey) {
      throw new Error("NOSTR_EVENT_MUST_BE_SIGNED");
    }
    this.publishedIds.add(event.id);
    if (this.publishedIds.size > 512) {
      const first = this.publishedIds.values().next().value;
      this.publishedIds.delete(first);
    }
    const states = [...this.states.values()];
    const results = await Promise.all(
      states.map(async (state) => {
        const ok = await this._waitForOpen(state, 5000);
        if (!ok) return false;
        return this._sendRaw(state, ["EVENT", event]);
      })
    );
    const count = results.filter(Boolean).length;
    if (count === 0) throw new Error("NOSTR_PUBLISH_FAILED");
    return { relaysSent: count, relaysTotal: states.length };
  }
  async queryOnce({ filter, timeoutMs = 3500, verifyEvent = null }) {
    const events = new Map();
    const subId = `xmr-query-${Math.random().toString(36).slice(2, 10)}`;
    const unsub = this.subscribe(
      "query",
      (ev) => { if (ev && ev.id && events.size < 250) events.set(String(ev.id).toLowerCase(), ev); },
      { filter, subId, verifyEvent }
    );
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, timeoutMs);
      if (timer && typeof timer.unref === "function") timer.unref();
    });
    unsub();
    return [...events.values()];
  }
  close() {
    this.closed = true;
    for (const state of this.states.values()) {
      if (state.timer) clearTimeout(state.timer);
      state.timer = null;
      this._releaseWaiters(state, false);
      try { if (state.ws) state.ws.close(); } catch (_) {}
      state.ws = null;
      state.open = false;
    }
    this.subscriptions.clear();
    this.okStatus.clear();
    this.publishedIds.clear();
  }
}
