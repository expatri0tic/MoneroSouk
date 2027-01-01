import { ed25519Sign, ed25519Verify, bytesToHex, hexToBytes } from "./ed25519.mjs";
import {
  canonicalJsonBytes,
  isMainnetAddress,
  MIN_DEPOSIT_BPS,
  MAX_DEPOSIT_BPS,
  normalizeCustomRailName
} from "./protocol.mjs";
import { formatAnonNym } from "./identity.mjs";
import { canonicalRailMatchKey } from "./receipt.mjs";
export const OFFER_NAMESPACE = "monerosouk-v1";
export const KIND_RESTING_OFFER = 30078;
export const KIND_P2P_ORDER = 38383;
export const MAX_OFFER_LIFESPAN_SEC = 30 * 86400;
export const KIND_ARBITER_PROFILE = 30078;
export const KIND_TRADE_INTENT = 21059;
export const KIND_MAKER_ACCEPT = 21060;
export const KIND_TRADE_RECEIPT = 38385;
export const BOOTSTRAP_OWNER_NPUB = "npub138xw4ym33jw06g0u2mesxlmgj2esgecrpwnlrcy9v503hh6wqzmscakdee";
export const BOOTSTRAP_OWNER_PUBKEY = "89ccea93718c9cfd21fc56f3037f6892b30467030ba7f1e085651f1bdf4e00b7";
export const DEFAULT_SENTINEL_NPUB = "npub1xn0t039kdrfgvny7ytnfjwwtf62dq0cff8vr6fjp0a9c0wukhlpqaqja3z";
export const DEFAULT_SENTINEL_PUBKEY = "34deb7c4b668d2864c9e22e69939cb4e94d03f0949d83d26417f4b87bb96bfc2";
export const ACTIVE_ARBITER_LIST_D = `${OFFER_NAMESPACE}:active-arbiters`;
export const VERSION_POLICY_D = `${OFFER_NAMESPACE}:version-policy`;
export const APP_CLIENT_VERSION = "0.3.0-beta.6";
export const ARBITER_VOUCH_BADGE = "arbiter-vouch";
export const DEFAULT_RELAYS = [
  "wss://transport.monerosouk.com",
  "wss://relay.monostr.com",
  "wss://relay.primal.net",
  "wss://nos.lol",
  "wss://relay.damus.io"
];
export function buildLowDataOfferFilter({ currency, side = null, limit = 50 }) {
  const capped = Math.min(Math.max(1, Number(limit || 50)), 50);
  const filter = {
    kinds: [KIND_RESTING_OFFER],
    "#c": [String(currency).toUpperCase()],
    "#t": [OFFER_NAMESPACE],
    limit: capped
  };
  if (side) filter["#s"] = [side];
  return filter;
}
export function buildArbiterProfileFilter({ limit = 50 } = {}) {
  return {
    kinds: [KIND_ARBITER_PROFILE],
    "#t": [OFFER_NAMESPACE],
    limit: Math.min(Math.max(1, Number(limit || 50)), 50)
  };
}
export function buildGlobalOrderBookFilter({ currency = null, side = null, limit = 50 } = {}) {
  const capped = Math.min(Math.max(1, Number(limit || 50)), 50);
  const filter = {
    kinds: [KIND_P2P_ORDER, KIND_RESTING_OFFER],
    "#t": [OFFER_NAMESPACE],
    limit: capped
  };
  if (currency && String(currency).toUpperCase() !== "ALL") {
    filter["#f"] = [String(currency).toUpperCase()];
  }
  if (side) {
    filter["#k"] = [String(side).includes("BUY") ? "buy" : "sell"];
  }
  return filter;
}
export function buildTradeReceiptFilter({ pubkeys = null, limit = 120 } = {}) {
  const capped = Math.min(Math.max(1, Number(limit || 120)), 150);
  const filter = {
    kinds: [KIND_TRADE_RECEIPT],
    "#t": [OFFER_NAMESPACE],
    limit: capped
  };
  if (Array.isArray(pubkeys)) {
    const clean = [...new Set(
      pubkeys
        .map((p) => String(p || "").toLowerCase())
        .filter((p) => /^[0-9a-f]{64}$/.test(p))
    )].slice(0, 64);
    if (clean.length) filter["#p"] = clean;
  }
  return filter;
}
export function parseNip69OrderEvent(ev) {
  if (!ev || ev.kind !== KIND_P2P_ORDER || !Array.isArray(ev.tags)) return null;
  const tag = (name) => {
    const hit = ev.tags.find((t) => Array.isArray(t) && t[0] === name);
    return hit && hit[1] != null ? String(hit[1]) : "";
  };
  if (tag("t") !== OFFER_NAMESPACE || tag("z") !== "order") return null;
  const status = tag("s") || "pending";
  if (status === "canceled" || status === "cancelled" || status === "completed") return null;
  let body = {};
  if (typeof ev.content === "string" && ev.content.trim()) {
    try { body = JSON.parse(ev.content); } catch { body = {}; }
  }
  const offerId = String(body.offerId ?? tag("d").replace(`${OFFER_NAMESPACE}:order:`, ""));
  if (!offerId) return null;
  const fa = ev.tags.find((t) => Array.isArray(t) && t[0] === "fa") || [];
  const pmTag = ev.tags.find((t) => Array.isArray(t) && t[0] === "pm") || [];
  const isCustomRail = Boolean(body.isCustomRail);
  const rawRails = Array.isArray(body.rails) && body.rails.length
    ? body.rails.map(String)
    : pmTag.slice(1).map(String).filter(Boolean);
  const rails = [];
  for (const r of rawRails) {
    if (isCustomRail) {
      try { rails.push(normalizeCustomRailName(r)); } catch (_) {}
    } else {
      const s = String(r || "").trim();
      if (s) rails.push(s);
    }
  }
  if (isCustomRail && rails.length === 0) return null;
  const kSide = tag("k").toLowerCase();
  const side = body.side || (kSide === "buy" ? "MAKER_BUYS_XMR" : "MAKER_SELLS_XMR");
  const min = Number(body.amountMin ?? fa[1]);
  const max = Number(body.amountMax ?? fa[2] ?? fa[1]);
  const depRaw = Number(body.depositBps ?? tag("bond") ?? MIN_DEPOSIT_BPS);
  const depositBps = Number.isInteger(depRaw) && depRaw >= MIN_DEPOSIT_BPS && depRaw <= MAX_DEPOSIT_BPS ? depRaw : MIN_DEPOSIT_BPS;
  const pubkey = ev.pubkey ? String(ev.pubkey).toLowerCase() : null;
  return {
    id: ev.id || null,
    kind: KIND_P2P_ORDER,
    pubkey,
    makerNym: pubkey ? formatAnonNym(pubkey).display : "anon-trader-00 · #0000",
    createdAt: Number(ev.created_at || 0),
    offerId,
    side: String(side),
    currency: String(body.currency ?? tag("f")).toUpperCase(),
    rails,
    rail: rails[0] || String(body.rail || ""),
    amountMin: Number.isFinite(min) ? min : null,
    amountMax: Number.isFinite(max) ? max : null,
    minXmr: body.minXmr != null && Number.isFinite(Number(body.minXmr)) && Number(body.minXmr) > 0 ? Number(body.minXmr) : null,
    maxXmr: body.maxXmr != null && Number.isFinite(Number(body.maxXmr)) && Number(body.maxXmr) > 0 ? Number(body.maxXmr) : null,
    marginBps: Number.isFinite(Number(body.marginBps ?? Math.round(Number(tag("premium") || 0) * 100)))
      ? Math.max(-5000, Math.min(50000, Number(body.marginBps ?? Math.round(Number(tag("premium") || 0) * 100))))
      : 0,
    pricingMode: String(body.pricingMode || "FLOATING_SPOT"),
    floorPriceFiat: body.floorPriceFiat ?? null,
    ceilingPriceFiat: body.ceilingPriceFiat ?? null,
    depositBps,
    allowFirstBuyZeroDeposit: Boolean(body.allowFirstBuyZeroDeposit ?? (tag("tier0") === "1")),
    offerGroupId: body.offerGroupId ? String(body.offerGroupId) : (tag("og") || null),
    isCustomRail,
    customDetails: String(body.customDetails || ""),
    minSettledTrades: Math.max(0, Number(body.minSettledTrades || 0)),
    minAccountAgeDays: Math.max(0, Number(body.minAccountAgeDays || 0)),
    operatingHours: String(body.operatingHours || "Always available"),
    timezone: String(body.timezone || "UTC"),
    offerLifespanSec: Number.isFinite(Number(body.offerLifespanSec)) && Number(body.offerLifespanSec) > 0
      ? Math.min(MAX_OFFER_LIFESPAN_SEC, Math.max(60, Math.round(Number(body.offerLifespanSec))))
      : MAX_OFFER_LIFESPAN_SEC,
    expirationUnix: (() => {
      const expTag = Number(tag("expiration") || body.expiresAt || 0);
      return Number.isFinite(expTag) && expTag > 0 ? expTag : null;
    })(),
    makerHumanName: pubkey ? formatAnonNym(pubkey).humanName : "Anon Trader 00",
    arbiterPubHex: DEFAULT_SENTINEL_PUBKEY,
    clientVersion: String(body.clientVersion ?? tag("ver") ?? ""),
    protocolVersion: Number(body.protocolVersion ?? (tag("pv") || 1)) || 1,
    status,
    fee: String(body.fee ?? (tag("fee") || "1.00% taker / 0% maker"))
  };
}
export function parseOfferEvent(ev) {
  if (ev && ev.kind === KIND_P2P_ORDER) return parseNip69OrderEvent(ev);
  if (!ev || ev.kind !== KIND_RESTING_OFFER || !Array.isArray(ev.tags)) return null;
  if (typeof ev.content !== "string" || !ev.content) return null;
  const tag = (name) => {
    const hit = ev.tags.find((t) => Array.isArray(t) && t[0] === name);
    return hit && hit[1] != null ? String(hit[1]) : "";
  };
  if (tag("t") !== OFFER_NAMESPACE || tag("type") !== "offer") return null;
  let body;
  try {
    body = JSON.parse(ev.content);
  } catch {
    return null;
  }
  if (!body || typeof body !== "object") return null;
  const offerId = String(body.offerId ?? tag("d").replace(`${OFFER_NAMESPACE}:offer:`, ""));
  if (!offerId) return null;
  const min = Number(body.amountMin ?? tag("min"));
  const max = Number(body.amountMax ?? tag("max"));
  const pubkey = ev.pubkey ? String(ev.pubkey).toLowerCase() : null;
  const rail = String(body.rail ?? tag("rail"));
  let cleanRail = rail.trim();
  if (body.isCustomRail) {
    try { cleanRail = normalizeCustomRailName(rail); } catch (_) { return null; }
  }
  const rawMargin = Number(body.marginBps || 0);
  const marginBps = Number.isFinite(rawMargin) ? Math.max(-5000, Math.min(50000, rawMargin)) : 0;
  return {
    id: ev.id || null,
    kind: KIND_RESTING_OFFER,
    pubkey,
    makerNym: pubkey ? formatAnonNym(pubkey).display : "anon-trader-00 · #0000",
    createdAt: Number(ev.created_at || 0),
    offerId,
    side: String(body.side ?? tag("s")),
    currency: String(body.currency ?? tag("c")).toUpperCase(),
    rails: cleanRail ? [cleanRail] : [],
    rail: cleanRail,
    amountMin: Number.isFinite(min) ? min : null,
    amountMax: Number.isFinite(max) ? max : null,
    marginBps,
    pricingMode: String(body.pricingMode || "FLOATING_SPOT"),
    floorPriceFiat: body.floorPriceFiat ?? null,
    ceilingPriceFiat: body.ceilingPriceFiat ?? null,
    depositBps: MIN_DEPOSIT_BPS,
    allowFirstBuyZeroDeposit: false,
    arbiterPubHex: String(body.arbiterPubHex ?? tag("arbiter")),
    status: "pending",
    fee: String(body.fee ?? (tag("fee") || "1.00% taker / 0% maker"))
  };
}

export function parseArbiterProfileEvent(ev) {
  if (!ev || ev.kind !== KIND_ARBITER_PROFILE || !Array.isArray(ev.tags)) return null;
  const tag = (name) => {
    const hit = ev.tags.find((t) => Array.isArray(t) && t[0] === name);
    return hit && hit[1] != null ? String(hit[1]) : "";
  };
  if (tag("t") !== OFFER_NAMESPACE || tag("type") !== "arbiter-profile") return null;
  let body;
  try { body = ev.content ? JSON.parse(ev.content) : {}; } catch { return null; }
  const arbiterId = String(body.arbiterId ?? tag("d").replace(`${OFFER_NAMESPACE}:arbiter:`, ""));
  const pubHex = String(body.pubHex ?? tag("p"));
  if (!arbiterId || !/^[0-9a-f]{64}$/i.test(pubHex)) return null;
  const proofLinks = body.proofLinks && typeof body.proofLinks === "object" ? body.proofLinks : {};
  return {
    id: ev.id || null,
    pubkey: ev.pubkey || null,
    createdAt: Number(ev.created_at || 0),
    arbiterId,
    pubHex,
    networks: Array.isArray(body.networks) ? body.networks.map(String) : String(tag("net") || "mainnet").split(","),
    bondPolicy: String(body.bondPolicy ?? (tag("bond") || "unspecified")),
    rails: Array.isArray(body.rails) ? body.rails.map(String) : ["*"],
    feeAddress: String(body.feeAddress ?? tag("fee_address") ?? ""),
    handle: String(body.handle ?? tag("handle") ?? arbiterId),
    moneroAddress: String(body.moneroAddress ?? tag("monero") ?? ""),
    languages: Array.isArray(body.languages) ? body.languages.map(String) : String(body.languages ?? tag("lang") ?? "").split(",").filter(Boolean),
    timezone: String(body.timezone ?? tag("tz") ?? ""),
    hours: String(body.hours ?? tag("hours") ?? ""),
    proofLinks: {
      stasherNews: String(proofLinks.stasherNews || proofLinks.stackerNews || tag("stasher_news") || tag("stacker_news") || ""),
      moneroResearchLab: String(proofLinks.moneroResearchLab ?? tag("mrl_lounge") ?? ""),
      github: String(proofLinks.github ?? tag("github") ?? ""),
      site: String(proofLinks.site ?? tag("site") ?? "")
    },
    pgpFingerprint: String(body.pgpFingerprint ?? tag("pgp") ?? ""),
    pgpProofUrl: String(body.pgpProofUrl ?? tag("pgp_proof") ?? ""),
    status: String(body.status ?? tag("status") ?? "active").toLowerCase()
  };
}
export function parseActiveArbiterList(ev) {
  if (!ev || ev.kind !== 30008 || !Array.isArray(ev.tags)) return null;
  const d = ev.tags.find((t) => Array.isArray(t) && t[0] === "d");
  if (!d || d[1] !== ACTIVE_ARBITER_LIST_D) return null;
  const arbiters = [...new Set(ev.tags.filter((t) => Array.isArray(t) && t[0] === "p" && /^[0-9a-f]{64}$/i.test(String(t[1] || ""))).map((t) => String(t[1]).toLowerCase()))];
  return { id: ev.id || null, pubkey: String(ev.pubkey || "").toLowerCase(), createdAt: Number(ev.created_at || 0), arbiters };
}
export async function advanceVouchListWatermark({
  events = [],
  currentWatermark = 0,
  ownerPubkey = BOOTSTRAP_OWNER_PUBKEY,
  verifyEvent = null,
  nowSec = Math.floor(Date.now() / 1000)
} = {}) {
  const owner = String(ownerPubkey || "").toLowerCase();
  const maxAllowedTs = Number(nowSec) + 600;
  const rawPrev = Number(currentWatermark || 0);
  // Self-heal any poisoned future watermark persisted in localStorage
  let highWater = Number.isFinite(rawPrev) && rawPrev > 0 && rawPrev <= maxAllowedTs ? rawPrev : 0;
  for (const ev of events || []) {
    if (!ev || ev.kind !== 30008) continue;
    if (String(ev.pubkey || "").toLowerCase() !== owner) continue;
    const ts = Number(ev.created_at || 0);
    if (!Number.isFinite(ts) || ts <= highWater || ts > maxAllowedTs) continue;
    const parsed = parseActiveArbiterList(ev);
    if (!parsed) continue;
    if (verifyEvent && !(await verifyEvent(ev))) continue;
    highWater = ts;
  }
  return highWater;
}
export async function filterVouchedArbiters({
  profiles = [],
  events = [],
  ownerPubkey = BOOTSTRAP_OWNER_PUBKEY,
  verifyEvent = null,
  minListCreatedAt = 0,
  nowSec = Math.floor(Date.now() / 1000)
} = {}) {
  const owner = String(ownerPubkey || "").toLowerCase();
  const maxAllowedTs = Number(nowSec) + 600;
  const rawMin = Number(minListCreatedAt || 0);
  const safeMin = Number.isFinite(rawMin) && rawMin > 0 && rawMin <= maxAllowedTs ? rawMin : 0;
  const vouchEvents = [];
  for (const ev of events) {
    if (!ev || ev.pubkey?.toLowerCase() !== owner) continue;
    if (ev.kind !== 8 && ev.kind !== 30008) continue;
    if (Number(ev.created_at || 0) > maxAllowedTs) continue;
    if (verifyEvent && !(await verifyEvent(ev))) continue;
    vouchEvents.push(ev);
  }
  const lists = vouchEvents
    .map(parseActiveArbiterList)
    .filter((l) => l && l.createdAt >= safeMin)
    .sort((a, b) => b.createdAt - a.createdAt);
  const activeSet = lists.length ? new Set(lists[0].arbiters) : (safeMin > 0 ? new Set() : null);
  const awarded = new Set();
  for (const ev of vouchEvents) {
    if (ev.kind !== 8) continue;
    const badgeOk = (ev.tags || []).some((t) => Array.isArray(t) && t[0] === "a" && String(t[1]).startsWith(`30009:${owner}:`) && String(t[1]).endsWith(`:${ARBITER_VOUCH_BADGE}`));
    if (!badgeOk) continue;
    for (const t of ev.tags || []) {
      if (Array.isArray(t) && t[0] === "p" && /^[0-9a-f]{64}$/i.test(String(t[1] || ""))) {
        awarded.add(String(t[1]).toLowerCase());
      }
    }
  }
  const byPub = new Map();
  for (const item of profiles) {
    const raw = item && typeof item.kind === "number" ? item : null;
    const p = raw ? parseArbiterProfileEvent(raw) : item;
    if (!p) continue;
    const pub = String(p.pubHex || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pub)) continue;
    if (p.pubkey && String(p.pubkey).toLowerCase() !== pub) continue;
    if (raw && verifyEvent && !(await verifyEvent(raw))) continue;
    if (!p.networks.map((n) => n.toLowerCase()).includes("mainnet")) continue;
    if (p.status !== "active") continue;
    if (!isMainnetAddress(p.moneroAddress)) continue;
    if (!awarded.has(pub)) continue;
    if (activeSet && !activeSet.has(pub)) continue;
    const prev = byPub.get(pub);
    if (!prev || p.createdAt >= prev.createdAt) byPub.set(pub, p);
  }
  return [...byPub.values()].sort((a, b) => b.createdAt - a.createdAt);
}
function extractRawOfferSlot(ev) {
  if (!ev || typeof ev !== "object") return null;
  const pub = String(ev.pubkey || "").toLowerCase();
  const ts = Number(ev.created_at || 0);
  if (ev.kind === KIND_P2P_ORDER && Array.isArray(ev.tags)) {
    const tag = (n) => {
      const hit = ev.tags.find((t) => Array.isArray(t) && t[0] === n);
      return hit && hit[1] != null ? String(hit[1]) : "";
    };
    if (tag("t") !== OFFER_NAMESPACE || tag("z") !== "order") return null;
    let body = {};
    if (typeof ev.content === "string" && ev.content.trim()) {
      try { body = JSON.parse(ev.content); } catch { body = {}; }
    }
    const oid = String(body.offerId ?? tag("d").replace(`${OFFER_NAMESPACE}:order:`, ""));
    if (!oid) return null;
    const st = (tag("s") || String(body.status || "pending")).toLowerCase();
    return { key: `${pub}:${oid}`, ts, tombstone: st === "canceled" || st === "cancelled" || st === "completed" };
  }
  const parsed = parseOfferEvent(ev);
  if (!parsed) return null;
  return { key: `${parsed.pubkey || pub}:${parsed.offerId}`, ts: Number(parsed.createdAt || ts), tombstone: false };
}

export function isOfferExpired(offer, nowSec = Math.floor(Date.now() / 1000)) {
  if (!offer) return true;
  const now = Number(nowSec || 0);
  if (!(now > 0)) return false;
  if (offer.expirationUnix != null && Number(offer.expirationUnix) > 0 && now >= Number(offer.expirationUnix)) {
    return true;
  }
  const created = Number(offer.createdAt || 0);
  if (created > 0) {
    const life = Number.isFinite(Number(offer.offerLifespanSec)) && Number(offer.offerLifespanSec) > 0
      ? Math.min(MAX_OFFER_LIFESPAN_SEC, Number(offer.offerLifespanSec))
      : MAX_OFFER_LIFESPAN_SEC;
    if (now > created + life) return true;
  }
  return false;
}
export function mergeOfferBook(events, limit = 50, { nowSec = Math.floor(Date.now() / 1000) } = {}) {
  const newestRaw = new Map();
  for (const ev of events || []) {
    const slot = extractRawOfferSlot(ev);
    if (!slot) continue;
    const prev = newestRaw.get(slot.key);
    if (!prev || slot.ts > prev.ts || (slot.ts === prev.ts && (slot.tombstone || !prev.tombstone))) {
      newestRaw.set(slot.key, { ...slot, ev });
    }
  }
  const active = [];
  for (const { tombstone, ev } of newestRaw.values()) {
    if (tombstone) continue;
    const offer = parseOfferEvent(ev);
    if (offer && !isOfferExpired(offer, nowSec)) active.push(offer);
  }
  active.sort((a, b) => b.createdAt - a.createdAt || String(a.offerId).localeCompare(String(b.offerId)));
  const seenTerms = new Set();
  const deduped = [];
  for (const o of active) {
    const rKey = (Array.isArray(o.rails) && o.rails.length ? o.rails : [o.rail])
      .map((r) => canonicalRailMatchKey(r))
      .filter(Boolean)
      .sort()
      .join(",");
    const tKey = `${String(o.pubkey || "").toLowerCase()}|${o.side}|${o.currency}|${rKey}|${o.marginBps}|${o.amountMin ?? ""}|${o.amountMax ?? ""}|${o.depositBps}`;
    if (seenTerms.has(tKey)) continue;
    seenTerms.add(tKey);
    deduped.push(o);
  }
  return deduped.slice(0, Math.min(Math.max(1, Number(limit || 50)), 50));
}
export async function mergeVerifiedOfferBook(events, { verifyEvent, limit = 50, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (typeof verifyEvent !== "function") throw new Error("VERIFY_EVENT_REQUIRED");
  const verified = [];
  for (const ev of events || []) {
    if (!ev || typeof ev.id !== "string") continue;
    if (!(await verifyEvent(ev))) continue;
    verified.push(ev);
  }
  return mergeOfferBook(verified, limit, { nowSec });
}
export function buildTradeRoomFilter({ ephemeralRoomPubHex }) {
  return {
    kinds: [KIND_TRADE_INTENT, KIND_MAKER_ACCEPT, 1059],
    "#p": [ephemeralRoomPubHex],
    limit: 25
  };
}
export function deriveTwoKeyIdentitySplit() {
  const repSeed = new Uint8Array(32);
  const roomSeed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(repSeed);
  globalThis.crypto.getRandomValues(roomSeed);
  return {
    reputationSeedHex: bytesToHex(repSeed),
    ephemeralTradeRoomSeedHex: bytesToHex(roomSeed)
  };
}
export class MakerOfferLockCoordinator {
  constructor() {
    this.locks = new Map();
  }
  async acceptSingleTaker({ offerId, tradeId, takerRoomPubHex, makerSeed32 }) {
    if (this.locks.has(offerId)) {
      const cur = this.locks.get(offerId);
      throw new Error(`OFFER_ALREADY_LOCKED: Bound to ${cur.tradeId}.`);
    }
    const body = {
      kind: KIND_MAKER_ACCEPT,
      offerId,
      tradeId,
      takerRoomPubHex,
      acceptedAtUnix: Math.floor(Date.now() / 1000)
    };
    const sigHex = bytesToHex(await ed25519Sign(makerSeed32, canonicalJsonBytes(body)));
    const packet = { ...body, sigHex };
    this.locks.set(offerId, packet);
    return packet;
  }
  async verifyMakerAccept({ packet, makerPubHex }) {
    const { sigHex, ...body } = packet;
    return ed25519Verify(hexToBytes(makerPubHex), canonicalJsonBytes(body), hexToBytes(sigHex));
  }
}
export function createZeroMetadataWakeupPing(offerId) {
  return {
    title: "MoneroSouk",
    body: `New trade request (${offerId})`
  };
}
export async function fetchOffersOnceLowData({ relays = DEFAULT_RELAYS, filter, timeoutMs = 3500, verifyEvent = null, requireResponse = false }) {
  if (typeof globalThis.WebSocket === "undefined") relays = [];
  let completed = false;
  const subId = "xmr-" + Math.random().toString(36).slice(2, 8);
  const eventsById = new Map();
  const perRelay = relays.slice(0, 5).map(
    (url) =>
      new Promise((resolve) => {
        let settled = false;
        let ws;
        const done = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          try { if (ws && ws.readyState <= 1) ws.close(); } catch {}
          resolve();
        };
        const relayMap = new Map();
        eventsById.set(url, relayMap);
        const timer = setTimeout(done, timeoutMs);
        try {
          ws = new globalThis.WebSocket(url);
          ws.onopen = () => {
            try { ws.send(JSON.stringify(["REQ", subId, filter])); } catch { done(); }
          };
          ws.onmessage = (ev) => {
            try {
              const raw = String(ev.data || "");
              if (raw.length > 262144) return;
              const msg = JSON.parse(raw);
              if (settled || !Array.isArray(msg) || msg[1] !== subId) return;
              if (msg[0] === "EVENT" && msg[2] && typeof msg[2].id === "string") {
                if (relayMap.size >= 250) { done(); return; }
                const cid = msg[2].id.toLowerCase();
                if (!/^[0-9a-f]{64}$/.test(cid)) return;
                const k = `${cid}:${String(msg[2].sig || "").toLowerCase()}`;
                relayMap.set(k, { ...msg[2], id: cid });
              } else if (msg[0] === "EOSE") {
                completed = true;
                try { ws.send(JSON.stringify(["CLOSE", subId])); } catch {}
                done();
              }
            } catch {}
          };
          ws.onerror = done;
          ws.onclose = done;
        } catch {
          done();
        }
      })
  );
  await Promise.all(perRelay);
  const relayBuckets = [...eventsById.values()].map((m) => [...m.values()]);
  const totalRaw = relayBuckets.reduce((sum, arr) => sum + arr.length, 0);
  if (typeof verifyEvent !== "function") {
    const flat = [];
    const seenRaw = new Set();
    for (const arr of relayBuckets) {
      for (const ev of arr) {
        if (seenRaw.has(ev.id)) continue;
        seenRaw.add(ev.id);
        flat.push(ev);
        if (flat.length >= 250) break;
      }
      if (flat.length >= 250) break;
    }
    if (requireResponse && !completed && !flat.length) throw new Error("NO_RELAY_RESPONSE");
    return flat;
  }
  const out = [];
  const seen = new Set();
  for (const arr of relayBuckets) {
    for (const ev of arr) {
      if (out.length >= 250) break;
      if (seen.has(ev.id)) continue;
      if (await verifyEvent(ev)) {
        seen.add(ev.id);
        out.push(ev);
      }
    }
  }
  if (requireResponse && ((!completed && !out.length) || (totalRaw > 0 && !out.length))) {
    throw new Error("NO_RELAY_RESPONSE");
  }
  return out;
}

export function parseSemverParts(ver) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(String(ver || "").trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    pre: m[4] ? m[4].split(".") : []
  };
}

export function compareSemver(a, b) {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return 0;
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  if (!pa.pre.length && !pb.pre.length) return 0;
  if (!pa.pre.length) return 1;
  if (!pb.pre.length) return -1;
  const len = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < len; i++) {
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    const nx = /^\d+$/.test(x) ? Number(x) : null;
    const ny = /^\d+$/.test(y) ? Number(y) : null;
    if (nx != null && ny != null) {
      if (nx !== ny) return nx < ny ? -1 : 1;
    } else if (nx != null) {
      return -1;
    } else if (ny != null) {
      return 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

export function buildVersionPolicyFilter() {
  return {
    kinds: [30078],
    authors: [BOOTSTRAP_OWNER_PUBKEY],
    "#d": [VERSION_POLICY_D],
    limit: 5
  };
}

export const MAX_VERSION_POLICY_AGE_SEC = 90 * 86400;

export function buildVersionPolicyTemplate({
  latestVersion = APP_CLIENT_VERSION,
  minAllowedVersion = APP_CLIENT_VERSION,
  haltNewTrades = false,
  alertText = "",
  downloadUrl = "https://github.com/expatri0tic/MoneroSouk/releases/latest",
  expiresAt = null
} = {}) {
  if (!parseSemverParts(latestVersion) || !parseSemverParts(minAllowedVersion)) {
    throw new Error("BAD_POLICY_SEMVER");
  }
  const cleanUrl = /^https?:\/\/[^\s<>"]+$/i.test(String(downloadUrl || "").trim())
    ? String(downloadUrl).trim().slice(0, 240)
    : "https://github.com/expatri0tic/MoneroSouk/releases/latest";
  const tags = [
    ["d", VERSION_POLICY_D],
    ["t", OFFER_NAMESPACE],
    ["type", "version-policy"]
  ];
  const payload = {
    latestVersion: String(latestVersion).trim().replace(/^v/, ""),
    minAllowedVersion: String(minAllowedVersion).trim().replace(/^v/, ""),
    haltNewTrades: Boolean(haltNewTrades),
    alertText: String(alertText || "").replace(/[\u0000-\u001f<>]/g, " ").trim().slice(0, 280),
    downloadUrl: cleanUrl
  };
  if (expiresAt != null) {
    const exp = Number(expiresAt);
    if (!Number.isInteger(exp) || exp <= 0) throw new Error("BAD_POLICY_EXPIRY");
    tags.push(["expiration", String(exp)]);
    payload.expiresAt = exp;
  }
  return {
    kind: 30078,
    tags,
    content: JSON.stringify(payload)
  };
}

export async function evaluateVerifiedVersionPolicy({
  events = [],
  currentVersion = APP_CLIENT_VERSION,
  ownerPubkey = BOOTSTRAP_OWNER_PUBKEY,
  verifyEvent = null,
  nowSec = Math.floor(Date.now() / 1000),
  maxPolicyAgeSec = MAX_VERSION_POLICY_AGE_SEC
} = {}) {
  if (typeof verifyEvent !== "function") throw new Error("VERIFY_EVENT_REQUIRED");
  const owner = String(ownerPubkey || "").toLowerCase();
  const maxTs = Number(nowSec) + 600;
  const minTs = maxPolicyAgeSec > 0 ? Number(nowSec) - Number(maxPolicyAgeSec) : 0;
  let newest = null;
  let newestBody = null;
  for (const ev of events || []) {
    if (!ev || ev.kind !== 30078 || String(ev.pubkey || "").toLowerCase() !== owner) continue;
    const ts = Number(ev.created_at || 0);
    if (!Number.isFinite(ts) || ts <= 0 || ts > maxTs || ts < minTs) continue;
    const dTag = Array.isArray(ev.tags) ? ev.tags.find((t) => Array.isArray(t) && t[0] === "d") : null;
    if (!dTag || dTag[1] !== VERSION_POLICY_D) continue;
    const expTag = Array.isArray(ev.tags) ? ev.tags.find((t) => Array.isArray(t) && t[0] === "expiration") : null;
    if (expTag && Number(expTag[1]) > 0 && Number(expTag[1]) <= Number(nowSec)) continue;
    let parsedBody = null;
    try { parsedBody = JSON.parse(ev.content || "{}"); } catch { continue; }
    if (!parsedBody || typeof parsedBody !== "object") continue;
    if (parsedBody.expiresAt != null && Number(parsedBody.expiresAt) > 0 && Number(parsedBody.expiresAt) <= Number(nowSec)) continue;
    if (!(await verifyEvent(ev))) continue;
    if (!newest || ts > Number(newest.created_at)) {
      newest = ev;
      newestBody = parsedBody;
    }
  }
  if (!newest || !newestBody) {
    return { active: false, mustUpdate: false, updateAvailable: false, haltNewTrades: false };
  }
  const body = newestBody;
  const latestVersion = parseSemverParts(body.latestVersion) ? String(body.latestVersion).replace(/^v/, "") : currentVersion;
  const minAllowedVersion = parseSemverParts(body.minAllowedVersion) ? String(body.minAllowedVersion).replace(/^v/, "") : currentVersion;
  const belowMin = compareSemver(currentVersion, minAllowedVersion) < 0;
  const belowLatest = compareSemver(currentVersion, latestVersion) < 0;
  const haltNewTrades = Boolean(body.haltNewTrades) || belowMin;
  const downloadUrl = /^https?:\/\/[^\s<>"]+$/i.test(String(body.downloadUrl || ""))
    ? String(body.downloadUrl)
    : "https://github.com/expatri0tic/MoneroSouk/releases/latest";
  return {
    active: true,
    createdAt: Number(newest.created_at),
    currentVersion,
    latestVersion,
    minAllowedVersion,
    belowMin,
    updateAvailable: belowLatest,
    mustUpdate: haltNewTrades,
    haltNewTrades,
    alertText: String(body.alertText || "").replace(/[\u0000-\u001f<>]/g, " ").trim().slice(0, 280),
    downloadUrl
  };
}
