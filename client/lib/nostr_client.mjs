import { ed25519Sign, ed25519Verify, bytesToHex, hexToBytes } from "./ed25519.mjs";
import {
  canonicalJsonBytes,
  isMainnetAddress,
  MIN_DEPOSIT_BPS,
  MAX_DEPOSIT_BPS
} from "./protocol.mjs";
import { formatAnonNym } from "./identity.mjs";
export const OFFER_NAMESPACE = "monerosouk-v1";
export const KIND_RESTING_OFFER = 30078;
export const KIND_P2P_ORDER = 38383;
export const KIND_ARBITER_PROFILE = 30078;
export const KIND_TRADE_INTENT = 21059;
export const KIND_MAKER_ACCEPT = 21060;
export const KIND_TRADE_RECEIPT = 38385;
export const BOOTSTRAP_OWNER_NPUB = "npub138xw4ym33jw06g0u2mesxlmgj2esgecrpwnlrcy9v503hh6wqzmscakdee";
export const BOOTSTRAP_OWNER_PUBKEY = "89ccea93718c9cfd21fc56f3037f6892b30467030ba7f1e085651f1bdf4e00b7";
export const DEFAULT_SENTINEL_NPUB = "npub1xn0t039kdrfgvny7ytnfjwwtf62dq0cff8vr6fjp0a9c0wukhlpqaqja3z";
export const DEFAULT_SENTINEL_PUBKEY = "34deb7c4b668d2864c9e22e69939cb4e94d03f0949d83d26417f4b87bb96bfc2";
export const ACTIVE_ARBITER_LIST_D = `${OFFER_NAMESPACE}:active-arbiters`;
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
  const rails = Array.isArray(body.rails) && body.rails.length
    ? body.rails.map(String)
    : pmTag.slice(1).map(String).filter(Boolean);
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
    marginBps: Number(body.marginBps ?? Math.round(Number(tag("premium") || 0) * 100)),
    pricingMode: String(body.pricingMode || "FLOATING_SPOT"),
    floorPriceFiat: body.floorPriceFiat ?? null,
    ceilingPriceFiat: body.ceilingPriceFiat ?? null,
    depositBps,
    allowFirstBuyZeroDeposit: Boolean(body.allowFirstBuyZeroDeposit ?? (tag("tier0") === "1")),
    offerGroupId: body.offerGroupId ? String(body.offerGroupId) : (tag("og") || null),
    isCustomRail: Boolean(body.isCustomRail),
    customDetails: String(body.customDetails || ""),
    minSettledTrades: Math.max(0, Number(body.minSettledTrades || 0)),
    minAccountAgeDays: Math.max(0, Number(body.minAccountAgeDays || 0)),
    operatingHours: String(body.operatingHours || "Always available"),
    timezone: String(body.timezone || "UTC"),
    makerHumanName: pubkey ? formatAnonNym(pubkey).humanName : "Anon Trader 00",
    arbiterPubHex: DEFAULT_SENTINEL_PUBKEY,
    status,
    fee: String(body.fee ?? (tag("fee") || "0.50% taker / 0% maker"))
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
  return {
    id: ev.id || null,
    kind: KIND_RESTING_OFFER,
    pubkey,
    makerNym: pubkey ? formatAnonNym(pubkey).display : "anon-trader-00 · #0000",
    createdAt: Number(ev.created_at || 0),
    offerId,
    side: String(body.side ?? tag("s")),
    currency: String(body.currency ?? tag("c")).toUpperCase(),
    rails: rail ? [rail] : [],
    rail,
    amountMin: Number.isFinite(min) ? min : null,
    amountMax: Number.isFinite(max) ? max : null,
    marginBps: Number(body.marginBps || 0),
    pricingMode: String(body.pricingMode || "FLOATING_SPOT"),
    floorPriceFiat: body.floorPriceFiat ?? null,
    ceilingPriceFiat: body.ceilingPriceFiat ?? null,
    depositBps: MIN_DEPOSIT_BPS,
    allowFirstBuyZeroDeposit: false,
    arbiterPubHex: String(body.arbiterPubHex ?? tag("arbiter")),
    status: "pending",
    fee: String(body.fee ?? (tag("fee") || "0.50% taker / 0% maker"))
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
export function mergeOfferBook(events, limit = 50) {
  const byKey = new Map();
  for (const ev of events || []) {
    const offer = parseOfferEvent(ev);
    if (!offer) continue;
    const key = `${offer.pubkey || ""}:${offer.offerId}`;
    const prev = byKey.get(key);
    if (!prev || offer.createdAt >= prev.createdAt) byKey.set(key, offer);
  }
  return [...byKey.values()]
    .sort((a, b) => b.createdAt - a.createdAt || String(a.offerId).localeCompare(String(b.offerId)))
    .slice(0, Math.min(Math.max(1, Number(limit || 50)), 50));
}
export async function mergeVerifiedOfferBook(events, { verifyEvent, limit = 50 } = {}) {
  if (typeof verifyEvent !== "function") throw new Error("VERIFY_EVENT_REQUIRED");
  const verified = [];
  for (const ev of events || []) {
    if (!ev || typeof ev.id !== "string") continue;
    if (!(await verifyEvent(ev))) continue;
    verified.push(ev);
  }
  return mergeOfferBook(verified, limit);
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
export async function fetchOffersOnceLowData({ relays = DEFAULT_RELAYS, filter, timeoutMs = 3500, verifyEvent = null }) {
  if (typeof globalThis.WebSocket === "undefined") return [];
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
          try { if (ws && ws.readyState <= 1) ws.close(); } catch {}
          resolve();
        };
        const timer = setTimeout(done, timeoutMs);
        try {
          ws = new globalThis.WebSocket(url);
          ws.onopen = () => ws.send(JSON.stringify(["REQ", subId, filter]));
          ws.onmessage = (ev) => {
            try {
              const raw = String(ev.data || "");
              if (raw.length > 262144) return;
              const msg = JSON.parse(raw);
              if (msg[0] === "EVENT" && msg[2] && typeof msg[2].id === "string") {
                if (eventsById.size >= 250) { clearTimeout(timer); done(); return; }
                const cid = msg[2].id.toLowerCase();
                if (!/^[0-9a-f]{64}$/.test(cid)) return;
                const k = `${cid}:${String(msg[2].sig || "").toLowerCase()}`;
                eventsById.set(k, { ...msg[2], id: cid });
              } else if (msg[0] === "EOSE") {
                clearTimeout(timer);
                ws.send(JSON.stringify(["CLOSE", subId]));
                done();
              }
            } catch {}
          };
          ws.onerror = () => { clearTimeout(timer); done(); };
          ws.onclose = () => { clearTimeout(timer); done(); };
        } catch {
          clearTimeout(timer);
          done();
        }
      })
  );
  await Promise.all(perRelay);
  const all = [...eventsById.values()];
  if (typeof verifyEvent !== "function") return all;
  const out = [];
  const seen = new Set();
  for (const ev of all) {
    if (seen.has(ev.id)) continue;
    if (await verifyEvent(ev)) {
      seen.add(ev.id);
      out.push(ev);
    }
  }
  return out;
}
