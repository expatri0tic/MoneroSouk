// Low-Data Invisible Nostr Relay Transport (3G / Budget Android Optimized)
// - Bounded filters (limit <= 50, auto-close on EOSE for browse queries)
// - Two-key split: persistent reputation key vs. fresh per-trade ephemeral room key
// - Atomic Maker ACCEPT tie-breaker preventing multi-Taker collisions on public relays
import { ed25519Sign, ed25519Verify, bytesToHex, hexToBytes } from "./ed25519.mjs";
import { canonicalJsonBytes } from "./protocol.mjs";

export const OFFER_NAMESPACE = "monerosouk-v1";
export const KIND_RESTING_OFFER = 30078;
export const KIND_ARBITER_PROFILE = 30078;
export const KIND_TRADE_INTENT = 21059;
export const KIND_MAKER_ACCEPT = 21060;
export const KIND_TRADE_RECEIPT = 38385;

// Geographically diverse default relays (non-single-ASN)
export const DEFAULT_RELAYS = [
  "wss://relay.damus.io",
  "wss://nos.lol",
  "wss://nostr.mom",
  "wss://relay.primal.net",
  "wss://nostr.wine"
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

/**
 * Parse a kind 30078 resting-offer event into the bounded offer-book shape.
 * Signature verification is intentionally left to the caller (WASM BIP-340).
 */
export function parseOfferEvent(ev) {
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
  return {
    id: ev.id || null,
    pubkey: ev.pubkey || null,
    createdAt: Number(ev.created_at || 0),
    offerId,
    side: String(body.side ?? tag("s")),
    currency: String(body.currency ?? tag("c")).toUpperCase(),
    rail: String(body.rail ?? tag("rail")),
    amountMin: Number.isFinite(min) ? min : null,
    amountMax: Number.isFinite(max) ? max : null,
    arbiterPubHex: String(body.arbiterPubHex ?? tag("arbiter")),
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
  return {
    id: ev.id || null,
    pubkey: ev.pubkey || null,
    createdAt: Number(ev.created_at || 0),
    arbiterId,
    pubHex,
    networks: Array.isArray(body.networks) ? body.networks.map(String) : String(tag("net") || "stagenet").split(","),
    bondPolicy: String(body.bondPolicy ?? (tag("bond") || "unspecified")),
    rails: Array.isArray(body.rails) ? body.rails.map(String) : ["*"],
    feeAddress: body.feeAddress ? String(body.feeAddress) : null
  };
}

/**
 * Deduplicate relay copies by offerId+maker, keeping the newest event.
 * Bound result to `limit` (default 50) for low-data rendering.
 */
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

/**
 * Low-data EOSE-closing multi-relay query helper for browser runtime.
 */
export async function fetchOffersOnceLowData({ relays = DEFAULT_RELAYS, filter, timeoutMs = 3500 }) {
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
              const msg = JSON.parse(ev.data);
              if (msg[0] === "EVENT" && msg[2] && msg[2].id) {
                eventsById.set(msg[2].id, msg[2]);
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
  return [...eventsById.values()];
}
