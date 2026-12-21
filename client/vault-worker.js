// Airgapped Crypto WebWorker: strip all network globals before touching keys or WASM memory
self.fetch = undefined;
self.WebSocket = undefined;
self.XMLHttpRequest = undefined;
self.EventSource = undefined;
self.BroadcastChannel = undefined;

import { sha256, bytesToHex, utf8Bytes, ed25519GetPublicKey, ed25519Sign } from "./lib/ed25519.mjs";
import { createSignerAbi } from "./lib/signer_abi.mjs";
import { deriveNostrSecretHex } from "./lib/identity.mjs";
import { generateFiatVerificationCode } from "./lib/receipt.mjs";
import { signNostrEvent } from "./lib/nostr_transport.mjs";

const WORDLIST_64 = [
  "anchor","atlas","amber","anvil","breeze","basalt","beacon","birch",
  "canyon","cedar","cobalt","comet","coral","crane","cipher","delta",
  "dune","ember","epoch","falcon","fjord","flint","forge","frost",
  "granite","grove","harbor","haven","helix","horizon","ivory","jasper",
  "kelp","lantern","latch","linen","lotus","lunar","marble","meadow",
  "mesa","mint","nebula","nickel","nomad","obsidian","olive","onyx",
  "orbit","osprey","pebble","pine","prism","quartz","raven","reef",
  "ridge","river","saffron","slate","solstice","spruce","summit","timber"
];

let signerAbi = null;
let repSeed32 = null;
let repPubHex = null;
let recoveryWords12 = null;
let nostrSkHex = null;

const IDENTITY_DB = "xmr_counter_identity_v1";
const IDENTITY_STORE = "identity";
const IDENTITY_KEY = "backup_seed_hex";

function openIdentityDb() {
  if (typeof self.indexedDB === "undefined") return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const req = self.indexedDB.open(IDENTITY_DB, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(IDENTITY_STORE)) {
          req.result.createObjectStore(IDENTITY_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch (_) {
      resolve(null);
    }
  });
}

async function loadPersistedSeedHex() {
  const db = await openIdentityDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(IDENTITY_STORE, "readonly");
      const req = tx.objectStore(IDENTITY_STORE).get(IDENTITY_KEY);
      req.onsuccess = () => {
        db.close();
        const value = req.result;
        resolve(typeof value === "string" && /^[0-9a-f]{64}$/i.test(value) ? value : null);
      };
      req.onerror = () => { db.close(); resolve(null); };
    } catch (_) {
      db.close();
      resolve(null);
    }
  });
}

async function persistSeedHex(seedHex) {
  const db = await openIdentityDb();
  if (!db) return;
  await new Promise((resolve) => {
    try {
      const tx = db.transaction(IDENTITY_STORE, "readwrite");
      tx.objectStore(IDENTITY_STORE).put(seedHex, IDENTITY_KEY);
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); resolve(); };
    } catch (_) {
      db.close();
      resolve();
    }
  });
}

// monero_2of3.wasm: raw C-ABI exports. Bytes arrive from the main thread because
// fetch is deleted above on purpose. No network code ever runs in this worker.
const wasmState = {
  instance: null,
  ready: false,
  error: "NOT_LOADED",
  rawBytes: 0,
  abiVersion: 0,
  threshold: 0,
  participants: 0,
  feeBps: null,
  signSelfTest: 0,
  decoyBatchLen: 0,
  selfTestMs: null
};

function wasmStatus() {
  return {
    ready: wasmState.ready,
    error: wasmState.error,
    rawBytes: wasmState.rawBytes,
    abiVersion: wasmState.abiVersion,
    threshold: wasmState.threshold,
    participants: wasmState.participants,
    feeBps: wasmState.feeBps,
    signSelfTest: wasmState.signSelfTest,
    decoyBatchLen: wasmState.decoyBatchLen,
    selfTestMs: wasmState.selfTestMs
  };
}

function randomSeedU64() {
  const b = new Uint32Array(2);
  self.crypto.getRandomValues(b);
  return (BigInt(b[0]) << 32n) | BigInt(b[1]);
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("BAD_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHexLocal(b) {
  return bytesToHex(b instanceof Uint8Array ? b : new Uint8Array(b));
}

function wasmExports() {
  if (!wasmState.instance) throw new Error(wasmState.error || "WASM_NOT_LOADED");
  return wasmState.instance.exports;
}

async function initWasm(rawBytes) {
  if (wasmState.instance) return wasmStatus();
  try {
    const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
    const { instance } = await WebAssembly.instantiate(bytes, {});
    const e = instance.exports;
    wasmState.instance = instance;
    signerAbi = createSignerAbi(e);
    wasmState.rawBytes = bytes.byteLength;
    wasmState.abiVersion = e.xmr_abi_version();
    wasmState.threshold = e.xmr_threshold_t();
    wasmState.participants = e.xmr_participants_n();
    wasmState.feeBps = e.xmr_protocol_fee_bps();

    const t0 = Date.now();
    // Real monero-oxide path: 3-party authenticated DKG + 2-of-3 CLSAG sign (BUYER+SELLER).
    wasmState.signSelfTest = e.probe_2of3_sign_path(randomSeedU64());
    wasmState.selfTestMs = Date.now() - t0;
    wasmState.decoyBatchLen = e.probe_decoy_batch(7n, 500n);

    const paramsOk =
      wasmState.abiVersion >= 6 &&
      wasmState.threshold === 2 &&
      wasmState.participants === 3 &&
      wasmState.feeBps === 50;
    wasmState.ready = paramsOk && wasmState.signSelfTest === 1 && wasmState.decoyBatchLen > 0;
    wasmState.error = wasmState.ready ? null : "WASM_SELFTEST_FAILED";
    return wasmStatus();
  } catch (err) {
    wasmState.error = `WASM_INIT_FAILED: ${String(err && err.message ? err.message : err)}`;
    wasmState.ready = false;
    return wasmStatus();
  }
}

async function ensureIdentity(seedHexOpt) {
  if (repSeed32) return;
  let seedHex = seedHexOpt && /^[0-9a-f]{64}$/i.test(seedHexOpt)
    ? seedHexOpt.toLowerCase()
    : await loadPersistedSeedHex();
  if (!seedHex) {
    const fresh = new Uint8Array(32);
    self.crypto.getRandomValues(fresh);
    seedHex = bytesToHex(fresh);
    await persistSeedHex(seedHex);
  }
  repSeed32 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) repSeed32[i] = parseInt(seedHex.slice(i * 2, i * 2 + 2), 16);
  repPubHex = bytesToHex(await ed25519GetPublicKey(repSeed32));
  recoveryWords12 = Array.from(repSeed32.subarray(0, 12), (b) => WORDLIST_64[b % WORDLIST_64.length]).join(" ");
  nostrSkHex = await deriveNostrSecretHex(seedHex);
}

self.onmessage = async (e) => {
  const { id, op, payload } = e.data || {};
  try {
    if (op === "INIT_WASM") {
      const status = await initWasm(payload && payload.bytes);
      self.postMessage({ id, ok: true, ...status });
      return;
    }

    if (op === "WASM_STATUS") {
      self.postMessage({ id, ok: true, ...wasmStatus() });
      return;
    }

    if (signerAbi && signerAbi.ops.has(op)) {
      try {
        const out = signerAbi.call(op, payload);
        self.postMessage({ id, ok: true, ...out });
      } catch (err) {
        self.postMessage({ id, ok: false, error: String(err && err.message ? err.message : err) });
      }
      return;
    }

    if (op === "SIGN_RELEASE_CHECK") {
      if (!wasmState.ready) {
        self.postMessage({ id, ok: false, error: wasmState.error || "WASM_NOT_READY" });
        return;
      }
      const t0 = Date.now();
      const result = wasmState.instance.exports.probe_2of3_sign_path(randomSeedU64());
      self.postMessage({
        id,
        ok: result === 1,
        signSelfTest: result,
        ms: Date.now() - t0,
        ...wasmStatus()
      });
      return;
    }

    await ensureIdentity(payload && payload.seedHex);

    if (op === "FINGERPRINT_ADDR") {
      const digest = await sha256(utf8Bytes(payload.address || ""));
      self.postMessage({
        id,
        ok: true,
        fingerprint: bytesToHex(digest).slice(0, 16),
        repPubHex
      });
      return;
    }

    if (op === "EXPORT_BACKUP") {
      self.postMessage({
        id,
        ok: true,
        recoveryWords12,
        repPubHex,
        seedHex: bytesToHex(repSeed32)
      });
      return;
    }

    if (op === "SIGN_TRANSCRIPT") {
      const sig = await ed25519Sign(repSeed32, utf8Bytes(payload.canonicalJson));
      self.postMessage({ id, ok: true, sigHex: bytesToHex(sig), repPubHex });
      return;
    }

    if (op === "NOSTR_IDENTITY") {
      if (!signerAbi || !nostrSkHex) {
        self.postMessage({ id, ok: false, error: "WASM_NOT_READY" });
        return;
      }
      const pub = signerAbi.call("SECP_XONLY_PUB", { skHex: nostrSkHex });
      self.postMessage({ id, ok: true, pubHex: pub.pubHex });
      return;
    }

    if (op === "NOSTR_SIGN_EVENT") {
      if (!signerAbi || !nostrSkHex) {
        self.postMessage({ id, ok: false, error: "WASM_NOT_READY" });
        return;
      }
      if (!payload || !payload.event) {
        self.postMessage({ id, ok: false, error: "NOSTR_EVENT_REQUIRED" });
        return;
      }
      const signed = await signNostrEvent({
        event: payload.event,
        skHex: nostrSkHex,
        signer: async (name, args) => signerAbi.call(name, args)
      });
      self.postMessage({ id, ok: true, event: signed });
      return;
    }

    if (op === "RECEIPT_CODE") {
      if (!payload || !payload.tradeId) {
        self.postMessage({ id, ok: false, error: "TRADE_ID_REQUIRED" });
        return;
      }
      const code = await generateFiatVerificationCode({
        tradeId: payload.tradeId,
        receiverSeedHex: bytesToHex(repSeed32)
      });
      self.postMessage({ id, ok: true, code });
      return;
    }

    self.postMessage({ id, ok: false, error: `UNKNOWN_WORKER_OP: ${op}` });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err && err.message ? err.message : err) });
  }
};
