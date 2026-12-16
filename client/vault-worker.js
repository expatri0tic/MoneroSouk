// Airgapped Crypto WebWorker: strip all network globals before touching keys or WASM memory
self.fetch = undefined;
self.WebSocket = undefined;
self.XMLHttpRequest = undefined;
self.EventSource = undefined;

import { sha256, bytesToHex, utf8Bytes, ed25519GetPublicKey, ed25519Sign } from "./lib/ed25519.mjs";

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

let repSeed32 = null;
let repPubHex = null;
let recoveryWords12 = null;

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

// Copy input blobs into linear memory, call one C-ABI function with a caller
// out buffer, copy the result out, then free everything.
function abiCall(inBlobs, outCap, invoke) {
  const e = wasmExports();
  const allocated = [];
  const ptrs = [];
  try {
    for (const b of inBlobs) {
      if (!b || b.length === 0) {
        ptrs.push(0);
        continue;
      }
      const p = e.xalloc(b.length);
      if (!p) throw new Error("XALLOC_FAILED");
      allocated.push([p, b.length]);
      new Uint8Array(e.memory.buffer, p, b.length).set(b);
      ptrs.push(p);
    }
    const outPtr = e.xalloc(outCap);
    if (!outPtr) throw new Error("XALLOC_FAILED");
    allocated.push([outPtr, outCap]);
    const n = invoke(e, ptrs, outPtr, outCap);
    if (n < 0) throw new Error(`WASM_ABI_ERROR:${n}`);
    if (n === 0) return new Uint8Array(0);
    return new Uint8Array(e.memory.buffer, outPtr, n).slice();
  } finally {
    for (const [p, len] of allocated) {
      try {
        e.xfree(p, len);
      } catch (_) {
        // best-effort free; the worker is a short-lived process
      }
    }
  }
}

function frameAll(list) {
  const chunks = [];
  let total = 0;
  for (const item of list) {
    const body = hexToBytes(item.bytesHex);
    const head = new Uint8Array(6);
    const dv = new DataView(head.buffer);
    dv.setUint16(0, item.participant, true);
    dv.setUint32(2, body.length, true);
    chunks.push(head, body);
    total += 6 + body.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function u32le(b, off) {
  return new DataView(b.buffer, b.byteOffset + off, 4).getUint32(0, true);
}

async function initWasm(rawBytes) {
  if (wasmState.instance) return wasmStatus();
  try {
    const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
    const { instance } = await WebAssembly.instantiate(bytes, {});
    const e = instance.exports;
    wasmState.instance = instance;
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
      wasmState.threshold === 2 &&
      wasmState.participants === 3 &&
      wasmState.feeBps === 0;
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
  if (seedHexOpt && /^[0-9a-f]{64}$/i.test(seedHexOpt)) {
    repSeed32 = new Uint8Array(32);
    for (let i = 0; i < 32; i++) repSeed32[i] = parseInt(seedHexOpt.slice(i * 2, i * 2 + 2), 16);
  } else {
    repSeed32 = new Uint8Array(32);
    self.crypto.getRandomValues(repSeed32);
  }
  repPubHex = bytesToHex(await ed25519GetPublicKey(repSeed32));
  recoveryWords12 = Array.from(repSeed32.subarray(0, 12), (b) => WORDLIST_64[b % WORDLIST_64.length]).join(" ");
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

    if (op === "DKG_ID_PUB") {
      const idPriv = hexToBytes(payload.idPrivHex);
      const out = abiCall([idPriv], 64, (e, p, o, cap) => e.xmr_dkg_id_pub(p[0], 32, o, cap));
      self.postMessage({ id, ok: true, pubHex: bytesToHexLocal(out) });
      return;
    }

    if (op === "DKG_R1") {
      const seed = hexToBytes(payload.seedHex);
      const idPriv = hexToBytes(payload.idPrivHex);
      const out = abiCall([seed, idPriv], 1024, (e, p, o, cap) =>
        e.xmr_dkg_r1(payload.index, payload.t, payload.n, p[0], 32, p[1], 32, o, cap)
      );
      self.postMessage({
        id,
        ok: true,
        handle: u32le(out, 0),
        packetHex: bytesToHexLocal(out.subarray(4))
      });
      return;
    }

    if (op === "DKG_R2") {
      const seed = hexToBytes(payload.seedHex);
      const r1 = hexToBytes(payload.r1Hex);
      const pins = hexToBytes(payload.pinsHex);
      const out = abiCall([seed, r1, pins], 4096, (e, p, o, cap) =>
        e.xmr_dkg_r2(payload.handle, p[0], 32, p[1], r1.length, p[2], pins.length, o, cap)
      );
      self.postMessage({ id, ok: true, r2Hex: bytesToHexLocal(out) });
      return;
    }

    if (op === "DKG_FINALIZE") {
      const r1 = hexToBytes(payload.r1Hex);
      const pins = hexToBytes(payload.pinsHex);
      const r2 = hexToBytes(payload.r2Hex);
      const out = abiCall([r1, pins, r2], 4096, (e, p, o, cap) =>
        e.xmr_dkg_finalize(payload.handle, p[0], r1.length, p[1], pins.length, p[2], r2.length, o, cap)
      );
      const groupPub = out.subarray(0, 32);
      const keys = out.subarray(32);
      const vs = abiCall([groupPub], 64, (e, p, o, cap) => e.xmr_view_scalar(p[0], 32, o, cap));
      self.postMessage({
        id,
        ok: true,
        groupPubHex: bytesToHexLocal(groupPub),
        keysHex: bytesToHexLocal(keys),
        viewScalarHex: bytesToHexLocal(vs)
      });
      return;
    }

    if (op === "SIGN_PREPROCESS") {
      const keys = hexToBytes(payload.keysHex);
      const ring = hexToBytes(payload.ringHex);
      const mask = hexToBytes(payload.maskHex);
      const pseudo = hexToBytes(payload.pseudoHex);
      const msg = hexToBytes(payload.msgHex);
      const seed = hexToBytes(payload.seedHex);
      const amount = BigInt(payload.amount);
      const out = abiCall([keys, ring, mask, pseudo, msg, seed], 4096, (e, p, o, cap) =>
        e.xmr_sign_preprocess(
          p[0], keys.length, p[1], ring.length, payload.realIndex,
          p[2], mask.length, amount, p[3], pseudo.length,
          p[4], msg.length, p[5], seed.length, o, cap
        )
      );
      self.postMessage({
        id,
        ok: true,
        handle: u32le(out, 0),
        preprocessHex: bytesToHexLocal(out.subarray(4))
      });
      return;
    }

    if (op === "SIGN_SHARE") {
      const others = frameAll(payload.others || []);
      const msg = hexToBytes(payload.msgHex);
      const out = abiCall([others, msg], 1024, (e, p, o, cap) =>
        e.xmr_sign_share(payload.handle, p[0], others.length, p[1], 32, o, cap)
      );
      self.postMessage({ id, ok: true, shareHex: bytesToHexLocal(out) });
      return;
    }

    if (op === "SIGN_COMPLETE") {
      const shares = frameAll(payload.shares || []);
      const out = abiCall([shares], 4096, (e, p, o, cap) =>
        e.xmr_sign_complete(payload.handle, p[0], shares.length, o, cap)
      );
      self.postMessage({ id, ok: true, sigHex: bytesToHexLocal(out) });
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

    self.postMessage({ id, ok: false, error: `UNKNOWN_WORKER_OP: ${op}` });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err && err.message ? err.message : err) });
  }
};
