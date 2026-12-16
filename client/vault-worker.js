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
