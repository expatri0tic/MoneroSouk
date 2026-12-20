// Pure-JS Monero output scanner: Keccak-256 + ed25519 view/spend key derivation.
// No network, no DOM. Used to turn a live stagenet tx into owned deposit outputs.
import {
  hexToBytes,
  bytesToHex,
  ed25519ScalarToPoint,
  ed25519ScalarReduce,
  ed25519PointScalarMul,
  ed25519PointAdd
} from "./ed25519.mjs";

const MASK64 = (1n << 64n) - 1n;
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
];
const RHO = [
  0n, 1n, 62n, 28n, 27n,
  36n, 44n, 6n, 55n, 20n,
  3n, 10n, 43n, 25n, 39n,
  41n, 45n, 15n, 21n, 8n,
  18n, 2n, 61n, 56n, 14n
];

const rotl64 = (v, n) => (n === 0n ? v : ((v << n) | (v >> (64n - n))) & MASK64);

function keccakF1600(a) {
  for (let round = 0; round < 24; round++) {
    const C = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x++) {
      C[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    const D = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1n);
    }
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        a[x + 5 * y] ^= D[x];
      }
    }

    const B = new Array(25).fill(0n);
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        const nx = y;
        const ny = (2 * x + 3 * y) % 5;
        B[nx + 5 * ny] = rotl64(a[x + 5 * y], RHO[x + 5 * y]);
      }
    }

    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        a[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y]) & B[((x + 2) % 5) + 5 * y]);
      }
    }
    a[0] ^= RC[round];
  }
}

function u64le(bytes, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[off + i]);
  return v;
}

function putU64le(bytes, off, value) {
  let v = value;
  for (let i = 0; i < 8; i++) {
    bytes[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

/** Ethereum/Monero Keccak-256 (domain 0x01), not NIST SHA3-256. */
export function keccak256(input) {
  const data = input instanceof Uint8Array ? input : hexToBytes(input);
  const rate = 136;
  const padded = new Uint8Array(Math.ceil((data.length + 1) / rate) * rate);
  padded.set(data);
  padded[data.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;

  const state = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      state[i] ^= u64le(padded, off + i * 8);
    }
    keccakF1600(state);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) putU64le(out, i * 8, state[i]);
  return out;
}

export function encodeVarint(n) {
  let v = Number(n);
  if (!Number.isInteger(v) || v < 0) throw new Error("BAD_VARINT");
  const out = [];
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return new Uint8Array(out);
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/** First 0x01-tagged 32-byte tx public key in the Monero extra field. */
export function extractTxPublicKey(extra) {
  const bytes = extra instanceof Uint8Array ? extra : Uint8Array.from(extra || []);
  let i = 0;
  while (i < bytes.length) {
    const tag = bytes[i++];
    if (tag === 0x00) continue;
    if (tag === 0x01) {
      if (i + 32 > bytes.length) throw new Error("TX_EXTRA_TRUNCATED_PUBKEY");
      return bytes.slice(i, i + 32);
    }
    if (tag === 0x02 || tag === 0x03) {
      if (i >= bytes.length) throw new Error("TX_EXTRA_TRUNCATED_NONCE");
      const len = bytes[i++];
      i += len;
      continue;
    }
    if (tag === 0x04) {
      // Additional tx pubkeys: varint count followed by count * 32 bytes.
      let count = 0;
      let shift = 0;
      while (i < bytes.length) {
        const b = bytes[i++];
        count |= (b & 0x7f) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
      }
      i += count * 32;
      continue;
    }
    throw new Error(`TX_EXTRA_UNKNOWN_TAG:${tag}`);
  }
  throw new Error("TX_EXTRA_NO_TX_PUBKEY");
}

export function deriveOneTimeOutputKey({ txPubKey, viewScalarHex, spendPubHex, outputIndex }) {
  const view = hexToBytes(viewScalarHex);
  if (view.length !== 32) throw new Error("BAD_VIEW_SCALAR");
  const spend = hexToBytes(spendPubHex);
  if (spend.length !== 32) throw new Error("BAD_SPEND_PUBKEY");
  const txPub = txPubKey instanceof Uint8Array ? txPubKey : hexToBytes(txPubKey);
  // Key derivation: D = 8 * v * R; output scalar = Hs(D || varint(i)).
  // Monero's generate_key_derivation clears the cofactor (ge_mul8).
  const d0 = ed25519PointScalarMul(txPub, view);
  const eight = new Uint8Array(32);
  eight[0] = 8;
  const derivation = ed25519PointScalarMul(d0, eight);
  const h = keccak256(concat(derivation, encodeVarint(outputIndex)));
  const hs = ed25519ScalarReduce(h);
  const base = ed25519ScalarToPoint(hs);
  return ed25519PointAdd(base, spend);
}

/** Find all outputs in one decoded tx that belong to the 2-of-3 group. */
export function scanTransactionOutputs({ tx, viewScalarHex, spendPubHex }) {
  const extra = tx.extra;
  const txPub = extractTxPublicKey(extra);
  const matches = [];
  for (let i = 0; i < (tx.vout || []).length; i++) {
    const target = tx.vout[i] && tx.vout[i].target ? tx.vout[i].target : {};
    const keyHex = target.tagged_key && target.tagged_key.key
      ? target.tagged_key.key
      : target.key;
    if (typeof keyHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(keyHex)) continue;
    const derived = bytesToHex(deriveOneTimeOutputKey({
      txPubKey: txPub,
      viewScalarHex,
      spendPubHex,
      outputIndex: i
    }));
    if (derived === keyHex.toLowerCase()) {
      matches.push({
        outputIndex: i,
        key: keyHex.toLowerCase(),
        viewTag: target.tagged_key ? target.tagged_key.view_tag || null : null
      });
    }
  }
  return { txPubKeyHex: bytesToHex(txPub), matches };
}

export function confirmationsForHeight({ blockHeight, chainHeight }) {
  const bh = Number(blockHeight || 0);
  const ch = Number(chainHeight || 0);
  if (bh <= 0 || ch <= 0) return 0;
  return Math.max(0, ch - bh + 1);
}

export function confirmationStage(confs, target = 10) {
  const c = Math.max(0, Number(confs || 0));
  return `${Math.min(c, target)}/${target} confs`;
}
