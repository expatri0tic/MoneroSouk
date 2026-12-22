import { ensureSignerAbi } from "./wasm_signer_runtime.mjs";

const MAX_PLAINTEXT = 0xffffffff;
const MAX_CIPHERTEXT_B64 = 131072;
const EXTENDED_PREFIX_THRESHOLD = 65536;
const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function b64encode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function b64decode(str) {
  if (typeof str !== "string" || str.length === 0 || str.length % 4 !== 0 || !B64_RE.test(str)) {
    throw new Error("NIP44_BAD_BASE64");
  }
  let bin;
  try { bin = atob(str); } catch (_) { throw new Error("NIP44_BAD_BASE64"); }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function toHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}
function fromHex(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("NIP44_BAD_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function calcPaddedLen(unpaddedLen) {
  if (!Number.isInteger(unpaddedLen) || unpaddedLen < 1 || unpaddedLen > MAX_PLAINTEXT) {
    throw new Error("NIP44_BAD_PLAINTEXT_LENGTH");
  }
  if (unpaddedLen <= 32) return 32;
  const nextPower = Math.pow(2, Math.floor(Math.log2(unpaddedLen - 1)) + 1);
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((unpaddedLen - 1) / chunk) + 1);
}

export function pad(unpadded) {
  if (!(unpadded instanceof Uint8Array)) throw new Error("NIP44_BAD_PLAINTEXT");
  const n = unpadded.length;
  if (n < 1 || n > MAX_PLAINTEXT) throw new Error("NIP44_BAD_PLAINTEXT_LENGTH");
  const prefixLen = n >= EXTENDED_PREFIX_THRESHOLD ? 6 : 2;
  const paddedLen = calcPaddedLen(n);
  const out = new Uint8Array(prefixLen + paddedLen);
  if (prefixLen === 6) {
    out[0] = 0; out[1] = 0;
    new DataView(out.buffer).setUint32(2, n, false);
  } else {
    new DataView(out.buffer).setUint16(0, n, false);
  }
  out.set(unpadded, prefixLen);
  return out;
}

export function unpad(padded) {
  if (!(padded instanceof Uint8Array) || padded.length < 34) throw new Error("NIP44_BAD_PADDING");
  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const firstTwo = dv.getUint16(0, false);
  let prefixLen;
  let n;
  if (firstTwo === 0) {
    if (padded.length < 6) throw new Error("NIP44_BAD_PADDING");
    n = dv.getUint32(2, false);
    if (n < EXTENDED_PREFIX_THRESHOLD) throw new Error("NIP44_BAD_PADDING");
    prefixLen = 6;
  } else {
    n = firstTwo;
    prefixLen = 2;
  }
  if (n === 0) throw new Error("NIP44_BAD_PADDING");
  if (padded.length !== prefixLen + calcPaddedLen(n)) throw new Error("NIP44_BAD_PADDING");
  for (let i = prefixLen + n; i < padded.length; i++) {
    if (padded[i] !== 0) throw new Error("NIP44_BAD_PADDING");
  }
  return padded.subarray(prefixLen, prefixLen + n).slice();
}

export async function conversationKeyFromShared(sharedX) {
  if (!(sharedX instanceof Uint8Array) || sharedX.length !== 32) {
    throw new Error("NIP44_BAD_SHARED_SECRET");
  }
  const abi = await ensureSignerAbi();
  return fromHex(abi.call("NIP44_CONVERSATION_KEY", { sharedHex: toHex(sharedX) }).keyHex);
}

export async function getConversationKey(secretKey, peerPubXonly, ecdh) {
  if (typeof ecdh !== "function") throw new Error("NIP44_ECDH_REQUIRED");
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== 32) {
    throw new Error("NIP44_BAD_SECRET_KEY");
  }
  if (!(peerPubXonly instanceof Uint8Array) || peerPubXonly.length !== 32) {
    throw new Error("NIP44_BAD_PUBLIC_KEY");
  }
  const shared = await ecdh(secretKey, peerPubXonly);
  if (!(shared instanceof Uint8Array) || shared.length !== 32) {
    throw new Error("NIP44_BAD_SHARED_SECRET");
  }
  return conversationKeyFromShared(shared);
}

export async function conversationKeyFromSigner({ skHex, peerPubHex, signer }) {
  const ecdh = async (sk, peer) => {
    const { sharedHex } = await signer("SECP_ECDH", {
      skHex: toHex(sk),
      peerPubHex: toHex(peer)
    });
    return fromHex(sharedHex);
  };
  return getConversationKey(fromHex(skHex), fromHex(peerPubHex), ecdh);
}

export async function getMessageKeys(conversationKey, nonce) {
  if (!(conversationKey instanceof Uint8Array) || conversationKey.length !== 32) {
    throw new Error("NIP44_BAD_CONVERSATION_KEY");
  }
  if (!(nonce instanceof Uint8Array) || nonce.length !== 32) {
    throw new Error("NIP44_BAD_NONCE");
  }
  const abi = await ensureSignerAbi();
  const keys = fromHex(abi.call("NIP44_MESSAGE_KEYS", {
    ckHex: toHex(conversationKey),
    nonceHex: toHex(nonce)
  }).keysHex);
  return {
    chachaKey: keys.subarray(0, 32),
    chachaNonce: keys.subarray(32, 44),
    hmacKey: keys.subarray(44, 76)
  };
}

export async function encrypt(plaintext, conversationKey, nonce) {
  const bytes = typeof plaintext === "string" ? te.encode(plaintext) : plaintext;
  if (!(bytes instanceof Uint8Array)) throw new Error("NIP44_BAD_PLAINTEXT");
  if (bytes.length < 1 || bytes.length > MAX_PLAINTEXT) {
    throw new Error("NIP44_BAD_PLAINTEXT_LENGTH");
  }
  let n = nonce;
  if (n === undefined) n = globalThis.crypto.getRandomValues(new Uint8Array(32));
  if (!(n instanceof Uint8Array) || n.length !== 32) throw new Error("NIP44_BAD_NONCE");
  const abi = await ensureSignerAbi();
  const { payloadHex } = abi.call("NIP44_ENCRYPT", {
    plaintextHex: toHex(bytes),
    ckHex: toHex(conversationKey),
    nonceHex: toHex(n)
  });
  return b64encode(fromHex(payloadHex));
}

export async function decrypt(payload, conversationKey) {
  if (typeof payload !== "string" || payload.length === 0 || payload.length > MAX_CIPHERTEXT_B64) {
    throw new Error("NIP44_BAD_PAYLOAD_LENGTH");
  }
  if (payload[0] === "#") throw new Error("NIP44_UNKNOWN_VERSION");
  const raw = b64decode(payload);
  if (raw.length < 99) throw new Error("NIP44_BAD_PAYLOAD_LENGTH");
  if (raw[0] !== 2) throw new Error("NIP44_UNKNOWN_VERSION");
  const abi = await ensureSignerAbi();
  const plainHex = abi.call("NIP44_DECRYPT", {
    payloadHex: toHex(raw),
    ckHex: toHex(conversationKey)
  }).plaintextHex;
  return td.decode(fromHex(plainHex));
}
