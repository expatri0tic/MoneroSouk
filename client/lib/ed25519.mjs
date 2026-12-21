import { ensureSignerAbi, getSignerAbiSync } from "./wasm_signer_runtime.mjs";

export async function sha256(bytes) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const clean = String(hex || "").trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("INVALID_HEX");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function utf8Bytes(text) {
  return new TextEncoder().encode(String(text));
}

export async function ed25519GetPublicKey(seed32) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new Error("ED25519_SEED_MUST_BE_32_BYTES");
  }
  const abi = await ensureSignerAbi();
  return hexToBytes(abi.call("ED25519_PUB", { seedHex: bytesToHex(seed32) }).pubHex);
}

export async function ed25519Sign(seed32, msgBytes) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new Error("ED25519_SEED_MUST_BE_32_BYTES");
  }
  const abi = await ensureSignerAbi();
  return hexToBytes(abi.call("ED25519_SIGN", {
    seedHex: bytesToHex(seed32),
    msgHex: bytesToHex(msgBytes)
  }).sigHex);
}

export function ed25519ScalarToPoint(scalar32) {
  const abi = getSignerAbiSync();
  return hexToBytes(abi.call("ED25519_SCALAR_TO_POINT", { scalarHex: bytesToHex(scalar32) }).pointHex);
}

export function ed25519ScalarReduce(bytes) {
  const abi = getSignerAbiSync();
  return hexToBytes(abi.call("ED25519_SCALAR_REDUCE", { bytesHex: bytesToHex(bytes) }).scalarHex);
}

export function ed25519PointScalarMul(point32, scalar32) {
  const abi = getSignerAbiSync();
  return hexToBytes(abi.call("ED25519_POINT_SCALAR_MUL", {
    pointHex: bytesToHex(point32),
    scalarHex: bytesToHex(scalar32)
  }).pointHex);
}

export function ed25519PointAdd(a32, b32) {
  const abi = getSignerAbiSync();
  return hexToBytes(abi.call("ED25519_POINT_ADD", {
    aHex: bytesToHex(a32),
    bHex: bytesToHex(b32)
  }).pointHex);
}

export async function ed25519Verify(pub32, msgBytes, sig64) {
  if (!(pub32 instanceof Uint8Array) || pub32.length !== 32) return false;
  if (!(sig64 instanceof Uint8Array) || sig64.length !== 64) return false;
  const abi = await ensureSignerAbi();
  return abi.call("ED25519_VERIFY", {
    pubHex: bytesToHex(pub32),
    msgHex: bytesToHex(msgBytes),
    sigHex: bytesToHex(sig64)
  }).valid === true;
}
