import { createSignerAbi } from "./signer_abi.mjs";

export const EXPECTED_WASM_SHA256 = /* WASM_SHA256_START */"a6506a9129f27c2f09aa02b0bd715cc9b55d05b04416b53e146169a972894a2a"/* WASM_SHA256_END */;

let abi = null;
let pending = null;

function hexOf(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function verifyWasmBytes(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (EXPECTED_WASM_SHA256) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    const got = hexOf(digest);
    if (got !== EXPECTED_WASM_SHA256) {
      throw new Error(`WASM_HASH_MISMATCH:${got.slice(0, 12)}`);
    }
  }
  return bytes;
}

export function setSignerAbi(a) {
  abi = a;
  return abi;
}

export function getSignerAbiSync() {
  if (!abi) throw new Error("WASM_CRYPTO_NOT_INITIALIZED");
  return abi;
}

export async function ensureSignerAbi(rawBytes = null) {
  if (abi) return abi;
  if (pending) return pending;
  pending = (async () => {
    let bytes = rawBytes;
    if (!bytes) {
      if (typeof process !== "undefined" && process.versions && process.versions.node) {
        const fs = await import("node:fs/promises");
        bytes = await fs.readFile(new URL("../monero_2of3.wasm", import.meta.url));
      } else {
        const res = await fetch(new URL("../monero_2of3.wasm", import.meta.url));
        if (!res.ok) throw new Error(`WASM_FETCH_${res.status}`);
        bytes = await res.arrayBuffer();
      }
    }
    const checked = await verifyWasmBytes(bytes);
    const { instance } = await WebAssembly.instantiate(checked, {});
    abi = createSignerAbi(instance.exports);
    return abi;
  })();
  return pending;
}

if (typeof process !== "undefined" && process.versions && process.versions.node) {
  try {
    const fs = await import("node:fs");
    const crypto = await import("node:crypto");
    const bytes = fs.readFileSync(new URL("../monero_2of3.wasm", import.meta.url));
    if (EXPECTED_WASM_SHA256) {
      const got = crypto.createHash("sha256").update(bytes).digest("hex");
      if (got !== EXPECTED_WASM_SHA256) throw new Error(`WASM_HASH_MISMATCH:${got.slice(0, 12)}`);
    }
    const mod = new WebAssembly.Module(bytes);
    const inst = new WebAssembly.Instance(mod, {});
    abi = createSignerAbi(inst.exports);
  } catch (_) {
  }
}
