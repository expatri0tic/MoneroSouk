import { createSignerAbi } from "./signer_abi.mjs";

let abi = null;
let pending = null;

export function setSignerAbi(a) {
  abi = a;
  return abi;
}

export function getSignerAbiSync() {
  if (!abi) throw new Error("WASM_CRYPTO_NOT_INITIALIZED");
  return abi;
}

export async function ensureSignerAbi() {
  if (abi) return abi;
  if (pending) return pending;
  pending = (async () => {
    let bytes;
    if (typeof process !== "undefined" && process.versions && process.versions.node) {
      const fs = await import("node:fs/promises");
      bytes = await fs.readFile(new URL("../monero_2of3.wasm", import.meta.url));
    } else {
      const res = await fetch(new URL("../monero_2of3.wasm", import.meta.url));
      if (!res.ok) throw new Error(`WASM_FETCH_${res.status}`);
      bytes = await res.arrayBuffer();
    }
    const { instance } = await WebAssembly.instantiate(bytes, {});
    abi = createSignerAbi(instance.exports);
    return abi;
  })();
  return pending;
}

if (typeof process !== "undefined" && process.versions && process.versions.node) {
  try {
    const fs = await import("node:fs");
    const bytes = fs.readFileSync(new URL("../monero_2of3.wasm", import.meta.url));
    const mod = new WebAssembly.Module(bytes);
    const inst = new WebAssembly.Instance(mod, {});
    abi = createSignerAbi(inst.exports);
  } catch (_) {
  }
}
