import { hexToBytes, bytesToHex } from "./ed25519.mjs";
import { getSignerAbiSync } from "./wasm_signer_runtime.mjs";

export function keccak256(input) {
  const data = input instanceof Uint8Array ? input : hexToBytes(input);
  const abi = getSignerAbiSync();
  return hexToBytes(abi.call("KECCAK256", { dataHex: bytesToHex(data) }).hashHex);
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
  const abi = getSignerAbiSync();
  return hexToBytes(abi.call("MONERO_DERIVE_OUTPUT_KEY", {
    txPubKeyHex: bytesToHex(txPub),
    viewScalarHex: bytesToHex(view),
    spendPubHex: bytesToHex(spend),
    outputIndex: Number(outputIndex)
  }).keyHex);
}

export function scanTransactionOutputs({ tx, viewScalarHex, spendPubHex }) {
  const txPub = extractTxPublicKey(tx.extra);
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
    })).toLowerCase();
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
  const c = Math.max(0, Math.floor(Number(confs || 0)));
  return `${Math.min(c, target)}/${target} confs`;
}
