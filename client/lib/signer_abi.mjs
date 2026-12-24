
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
export const SIGNER_OPS = new Set([
  "DKG_ID_PUB",
  "DKG_R1",
  "DKG_R2",
  "DKG_FINALIZE",
  "ENCODE_ADDRESS",
  "VALIDATE_ADDRESS",
  "BUILD_LIVE_INPUT",
  "BUILD_TX",
  "BUILD_ESCROW_TX",
  "TX_PREPROCESS",
  "TX_PREPROCESS_ESCROW",
  "TX_SHARE",
  "TX_COMPLETE",
  "SECP_XONLY_PUB",
  "BIP340_SIGN",
  "BIP340_VERIFY",
  "SECP_ECDH",
  "ED25519_PUB",
  "ED25519_SIGN",
  "ED25519_VERIFY",
  "ED25519_SCALAR_TO_POINT",
  "ED25519_SCALAR_REDUCE",
  "ED25519_POINT_SCALAR_MUL",
  "ED25519_POINT_ADD",
  "KECCAK256",
  "NIP44_CONVERSATION_KEY",
  "NIP44_MESSAGE_KEYS",
  "NIP44_ENCRYPT",
  "NIP44_DECRYPT",
  "MONERO_DERIVE_OUTPUT_KEY",
  "MONERO_TX_HASH"
]);
function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("BAD_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const toHex = (b) => bytesToHex(b instanceof Uint8Array ? b : new Uint8Array(b));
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
function u64le(b, off) {
  return new DataView(b.buffer, b.byteOffset + off, 8).getBigUint64(0, true);
}
const dec = new TextDecoder();
const enc = new TextEncoder();
export function createSignerAbi(e) {
  function abiCall(inBlobs, outCap, invoke) {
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
        }
      }
    }
  }
  function verifyCall(blobs, invoke) {
    const allocated = [], ptrs = [];
    try {
      for (const b of blobs) {
        if (!b.length) { ptrs.push(0); continue; }
        const p = e.xalloc(b.length);
        if (!p) throw new Error("XALLOC_FAILED");
        allocated.push([p, b.length]);
        new Uint8Array(e.memory.buffer, p, b.length).set(b);
        ptrs.push(p);
      }
      const r = invoke(e, ptrs);
      if (r < 0) throw new Error(`WASM_ABI_ERROR:${r}`);
      return { valid: r === 1 };
    } finally {
      for (const [p, len] of allocated) { try { e.xfree(p, len); } catch (_) {} }
    }
  }
  function call(op, payload = {}) {
    if (op === "DKG_ID_PUB") {
      const idPriv = hexToBytes(payload.idPrivHex);
      const out = abiCall([idPriv], 64, (ex, p, o, cap) => ex.xmr_dkg_id_pub(p[0], 32, o, cap));
      return { pubHex: toHex(out) };
    }
    if (op === "DKG_R1") {
      const seed = hexToBytes(payload.seedHex);
      const idPriv = hexToBytes(payload.idPrivHex);
      const out = abiCall([seed, idPriv], 1024, (ex, p, o, cap) =>
        ex.xmr_dkg_r1(payload.index, payload.t, payload.n, p[0], 32, p[1], 32, o, cap)
      );
      return { handle: u32le(out, 0), packetHex: toHex(out.subarray(4)) };
    }
    if (op === "DKG_R2") {
      const seed = hexToBytes(payload.seedHex);
      const r1 = hexToBytes(payload.r1Hex);
      const pins = hexToBytes(payload.pinsHex);
      const out = abiCall([seed, r1, pins], 4096, (ex, p, o, cap) =>
        ex.xmr_dkg_r2(payload.handle, p[0], 32, p[1], r1.length, p[2], pins.length, o, cap)
      );
      return { r2Hex: toHex(out) };
    }
    if (op === "DKG_FINALIZE") {
      const r1 = hexToBytes(payload.r1Hex);
      const pins = hexToBytes(payload.pinsHex);
      const r2 = hexToBytes(payload.r2Hex);
      const out = abiCall([r1, pins, r2], 4096, (ex, p, o, cap) =>
        ex.xmr_dkg_finalize(payload.handle, p[0], r1.length, p[1], pins.length, p[2], r2.length, o, cap)
      );
      const groupPub = out.subarray(0, 32);
      const vs = out.subarray(32, 64);
      const keys = out.subarray(64);
      return {
        groupPubHex: toHex(groupPub),
        keysHex: toHex(keys),
        viewScalarHex: toHex(vs)
      };
    }
    if (op === "ENCODE_ADDRESS") {
      const spend = hexToBytes(payload.spendPubHex);
      const view = hexToBytes(payload.viewScalarHex);
      const out = abiCall([spend, view], 256, (ex, p, o, cap) =>
        ex.xmr_encode_address(payload.net, p[0], spend.length, p[1], view.length, o, cap)
      );
      return { address: dec.decode(out) };
    }
    if (op === "VALIDATE_ADDRESS") {
      const addr = enc.encode(String(payload.address || ""));
      const net = payload.net === undefined ? 0 : Number(payload.net);
      return verifyCall([addr], (ex, p) => ex.xmr_validate_address(net, p[0], addr.length));
    }
    if (op === "BUILD_LIVE_INPUT") {
      const tx = hexToBytes(payload.txHex);
      const view = hexToBytes(payload.viewScalarHex);
      const spend = hexToBytes(payload.spendPubHex);
      const ring = hexToBytes(payload.ringHex);
      const out = abiCall([tx, view, spend, ring], 8192, (ex, p, o, cap) =>
        ex.xmr_build_live_input(
          p[0], tx.length, p[1], view.length, p[2], spend.length, p[3], ring.length, o, cap
        )
      );
      return { inputsHex: toHex(out) };
    }
    if (op === "BUILD_TX") {
      const ovk = hexToBytes(payload.ovkHex);
      const inputs = hexToBytes(payload.inputsHex);
      const recipient = enc.encode(payload.recipient);
      const tip = payload.tip ? enc.encode(payload.tip) : new Uint8Array(0);
      const change = payload.change ? enc.encode(payload.change) : new Uint8Array(0);
      const out = abiCall([ovk, inputs, recipient, tip, change], 24576, (ex, p, o, cap) =>
        ex.xmr_build_tx(
          payload.hf, payload.net,
          p[0], ovk.length,
          p[1], inputs.length,
          p[2], recipient.length,
          p[3], tip.length,
          payload.tipBps || 0,
          p[4], change.length,
          BigInt(payload.feePerWeight), BigInt(payload.feeMask),
          o, cap
        )
      );
      if (out[0] !== 1) throw new Error("BUILD_TX_BAD_VERSION");
      const minerFee = u64le(out, 1);
      const principal = u64le(out, 9);
      const tipAmount = u64le(out, 17);
      const txLen = u32le(out, 25);
      let off = 29;
      const txHex = toHex(out.subarray(off, off + txLen));
      off += txLen;
      const nkeys = u32le(out, off);
      off += 4;
      const txKeys = [];
      for (let i = 0; i < nkeys; i++) {
        txKeys.push(toHex(out.subarray(off, off + 32)));
        off += 32;
      }
      if (off + 32 !== out.length) throw new Error("BUILD_TX_BAD_LENGTH");
      const txLockDigestHex = toHex(out.subarray(off, off + 32));
      return {
        minerFee: minerFee.toString(),
        principal: principal.toString(),
        tip: tipAmount.toString(),
        txHex,
        txKeys,
        txLockDigestHex
      };
    }
    if (op === "BUILD_ESCROW_TX") {
      const ovk = hexToBytes(payload.ovkHex);
      const inputs = hexToBytes(payload.inputsHex);
      const primary = enc.encode(String(payload.primaryRecipient || payload.recipient || ""));
      const secondary = payload.secondaryRecipient ? enc.encode(String(payload.secondaryRecipient)) : new Uint8Array(0);
      const secondaryAmount = BigInt(payload.secondaryAmount || 0);
      const feeAddr = payload.feeAddress ? enc.encode(String(payload.feeAddress)) : new Uint8Array(0);
      const feeBps = Number(payload.feeBps || 0);
      const feeBase = BigInt(payload.feeBaseAmount || 0);
      const change = payload.change ? enc.encode(String(payload.change)) : new Uint8Array(0);
      const out = abiCall([ovk, inputs, primary, secondary, feeAddr, change], 49152, (ex, p, o, cap) =>
        ex.xmr_build_escrow_tx(
          payload.hf, payload.net,
          p[0], ovk.length,
          p[1], inputs.length,
          p[2], primary.length,
          p[3], secondary.length, secondaryAmount,
          p[4], feeAddr.length, feeBps, feeBase,
          p[5], change.length,
          BigInt(payload.feePerWeight), BigInt(payload.feeMask),
          o, cap
        )
      );
      if (out[0] !== 2) throw new Error("BUILD_ESCROW_TX_BAD_VERSION");
      const minerFee = u64le(out, 1);
      const inputTotal = u64le(out, 9);
      const feeAmount = u64le(out, 17);
      const secAmount = u64le(out, 25);
      const txLen = u32le(out, 33);
      let off = 37;
      const txHex = toHex(out.subarray(off, off + txLen));
      off += txLen;
      const nkeys = u32le(out, off);
      off += 4;
      const txKeys = [];
      for (let i = 0; i < nkeys; i++) {
        txKeys.push(toHex(out.subarray(off, off + 32)));
        off += 32;
      }
      if (off + 32 !== out.length) throw new Error("BUILD_ESCROW_TX_BAD_LENGTH");
      const txLockDigestHex = toHex(out.subarray(off, off + 32));
      return {
        minerFee: minerFee.toString(),
        inputTotal: inputTotal.toString(),
        feeAmount: feeAmount.toString(),
        secondaryAmount: secAmount.toString(),
        txHex,
        txKeys,
        txLockDigestHex
      };
    }
    if (op === "TX_PREPROCESS") {
      const keys = hexToBytes(payload.keysHex);
      const tx = hexToBytes(payload.txHex);
      const seed = hexToBytes(payload.seedHex);
      const expected = payload.txLockDigestHex ? hexToBytes(payload.txLockDigestHex) : new Uint8Array(0);
      const recipient = enc.encode(String(payload.recipient || ""));
      const feeAddr = enc.encode(String(payload.feeAddress || ""));
      const change = enc.encode(String(payload.change || ""));
      const feeBps = Number(payload.feeBps || 0);
      const minPrincipal = BigInt(payload.minPrincipal || 0);
      const out = abiCall([keys, tx, seed, expected, recipient, feeAddr, change], 16384, (ex, p, o, cap) =>
        ex.xmr_tx_preprocess(
          p[0], keys.length, p[1], tx.length, p[2], seed.length,
          p[3], expected.length,
          p[4], recipient.length, p[5], feeAddr.length, p[6], change.length,
          feeBps, minPrincipal, o, cap
        )
      );
      return { handle: u32le(out, 0), preprocessHex: toHex(out.subarray(4)) };
    }
    if (op === "TX_PREPROCESS_ESCROW") {
      const keys = hexToBytes(payload.keysHex);
      const tx = hexToBytes(payload.txHex);
      const seed = hexToBytes(payload.seedHex);
      const expected = payload.txLockDigestHex ? hexToBytes(payload.txLockDigestHex) : new Uint8Array(0);
      const primary = enc.encode(String(payload.primaryRecipient || payload.recipient || ""));
      const secondary = payload.secondaryRecipient ? enc.encode(String(payload.secondaryRecipient)) : new Uint8Array(0);
      const secondaryAmount = BigInt(payload.secondaryAmount || 0);
      const feeAddr = payload.feeAddress ? enc.encode(String(payload.feeAddress)) : new Uint8Array(0);
      const feeBps = Number(payload.feeBps || 0);
      const feeBase = BigInt(payload.feeBaseAmount || 0);
      const change = enc.encode(String(payload.change || ""));
      const minInputTotal = BigInt(payload.minInputTotal || 0);
      const out = abiCall([keys, tx, seed, expected, primary, secondary, feeAddr, change], 16384, (ex, p, o, cap) =>
        ex.xmr_tx_preprocess_escrow(
          p[0], keys.length, p[1], tx.length, p[2], seed.length,
          p[3], expected.length,
          p[4], primary.length,
          p[5], secondary.length, secondaryAmount,
          p[6], feeAddr.length, feeBps, feeBase,
          p[7], change.length,
          minInputTotal, o, cap
        )
      );
      return { handle: u32le(out, 0), preprocessHex: toHex(out.subarray(4)) };
    }
    if (op === "TX_SHARE") {
      const others = frameAll(payload.others || []);
      const out = abiCall([others], 16384, (ex, p, o, cap) =>
        ex.xmr_tx_share(payload.handle, p[0], others.length, o, cap)
      );
      return { shareHex: toHex(out) };
    }
    if (op === "TX_COMPLETE") {
      const shares = frameAll(payload.shares || []);
      const out = abiCall([shares], 65536, (ex, p, o, cap) =>
        ex.xmr_tx_complete(payload.handle, p[0], shares.length, o, cap)
      );
      return { txidHex: toHex(out.subarray(0, 32)), txHex: toHex(out.subarray(32)) };
    }
    if (op === "SECP_XONLY_PUB") {
      const sk = hexToBytes(payload.skHex);
      const out = abiCall([sk], 64, (ex, p, o, cap) => ex.xmr_secp_xonly_pub(p[0], sk.length, o, cap));
      return { pubHex: toHex(out) };
    }
    if (op === "BIP340_SIGN") {
      const sk = hexToBytes(payload.skHex);
      const msg = hexToBytes(payload.msgHex);
      const aux = hexToBytes(payload.auxHex);
      const out = abiCall([sk, msg, aux], 128, (ex, p, o, cap) =>
        ex.xmr_bip340_sign(p[0], sk.length, p[1], msg.length, p[2], aux.length, o, cap)
      );
      return { sigHex: toHex(out) };
    }
    if (op === "BIP340_VERIFY") {
      const pub = hexToBytes(payload.pubHex), msg = hexToBytes(payload.msgHex), sig = hexToBytes(payload.sigHex);
      return verifyCall([pub, msg, sig], (ex, p) => ex.xmr_bip340_verify(p[0], pub.length, p[1], msg.length, p[2], sig.length));
    }
    if (op === "SECP_ECDH") {
      const sk = hexToBytes(payload.skHex);
      const peer = hexToBytes(payload.peerPubHex);
      const out = abiCall([sk, peer], 64, (ex, p, o, cap) =>
        ex.xmr_secp_ecdh(p[0], sk.length, p[1], peer.length, o, cap)
      );
      return { sharedHex: toHex(out) };
    }
    if (op === "ED25519_PUB") {
      const seed = hexToBytes(payload.seedHex);
      const out = abiCall([seed], 64, (ex, p, o, cap) => ex.xmr_ed25519_pub(p[0], seed.length, o, cap));
      return { pubHex: toHex(out) };
    }
    if (op === "ED25519_SIGN") {
      const seed = hexToBytes(payload.seedHex);
      const msg = hexToBytes(payload.msgHex);
      const out = abiCall([seed, msg], 128, (ex, p, o, cap) =>
        ex.xmr_ed25519_sign(p[0], seed.length, p[1], msg.length, o, cap)
      );
      return { sigHex: toHex(out) };
    }
    if (op === "ED25519_VERIFY") {
      const pub = hexToBytes(payload.pubHex), msg = hexToBytes(payload.msgHex), sig = hexToBytes(payload.sigHex);
      return verifyCall([pub, msg, sig], (ex, p) => ex.xmr_ed25519_verify(p[0], pub.length, p[1], msg.length, p[2], sig.length));
    }
    if (op === "ED25519_SCALAR_TO_POINT") {
      const s = hexToBytes(payload.scalarHex);
      const out = abiCall([s], 64, (ex, p, o, cap) => ex.xmr_ed25519_scalar_to_point(p[0], s.length, o, cap));
      return { pointHex: toHex(out) };
    }
    if (op === "ED25519_SCALAR_REDUCE") {
      const s = hexToBytes(payload.bytesHex);
      const out = abiCall([s], 64, (ex, p, o, cap) => ex.xmr_ed25519_scalar_reduce(p[0], s.length, o, cap));
      return { scalarHex: toHex(out) };
    }
    if (op === "ED25519_POINT_SCALAR_MUL") {
      const point = hexToBytes(payload.pointHex);
      const scalar = hexToBytes(payload.scalarHex);
      const out = abiCall([point, scalar], 64, (ex, p, o, cap) =>
        ex.xmr_ed25519_point_scalar_mul(p[0], point.length, p[1], scalar.length, o, cap)
      );
      return { pointHex: toHex(out) };
    }
    if (op === "ED25519_POINT_ADD") {
      const a = hexToBytes(payload.aHex);
      const b = hexToBytes(payload.bHex);
      const out = abiCall([a, b], 64, (ex, p, o, cap) =>
        ex.xmr_ed25519_point_add(p[0], a.length, p[1], b.length, o, cap)
      );
      return { pointHex: toHex(out) };
    }
    if (op === "KECCAK256") {
      const data = hexToBytes(payload.dataHex);
      const out = abiCall([data], 64, (ex, p, o, cap) => ex.xmr_keccak256(p[0], data.length, o, cap));
      return { hashHex: toHex(out) };
    }
    if (op === "NIP44_CONVERSATION_KEY") {
      const shared = hexToBytes(payload.sharedHex);
      const out = abiCall([shared], 64, (ex, p, o, cap) => ex.xmr_nip44_conversation_key(p[0], shared.length, o, cap));
      return { keyHex: toHex(out) };
    }
    if (op === "NIP44_MESSAGE_KEYS") {
      const ck = hexToBytes(payload.ckHex);
      const nonce = hexToBytes(payload.nonceHex);
      const out = abiCall([ck, nonce], 128, (ex, p, o, cap) =>
        ex.xmr_nip44_message_keys(p[0], ck.length, p[1], nonce.length, o, cap)
      );
      return { keysHex: toHex(out) };
    }
    if (op === "NIP44_ENCRYPT") {
      const pt = hexToBytes(payload.plaintextHex);
      const ck = hexToBytes(payload.ckHex);
      const nonce = hexToBytes(payload.nonceHex);
      const out = abiCall([pt, ck, nonce], 131072, (ex, p, o, cap) =>
        ex.xmr_nip44_encrypt(p[0], pt.length, p[1], ck.length, p[2], nonce.length, o, cap)
      );
      return { payloadHex: toHex(out) };
    }
    if (op === "NIP44_DECRYPT") {
      const payloadBytes = hexToBytes(payload.payloadHex);
      const ck = hexToBytes(payload.ckHex);
      const out = abiCall([payloadBytes, ck], 131072, (ex, p, o, cap) =>
        ex.xmr_nip44_decrypt(p[0], payloadBytes.length, p[1], ck.length, o, cap)
      );
      return { plaintextHex: toHex(out) };
    }
    if (op === "MONERO_DERIVE_OUTPUT_KEY") {
      const txPub = hexToBytes(payload.txPubKeyHex);
      const view = hexToBytes(payload.viewScalarHex);
      const spend = hexToBytes(payload.spendPubHex);
      const out = abiCall([txPub, view, spend], 64, (ex, p, o, cap) =>
        ex.xmr_monero_derive_output_key(
          p[0], txPub.length, p[1], view.length, p[2], spend.length,
          payload.outputIndex, o, cap
        )
      );
      return { keyHex: toHex(out) };
    }
    if (op === "MONERO_TX_HASH") {
      const tx = hexToBytes(payload.txHex);
      const out = abiCall([tx], 64, (ex, p, o, cap) =>
        ex.xmr_monero_tx_hash(p[0], tx.length, o, cap)
      );
      return { txidHex: toHex(out) };
    }
    throw new Error(`UNKNOWN_SIGNER_OP: ${op}`);
  }
  return {
    ops: SIGNER_OPS,
    call,
    abiCall,
    frameAll
  };
}
