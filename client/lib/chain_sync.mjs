import {
  CANDIDATES_PER_INPUT,
  RING_SIZE,
  buildSortedSingleShotGetOutsBatch,
  validateSingleShotGetOutsResponse,
  verifyMultiNodeRingAgreement
} from "./rpc_guard.mjs";
import {
  scanTransactionOutputs,
  confirmationsForHeight,
  confirmationStage
} from "./monero_scan.mjs";
import { hexToBytes } from "./ed25519.mjs";
const DEFAULT_TIMEOUT_MS = 12_000;
function normalizeNodes(nodes = []) {
  return (Array.isArray(nodes) ? nodes : [nodes])
    .map((n) => (typeof n === "string" ? { url: n } : n))
    .filter((n) => n && typeof n.url === "string" && n.url.trim())
    .map((n) => ({ ...n, url: n.url.trim().replace(/\/+$/, "") }));
}
async function withTimeout(fetchImpl, url, init, timeoutMs) {
  const ctrl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  try {
    return await fetchImpl(url, ctrl ? { ...init, signal: ctrl.signal } : init);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
function jsonHeaders() {
  return { "Content-Type": "application/json" };
}
export async function postRpc({
  url,
  path = "/json_rpc",
  method = null,
  params = {},
  rawBody = null,
  noCors = false,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  if (typeof fetchImpl !== "function") throw new Error("FETCH_UNAVAILABLE");
  const body = rawBody || JSON.stringify(method ? { jsonrpc: "2.0", id: "0", method, params } : params);
  const init = {
    method: "POST",
    headers: noCors ? { "Content-Type": "text/plain;charset=UTF-8" } : jsonHeaders(),
    body
  };
  if (noCors) init.mode = "no-cors";
  const res = await withTimeout(fetchImpl, `${url.replace(/\/+$/, "")}${path}`, init, timeoutMs);
  if (noCors) return { opaque: true, status: res.status || 0 };
  if (!res.ok) throw new Error(`RPC_HTTP_${res.status}`);
  const data = await res.json();
  if (data && data.error) {
    throw new Error(`RPC_ERROR_${data.error.code || "?"}:${data.error.message || "unknown"}`);
  }
  return data.result !== undefined ? data.result : data;
}
export async function getInfo(node, opts = {}) {
  const n = normalizeNodes(node)[0];
  if (!n) throw new Error("EMPTY_NODE");
  const info = await postRpc({ url: n.url, method: "get_info", fetchImpl: opts.fetchImpl, timeoutMs: opts.timeoutMs });
  if (info.nettype !== "mainnet") throw new Error(`WRONG_NETWORK:${info.nettype || "unknown"}`);
  if (info.status !== "OK") throw new Error("NODE_NOT_OK");
  return { ...info, url: n.url, operator: n.operator || null };
}
export async function getLookupPoolInfo(nodes, opts = {}) {
  const list = normalizeNodes(nodes);
  if (list.length < 2) throw new Error("RING_QUORUM_REQUIRED: Need at least 2 Lookup Set A nodes.");
  const infos = await Promise.all(list.map((n) => getInfo(n, opts)));
  const heights = infos.map((i) => Number(i.height || 0));
  const maxH = Math.max(...heights);
  const minH = Math.min(...heights);
  if (!(maxH > 0) || maxH - minH > 2) throw new Error(`LOOKUP_HEIGHT_MISMATCH:${minH}..${maxH}`);
  return { height: maxH, infos };
}
export function selectRing16(unlocked, realOutputIndex) {
  if (!Array.isArray(unlocked)) throw new Error("INVALID_UNLOCKED_RING");
  const real = unlocked.find((o) => o.index === realOutputIndex);
  if (!real) throw new Error("REAL_OUTPUT_MISSING_FROM_RING");
  const others = unlocked.filter((o) => o.index !== realOutputIndex);
  const ring = [real, ...others.slice(0, RING_SIZE - 1)].sort((a, b) => a.index - b.index);
  if (ring.length !== RING_SIZE) throw new Error(`INSUFFICIENT_RING_MEMBERS:${ring.length}`);
  return ring.map((o) => ({
    index: o.index,
    key: String(o.key).toLowerCase(),
    mask: String(o.mask).toLowerCase()
  }));
}
export async function fetchGetOutsSingleShotFromNode(node, {
  realOutputIndex,
  candidateIndices,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  const n = normalizeNodes(node)[0];
  if (!n) throw new Error("EMPTY_NODE");
  const requestedIndices = buildSortedSingleShotGetOutsBatch({ realOutputIndex, candidateIndices });
  if (requestedIndices.length > CANDIDATES_PER_INPUT) throw new Error("GET_OUTS_BATCH_TOO_LARGE");
  const body = {
    outputs: requestedIndices.map((index) => ({ amount: 0, index }))
  };
  const res = await postRpc({
    url: n.url,
    path: "/get_outs",
    rawBody: JSON.stringify(body),
    noCors: Boolean(n.noCorsBroadcast),
    fetchImpl,
    timeoutMs
  });
  if (res.opaque) throw new Error("GET_OUTS_OPAQUE_RESPONSE: lookup nodes must allow CORS");
  const unlocked = validateSingleShotGetOutsResponse({
    requestedIndices,
    realOutputIndex,
    rpcOuts: res.outs
  });
  return selectRing16(unlocked, realOutputIndex);
}
export async function fetchDecoyRingFromLookupNodes({
  lookupNodes,
  realOutputIndex,
  candidateIndices,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  const list = normalizeNodes(lookupNodes);
  if (list.length < 2) throw new Error("RING_QUORUM_REQUIRED: Need at least 2 Lookup Set A nodes.");
  const rings = await Promise.all(
    list.map((n) => fetchGetOutsSingleShotFromNode(n, {
      realOutputIndex,
      candidateIndices,
      fetchImpl,
      timeoutMs
    }))
  );
  verifyMultiNodeRingAgreement(rings);
  return rings[0];
}
export async function fetchTransactions(nodes, txids, {
  decodeAsJson = false,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
} = {}) {
  const list = normalizeNodes(nodes);
  if (!list.length) throw new Error("EMPTY_NODE");
  const results = await Promise.all(list.map((n) =>
    postRpc({
      url: n.url,
      path: "/get_transactions",
      rawBody: JSON.stringify({ txs_hashes: txids, decode_as_json: decodeAsJson }),
      fetchImpl,
      timeoutMs
    }).then((r) => ({ ...r, url: n.url }))
  ));
  return results;
}
export function verifyTxAccepted({ txid, response }) {
  const id = String(txid || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(id)) throw new Error("BAD_TXID");
  const missed = (response && response.missed_tx) || [];
  if (missed.some((m) => String(m).toLowerCase() === id)) {
    throw new Error("TX_MISSED_BY_NODE");
  }
  const txs = (response && response.txs) || [];
  const tx = txs.find((t) => String(t.tx_hash || "").toLowerCase() === id);
  if (!tx) throw new Error("TX_NOT_FOUND");
  const inPool = tx.in_pool === true;
  const blockHeight = Number(tx.block_height || 0);
  if (!inPool && !(blockHeight > 0)) throw new Error("TX_NOT_ACCEPTED");
  return { txid: id, inPool, blockHeight };
}
export async function verifyBroadcastTx({
  txid,
  verifyNodes,
  minQuorum = 2,
  excludeUrl = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  const uniq = [];
  const seen = new Set();
  for (const n of normalizeNodes(verifyNodes)) {
    if (excludeUrl && n.url === excludeUrl) continue;
    if (seen.has(n.url)) continue;
    seen.add(n.url);
    uniq.push(n);
  }
  if (uniq.length < minQuorum) throw new Error("VERIFY_QUORUM_INSUFFICIENT");
  const responses = await fetchTransactions(uniq, [txid], { fetchImpl, timeoutMs });
  const checks = responses.map((r) => verifyTxAccepted({ txid, response: r }));
  const minedHeights = checks.filter((c) => !c.inPool && c.blockHeight > 0).map((c) => c.blockHeight);
  if (minedHeights.length === checks.length) {
    if (Math.max(...minedHeights) !== Math.min(...minedHeights)) {
      throw new Error("BROADCAST_HEIGHT_MISMATCH_ACROSS_NODES");
    }
    return { txid: checks[0].txid, inPool: false, blockHeight: minedHeights[0], confirmedBy: checks.length };
  }
  return { txid: checks[0].txid, inPool: true, blockHeight: 0, confirmedBy: checks.length };
}
export async function broadcastSignedTx({
  txHex,
  txid,
  broadcastNodes,
  verifyNodes,
  primaryNode = null,
  isOnion = undefined,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  if (!/^[0-9a-fA-F]+$/.test(txHex || "") || txHex.length % 2 !== 0) throw new Error("BAD_TX_HEX");
  const bnodes = normalizeNodes(broadcastNodes);
  if (!bnodes.length) throw new Error("EMPTY_BROADCAST_SET");
  const vnodes = normalizeNodes(verifyNodes);
  const onion = isOnion !== undefined ? Boolean(isOnion) : Boolean(globalThis.location?.hostname?.endsWith(".onion"));
  const send = async (node) => {
    const res = await postRpc({
      url: node.url,
      path: "/send_raw_transaction",
      rawBody: JSON.stringify({ tx_as_hex: txHex, do_not_relay: false }),
      noCors: Boolean(node.noCorsBroadcast || node.cors === false),
      fetchImpl,
      timeoutMs
    });
    if (!res.opaque && res.status && res.status !== "OK") throw new Error("BROADCAST_REJECTED");
    return res;
  };
  let lastErr = null;
  if (!onion) {
    const primary = normalizeNodes(primaryNode ? [primaryNode] : vnodes)[0];
    if (!primary) throw new Error("EMPTY_PRIMARY_NODE");
    const clearnetVerify = normalizeNodes([primary, ...vnodes]);
    const minQuorum = 2;
    try {
      await send(primary);
      const verified = await verifyBroadcastTx({ txid, verifyNodes: clearnetVerify, minQuorum, fetchImpl, timeoutMs });
      return { broadcastNode: primary.url, primaryNode: primary.url, verified, mode: "clearnet" };
    } catch (err) {
      lastErr = err;
    }
    for (const node of bnodes) {
      try {
        await send(node);
        const verified = await verifyBroadcastTx({
          txid,
          verifyNodes: clearnetVerify,
          minQuorum,
          excludeUrl: node.url,
          fetchImpl,
          timeoutMs
        });
        return { broadcastNode: node.url, primaryNode: primary.url, verified, failover: true, mode: "clearnet" };
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error("CLEARNET_BROADCAST_FAILED");
  }
  const torQuorum = vnodes.length >= 2 ? 2 : 1;
  for (const node of bnodes) {
    try {
      await send(node);
      const verified = await verifyBroadcastTx({
        txid,
        verifyNodes: vnodes,
        minQuorum: torQuorum,
        excludeUrl: node.url,
        fetchImpl,
        timeoutMs
      });
      return { broadcastNode: node.url, verified, mode: "tor" };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("TOR_BROADCAST_FAILED");
}
export function scanDepositTx({
  txRecord,
  txJson,
  viewScalarHex,
  spendPubHex,
  chainHeight
}) {
  const decoded = txJson || (typeof txRecord.as_json === "string" ? JSON.parse(txRecord.as_json) : null);
  if (!decoded || !Array.isArray(decoded.vout)) throw new Error("TX_NOT_DECODED");
  const scanned = scanTransactionOutputs({ tx: decoded, viewScalarHex, spendPubHex });
  const blockHeight = Number(txRecord.block_height || 0);
  const confs = confirmationsForHeight({ blockHeight, chainHeight });
  return {
    txid: txRecord.tx_hash || null,
    inPool: txRecord.in_pool === true,
    blockHeight,
    confirmations: confs,
    stage: confirmationStage(confs, 10),
    ...scanned
  };
}
export async function scanLiveDeposit({
  txid,
  viewScalarHex,
  spendPubHex,
  lookupNodes,
  chainHeight = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  const list = normalizeNodes(lookupNodes);
  if (list.length < 2) throw new Error("RING_QUORUM_REQUIRED: Need at least 2 Lookup Set A nodes.");
  const wantId = String(txid || "").toLowerCase();
  const responses = await fetchTransactions(list, [wantId], {
    decodeAsJson: true,
    fetchImpl,
    timeoutMs
  });
  const records = responses.map((response) => {
    const rec = (response.txs || []).find((t) => String(t.tx_hash || "").toLowerCase() === wantId) || (response.txs || [])[0];
    if (!rec) throw new Error("DEPOSIT_TX_NOT_FOUND");
    return rec;
  });
  const txRecord = records[0];
  const refHash = String(txRecord.tx_hash || wantId).toLowerCase();
  const refHeight = Number(txRecord.block_height || 0);
  const refInPool = txRecord.in_pool === true;
  const refHex = String(txRecord.as_hex || "").toLowerCase();
  for (const rec of records.slice(1)) {
    if (String(rec.tx_hash || "").toLowerCase() !== refHash) throw new Error("DEPOSIT_TX_MISMATCH_ACROSS_NODES");
    if (Number(rec.block_height || 0) !== refHeight || (rec.in_pool === true) !== refInPool) {
      throw new Error("DEPOSIT_HEIGHT_MISMATCH_ACROSS_NODES");
    }
    if (refHex && String(rec.as_hex || "").toLowerCase() !== refHex) {
      throw new Error("DEPOSIT_TX_MISMATCH_ACROSS_NODES");
    }
  }
  let height = chainHeight;
  if (!height) {
    const info = await getLookupPoolInfo(list, { fetchImpl, timeoutMs });
    height = Math.min(...info.infos.map((i) => Number(i.height || 0)));
  }
  const txJson = typeof txRecord.as_json === "string" ? JSON.parse(txRecord.as_json) : null;
  return {
    ...scanDepositTx({ txRecord, txJson, viewScalarHex, spendPubHex, chainHeight: height }),
    chainHeight: height
  };
}
export async function waitForConfirmations({
  txid,
  viewScalarHex,
  spendPubHex,
  lookupNodes,
  target = 10,
  pollMs = 0,
  maxPolls = 1,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  let last = null;
  for (let i = 0; i < maxPolls; i++) {
    last = await scanLiveDeposit({ txid, viewScalarHex, spendPubHex, lookupNodes, fetchImpl, timeoutMs });
    if (last.confirmations >= target) return last;
    if (pollMs > 0 && i + 1 < maxPolls) await new Promise((r) => setTimeout(r, pollMs));
  }
  return last;
}
export async function fetchOutputIndices(nodes, txid, { fetchImpl = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const list = normalizeNodes(nodes);
  if (!list.length) throw new Error("EMPTY_NODE");
  const results = await Promise.all(list.map((n) =>
    postRpc({
      url: n.url,
      path: "/get_o_indexes",
      rawBody: JSON.stringify({ txid: String(txid).toLowerCase() }),
      fetchImpl,
      timeoutMs
    })
  ));
  const first = results[0].o_indexes || [];
  const ref = JSON.stringify(first);
  for (const r of results.slice(1)) {
    if (JSON.stringify(r.o_indexes || []) !== ref) throw new Error("OUTPUT_INDICES_MISMATCH_ACROSS_NODES");
  }
  return first;
}
function randUnit() {
  const b = new Uint32Array(1);
  globalThis.crypto.getRandomValues(b);
  return (b[0] + 1) / 4294967297;
}
function sampleGamma(shape, scale) {
  const d = shape - 1 / 3;
  const c = 1 / Math.sqrt(9 * d);
  for (let i = 0; i < 64; i++) {
    const z = Math.sqrt(-2 * Math.log(randUnit())) * Math.cos(2 * Math.PI * randUnit());
    const v = 1 + c * z;
    if (v <= 0) continue;
    const v3 = v * v * v;
    const u = randUnit();
    if (u < 1 - 0.0331 * (z * z) * (z * z) || Math.log(u) < 0.5 * z * z + d * (1 - v3 + Math.log(v3))) {
      return d * v3 * scale;
    }
  }
  return shape * scale;
}
export function buildLiveCandidateIndices(realOutputIndex, count = CANDIDATES_PER_INPUT) {
  const real = Number(realOutputIndex);
  if (!Number.isInteger(real) || real < 0) throw new Error("BAD_REAL_OUTPUT_INDEX");
  const target = Math.max(RING_SIZE, Math.min(CANDIDATES_PER_INPUT, Number(count) || CANDIDATES_PER_INPUT));
  const maxIdx = Math.max(real, target + 32);
  const picked = new Set([real]);
  for (let i = 0; i < target * 8 && picked.size < target; i++) {
    const ageSec = Math.exp(sampleGamma(19.28, 1 / 1.61));
    const offset = Math.max(1, Math.floor((ageSec / 120) * 15));
    const cand = maxIdx - offset;
    if (cand >= 0 && cand <= maxIdx && cand !== real) picked.add(cand);
  }
  for (let i = 0; i < target * 8 && picked.size < target; i++) {
    const cand = Math.floor(randUnit() * (maxIdx + 1));
    if (cand !== real) picked.add(cand);
  }
  for (let cand = maxIdx; cand >= 0 && picked.size < target; cand--) picked.add(cand);
  return [...picked].sort((a, b) => a - b);
}
export async function prepareLiveDepositInput({
  txid,
  viewScalarHex,
  spendPubHex,
  groupPubHex,
  lookupNodes,
  requiredAtomic,
  candidateIndices,
  minConfirmations = 10,
  signer,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  if (typeof signer !== "function") throw new Error("SIGNER_REQUIRED");
  if (candidateIndices != null && (!Array.isArray(candidateIndices) || !candidateIndices.length)) {
    throw new Error("CANDIDATE_INDICES_REQUIRED");
  }
  const info = await getLookupPoolInfo(lookupNodes, { fetchImpl, timeoutMs });
  const responses = await fetchTransactions(lookupNodes, [txid], { decodeAsJson: true, fetchImpl, timeoutMs });
  const wantId = String(txid || "").toLowerCase();
  const records = responses.map((response) => {
    if (response.missed_tx && response.missed_tx.length) throw new Error("DEPOSIT_TX_MISSED");
    const rec = (response.txs || []).find((t) => String(t.tx_hash || "").toLowerCase() === wantId);
    if (!rec) throw new Error("DEPOSIT_TX_NOT_FOUND");
    if (rec.in_pool) throw new Error("DEPOSIT_UNCONFIRMED");
    return rec;
  });
  const txRecord = records[0];
  const blockHeight = Number(txRecord.block_height || 0);
  const minChainHeight = Math.min(...info.infos.map((i) => Number(i.height || 0)));
  const confs = confirmationsForHeight({ blockHeight, chainHeight: minChainHeight });
  if (blockHeight <= 0 || confs < minConfirmations) throw new Error(`DEPOSIT_INSUFFICIENT_CONFS:${confs}`);
  const txHex = String(txRecord.as_hex || "").toLowerCase();
  if (!/^[0-9a-f]+$/.test(txHex)) throw new Error("DEPOSIT_RAW_TX_MISSING");
  const refIdxJson = Array.isArray(txRecord.output_indices) && txRecord.output_indices.length
    ? JSON.stringify(txRecord.output_indices)
    : null;
  for (const rec of records.slice(1)) {
    if (String(rec.as_hex || "").toLowerCase() !== txHex) throw new Error("DEPOSIT_TX_MISMATCH_ACROSS_NODES");
    if (Number(rec.block_height || 0) !== blockHeight) throw new Error("DEPOSIT_HEIGHT_MISMATCH_ACROSS_NODES");
    if (refIdxJson && JSON.stringify(rec.output_indices || []) !== refIdxJson) {
      throw new Error("OUTPUT_INDICES_MISMATCH_ACROSS_NODES");
    }
  }
  const txHashRes = await signer("MONERO_TX_HASH", { txHex });
  if (!txHashRes || String(txHashRes.txidHex || "").toLowerCase() !== wantId) {
    throw new Error("DEPOSIT_TX_HASH_MISMATCH");
  }
  const txJson = typeof txRecord.as_json === "string" ? JSON.parse(txRecord.as_json) : null;
  if (!txJson) throw new Error("DEPOSIT_TX_NOT_DECODED");
  const scanned = scanTransactionOutputs({ tx: txJson, viewScalarHex, spendPubHex });
  if (!scanned.matches || !scanned.matches.length) throw new Error("DEPOSIT_OUTPUT_NOT_FOUND");
  const oIndexes = refIdxJson
    ? txRecord.output_indices
    : await fetchOutputIndices(lookupNodes, txid, { fetchImpl, timeoutMs });
  let lastErr = null;
  for (const match of scanned.matches) {
    const realOutputIndex = oIndexes[match.outputIndex];
    if (!Number.isInteger(realOutputIndex)) { lastErr = new Error("DEPOSIT_OUTPUT_INDEX_MISSING"); continue; }
    const resolvedCandidates = candidateIndices == null
      ? buildLiveCandidateIndices(realOutputIndex)
      : candidateIndices;
    if (!resolvedCandidates.includes(realOutputIndex)) throw new Error("REAL_OUTPUT_MISSING_FROM_CANDIDATES");
    const ring = await fetchDecoyRingFromLookupNodes({
      lookupNodes,
      realOutputIndex,
      candidateIndices: resolvedCandidates,
      fetchImpl,
      timeoutMs
    });
    const realIndex = ring.findIndex((r) => r.index === realOutputIndex);
    if (realIndex < 0) throw new Error("REAL_OUTPUT_MISSING_FROM_RING");
    const ringBuf = new Uint8Array(4 + ring.length * 72 + 4);
    const dv = new DataView(ringBuf.buffer);
    dv.setUint32(0, ring.length, true);
    let off = 4;
    for (const r of ring) {
      dv.setBigUint64(off, BigInt(r.index), true);
      off += 8;
      ringBuf.set(hexToBytes(r.key), off);
      off += 32;
      ringBuf.set(hexToBytes(r.mask), off);
      off += 32;
    }
    dv.setUint32(off, realIndex, true);
    let ringHex = "";
    for (const b of ringBuf) ringHex += b.toString(16).padStart(2, "0");
    const { inputsHex } = await signer("BUILD_LIVE_INPUT", {
      txHex,
      viewScalarHex,
      spendPubHex,
      ringHex
    });
    if (typeof inputsHex !== "string" || inputsHex.length < 16) throw new Error("BUILD_LIVE_INPUT_FAILED");
    const raw = new Uint8Array(inputsHex.length / 2);
    for (let i = 0; i < raw.length; i++) raw[i] = parseInt(inputsHex.slice(i * 2, i * 2 + 2), 16);
    const amount = new DataView(raw.buffer).getBigUint64(raw.length - 8, true);
    if (requiredAtomic != null && amount < BigInt(requiredAtomic)) {
      lastErr = new Error("DEPOSIT_AMOUNT_TOO_LOW");
      continue;
    }
    return {
      txid: String(txid).toLowerCase(),
      txHex,
      ringHex,
      inputsHex,
      amountAtomic: amount.toString(),
      realOutputIndex,
      confirmations: confs,
      groupPubHex
    };
  }
  throw lastErr || new Error("DEPOSIT_OUTPUT_NOT_FOUND");
}
