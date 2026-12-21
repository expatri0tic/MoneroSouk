// Live mainnet chain ops. Lookup Set A: get_outs + verification; broadcast Set B only.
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

// POST JSON to monerod; noCors returns an opaque response (broadcast only).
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

// Query all Set A nodes; fail closed on wrong chain or missing quorum.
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

// One sorted get_outs request per node; malformed replies abort with zero retries.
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

// At least two Set A nodes must agree on every key, mask, and index.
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

// Acceptance: txid in txs with in_pool/block_height, absent from missed_tx.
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
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS
}) {
  const responses = await fetchTransactions(verifyNodes, [txid], { fetchImpl, timeoutMs });
  const checks = responses.map((r) => verifyTxAccepted({ txid, response: r }));
  return checks[0];
}

// Clearnet: primary Set A send + propagation; fail over to Set B on failure.
// Tor: separate Set B broadcast/failover + Set A propagation verification.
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
      rawBody: JSON.stringify({ txs: [txHex] }),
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
    try {
      await send(primary);
      const verified = await verifyBroadcastTx({ txid, verifyNodes: [primary], fetchImpl, timeoutMs });
      return { broadcastNode: primary.url, primaryNode: primary.url, verified, mode: "clearnet" };
    } catch (err) {
      lastErr = err;
    }
    for (const node of bnodes) {
      try {
        await send(node);
        let verified;
        try {
          verified = await verifyBroadcastTx({ txid, verifyNodes: [primary], fetchImpl, timeoutMs });
        } catch (_) {
          verified = await verifyBroadcastTx({ txid, verifyNodes: [node], fetchImpl, timeoutMs });
        }
        return { broadcastNode: node.url, primaryNode: primary.url, verified, failover: true, mode: "clearnet" };
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error("CLEARNET_BROADCAST_FAILED");
  }
  for (const node of bnodes) {
    try {
      await send(node);
      const verified = await verifyBroadcastTx({ txid, verifyNodes: vnodes, fetchImpl, timeoutMs });
      return { broadcastNode: node.url, verified, mode: "tor" };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("TOR_BROADCAST_FAILED");
}

// Scan a decoded tx for group outputs; return 0/10 .. 10/10 confirmation stage.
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
  const [response] = await fetchTransactions(lookupNodes, [txid], {
    decodeAsJson: true,
    fetchImpl,
    timeoutMs
  });
  const txRecord = (response.txs || [])[0];
  if (!txRecord) throw new Error("DEPOSIT_TX_NOT_FOUND");
  let height = chainHeight;
  if (!height) {
    const info = await getLookupPoolInfo(lookupNodes, { fetchImpl, timeoutMs });
    height = info.height;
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
