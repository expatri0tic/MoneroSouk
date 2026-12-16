// Hostile-Node Monero RPC Guard
// 1. Node Set A (decoy sampling & multi-node final ring agreement) vs. Node Set B (tx broadcast)
// 2. Single-shot, fail-closed get_outs batch builder & response validator (0 retries on faulty node)

export const RING_SIZE = 16;
export const CANDIDATES_PER_INPUT = 75;

export function assertDisjointNodeSets(sampleNodesA = [], broadcastNodesB = []) {
  const norm = (u) => String(u || "").trim().toLowerCase().replace(/\/+$/, "");
  const setA = new Set(sampleNodesA.map(norm).filter(Boolean));
  const setB = new Set(broadcastNodesB.map(norm).filter(Boolean));
  if (setA.size === 0 || setB.size === 0) {
    throw new Error("EMPTY_NODE_SET: Both Node Set A (sample) and Node Set B (broadcast) required.");
  }
  for (const host of setB) {
    if (setA.has(host)) {
      throw new Error(`NODE_SET_OVERLAP: ${host} appears in both Sample Set A and Broadcast Set B.`);
    }
  }
  return true;
}

/**
 * Mixes the real spent output index into the deduplicated candidate draw and sorts ascending
 * BEFORE sending get_outs so the remote node never observes draw order or pass-2 elimination.
 */
export function buildSortedSingleShotGetOutsBatch({ realOutputIndex, candidateIndices }) {
  const real = Number(realOutputIndex);
  if (!Number.isInteger(real) || real < 0) throw new Error("INVALID_REAL_OUTPUT_INDEX");

  const uniq = new Set([real]);
  for (const idx of candidateIndices) {
    const n = Number(idx);
    if (Number.isInteger(n) && n >= 0) uniq.add(n);
    if (uniq.size >= CANDIDATES_PER_INPUT) break;
  }
  const sortedIndices = [...uniq].sort((a, b) => a - b);
  if (!sortedIndices.includes(real)) {
    throw new Error("REAL_INDEX_MISSING_FROM_BATCH");
  }
  return sortedIndices;
}

function isValidHex32Point(hexStr) {
  return typeof hexStr === "string" && /^[0-9a-fA-F]{64}$/.test(hexStr) && !/^0{64}$/.test(hexStr);
}

/**
 * Fail-closed validator for a single remote monerod get_outs response.
 * Any empty array, length mismatch, missing real output, locked real output, or malformed key/mask
 * immediately throws so the caller disconnects and switches nodes with ZERO retries on that node.
 */
export function validateSingleShotGetOutsResponse({ requestedIndices, realOutputIndex, rpcOuts }) {
  if (!Array.isArray(rpcOuts) || rpcOuts.length === 0) {
    throw new Error("RPC_ABORT_EMPTY_GET_OUTS: Disconnect from faulty node (0 retries).");
  }
  if (rpcOuts.length !== requestedIndices.length) {
    throw new Error("RPC_ABORT_LENGTH_MISMATCH: Disconnect from faulty node (0 retries).");
  }

  const validUnlocked = [];
  let realIncludedAndValid = false;

  for (let i = 0; i < requestedIndices.length; i++) {
    const idx = requestedIndices[i];
    const entry = rpcOuts[i];
    if (!entry || !isValidHex32Point(entry.key) || !isValidHex32Point(entry.mask)) {
      throw new Error(`RPC_ABORT_INVALID_POINT_AT_${idx}: Disconnect from faulty node (0 retries).`);
    }
    if (idx === realOutputIndex) {
      if (!entry.unlocked) {
        throw new Error("RPC_ABORT_REAL_OUTPUT_LOCKED_OR_SPOOFED");
      }
      realIncludedAndValid = true;
      validUnlocked.push({ index: idx, key: entry.key.toLowerCase(), mask: entry.mask.toLowerCase() });
    } else if (entry.unlocked) {
      validUnlocked.push({ index: idx, key: entry.key.toLowerCase(), mask: entry.mask.toLowerCase() });
    }
  }

  if (!realIncludedAndValid || validUnlocked.length < RING_SIZE) {
    throw new Error("RPC_ABORT_INSUFFICIENT_UNLOCKED_RING: Disconnect and switch node (0 retries).");
  }
  return validUnlocked;
}

/**
 * Requires >= 2 independent Sample Set A nodes to return identical keys & commitments for the final 16-member ring.
 */
export function verifyMultiNodeRingAgreement(ringSnapshotsPerNode) {
  if (!Array.isArray(ringSnapshotsPerNode) || ringSnapshotsPerNode.length < 2) {
    throw new Error("RING_QUORUM_REQUIRED: At least 2 independent Sample Set A nodes must verify ring.");
  }
  const canonicalize = (ring) => {
    if (!Array.isArray(ring) || ring.length !== RING_SIZE) {
      throw new Error(`INVALID_FINAL_RING_SIZE: Expected ${RING_SIZE}.`);
    }
    return JSON.stringify(
      [...ring]
        .sort((a, b) => a.index - b.index)
        .map((m) => ({ i: m.index, k: m.key.toLowerCase(), c: m.mask.toLowerCase() }))
    );
  };

  const ref = canonicalize(ringSnapshotsPerNode[0]);
  for (let n = 1; n < ringSnapshotsPerNode.length; n++) {
    if (canonicalize(ringSnapshotsPerNode[n]) !== ref) {
      throw new Error(`LYING_NODE_DETECTED: Sample node #${n} disagreed on ring keys/commitments.`);
    }
  }
  return true;
}
