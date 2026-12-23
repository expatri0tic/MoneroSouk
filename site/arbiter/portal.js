import { mountArbiterPortal } from "/app/lib/arbiter_portal.mjs";
import { relayDefaultsForHost, verifyNostrEvent } from "/app/lib/nostr_transport.mjs";
import { nodeSetsForHost, parseNodeList } from "/app/lib/node_pools.mjs";
import { assertDisjointNodeSets } from "/app/lib/rpc_guard.mjs";
import { prepareLiveDepositInput, broadcastSignedTx } from "/app/lib/chain_sync.mjs";
import { combineLiveInputsHex } from "/app/lib/trade_room.mjs";
import { isDualDepositContract, computeDualDepositEscrow, PROTOCOL_FEE_ADDRESS } from "/app/lib/protocol.mjs";
import { ensureSignerAbi } from "/app/lib/wasm_signer_runtime.mjs";

const $ = (id) => document.getElementById(id);
const isOnionHost = location.hostname.endsWith(".onion");
const nodes = nodeSetsForHost(location.hostname);
$("arb-node-a").value = nodes.lookup.map((n) => n.url).join(", ");
$("arb-node-b").value = nodes.broadcast.map((n) => n.url).join(", ");
$("arb-relays").value = relayDefaultsForHost(location.hostname).join("\n");

const worker = new Worker("/app/vault-worker.js", { type: "module" });
const pending = new Map();
let seq = 0;
let wasmInfo = null;
let wasmInitPromise = null;

worker.onmessage = (e) => {
  const fn = pending.get(e.data.id);
  if (fn) {
    pending.delete(e.data.id);
    fn(e.data);
  }
};

function callWorker(op, payload = {}) {
  const id = ++seq;
  return new Promise((resolve) => {
    pending.set(id, resolve);
    worker.postMessage({ id, op, payload });
  });
}

async function signerCall(op, payload = {}) {
  await ensureSigner();
  const r = await callWorker(op, payload);
  if (!r || !r.ok) throw new Error((r && r.error) || `worker ${op} failed`);
  const out = {};
  for (const [k, v] of Object.entries(r)) {
    if (k === "id" || k === "ok") continue;
    out[k] = v;
  }
  return out;
}

async function ensureSigner() {
  if (wasmInfo && wasmInfo.ready) return wasmInfo;
  if (!wasmInitPromise) {
    wasmInitPromise = (async () => {
      try {
        const res = await fetch("/app/monero_2of3.wasm");
        if (!res.ok) throw new Error(`WASM_HTTP_${res.status}`);
        const bytes = await res.arrayBuffer();
        await ensureSignerAbi(bytes.slice(0));
        wasmInfo = await callWorker("INIT_WASM", { bytes });
        if (wasmInfo && wasmInfo.ready) {
          $("arb-wasm-status").textContent = `Signer WASM: ready (${wasmInfo.threshold}-of-${wasmInfo.participants}, ABI v7, ${Math.round(wasmInfo.rawBytes / 1024)} KB)`;
        } else {
          $("arb-wasm-status").textContent = `Signer WASM error: ${(wasmInfo && wasmInfo.error) || "unavailable"}`;
        }
        return wasmInfo;
      } catch (err) {
        wasmInitPromise = null;
        $("arb-wasm-status").textContent = `Signer WASM error: ${String(err && err.message ? err.message : err)}`;
        throw err;
      }
    })();
  }
  return wasmInitPromise;
}

function relayList() {
  return $("arb-relays").value.split(/\s+/).map((s) => s.trim()).filter(Boolean).slice(0, 5);
}

// Mount login UI immediately (NIP-07, Amber/NIP-46, keyfile) while WASM warms up in parallel
void ensureSigner().catch(() => {});
await mountArbiterPortal({
  root: $("arbiter-root"),
  route: location.hash || "#arbiter",
  signer: signerCall,
  derivePubkey: async (skHex) => (await signerCall("SECP_XONLY_PUB", { skHex })).pubHex,
  ensureSigner,
  relays: relayList,
  verifyEvent: (ev) => verifyNostrEvent(ev, signerCall),
  verifyDeposit: async ({ trade, contract, ticket }) => {
    const lookupNodes = parseNodeList($("arb-node-a").value);
    const broadcastNodes = parseNodeList($("arb-node-b").value);
    assertDisjointNodeSets(lookupNodes, broadcastNodes);
    const sellerTxid = String(ticket.depositTxid || "").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(sellerTxid)) throw new Error("DISPUTE_DEPOSIT_TXID_REQUIRED");
    const buyerTxid = String(ticket.buyerDepositTxid || "").trim().toLowerCase();

    if (isDualDepositContract(contract)) {
      const escrow = computeDualDepositEscrow({
        principalPiconero: BigInt(contract.amountAtomic),
        depositBps: contract.depositBps,
        isTier0: contract.isTier0,
        buyerPayoutAddress: contract.buyerPayoutAddress,
        sellerRefundAddress: contract.sellerRefundAddress,
        feeAddress: PROTOCOL_FEE_ADDRESS
      });
      if (buyerTxid && escrow.buyerFundingAtomic > 0n) {
        if (!/^[0-9a-f]{64}$/.test(buyerTxid) || buyerTxid === sellerTxid) {
          throw new Error("DISPUTE_BUYER_TXID_INVALID");
        }
        const sLive = await prepareLiveDepositInput({
          txid: sellerTxid,
          viewScalarHex: trade.ceremony.viewScalarHex,
          spendPubHex: trade.ceremony.groupPubHex,
          groupPubHex: trade.ceremony.groupPubHex,
          lookupNodes,
          requiredAtomic: escrow.sellerFundingAtomic,
          minConfirmations: 10,
          signer: signerCall
        });
        const bLive = await prepareLiveDepositInput({
          txid: buyerTxid,
          viewScalarHex: trade.ceremony.viewScalarHex,
          spendPubHex: trade.ceremony.groupPubHex,
          groupPubHex: trade.ceremony.groupPubHex,
          lookupNodes,
          requiredAtomic: escrow.buyerFundingAtomic,
          minConfirmations: 10,
          signer: signerCall
        });
        const combined = combineLiveInputsHex([sLive.inputsHex, bLive.inputsHex]);
        return {
          inputsHex: combined.inputsHex,
          amountAtomic: combined.totalAtomic.toString(),
          confirmations: Math.min(sLive.confirmations, bLive.confirmations),
          contractDigestHex: trade.contractDigestHex
        };
      }
      const totalLive = await prepareLiveDepositInput({
        txid: sellerTxid,
        viewScalarHex: trade.ceremony.viewScalarHex,
        spendPubHex: trade.ceremony.groupPubHex,
        groupPubHex: trade.ceremony.groupPubHex,
        lookupNodes,
        requiredAtomic: escrow.totalEscrowAtomic,
        minConfirmations: 10,
        signer: signerCall
      });
      return { ...totalLive, contractDigestHex: trade.contractDigestHex };
    }

    const live = await prepareLiveDepositInput({
      txid: sellerTxid,
      viewScalarHex: trade.ceremony.viewScalarHex,
      spendPubHex: trade.ceremony.groupPubHex,
      groupPubHex: trade.ceremony.groupPubHex,
      lookupNodes,
      requiredAtomic: BigInt(contract.amountAtomic),
      minConfirmations: 10,
      signer: signerCall
    });
    return { ...live, contractDigestHex: trade.contractDigestHex };
  },
  broadcastTx: ({ txHex, txid }) => {
    const lookupNodes = parseNodeList($("arb-node-a").value);
    const broadcastNodes = parseNodeList($("arb-node-b").value);
    assertDisjointNodeSets(lookupNodes, broadcastNodes);
    return broadcastSignedTx({
      txHex,
      txid,
      broadcastNodes,
      verifyNodes: lookupNodes,
      isOnion: isOnionHost
    });
  }
});
