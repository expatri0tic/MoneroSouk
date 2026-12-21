// Remote Slot #3 arbiter desk and remote trade-room helpers. Lazy-loaded by app.js/portal.
import { bytesToHex, sha256, utf8Bytes } from "./ed25519.mjs";
import { PROTOCOL_FEE_ADDRESS, PROTOCOL_FEE_BPS_NUM, MAINNET_FEE_ADDRESS, verifyTradeContract, tradeContractDigestHex } from "./protocol.mjs";
import { NostrRelayClient, signNostrEvent } from "./nostr_transport.mjs";
import { conversationKeyFromSigner, encrypt as nip44Encrypt, decrypt as nip44Decrypt } from "./nip44.mjs";
import { TradeRoomCeremony } from "./trade_room.mjs";

export const INVITE_FORMAT = "monerosouk-trade-invite-v1";
export const DISPUTE_FORMAT = "monerosouk-trade-dispute-v1";
export const ACCEPT_FORMAT = "monerosouk-trade-accept-v1";
export const DESK_BACKUP_FORMAT = "monerosouk-arbiter-desk-backup-v1";

function randomHex(n = 32) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return bytesToHex(b);
}

async function roomPub(signer, seedHex) {
  return String((await signer("SECP_XONLY_PUB", { skHex: seedHex })).pubHex).toLowerCase();
}

async function sendKind1059({ to, type, body, fromSeedHex, signer, relayClient }) {
  if (!/^[0-9a-f]{64}$/i.test(String(to || ""))) throw new Error("BAD_KIND1059_RECIPIENT");
  const ck = await conversationKeyFromSigner({ skHex: fromSeedHex, peerPubHex: to, signer });
  const content = await nip44Encrypt(JSON.stringify({ type, ...body }), ck);
  const event = await signNostrEvent({
    event: { kind: 1059, tags: [["p", to], ["type", type]], content },
    skHex: fromSeedHex,
    signer
  });
  const res = await relayClient.publish(event);
  return { event, relaysSent: res.relaysSent, relaysTotal: res.relaysTotal };
}

export function buildTradeInvite({ tradeId, contract, contractSignatures, arbiterSlot = 3 }) {
  if (!tradeId) throw new Error("MISSING_TRADE_ID");
  if (!contract || !contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
  if (!/^[0-9a-f]{64}$/i.test(String(contract.arbiterNostrPub || ""))) throw new Error("BAD_ARBITER_PUBKEY");
  if (String(contract.tradeId) !== String(tradeId)) throw new Error("TRADE_CONTRACT_ID_MISMATCH");
  return {
    format: INVITE_FORMAT,
    type: "trade-invite",
    trade_id: String(tradeId),
    contract,
    contractSignatures,
    arbiterSlot: Number(arbiterSlot) || 3,
    arbiterPubHex: String(contract.arbiterNostrPub).toLowerCase()
  };
}

export async function prepareTradeRoom({ activeTrade, signer, relays = [] }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!activeTrade.contract || !activeTrade.contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
  if (!/^[0-9a-f]{64}$/i.test(String(activeTrade.contract.arbiterNostrPub || ""))) throw new Error("MISSING_ARBITER_PUBKEY");
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  const verified = await verifyTradeContract({ contract: activeTrade.contract, signatures: activeTrade.contractSignatures, signer });
  const contract = verified.contract;
  const localRole = activeTrade.ceremony?.roleIndex || activeTrade.roleIndex;
  if (localRole !== 1 && localRole !== 2) throw new Error("BAD_LOCAL_ROLE");
  const seedKey = localRole === 1 ? "buyerRoomSeedHex" : "sellerRoomSeedHex";
  let localSeed = activeTrade[seedKey];
  if (!localSeed) { localSeed = randomHex(32); activeTrade[seedKey] = localSeed; }
  const localPub = await roomPub(signer, localSeed);
  const buyerRoomPubHex = localRole === 1 ? localPub : String(contract.buyerRoomPubHex).toLowerCase();
  const sellerRoomPubHex = localRole === 2 ? localPub : String(contract.sellerRoomPubHex).toLowerCase();
  if (buyerRoomPubHex !== String(contract.buyerRoomPubHex).toLowerCase() || sellerRoomPubHex !== String(contract.sellerRoomPubHex).toLowerCase()) {
    throw new Error("ROOM_PUBKEY_CONTRACT_MISMATCH");
  }
  activeTrade.buyerRoomPubHex = buyerRoomPubHex;
  activeTrade.sellerRoomPubHex = sellerRoomPubHex;
  activeTrade.contractDigestHex = verified.digestHex;
  const invite = buildTradeInvite({
    tradeId: activeTrade.tradeId,
    contract,
    contractSignatures: activeTrade.contractSignatures,
    arbiterPubHex: contract.arbiterNostrPub
  });
  const client = new NostrRelayClient({ relays });
  try {
    const sent = await sendKind1059({
      to: contract.arbiterNostrPub,
      type: "trade-invite",
      body: invite,
      fromSeedHex: localSeed,
      signer,
      relayClient: client
    });
    return { localRole, buyerRoomPubHex, sellerRoomPubHex, inviteEventId: sent.event.id, relaysSent: sent.relaysSent };
  } finally {
    client.close();
  }
}

export async function sendDisputeTicket({ activeTrade, signer, relays = [], nostrIdentitySkHex = null }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!activeTrade.contract || !activeTrade.contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
  const contract = activeTrade.contract;
  const localRole = activeTrade.ceremony && activeTrade.ceremony.roleIndex;
  if (localRole !== 1 && localRole !== 2) throw new Error("BAD_LOCAL_ROLE");
  const seedKey = localRole === 1 ? "buyerRoomSeedHex" : "sellerRoomSeedHex";
  const fromSeedHex = activeTrade[seedKey];
  if (!fromSeedHex) throw new Error("TRADE_ROOM_NOT_READY");
  const payout = activeTrade.split?.outputs || [];
  const feeOut = payout.find((o) => o.role === "ARBITER_FEE" || o.role === "PROTOCOL_FEE");
  const ticket = {
    format: DISPUTE_FORMAT,
    type: "trade-dispute",
    trade_id: activeTrade.tradeId,
    contract,
    contractSignatures: activeTrade.contractSignatures,
    contractDigestHex: activeTrade.contractDigestHex || await tradeContractDigestHex(contract),
    disputedByRole: localRole,
    disputedByNostrPub: localRole === 1 ? contract.buyerNostrPub : contract.sellerNostrPub,
    requestedAt: new Date().toISOString(),
    payoutRecipient: localRole === 1 ? contract.buyerPayoutAddress : contract.sellerRefundAddress,
    principal: String(contract.amountAtomic || "0"),
    feeAddress: contract.arbiterFeeAddress || feeOut?.address || ""
  };
  if (nostrIdentitySkHex) {
    const digest = bytesToHex(await sha256(utf8Bytes(JSON.stringify(ticket))));
    ticket.disputeDigestHex = digest;
    ticket.disputeSignature = (await signer("BIP340_SIGN", {
      skHex: nostrIdentitySkHex, msgHex: digest, auxHex: randomHex(32)
    })).sigHex;
  }
  const client = new NostrRelayClient({ relays });
  try {
    const sent = await sendKind1059({
      to: contract.arbiterNostrPub,
      type: "trade-dispute",
      body: ticket,
      fromSeedHex,
      signer,
      relayClient: client
    });
    return { ticket, eventId: sent.event.id, relaysSent: sent.relaysSent };
  } finally {
    client.close();
  }
}

async function findArbiterAccept({ client, tradeId, buyerRoomSeedHex, buyerRoomPubHex, signer, attempts = 10 }) {
  for (let i = 0; i < attempts; i++) {
    const events = await client.queryOnce({
      filter: { kinds: [1059], "#p": [buyerRoomPubHex], limit: 50 },
      timeoutMs: 1000
    });
    for (const ev of events) {
      try {
        const ck = await conversationKeyFromSigner({ skHex: buyerRoomSeedHex, peerPubHex: ev.pubkey, signer });
        const msg = JSON.parse(await nip44Decrypt(ev.content, ck));
        if ((msg.type === "trade-accept" || msg.format === ACCEPT_FORMAT) && msg.trade_id === tradeId && /^[0-9a-f]{64}$/i.test(msg.arbiterRoomPubHex || "")) {
          return String(msg.arbiterRoomPubHex).toLowerCase();
        }
      } catch (_) {}
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("ARBITER_ACCEPT_TIMEOUT");
}

export async function runRelease({ activeTrade, signer, relays = [], onPayoutReview = null }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!activeTrade.contract || !activeTrade.contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
  const verified = await verifyTradeContract({ contract: activeTrade.contract, signatures: activeTrade.contractSignatures, signer });
  const ceremony = activeTrade.ceremony;
  if (!ceremony || typeof ceremony.runTxCeremony !== "function" || !ceremony.roomSeedHex || !ceremony.roomPubHex) {
    throw new Error("TRADE_ROOM_NOT_READY");
  }
  if (!ceremony.depositReady) await ceremony.runDkg();
  if (typeof activeTrade.depositInputsHex !== "string" || !/^[0-9a-f]+$/i.test(activeTrade.depositInputsHex)) {
    throw new Error("DEPOSIT_INPUTS_REQUIRED");
  }
  const contract = verified.contract;
  const feeRouting = activeTrade.feeRouting === "ARBITER" ? "ARBITER" : "PROTOCOL";
  const recipient = activeTrade.side === "MAKER_SELLS_XMR" ? contract.buyerPayoutAddress : contract.sellerRefundAddress;
  const tip = feeRouting === "ARBITER" ? contract.arbiterFeeAddress : contract.protocolFeeAddress;
  const coalition = feeRouting === "ARBITER" ? (ceremony.roleIndex === 2 ? [2, 3] : [1, 3]) : [1, 2];
  return ceremony.runTxCeremony({
    coalition,
    recipient,
    tip,
    tipBps: PROTOCOL_FEE_BPS_NUM,
    inputsHex: activeTrade.depositInputsHex,
    ovkHex: activeTrade.ovkHex || "ab".repeat(32)
  });
}

// Encrypted share persistence in IndexedDB for the arbiter desk.
const DESK_DB = "xmr_arbiter_desk_v1";
const DESK_STORE = "shares";

async function openDeskDb() {
  if (typeof indexedDB === "undefined") return null;
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(DESK_DB, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(DESK_STORE)) {
          req.result.createObjectStore(DESK_STORE, { keyPath: "tradeId" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch (_) { resolve(null); }
  });
}

async function saveDeskRecord(record) {
  const db = await openDeskDb();
  if (!db) return;
  await new Promise((resolve) => {
    try {
      const tx = db.transaction(DESK_STORE, "readwrite");
      tx.objectStore(DESK_STORE).put(record);
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); resolve(); };
    } catch (_) { db.close(); resolve(); }
  });
}

export async function listDeskRecords() {
  const db = await openDeskDb();
  if (!db) return [];
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(DESK_STORE, "readonly");
      const req = tx.objectStore(DESK_STORE).getAll();
      req.onsuccess = () => { db.close(); resolve(req.result || []); };
      req.onerror = () => { db.close(); resolve([]); };
    } catch (_) { db.close(); resolve([]); }
  });
}

async function persistEncryptedShare(authSigner, ceremony, trade) {
  const payload = {
    tradeId: ceremony.tradeId,
    role: 3,
    keysHex: ceremony.keysHex,
    groupPubHex: ceremony.groupPubHex,
    viewScalarHex: ceremony.viewScalarHex,
    depositAddress: ceremony.depositAddress,
    peers: ceremony.peers
  };
  const ciphertext = await authSigner.nip44Encrypt(authSigner.pubkey, JSON.stringify(payload));
  const record = {
    tradeId: ceremony.tradeId,
    pubkey: authSigner.pubkey,
    ciphertext,
    updatedAt: new Date().toISOString(),
    summary: { depositAddress: ceremony.depositAddress, groupPubHex: ceremony.groupPubHex, initiator: trade.initiator || "" }
  };
  await saveDeskRecord(record);
  return record;
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else if (k === "text") node.textContent = String(v);
    else if (v === true) node.setAttribute(k, "");
    else node.setAttribute(k, String(v));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

let activeDesk = null;
let deskTr = (key, fallback) => fallback || key;

export async function mountArbiterDesk({ root, authSigner, signerCall, relays = [], t = null, getArbiterFeeAddress = null, verifyDeposit = null }) {
  if (activeDesk && activeDesk.close) activeDesk.close();
  if (!root) throw new Error("DESK_ROOT_REQUIRED");
  if (!authSigner || typeof authSigner.nip44Decrypt !== "function") throw new Error("ARBITER_SIGNER_REQUIRED");
  if (!signerCall) throw new Error("SIGNER_CALL_REQUIRED");
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  if (typeof t === "function") deskTr = t;
  const client = new NostrRelayClient({ relays });
  const desk = {
    trades: new Map(),
    tickets: new Map(),
    status: deskTr("arbiter_desk_listening", "Listening for encrypted trade invites and dispute tickets."),
    destroy() {}
  };
  activeDesk = desk;
  root.textContent = "";

  function render() {
    root.textContent = "";
    root.append(el("div", { class: "nudge", text: desk.status }));
    root.append(el("div", { class: "actions" },
      el("button", {
        class: "btn-ghost small", type: "button",
        onclick: async () => {
          try {
            const records = await listDeskRecords();
            downloadJson("monerosouk-arbiter-desk-backup.json", {
              format: DESK_BACKUP_FORMAT,
              exportedAt: new Date().toISOString(),
              pubkey: authSigner.pubkey,
              records
            });
            desk.status = `${deskTr("arbiter_desk_backup_exported", "Encrypted backup exported")} (${records.length})`;
            render();
          } catch (err) { desk.status = `Backup failed: ${String(err?.message || err)}`; render(); }
        }
      }, deskTr("arbiter_export_backup", "Export Encrypted Backup"))
    ));
    const tradeRows = [...desk.trades.values()].map((t) => el("div", { class: "portal-app" },
      el("strong", { text: `${deskTr("arbiter_desk_trade", "Trade")} ${t.tradeId}` }),
      el("span", { class: "sub mono", dir: "ltr", text: t.depositAddress || t.status }),
      el("span", { class: "sub", text: t.keysHex ? deskTr("arbiter_desk_dkg_stored", "Slot #3 share stored encrypted in IndexedDB") : deskTr("arbiter_desk_dkg_progress", "DKG in progress") })
    ));
    if (tradeRows.length) root.append(el("div", {}, el("h4", {}, deskTr("arbiter_trades", "Arbiter Trades")), ...tradeRows));
    const ticketRows = [...desk.tickets.values()].map((ticket) => el("div", { class: "portal-app" },
      el("strong", { text: `${deskTr("arbiter_desk_dispute", "Dispute")} ${ticket.trade_id}` }),
      el("span", { class: "sub", text: `${deskTr("arbiter_desk_opened_by", "Opened by role")} ${ticket.disputedByRole || "?"}` }),
      el("span", { class: "sub mono", dir: "ltr", text: ticket.payoutRecipient || "" }),
      el("div", { class: "actions" },
        el("button", {
          class: "btn-primary small", type: "button",
          onclick: () => { void resolveTicket(ticket, "buyer"); }
        }, deskTr("arbiter_release_buyer", "Release to Buyer")),
        el("button", {
          class: "btn-ghost small", type: "button",
          onclick: () => { void resolveTicket(ticket, "seller"); }
        }, deskTr("arbiter_refund_seller", "Refund to Seller"))
      )
    ));
    if (ticketRows.length) root.append(el("div", {}, el("h4", {}, deskTr("arbiter_disputes", "Active Dispute Tickets")), ...ticketRows));
  }

  async function resolveTicket(ticket, side) {
    const trade = desk.trades.get(ticket.trade_id);
    if (!trade || !trade.ceremony.keysHex) {
      desk.status = `${deskTr("arbiter_desk_no_share", "Dispute has no finalized DKG share on this desk")}: ${ticket.trade_id}`;
      render();
      return;
    }
    try {
      const verified = await verifyTradeContract({
        contract: ticket.contract,
        signatures: ticket.contractSignatures,
        signer: signerCall
      });
      if (trade.contractDigestHex && verified.digestHex !== trade.contractDigestHex) {
        throw new Error("DISPUTE_CONTRACT_MISMATCH");
      }
      const disputedBy = String(ticket.disputedByNostrPub || "").toLowerCase();
      const c = verified.contract;
      if (disputedBy !== c.buyerNostrPub && disputedBy !== c.sellerNostrPub) {
        throw new Error("DISPUTE_SIGNER_NOT_PARTY");
      }
      const forSig = { ...ticket };
      delete forSig.disputeDigestHex;
      delete forSig.disputeSignature;
      const digest = bytesToHex(await sha256(utf8Bytes(JSON.stringify(forSig))));
      if (!ticket.disputeSignature || digest !== ticket.disputeDigestHex) {
        throw new Error("BAD_DISPUTE_SIGNATURE");
      }
      const sigOk = await signerCall("BIP340_VERIFY", {
        pubHex: disputedBy,
        msgHex: digest,
        sigHex: ticket.disputeSignature
      });
      if (!sigOk.valid) throw new Error("BAD_DISPUTE_SIGNATURE");
      const recipient = side === "buyer" ? c.buyerPayoutAddress : c.sellerRefundAddress;
      if (!recipient) throw new Error("TICKET_MISSING_ADDRESS");
      const feeAddress = c.arbiterFeeAddress || ((typeof getArbiterFeeAddress === "function" ? getArbiterFeeAddress() : "") || MAINNET_FEE_ADDRESS);
      let inputsHex = trade.depositInputsHex || null;
      if (typeof verifyDeposit === "function") {
        const d = await verifyDeposit({ trade, contract: c, ticket });
        if (d && d.inputsHex) inputsHex = d.inputsHex;
        if (d && d.contractDigestHex && d.contractDigestHex !== verified.digestHex) {
          throw new Error("DEPOSIT_CONTRACT_MISMATCH");
        }
      }
      if (typeof inputsHex !== "string" || !/^[0-9a-f]+$/i.test(inputsHex)) {
        throw new Error("DEPOSIT_INPUTS_REQUIRED");
      }
      const res = await trade.ceremony.runTxCeremony({
        coalition: side === "buyer" ? [1, 3] : [2, 3],
        recipient,
        tip: feeAddress,
        tipBps: PROTOCOL_FEE_BPS_NUM,
        inputsHex,
        ovkHex: trade.ovkHex || "ab".repeat(32)
      });
      desk.status = `${side === "buyer" ? deskTr("arbiter_release_buyer", "Release to Buyer") : deskTr("arbiter_refund_seller", "Refund to Seller")}: ${res.txidHex.slice(0, 16)}...`;
      render();
    } catch (err) {
      desk.status = `Co-sign failed: ${String(err?.message || err)}`;
      render();
    }
  }

  async function handleInvite(msg, ev) {
    if (desk.trades.has(msg.trade_id)) return;
    try {
      if (!msg.contract || !msg.contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
      const check = await verifyTradeContract({ contract: msg.contract, signatures: msg.contractSignatures, signer: signerCall });
      const contract = check.contract;
      if (contract.tradeId !== String(msg.trade_id)) throw new Error("INVITE_TRADE_CONTRACT_MISMATCH");
      if (contract.arbiterNostrPub !== authSigner.pubkey.toLowerCase()) throw new Error("INVITE_WRONG_ARBITER");
      if (msg.arbiterPubHex && msg.arbiterPubHex.toLowerCase() !== authSigner.pubkey.toLowerCase()) throw new Error("INVITE_WRONG_ARBITER");
      const trade = {
        tradeId: msg.trade_id,
        initiator: ev.pubkey,
        contract,
        contractSignatures: msg.contractSignatures,
        contractDigestHex: check.digestHex,
        status: deskTr("arbiter_desk_running_dkg", "Running Slot #3 DKG")
      };
      desk.trades.set(msg.trade_id, trade);
      render();
      const arbiterRoomSeedHex = randomHex(32);
      const arbiterRoomPubHex = await roomPub(signerCall, arbiterRoomSeedHex);
      const ceremony = new TradeRoomCeremony({
        tradeId: msg.trade_id,
        role: 3,
        signer: signerCall,
        transport: client,
        feeRouting: "ARBITER",
        contractDigestHex: check.digestHex
      });
      ceremony.roomSeedHex = arbiterRoomSeedHex;
      ceremony.roomPubHex = arbiterRoomPubHex;
      const peers = [
        { role: 1, roomPubHex: contract.buyerRoomPubHex },
        { role: 2, roomPubHex: contract.sellerRoomPubHex },
        { role: 3, roomPubHex: arbiterRoomPubHex }
      ];
      ceremony.setPeers(peers);
      for (const peer of [peers[0], peers[1]]) {
        await sendKind1059({
          to: peer.roomPubHex,
          type: "trade-accept",
          body: {
            format: ACCEPT_FORMAT,
            type: "trade-accept",
            trade_id: msg.trade_id,
            buyerRoomPubHex: contract.buyerRoomPubHex,
            sellerRoomPubHex: contract.sellerRoomPubHex,
            arbiterRoomPubHex,
            arbiterSlot: 3,
            contractDigestHex: check.digestHex
          },
          fromSeedHex: arbiterRoomSeedHex,
          signer: signerCall,
          relayClient: client
        });
      }
      await ceremony.runDkg();
      trade.ceremony = ceremony;
      trade.depositAddress = ceremony.depositAddress;
      trade.keysHex = ceremony.keysHex;
      await persistEncryptedShare(authSigner, ceremony, trade);
      trade.status = deskTr("arbiter_desk_dkg_stored", "Slot #3 share stored encrypted in IndexedDB");
      desk.status = `${deskTr("arbiter_desk_finalized", "Slot #3 DKG finalized")}: ${ceremony.depositAddress}`;
      render();
    } catch (err) {
      const trade = desk.trades.get(msg.trade_id);
      if (trade) {
        trade.status = `${deskTr("arbiter_desk_failed", "DKG failed")}: ${String(err?.message || err)}`;
      }
      desk.status = `${deskTr("arbiter_desk_failed", "DKG failed")}: ${String(err?.message || err)}`;
      render();
    }
  }

  async function onEvent(ev) {
    if (!ev || ev.kind !== 1059 || typeof ev.content !== "string") return;
    try {
      const plain = await authSigner.nip44Decrypt(ev.pubkey, ev.content);
      const msg = JSON.parse(plain);
      if (msg.type === "trade-invite" || msg.format === INVITE_FORMAT) {
        void handleInvite(msg, ev);
      } else if (msg.type === "trade-dispute" || msg.format === DISPUTE_FORMAT) {
        desk.tickets.set(msg.trade_id, msg);
        desk.status = `${deskTr("arbiter_desk_dispute_received", "Dispute ticket received")}: ${msg.trade_id}`;
        render();
      }
    } catch (_) {}
  }

  const unsub = client.subscribe(authSigner.pubkey, onEvent, {
    filter: { kinds: [1059], "#p": [authSigner.pubkey], limit: 50 },
    subId: `desk-${authSigner.pubkey.slice(0, 10)}`
  });
  const close = () => {
    try { unsub(); } catch (_) {}
    client.close();
  };
  desk.close = close;
  desk.destroy = close;
  render();
  return desk;
}
