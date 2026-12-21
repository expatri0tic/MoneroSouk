// Remote Slot #3 arbiter desk and remote trade-room helpers. Lazy-loaded by app.js/portal.
import { bytesToHex } from "./ed25519.mjs";
import { PROTOCOL_FEE_ADDRESS, PROTOCOL_FEE_BPS_NUM, MAINNET_FEE_ADDRESS } from "./protocol.mjs";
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

export function buildTradeInvite({ tradeId, buyerRoomPubHex, sellerRoomPubHex, arbiterPubHex, arbiterSlot = 3 }) {
  if (!tradeId) throw new Error("MISSING_TRADE_ID");
  if (!/^[0-9a-f]{64}$/i.test(String(arbiterPubHex || ""))) throw new Error("BAD_ARBITER_PUBKEY");
  if (!/^[0-9a-f]{64}$/i.test(String(buyerRoomPubHex || "")) || !/^[0-9a-f]{64}$/i.test(String(sellerRoomPubHex || ""))) {
    throw new Error("BAD_ROOM_PUBKEYS");
  }
  return {
    format: INVITE_FORMAT,
    type: "trade-invite",
    trade_id: String(tradeId),
    buyerRoomPubHex: String(buyerRoomPubHex).toLowerCase(),
    sellerRoomPubHex: String(sellerRoomPubHex).toLowerCase(),
    arbiterSlot: Number(arbiterSlot) || 3,
    arbiterPubHex: String(arbiterPubHex).toLowerCase()
  };
}

export async function prepareTradeRoom({ activeTrade, signer, relays = [] }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!/^[0-9a-f]{64}$/i.test(String(activeTrade.arbiterPubHex || ""))) throw new Error("MISSING_ARBITER_PUBKEY");
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  const buyerRoomSeedHex = activeTrade.ephemeralRoomSeedHex || randomHex(32);
  const sellerRoomSeedHex = randomHex(32);
  const buyerRoomPubHex = await roomPub(signer, buyerRoomSeedHex);
  const sellerRoomPubHex = await roomPub(signer, sellerRoomSeedHex);
  const meta = { buyerRoomSeedHex, sellerRoomSeedHex, buyerRoomPubHex, sellerRoomPubHex };
  Object.assign(activeTrade, meta);
  const invite = buildTradeInvite({
    tradeId: activeTrade.tradeId,
    buyerRoomPubHex,
    sellerRoomPubHex,
    arbiterPubHex: activeTrade.arbiterPubHex
  });
  const client = new NostrRelayClient({ relays });
  try {
    const sent = await sendKind1059({
      to: activeTrade.arbiterPubHex,
      type: "trade-invite",
      body: invite,
      fromSeedHex: buyerRoomSeedHex,
      signer,
      relayClient: client
    });
    return { ...meta, inviteEventId: sent.event.id, relaysSent: sent.relaysSent };
  } finally {
    client.close();
  }
}

export async function sendDisputeTicket({ activeTrade, signer, relays = [] }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!activeTrade.buyerRoomSeedHex || !activeTrade.sellerRoomSeedHex) throw new Error("TRADE_ROOM_NOT_READY");
  if (!activeTrade.arbiterPubHex) throw new Error("MISSING_ARBITER_PUBKEY");
  const localRole = activeTrade.ceremony && activeTrade.ceremony.roleIndex;
  const fromSeedHex = localRole === 2 ? activeTrade.sellerRoomSeedHex : activeTrade.buyerRoomSeedHex;
  const outputs = activeTrade.split?.outputs || [];
  const payout = outputs.find((o) => o.role === "BUYER_RECIPIENT" || o.role === "MAKER_RECIPIENT");
  const fee = outputs.find((o) => o.role === "ARBITER_FEE" || o.role === "PROTOCOL_FEE");
  const ticket = {
    format: DISPUTE_FORMAT,
    type: "trade-dispute",
    trade_id: activeTrade.tradeId,
    buyerRoomPubHex: activeTrade.buyerRoomPubHex,
    sellerRoomPubHex: activeTrade.sellerRoomPubHex,
    arbiterPubHex: activeTrade.arbiterPubHex,
    disputedByRole: localRole || 1,
    buyerAddress: activeTrade.buyerAddress || (localRole === 1 ? activeTrade.receiveAddress : null) || payout?.address || "",
    sellerAddress: activeTrade.sellerAddress || (localRole === 2 ? activeTrade.receiveAddress : null) || payout?.address || "",
    payoutRecipient: payout?.address || "",
    principal: String(activeTrade.principalPiconero || "0"),
    feeAddress: fee?.address || "",
    requestedAt: new Date().toISOString()
  };
  const client = new NostrRelayClient({ relays });
  try {
    const sent = await sendKind1059({
      to: activeTrade.arbiterPubHex,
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

export async function runLocalRelease({ activeTrade, signer, relays = [], onPayoutReview = null }) {
  if (!activeTrade || !activeTrade.buyerRoomSeedHex || !activeTrade.sellerRoomSeedHex) throw new Error("TRADE_ROOM_NOT_READY");
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  const feeRouting = activeTrade.feeRouting === "ARBITER" ? "ARBITER" : "PROTOCOL";
  const client = new NostrRelayClient({ relays });
  try {
    const arbiterRoomPubHex = await findArbiterAccept({
      client,
      tradeId: activeTrade.tradeId,
      buyerRoomSeedHex: activeTrade.buyerRoomSeedHex,
      buyerRoomPubHex: activeTrade.buyerRoomPubHex,
      signer
    });
    const buyer = new TradeRoomCeremony({
      tradeId: activeTrade.tradeId,
      role: 1,
      signer,
      transport: client,
      feeRouting,
      onPayoutReview
    });
    const seller = new TradeRoomCeremony({
      tradeId: activeTrade.tradeId,
      role: 2,
      signer,
      transport: client,
      feeRouting,
      onPayoutReview
    });
    buyer.roomSeedHex = activeTrade.buyerRoomSeedHex;
    buyer.roomPubHex = activeTrade.buyerRoomPubHex;
    seller.roomSeedHex = activeTrade.sellerRoomSeedHex;
    seller.roomPubHex = activeTrade.sellerRoomPubHex;
    const peers = [
      { role: 1, roomPubHex: activeTrade.buyerRoomPubHex },
      { role: 2, roomPubHex: activeTrade.sellerRoomPubHex },
      { role: 3, roomPubHex: arbiterRoomPubHex }
    ];
    buyer.setPeers(peers);
    seller.setPeers(peers);
    const dkg = await Promise.all([buyer.runDkg(), seller.runDkg()]);
    const payoutOut = activeTrade.split.outputs.find((o) => o.role === "BUYER_RECIPIENT" || o.role === "MAKER_RECIPIENT");
    const feeOut = activeTrade.split.outputs.find((o) => o.role === "ARBITER_FEE" || o.role === "PROTOCOL_FEE");
    if (!payoutOut || !feeOut) throw new Error("MISSING_SPLIT_OUTPUTS");
    const localRole = activeTrade.ceremony && activeTrade.ceremony.roleIndex;
    const coalition = feeRouting === "ARBITER" ? (localRole === 2 ? [2, 3] : [1, 3]) : [1, 2];
    const tip = feeRouting === "ARBITER" ? feeOut.address : PROTOCOL_FEE_ADDRESS;
    const { inputsHex } = await signer("TEST_INPUT", { groupPubHex: buyer.groupPubHex, seed: 42 });
    const ovkHex = activeTrade.ovkHex || "ab".repeat(32);
    const signers = [buyer, seller].filter((p) => coalition.includes(p.roleIndex));
    const signed = await Promise.all(signers.map((p) => p.runTxCeremony({
      coalition,
      recipient: payoutOut.address,
      tip,
      tipBps: PROTOCOL_FEE_BPS_NUM,
      inputsHex,
      ovkHex
    })));
    const first = signed[0];
    return {
      groupPubsAgree: dkg.every((d) => d.groupPubHex === dkg[0].groupPubHex),
      viewScalarsAgree: dkg.every((d) => d.viewScalarHex === dkg[0].viewScalarHex),
      depositAddressesAgree: buyer.depositAddress === seller.depositAddress,
      groupPubHex: buyer.groupPubHex,
      depositAddress: buyer.depositAddress,
      txidHex: first.txidHex,
      txidAgree: signed.every((s) => s.txidHex === first.txidHex),
      txBytes: first.txHex.length / 2,
      minerFee: first.minerFee,
      principal: first.principal,
      tip: first.tip,
      tipAddress: tip,
      feeRouting,
      txKeys: first.txKeys
    };
  } finally {
    client.close();
  }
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

export async function mountArbiterDesk({ root, authSigner, signerCall, relays = [], t = null, getArbiterFeeAddress = null }) {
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
      const recipient = side === "buyer" ? ticket.buyerAddress : ticket.sellerAddress;
      if (!recipient) throw new Error("TICKET_MISSING_ADDRESS");
      const feeAddress = (typeof getArbiterFeeAddress === "function" ? getArbiterFeeAddress() : "") || MAINNET_FEE_ADDRESS;
      const { inputsHex } = await signerCall("TEST_INPUT", { groupPubHex: trade.ceremony.groupPubHex, seed: 42 });
      const res = await trade.ceremony.runTxCeremony({
        coalition: side === "buyer" ? [1, 3] : [2, 3],
        recipient,
        tip: feeAddress,
        tipBps: PROTOCOL_FEE_BPS_NUM,
        inputsHex,
        ovkHex: "ab".repeat(32)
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
    if (msg.arbiterPubHex && msg.arbiterPubHex.toLowerCase() !== authSigner.pubkey.toLowerCase()) return;
    const trade = { tradeId: msg.trade_id, initiator: ev.pubkey, status: deskTr("arbiter_desk_running_dkg", "Running Slot #3 DKG") };
    desk.trades.set(msg.trade_id, trade);
    render();
    try {
      const arbiterRoomSeedHex = randomHex(32);
      const arbiterRoomPubHex = await roomPub(signerCall, arbiterRoomSeedHex);
      const ceremony = new TradeRoomCeremony({
        tradeId: msg.trade_id,
        role: 3,
        signer: signerCall,
        transport: client,
        feeRouting: "ARBITER"
      });
      ceremony.roomSeedHex = arbiterRoomSeedHex;
      ceremony.roomPubHex = arbiterRoomPubHex;
      const peers = [
        { role: 1, roomPubHex: msg.buyerRoomPubHex },
        { role: 2, roomPubHex: msg.sellerRoomPubHex },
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
            buyerRoomPubHex: msg.buyerRoomPubHex,
            sellerRoomPubHex: msg.sellerRoomPubHex,
            arbiterRoomPubHex,
            arbiterSlot: 3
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
      trade.status = `${deskTr("arbiter_desk_failed", "DKG failed")}: ${String(err?.message || err)}`;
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
