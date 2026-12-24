#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createSignerAbi } from "../client/lib/signer_abi.mjs";
import { unlockArbiterKeyfile } from "../client/lib/arbiter_auth.mjs";
import { bytesToHex, sha256, utf8Bytes } from "../client/lib/ed25519.mjs";
import { conversationKeyFromSigner, encrypt as nip44Encrypt, decrypt as nip44Decrypt } from "../client/lib/nip44.mjs";
import {
  NostrRelayClient,
  TOR_RELAYS,
  signNostrEvent,
  verifyNostrEvent
} from "../client/lib/nostr_transport.mjs";
import {
  MAINNET_FEE_ADDRESS,
  PROTOCOL_FEE_ADDRESS,
  fmtXmr12,
  isDualDepositContract,
  verifyAnyTradeContract
} from "../client/lib/protocol.mjs";
import { TradeRoomCeremony } from "../client/lib/trade_room.mjs";
import {
  INVITE_FORMAT,
  ACCEPT_FORMAT,
  DISPUTE_FORMAT,
  verifyDisputeTicket
} from "../client/lib/arbiter_desk.mjs";
import { CHAT_MSG_FORMAT, verifyChatMessage } from "../client/lib/trade_chat.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EMAIL_ADDR_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}$/;

export function sanitizeMailHeader(raw, maxLen = 180) {
  return String(raw ?? "")
    .replace(/[\r\n\0\t]+/g, " ")
    .replace(/[^\x20-\x7E]/g, "")
    .trim()
    .slice(0, maxLen);
}

export function assertSafeEmailAddress(addr, label = "EMAIL") {
  const clean = sanitizeMailHeader(addr, 128);
  if (!EMAIL_ADDR_RE.test(clean)) throw new Error(`BAD_${label}_ADDRESS`);
  return clean;
}

export function safeFileSlug(id) {
  const s = String(id || "unknown").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64);
  const h = crypto.createHash("sha256").update(String(id || "")).digest("hex").slice(0, 16);
  return `${s}_${h}`;
}

export function buildDisputeAlertEmail({
  ticket,
  trade,
  alertTo = "arbiter@expatriotic.me",
  alertFrom = "sentinel@monerosouk.com",
  portalUrl = "https://monerosouk.com/arbiter/"
}) {
  const to = assertSafeEmailAddress(alertTo, "ALERT_TO");
  const from = assertSafeEmailAddress(alertFrom, "ALERT_FROM");
  const tradeId = sanitizeMailHeader(ticket.trade_id || trade.tradeId, 64);
  const c = trade.contract || ticket.contract || {};
  const principalXmr = c.amountAtomic ? fmtXmr12(BigInt(c.amountAtomic)) : "unknown";
  const dual = isDualDepositContract(c);
  const chatCount = Array.isArray(trade.chatMessages) ? trade.chatMessages.length : 0;
  const receiptCount = Array.isArray(trade.chatMessages)
    ? trade.chatMessages.filter((m) => m.msgType === "receipt").length
    : 0;

  const subject = sanitizeMailHeader(`[MoneroSouk Dispute] ${tradeId} (${principalXmr} XMR)`, 140);
  const bodyLines = [
    "MoneroSouk Slot #3 Headless Sentinel Dispute Alert",
    "===================================================",
    `Trade ID          : ${tradeId}`,
    `Contract Digest   : ${sanitizeMailHeader(trade.contractDigestHex || "", 80)}`,
    `Principal         : ${principalXmr} XMR`,
    `Escrow Mode       : ${dual ? `Dual-Deposit v2 (${c.depositBps} bps, Tier-0=${Boolean(c.isTier0)})` : "Standard v1"}`,
    `Disputed By Role  : ${sanitizeMailHeader(ticket.disputedByRole || "unknown", 24)}`,
    `Disputed By Pubkey: ${sanitizeMailHeader(ticket.disputedBy || "", 80)}`,
    `Seller Deposit TX : ${sanitizeMailHeader(ticket.depositTxid || "(not attached)", 80)}`,
    `Buyer Deposit TX  : ${sanitizeMailHeader(ticket.buyerDepositTxid || "(none / Tier-0)", 80)}`,
    `Signed Chat Msgs  : ${chatCount} (${receiptCount} verified JPEG receipt(s))`,
    "",
    "Action required (sentinel never auto-signs disputed payouts):",
    `Open ${sanitizeMailHeader(portalUrl, 140)} and unlock your Slot #3 keyfile to inspect receipts and co-sign.`,
    ""
  ];
  const body = bodyLines.join("\n");
  const rawMessage = [
    `To: ${to}`,
    `From: ${from}`,
    `Subject: ${subject}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "",
    body
  ].join("\n");
  return { to, from, subject, body, rawMessage };
}

export async function sendAlertViaSendmail(emailObj, { sendmailBin = "/usr/sbin/sendmail", fallbackLogPath = null } = {}) {
  if (!fs.existsSync(sendmailBin)) {
    if (fallbackLogPath) {
      fs.appendFileSync(fallbackLogPath, `[${new Date().toISOString()}]\n${emailObj.rawMessage}\n---\n`, { mode: 0o600 });
    }
    return { delivered: false, mode: "log-only" };
  }
  return new Promise((resolve, reject) => {
    const proc = spawn(sendmailBin, ["-t", "-i"], { stdio: ["pipe", "ignore", "pipe"] });
    let stderr = "";
    proc.stderr.on("data", (d) => { stderr += String(d); });
    proc.on("error", reject);
    proc.on("close", (code) => {
      if (code === 0) resolve({ delivered: true, mode: "sendmail" });
      else reject(new Error(`SENDMAIL_EXIT_${code}:${stderr.slice(0, 160)}`));
    });
    proc.stdin.end(emailObj.rawMessage);
  });
}

export async function loadWasmSigner(wasmPath = path.join(ROOT, "client", "monero_2of3.wasm")) {
  const bytes = fs.readFileSync(wasmPath);
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const abi = createSignerAbi(instance.exports);
  return async (op, payload = {}) => abi.call(op, payload);
}

export async function startArbiterSentinel({
  signer,
  secretHex,
  relays = TOR_RELAYS,
  WebSocketImpl = globalThis.WebSocket,
  stateDir,
  feeAddress = PROTOCOL_FEE_ADDRESS,
  alertTo = "arbiter@expatriotic.me",
  alertFrom = "sentinel@monerosouk.com",
  portalUrl = "https://monerosouk.com/arbiter/",
  sendAlert = null,
  maxConcurrentDkgs = 4,
  maxStoredTrades = 512
}) {
  if (!/^[0-9a-f]{64}$/i.test(String(secretHex || ""))) throw new Error("SENTINEL_BAD_SECRET_KEY");
  if (!stateDir) throw new Error("SENTINEL_STATE_DIR_REQUIRED");
  const skHex = secretHex.toLowerCase();
  const pubHex = String((await signer("SECP_XONLY_PUB", { skHex })).pubHex).toLowerCase();

  const tradesDir = path.join(stateDir, "trades");
  const disputesDir = path.join(stateDir, "disputes");
  fs.mkdirSync(tradesDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(disputesDir, { recursive: true, mode: 0o700 });

  const trades = new Map();
  const roomPubToTrade = new Map();
  const peerPubToTrade = new Map();
  const alertedTrades = new Set();
  const inflight = new Set();
  const partyInviteWindow = new Map();
  let activeDkgs = 0;

  function indexTradeRecord(rec) {
    if (!rec) return;
    if (rec.roomPubHex) roomPubToTrade.set(String(rec.roomPubHex).toLowerCase(), rec);
    const c = rec.contract || {};
    for (const pk of [c.buyerRoomPubHex, c.sellerRoomPubHex, c.buyerNostrPub, c.sellerNostrPub]) {
      if (pk) peerPubToTrade.set(String(pk).toLowerCase(), rec);
    }
  }

  function unindexTradeRecord(rec) {
    if (!rec) return;
    if (rec.roomPubHex) roomPubToTrade.delete(String(rec.roomPubHex).toLowerCase());
    const c = rec.contract || {};
    for (const pk of [c.buyerRoomPubHex, c.sellerRoomPubHex, c.buyerNostrPub, c.sellerNostrPub]) {
      if (pk && peerPubToTrade.get(String(pk).toLowerCase()) === rec) {
        peerPubToTrade.delete(String(pk).toLowerCase());
      }
    }
  }

  function checkPartyRateLimit(partyKey) {
    const now = Date.now();
    for (const [k, rec] of partyInviteWindow.entries()) {
      if (now - rec.startMs > 600000) partyInviteWindow.delete(k);
    }
    const cur = partyInviteWindow.get(partyKey);
    if (!cur) {
      if (partyInviteWindow.size >= 512) return false;
      partyInviteWindow.set(partyKey, { count: 1, startMs: now });
      return true;
    }
    if (cur.count >= 8) return false;
    cur.count += 1;
    return true;
  }

  function evictStaleTradesIfNeeded() {
    if (trades.size < maxStoredTrades) return;
    const cutoff = Math.floor(Date.now() / 1000) - 7 * 86400;
    const ordered = [...trades.values()].sort((a, b) => Number(a.createdAt || 0) - Number(b.createdAt || 0));
    for (const t of ordered) {
      if (trades.size < maxStoredTrades) break;
      if (alertedTrades.has(t.tradeId)) continue;
      if (Number(t.createdAt || 0) < cutoff || trades.size >= maxStoredTrades) {
        trades.delete(t.tradeId);
        unindexTradeRecord(t);
        try { fs.unlinkSync(path.join(tradesDir, `${safeFileSlug(t.tradeId)}.json`)); } catch (_) {}
      }
    }
  }

  for (const name of fs.readdirSync(tradesDir)) {
    if (!name.endsWith(".json")) continue;
    try {
      const snap = JSON.parse(fs.readFileSync(path.join(tradesDir, name), "utf8"));
      if (snap && snap.tradeId && snap.keysHex) {
        trades.set(snap.tradeId, snap);
        indexTradeRecord(snap);
      }
    } catch (_) {}
  }

  function persistTrade(rec) {
    const file = path.join(tradesDir, `${safeFileSlug(rec.tradeId)}.json`);
    fs.writeFileSync(file, JSON.stringify(rec, null, 2) + "\n", { mode: 0o600 });
  }

  async function deriveDeterministicRoomSeed(tradeId) {
    return bytesToHex(await sha256(utf8Bytes(`MONEROSOUK_SENTINEL_ROOM_V1|${skHex}|${tradeId}`)));
  }

  const deliverAlert = typeof sendAlert === "function"
    ? sendAlert
    : (emailObj) => sendAlertViaSendmail(emailObj, { fallbackLogPath: path.join(stateDir, "alerts.log") });

  const client = new NostrRelayClient({
    relays,
    WebSocketImpl,
    reconnectBaseMs: 100,
    reconnectMaxMs: 5000
  });

  async function handleInvite(msg, ev) {
    const tradeId = String((msg && msg.trade_id) || "").trim();
    if (!tradeId || tradeId.length > 96 || trades.has(tradeId) || inflight.has(tradeId)) return;
    if (!msg.contract || !msg.contractSignatures) return;
    if (activeDkgs >= maxConcurrentDkgs) return;
    const sender = String((ev && ev.pubkey) || "").toLowerCase();

    inflight.add(tradeId);
    activeDkgs += 1;
    try {
      const check = await verifyAnyTradeContract({
        contract: msg.contract,
        signatures: msg.contractSignatures,
        signer
      });
      const contract = check.contract;
      const allowedSenders = [
        contract.buyerRoomPubHex,
        contract.sellerRoomPubHex,
        contract.buyerNostrPub,
        contract.sellerNostrPub
      ].map((x) => String(x || "").toLowerCase());
      if (!allowedSenders.includes(sender)) throw new Error("INVITE_SENDER_NOT_CONTRACT_PARTY");
      if (!checkPartyRateLimit(contract.buyerNostrPub) || !checkPartyRateLimit(contract.sellerNostrPub)) {
        throw new Error("INVITE_PARTY_RATE_LIMITED");
      }
      evictStaleTradesIfNeeded();
      if (trades.size >= maxStoredTrades) throw new Error("SENTINEL_STORE_FULL");
      if (contract.tradeId !== tradeId) throw new Error("INVITE_TRADE_ID_MISMATCH");
      if (contract.arbiterNostrPub !== pubHex) throw new Error("INVITE_WRONG_ARBITER");
      if (contract.protocolFeeAddress !== MAINNET_FEE_ADDRESS) throw new Error("INVITE_BAD_PROTOCOL_FEE");
      if (contract.arbiterFeeAddress !== feeAddress) throw new Error("INVITE_FEE_ADDRESS_MISMATCH");

      const roomSeedHex = await deriveDeterministicRoomSeed(tradeId);
      const roomPubHex = String((await signer("SECP_XONLY_PUB", { skHex: roomSeedHex })).pubHex).toLowerCase();
      const idPrivHex = bytesToHex(await sha256(utf8Bytes(`MONEROSOUK_SENTINEL_DKG_ID_V1|${skHex}|${tradeId}`)));

      const ceremony = new TradeRoomCeremony({
        tradeId,
        role: 3,
        signer,
        transport: client,
        feeRouting: "ARBITER",
        contractDigestHex: check.digestHex
      });
      ceremony.roomSeedHex = roomSeedHex;
      ceremony.roomPubHex = roomPubHex;
      ceremony.idPrivHex = idPrivHex;
      const peers = [
        { role: 1, roomPubHex: contract.buyerRoomPubHex },
        { role: 2, roomPubHex: contract.sellerRoomPubHex },
        { role: 3, roomPubHex }
      ];
      ceremony.setPeers(peers);

      for (const peer of [peers[0], peers[1]]) {
        const acceptBody = {
          format: ACCEPT_FORMAT,
          type: "trade-accept",
          trade_id: tradeId,
          arbiterPubHex: pubHex,
          arbiterRoomPubHex: roomPubHex,
          contractDigestHex: check.digestHex
        };
        const ck = await conversationKeyFromSigner({ skHex, peerPubHex: peer.roomPubHex, signer });
        const content = await nip44Encrypt(JSON.stringify(acceptBody), ck);
        const signedAccept = await signNostrEvent({
          event: { kind: 1059, tags: [["p", peer.roomPubHex]], content },
          skHex,
          signer
        });
        await client.publish(signedAccept);
      }

      const fin = await ceremony.runDkg();
      ceremony.detach();
      const record = {
        tradeId,
        createdAt: Math.floor(Date.now() / 1000),
        contract,
        contractSignatures: msg.contractSignatures,
        contractDigestHex: check.digestHex,
        roomSeedHex,
        roomPubHex,
        groupPubHex: fin.groupPubHex,
        viewScalarHex: fin.viewScalarHex,
        keysHex: fin.keysHex,
        depositAddress: ceremony.depositAddress,
        chatMessages: []
      };
      trades.set(tradeId, record);
      indexTradeRecord(record);
      persistTrade(record);
    } catch (_) {
    } finally {
      inflight.delete(tradeId);
      activeDkgs = Math.max(0, activeDkgs - 1);
    }
  }

  async function decryptIncomingGiftWrap(ev) {
    const pTag = Array.isArray(ev.tags) ? ev.tags.find((t) => Array.isArray(t) && t[0] === "p" && typeof t[1] === "string") : null;
    const targetPub = pTag ? pTag[1].toLowerCase() : pubHex;
    const senderPub = String(ev.pubkey || "").toLowerCase();
    const candidateSeeds = [];
    if (targetPub === pubHex) candidateSeeds.push(skHex);
    const matched = roomPubToTrade.get(targetPub) || peerPubToTrade.get(senderPub);
    if (matched && matched.roomSeedHex && !candidateSeeds.includes(matched.roomSeedHex)) {
      candidateSeeds.push(matched.roomSeedHex);
    }
    for (const seed of candidateSeeds) {
      try {
        const ck = await conversationKeyFromSigner({ skHex: seed, peerPubHex: ev.pubkey, signer });
        const plain = await nip44Decrypt(ev.content, ck);
        return JSON.parse(plain);
      } catch (_) {}
    }
    return null;
  }

  async function onGiftWrap(ev) {
    if (!ev || ev.kind !== 1059 || typeof ev.content !== "string" || ev.content.length > 131072) return false;
    try {
      const msg = await decryptIncomingGiftWrap(ev);
      if (!msg || typeof msg !== "object") return false;

      if (msg.type === "trade-invite" || msg.format === INVITE_FORMAT) {
        void handleInvite(msg, ev);
        return true;
      }
      if (msg.format === CHAT_MSG_FORMAT) {
        const tid = String(msg.tradeId || "").trim();
        const trade = trades.get(tid);
        if (!trade) return true;
        const { message } = await verifyChatMessage({
          msg,
          contract: trade.contract,
          contractDigestHex: trade.contractDigestHex,
          arbiterRoomPubHex: trade.roomPubHex,
          signer
        });
        if (!Array.isArray(trade.chatMessages)) trade.chatMessages = [];
        if (!trade.chatMessages.some((m) => m.msgId === message.msgId) && trade.chatMessages.length < 200) {
          trade.chatMessages.push(message);
          trade.chatMessages.sort((a, b) => a.createdAt - b.createdAt);
          persistTrade(trade);
        }
        return true;
      }
      if (msg.type === "trade-dispute" || msg.format === DISPUTE_FORMAT) {
        const tid = String(msg.trade_id || "").trim();
        const trade = trades.get(tid);
        if (!trade) return true;
        const verified = await verifyDisputeTicket({ ticket: msg, trade, signerCall: signer });
        const disputeFile = path.join(disputesDir, `${safeFileSlug(tid)}.json`);
        fs.writeFileSync(
          disputeFile,
          JSON.stringify({
            receivedAt: new Date().toISOString(),
            tradeId: tid,
            disputedBy: verified.disputedBy,
            ticket: msg,
            contract: verified.contract,
            contractDigestHex: trade.contractDigestHex,
            depositAddress: trade.depositAddress,
            chatMessageCount: (trade.chatMessages || []).length
          }, null, 2) + "\n",
          { mode: 0o600 }
        );
        if (!alertedTrades.has(tid)) {
          alertedTrades.add(tid);
          const emailObj = buildDisputeAlertEmail({
            ticket: msg,
            trade,
            alertTo,
            alertFrom,
            portalUrl
          });
          await deliverAlert(emailObj);
        }
        return true;
      }
      return false;
    } catch (_) {
      return false;
    }
  }

  const unsubIdentity = client.subscribe(pubHex, onGiftWrap, {
    filter: { kinds: [1059], "#p": [pubHex], limit: 50 },
    subId: `sentinel-${pubHex.slice(0, 10)}`,
    verifyEvent: (ev) => verifyNostrEvent(ev, signer)
  });

  return {
    pubHex,
    trades,
    alertedTrades,
    close() {
      try { unsubIdentity(); } catch (_) {}
      client.close();
    }
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const signer = await loadWasmSigner();
  let secretHex = (process.env.ARBITER_SK_HEX || "").trim();
  if (!secretHex && process.env.ARBITER_KEYFILE) {
    const rawKeyfile = fs.readFileSync(process.env.ARBITER_KEYFILE, "utf8");
    const pass = process.env.ARBITER_PASSPHRASE_FILE
      ? fs.readFileSync(process.env.ARBITER_PASSPHRASE_FILE, "utf8").trim()
      : String(process.env.ARBITER_PASSPHRASE || "");
    const unlocked = await unlockArbiterKeyfile(
      rawKeyfile,
      pass,
      async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex
    );
    secretHex = unlocked.secretHex;
  }
  if (!secretHex) {
    console.error("Usage: set ARBITER_KEYFILE + ARBITER_PASSPHRASE_FILE (or ARBITER_SK_HEX) to run arbiter_sentinel.");
    process.exit(1);
  }
  const stateDir = process.env.SENTINEL_STATE_DIR || path.join(ROOT, ".sentinel-state");
  const relays = (process.env.SENTINEL_RELAYS || "").split(/\s+/).filter(Boolean);
  const alertTo = process.env.SENTINEL_ALERT_TO || "arbiter@expatriotic.me";
  const sentinel = await startArbiterSentinel({
    signer,
    secretHex,
    relays: relays.length ? relays : TOR_RELAYS,
    stateDir,
    alertTo
  });
  console.log(`MoneroSouk Slot #3 Sentinel online for ${sentinel.pubHex} (alerts -> ${alertTo})`);
  for (const sig of ["SIGINT", "SIGTERM"]) {
    process.on(sig, () => {
      sentinel.close();
      process.exit(0);
    });
  }
}
