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

function stripEnvQuotes(val) {
  return String(val ?? "").trim().replace(/^["']|["']$/g, "").trim();
}

export function buildMatrixDisputeNotice({
  ticket,
  trade,
  portalUrl = "https://monerosouk.com/arbiter/",
  mentionUsers = ["@expatriotic:monerosouk.com"]
}) {
  const tradeId = sanitizeMailHeader(ticket.trade_id || trade.tradeId, 64);
  const c = trade.contract || ticket.contract || {};
  const principalXmr = c.amountAtomic ? fmtXmr12(BigInt(c.amountAtomic)) : "unknown";
  const isRefund = String(ticket.requestKind || "") === "REFUND";
  const roleName = Number(ticket.disputedByRole) === 1 ? "Buyer (Role 1)" : Number(ticket.disputedByRole) === 2 ? "Seller (Role 2)" : `Role ${sanitizeMailHeader(ticket.disputedByRole || "?", 8)}`;
  const chatCount = Array.isArray(trade.chatMessages) ? trade.chatMessages.length : 0;
  const receiptCount = Array.isArray(trade.chatMessages) ? trade.chatMessages.filter((m) => m.msgType === "receipt").length : 0;
  const mentions = [...new Set((mentionUsers || []).map((u) => stripEnvQuotes(u)).filter((u) => /^@[A-Za-z0-9._=-]+:[A-Za-z0-9.-]+$/.test(u)))];
  const mentionText = mentions.length ? ` ${mentions.join(" ")}` : "";
  const tag = isRefund ? `[Refund Request]` : `[Dispute Opened]`;
  const text = `${tag} ${tradeId} (${principalXmr} XMR) by ${roleName}${isRefund && ticket.tradeState ? ` [${sanitizeMailHeader(ticket.tradeState, 40)}]` : ""}. Chat msgs: ${chatCount} (${receiptCount} receipt JPEG). Review at ${sanitizeMailHeader(portalUrl, 120)}${mentionText}`;
  return { text, mentions };
}

export async function sendAlertViaMatrix(noticeObj, {
  homeserverUrl = process.env.MATRIX_HOMESERVER_URL,
  accessToken = process.env.MATRIX_ACCESS_TOKEN,
  roomId = process.env.MATRIX_ARBITER_ROOM_ID,
  fetchImpl = globalThis.fetch
} = {}) {
  const hs = stripEnvQuotes(homeserverUrl);
  const tok = stripEnvQuotes(accessToken);
  const rid = stripEnvQuotes(roomId);
  if (!hs || !tok || !rid || typeof fetchImpl !== "function") {
    return { delivered: false, mode: "matrix-unconfigured" };
  }
  const base = hs.replace(/\/+$/, "");
  const txn = `msouk-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  const url = `${base}/_matrix/client/v3/rooms/${encodeURIComponent(rid)}/send/m.room.message/${txn}`;
  const res = await fetchImpl(url, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${tok}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      msgtype: "m.text",
      body: noticeObj.text,
      "m.mentions": { user_ids: noticeObj.mentions || [] }
    })
  });
  if (!res.ok) {
    throw new Error(`MATRIX_ALERT_HTTP_${res.status}`);
  }
  return { delivered: true, mode: "matrix" };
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
  maxStoredTrades = 512,
  maxGlobalInvitesPerMin = 16,
  dkgTimeoutMs = 120000,
  matrixConfig = null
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
  let globalInviteTimes = [];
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

  const senderActiveDkgs = new Map();
  const partyActiveDkgs = new Map();
  const senderVerifyWindow = new Map();
  const alertingTrades = new Set();
  let globalVerifyTimes = [];
  let freshInviteTimes = [];
  let freshActiveDkgs = 0;
  let activeVerifies = 0;

  const preSenderWin = new Map();
  function admitPreVerifyAttempt(senderPub) {
    if (!/^[0-9a-f]{64}$/.test(senderPub)) return false;
    if (activeVerifies >= 8) return false;
    const now = Date.now();
    globalVerifyTimes = globalVerifyTimes.filter((t) => now - t < 60000);
    if (globalVerifyTimes.length >= 600) return false;
    for (const [k, rec] of preSenderWin.entries()) { if (now - rec.ts >= 60000) preSenderWin.delete(k); }
    const cur = preSenderWin.get(senderPub);
    if (cur && cur.count >= 60) return false;
    if (!cur && preSenderWin.size >= 512) preSenderWin.delete(preSenderWin.keys().next().value);
    preSenderWin.set(senderPub, { count: cur ? cur.count + 1 : 1, ts: cur ? cur.ts : now });
    globalVerifyTimes.push(now);
    return true;
  }
  function admitAuthedSentinelSender(innerPub, maxPerMin = 16) {
    const pk = String(innerPub || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return false;
    const now = Date.now();
    for (const [k, rec] of senderVerifyWindow.entries()) {
      if (now - rec.startMs > 60000) senderVerifyWindow.delete(k);
    }
    const cur = senderVerifyWindow.get(pk);
    if (cur && cur.count >= maxPerMin) return false;
    if (!cur && senderVerifyWindow.size >= 1024) {
      const oldest = senderVerifyWindow.keys().next().value;
      if (oldest !== undefined) senderVerifyWindow.delete(oldest);
    }
    senderVerifyWindow.set(pk, { count: cur ? cur.count + 1 : 1, startMs: cur ? cur.startMs : now });
    return true;
  }
  function checkPartyRateLimit(partyKey, maxPerWindow = 8) {
    const now = Date.now();
    for (const [k, rec] of partyInviteWindow.entries()) {
      if (now - rec.startMs > 600000) partyInviteWindow.delete(k);
    }
    const cur = partyInviteWindow.get(partyKey);
    if (!cur) {
      if (partyInviteWindow.size >= 1024) {
        const oldest = partyInviteWindow.keys().next().value;
        if (oldest !== undefined) partyInviteWindow.delete(oldest);
      }
      partyInviteWindow.set(partyKey, { count: 1, startMs: now });
      return true;
    }
    if (cur.count >= maxPerWindow) return false;
    cur.count += 1;
    return true;
  }

  function removeTradeRecord(t) {
    trades.delete(t.tradeId);
    unindexTradeRecord(t);
    try { fs.unlinkSync(path.join(tradesDir, `${safeFileSlug(t.tradeId)}.json`)); } catch (_) {}
  }

  function evictStaleTradesIfNeeded(pairKey = "") {
    if (pairKey) {
      const pairMatches = [...trades.values()]
        .filter((t) => !alertedTrades.has(t.tradeId) && `${t.contract?.buyerNostrPub}:${t.contract?.sellerNostrPub}` === pairKey)
        .sort((a, b) => Number(a.createdAt || 0) - Number(b.createdAt || 0));
      while (pairMatches.length >= 4) {
        removeTradeRecord(pairMatches.shift());
      }
    }
    if (trades.size < maxStoredTrades) return;
    const ordered = [...trades.values()].sort((a, b) => Number(a.createdAt || 0) - Number(b.createdAt || 0));
    for (const t of ordered) {
      if (trades.size < maxStoredTrades) break;
      if (alertedTrades.has(t.tradeId)) continue;
      removeTradeRecord(t);
    }
    if (trades.size >= maxStoredTrades) {
      for (const t of ordered) {
        if (trades.size < maxStoredTrades) break;
        alertedTrades.delete(t.tradeId);
        removeTradeRecord(t);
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
  for (const name of fs.readdirSync(disputesDir)) {
    if (!name.endsWith(".json")) continue;
    try {
      const d = JSON.parse(fs.readFileSync(path.join(disputesDir, name), "utf8"));
      if (d && d.tradeId) alertedTrades.add(d.tradeId);
    } catch (_) {}
  }

  function persistTrade(rec) {
    const slug = safeFileSlug(rec.tradeId);
    const file = path.join(tradesDir, `${slug}.json`);
    const tmp = path.join(tradesDir, `.${slug}.${process.pid}.tmp`);
    fs.writeFileSync(tmp, JSON.stringify(rec, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, file);
  }

  async function deriveDeterministicRoomSeed(tradeId) {
    return bytesToHex(await sha256(utf8Bytes(`MONEROSOUK_SENTINEL_ROOM_V1|${skHex}|${tradeId}`)));
  }

  const deliverAlert = typeof sendAlert === "function"
    ? sendAlert
    : async (emailObj, meta = null) => {
      let matrixOk = false;
      if (meta && meta.ticket && meta.trade) {
        const mCfg = matrixConfig || {};
        const hs = stripEnvQuotes(mCfg.homeserverUrl ?? process.env.MATRIX_HOMESERVER_URL);
        const tok = stripEnvQuotes(mCfg.accessToken ?? process.env.MATRIX_ACCESS_TOKEN);
        const room = stripEnvQuotes(mCfg.roomId ?? process.env.MATRIX_ARBITER_ROOM_ID);
        const rawMentions = stripEnvQuotes(mCfg.mentionUsers ?? process.env.MATRIX_MENTION_USERS ?? "@expatriotic:monerosouk.com");
        if (hs && tok && room) {
          try {
            const notice = buildMatrixDisputeNotice({
              ticket: meta.ticket,
              trade: meta.trade,
              portalUrl,
              mentionUsers: rawMentions.split(/[\s,]+/).filter(Boolean)
            });
            const mRes = await sendAlertViaMatrix(notice, {
              homeserverUrl: hs,
              accessToken: tok,
              roomId: room,
              fetchImpl: mCfg.fetchImpl || globalThis.fetch
            });
            matrixOk = Boolean(mRes && mRes.delivered);
          } catch (err) {
            console.error("Sentinel Matrix alert error:", err?.message || err);
          }
        }
      }
      const mailRes = await sendAlertViaSendmail(emailObj, { fallbackLogPath: path.join(stateDir, "alerts.log") });
      return { delivered: Boolean(matrixOk || mailRes?.delivered), mode: matrixOk ? "matrix" : (mailRes?.mode || "log-only") };
    };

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
    if (!/^[0-9a-f]{64}$/.test(sender)) return;
    const senderBusy = senderActiveDkgs.get(sender) || 0;
    if (senderBusy >= 2) return;

    let check;
    try {
      check = await verifyAnyTradeContract({
        contract: msg.contract,
        signatures: msg.contractSignatures,
        signer
      });
    } catch (_) {
      return;
    }
    const contract = check.contract;
    if (contract.tradeId !== tradeId || contract.arbiterNostrPub !== pubHex) return;
    if (contract.protocolFeeAddress !== MAINNET_FEE_ADDRESS || contract.arbiterFeeAddress !== feeAddress) return;
    if (contract.buyerNostrPub === contract.sellerNostrPub || contract.buyerRoomPubHex === contract.sellerRoomPubHex) return;
    const allowedSenders = [
      contract.buyerRoomPubHex,
      contract.sellerRoomPubHex,
      contract.buyerNostrPub,
      contract.sellerNostrPub
    ].map((x) => String(x || "").toLowerCase());
    if (!allowedSenders.includes(sender)) return;

    const isKnownParty = [...trades.values()].some(
      (t) => t.contract?.buyerNostrPub === contract.buyerNostrPub
        || t.contract?.sellerNostrPub === contract.buyerNostrPub
        || t.contract?.buyerNostrPub === contract.sellerNostrPub
        || t.contract?.sellerNostrPub === contract.sellerNostrPub
    );
    const freshSlotCap = maxConcurrentDkgs >= 3 ? Math.max(1, Math.floor(maxConcurrentDkgs / 2) - 1) : 1;
    const nowAdm = Date.now();
    freshInviteTimes = freshInviteTimes.filter((t) => nowAdm - t < 60000);
    if (!isKnownParty && (freshActiveDkgs >= freshSlotCap || freshInviteTimes.length >= 4)) return;
    if ((partyActiveDkgs.get(contract.buyerNostrPub) || 0) >= 1 || (partyActiveDkgs.get(contract.sellerNostrPub) || 0) >= 1) return;

    globalInviteTimes = globalInviteTimes.filter((t) => nowAdm - t < 60000);
    if (globalInviteTimes.length >= maxGlobalInvitesPerMin) return;
    if (!checkPartyRateLimit(`sender:${sender}`, 6) || !checkPartyRateLimit(contract.buyerNostrPub) || !checkPartyRateLimit(contract.sellerNostrPub)) {
      return;
    }
    globalInviteTimes.push(nowAdm);
    if (!isKnownParty) {
      freshInviteTimes.push(nowAdm);
      freshActiveDkgs += 1;
    }

    inflight.add(tradeId);
    activeDkgs += 1;
    (async () => {
    senderActiveDkgs.set(sender, senderBusy + 1);
    partyActiveDkgs.set(contract.buyerNostrPub, (partyActiveDkgs.get(contract.buyerNostrPub) || 0) + 1);
    partyActiveDkgs.set(contract.sellerNostrPub, (partyActiveDkgs.get(contract.sellerNostrPub) || 0) + 1);
    try {
      evictStaleTradesIfNeeded(`${contract.buyerNostrPub}:${contract.sellerNostrPub}`);
      if (trades.size >= maxStoredTrades) throw new Error("SENTINEL_STORE_FULL");

      const roomSeedHex = await deriveDeterministicRoomSeed(tradeId);
      const roomPubHex = String((await signer("SECP_XONLY_PUB", { skHex: roomSeedHex })).pubHex).toLowerCase();
      const idPrivHex = bytesToHex(await sha256(utf8Bytes(`MONEROSOUK_SENTINEL_DKG_ID_V1|${skHex}|${tradeId}`)));

      let earlySaved = false;
      const saveDerivedShare = () => {
        if (earlySaved || !ceremony.keysHex || !ceremony.depositAddress) return false;
        const record = {
          tradeId,
          createdAt: Math.floor(Date.now() / 1000),
          contract,
          contractSignatures: msg.contractSignatures,
          contractDigestHex: check.digestHex,
          roomSeedHex,
          roomPubHex,
          groupPubHex: ceremony.groupPubHex,
          viewScalarHex: ceremony.viewScalarHex,
          keysHex: ceremony.keysHex,
          depositAddress: ceremony.depositAddress,
          chatMessages: trades.get(tradeId)?.chatMessages || []
        };
        trades.set(tradeId, record);
        indexTradeRecord(record);
        persistTrade(record);
        earlySaved = true;
        return true;
      };
      const ceremony = new TradeRoomCeremony({
        tradeId,
        role: 3,
        signer,
        transport: client,
        feeRouting: "ARBITER",
        contractDigestHex: check.digestHex,
        journal: {
          async saveCheckpoint() {
            saveDerivedShare();
          }
        }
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

      let dkgTimer = null;
      const fin = await Promise.race([
        ceremony.runDkg(),
        new Promise((_, rej) => { dkgTimer = setTimeout(() => rej(new Error("SENTINEL_DKG_TIMEOUT")), dkgTimeoutMs); })
      ]).finally(() => {
        if (dkgTimer) clearTimeout(dkgTimer);
        try { ceremony.detach(); } catch (_) {}
      });
      if (!saveDerivedShare() && fin?.keysHex) {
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
      }
    } catch (err) {
      try { saveDerivedShare(); } catch (_) {}
      console.error(`Sentinel DKG warning (${tradeId}):`, err?.message || err);
    } finally {
      inflight.delete(tradeId);
      activeDkgs = Math.max(0, activeDkgs - 1);
      if (!isKnownParty) freshActiveDkgs = Math.max(0, freshActiveDkgs - 1);
      const rem = (senderActiveDkgs.get(sender) || 1) - 1;
      if (rem <= 0) senderActiveDkgs.delete(sender);
      else senderActiveDkgs.set(sender, rem);
      for (const pk of [contract.buyerNostrPub, contract.sellerNostrPub]) {
        const pr = (partyActiveDkgs.get(pk) || 1) - 1;
        if (pr <= 0) partyActiveDkgs.delete(pk);
        else partyActiveDkgs.set(pk, pr);
      }
    }
    })();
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
    const senderPub = String(ev.pubkey || "").toLowerCase();
    if (!admitPreVerifyAttempt(senderPub)) return false;
    activeVerifies += 1;
    try {
      const msg = await decryptIncomingGiftWrap(ev);
      if (!msg || typeof msg !== "object") return false;

      if (msg.type === "trade-invite" || msg.format === INVITE_FORMAT) {
        await handleInvite(msg, ev);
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
        if (!admitAuthedSentinelSender(message.senderPubHex, 24)) return false;
        if (!Array.isArray(trade.chatMessages)) trade.chatMessages = [];
        const curBytes = JSON.stringify(trade.chatMessages).length;
        const msgCap = alertedTrades.has(tid) ? 200 : 40;
        if (!trade.chatMessages.some((m) => m.msgId === message.msgId) && trade.chatMessages.length < msgCap && curBytes < 262144) {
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
        if (!admitAuthedSentinelSender(verified.disputedBy, 8)) return false;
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
        if (!alertedTrades.has(tid) && !alertingTrades.has(tid)) {
          alertingTrades.add(tid);
          try {
            const emailObj = buildDisputeAlertEmail({
              ticket: msg,
              trade,
              alertTo,
              alertFrom,
              portalUrl
            });
            const res = await deliverAlert(emailObj, { ticket: msg, trade });
            if (!res || res.delivered !== false) {
              alertedTrades.add(tid);
            }
          } finally {
            alertingTrades.delete(tid);
          }
        }
        return true;
      }
      return false;
    } catch (_) {
      return false;
    } finally {
      activeVerifies = Math.max(0, activeVerifies - 1);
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
