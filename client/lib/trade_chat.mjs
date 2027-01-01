// Lazy-loaded E2E NIP-44 Trade Chat, <= 48 KB EXIF-stripped image receipts, and 3-way dispute escalation.
import { bytesToHex, sha256, utf8Bytes } from "./ed25519.mjs";
import { conversationKeyFromSigner, encrypt as nip44Encrypt, decrypt as nip44Decrypt } from "./nip44.mjs";
import { NostrRelayClient, signNostrEvent, verifyNostrEvent } from "./nostr_transport.mjs";
import { MAX_RECEIPT_IMAGE_BYTES, stripJpegMetadataBytes, hasExifOrGpsMarkers } from "./watermark.mjs";
import { markFiatReceivedStartHold } from "./protocol.mjs";

export const FUNDS_RECEIVED_FORMAT = "monerosouk-funds-received-v1";

function receiptBody(rec) {
  return {
    format: FUNDS_RECEIVED_FORMAT, tradeId: rec.tradeId, contractDigestHex: rec.contractDigestHex,
    receivedAt: rec.fiatReceivedAtUnix, nameMatchConfirmed: rec.nameMatchConfirmed
  };
}

async function receiptDigest(body) {
  return bytesToHex(await sha256(utf8Bytes(JSON.stringify(body))));
}

export async function signFundsReceived(rec, signDigest) {
  if (rec.ceremony?.roleIndex !== 2 || !rec.fiatReceivedAtUnix || !rec.contractDigestHex) throw new Error("INVALID_SELLER_RECEIPT");
  const body = receiptBody(rec);
  return { ...body, sigHex: await signDigest(await receiptDigest(body)) };
}

async function applyFundsReceived(rec, msg, signer) {
  const now = Math.floor(Date.now() / 1000);
  const clockSkewSec = 15 * 60;
  const seller = rec.contract?.sellerNostrPub;
  if (rec.ceremony?.roleIndex !== 1 || rec.contract?.tradeId !== rec.tradeId ||
      rec.tradeId !== msg.tradeId || rec.contractDigestHex !== msg.contractDigestHex ||
      !/^[0-9a-f]{64}$/i.test(rec.contractDigestHex) || !/^[0-9a-f]{64}$/i.test(seller) ||
      seller !== rec.counterpartyPubHex || rec.localRoomPubHex !== rec.contract.buyerRoomPubHex ||
      !Number.isSafeInteger(msg.receivedAt) || !(msg.receivedAt >= Number(rec.createdAtUnix || 0) - clockSkewSec) ||
      msg.receivedAt > now + clockSkewSec || typeof msg.nameMatchConfirmed !== "boolean" ||
      !/^[0-9a-f]{128}$/i.test(msg.sigHex)) return false;
  const body = receiptBody({ ...rec, fiatReceivedAtUnix: msg.receivedAt, nameMatchConfirmed: msg.nameMatchConfirmed });
  const verified = await signer("BIP340_VERIFY", {
    pubHex: seller, msgHex: await receiptDigest(body), sigHex: msg.sigHex
  });
  // Recheck after verification so simultaneous copies cannot restart the hold.
  if (!verified.valid || rec.disputed || rec.fiatReceivedAtUnix != null ||
      !["FIAT_MARKED_SENT", "DEPOSIT_LOCKED_10_CONFS"].includes(rec.state)) return false;
  markFiatReceivedStartHold(rec, msg.receivedAt, "SELLER", {
    nameMatchConfirmed: msg.nameMatchConfirmed, verifiedPeerReceipt: true
  });
  if (rec.state === "FIAT_RECEIVED_HOLD_ACTIVE") {
    const localStart = Number(rec.fiatMarkedSentAtUnix ?? rec.confirmedAtUnix ?? now);
    rec.holdReleaseUnix += Math.max(localStart, Math.min(now, msg.receivedAt)) - msg.receivedAt;
  } else {
    rec.holdReleaseUnix = Math.min(now, rec.holdReleaseUnix);
  }
  return true;
}

export const CHAT_MSG_FORMAT = "monerosouk-chat-msg-v1";
export const MAX_CHAT_TEXT_CHARS = 2000;
export const MAX_CHAT_CAPTION_CHARS = 280;
export const MAX_CHAT_MESSAGES = 200;
export const MAX_CHAT_RECEIPTS = 16;

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function randomHex(n = 16) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return bytesToHex(b);
}

export function bytesToBase64(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
  let s = "";
  const step = 0x4000;
  for (let i = 0; i < u8.length; i += step) {
    s += String.fromCharCode(...u8.subarray(i, i + step));
  }
  return btoa(s);
}

export function base64ToBytes(str) {
  if (typeof str !== "string" || str.length === 0 || str.length % 4 !== 0 || !B64_RE.test(str)) {
    throw new Error("CHAT_BAD_BASE64");
  }
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function canonicalChatBody(msg) {
  if (!msg || typeof msg !== "object") throw new Error("CHAT_BAD_MESSAGE");
  return {
    format: CHAT_MSG_FORMAT,
    tradeId: String(msg.tradeId || ""),
    contractDigestHex: String(msg.contractDigestHex || "").toLowerCase(),
    msgId: String(msg.msgId || "").toLowerCase(),
    role: Number(msg.role || 0),
    senderPubHex: String(msg.senderPubHex || "").toLowerCase(),
    createdAt: Number(msg.createdAt || 0),
    msgType: String(msg.msgType || ""),
    text: String(msg.text || ""),
    stamp: String(msg.stamp || ""),
    attachmentSha256: String(msg.attachmentSha256 || "").toLowerCase(),
    attachmentBytes: Number(msg.attachmentBytes || 0)
  };
}

export async function chatMessageDigestHex(msg) {
  const c = canonicalChatBody(msg);
  return bytesToHex(await sha256(utf8Bytes(JSON.stringify(c))));
}

function expectedRolePubkey(role, contract, arbiterRoomPubHex = null) {
  if (role === 1) return String(contract.buyerRoomPubHex || "").toLowerCase();
  if (role === 2) return String(contract.sellerRoomPubHex || "").toLowerCase();
  if (role === 3) {
    const allowed = [
      String(arbiterRoomPubHex || "").toLowerCase(),
      String(contract.arbiterNostrPub || "").toLowerCase()
    ].filter((k) => /^[0-9a-f]{64}$/.test(k));
    return allowed;
  }
  return "";
}

export async function signChatMessage({
  tradeId,
  contractDigestHex,
  role,
  roomSeedHex,
  msgType,
  text = "",
  stamp = "",
  jpegBytes = null,
  createdAt = Math.floor(Date.now() / 1000),
  msgId = randomHex(16),
  signer
}) {
  if (![1, 2, 3].includes(Number(role))) throw new Error("CHAT_BAD_ROLE");
  if (!/^[0-9a-f]{64}$/i.test(String(roomSeedHex || ""))) throw new Error("CHAT_BAD_ROOM_SEED");
  if (!/^[0-9a-f]{64}$/i.test(String(contractDigestHex || ""))) throw new Error("CHAT_BAD_CONTRACT_DIGEST");
  const senderPubHex = String((await signer("SECP_XONLY_PUB", { skHex: roomSeedHex })).pubHex).toLowerCase();

  let cleanText = String(text || "").trim();
  let attachmentB64 = "";
  let attachmentSha256 = "";
  let attachmentBytes = 0;

  if (msgType === "text" || msgType === "escalate") {
    if (cleanText.length < 1 || cleanText.length > MAX_CHAT_TEXT_CHARS) {
      throw new Error("CHAT_TEXT_OUT_OF_RANGE");
    }
  } else if (msgType === "receipt") {
    if (cleanText.length > MAX_CHAT_CAPTION_CHARS) throw new Error("CHAT_CAPTION_TOO_LONG");
    const stripped = stripJpegMetadataBytes(jpegBytes);
    if (stripped.length < 16 || stripped.length > MAX_RECEIPT_IMAGE_BYTES) {
      throw new Error("RECEIPT_IMAGE_TOO_LARGE");
    }
    attachmentBytes = stripped.length;
    attachmentSha256 = bytesToHex(await sha256(stripped));
    attachmentB64 = bytesToBase64(stripped);
  } else {
    throw new Error("CHAT_BAD_MSG_TYPE");
  }

  const draft = {
    format: CHAT_MSG_FORMAT,
    tradeId: String(tradeId),
    contractDigestHex: String(contractDigestHex).toLowerCase(),
    msgId: String(msgId).toLowerCase(),
    role: Number(role),
    senderPubHex,
    createdAt: Number(createdAt),
    msgType,
    text: cleanText,
    stamp: String(stamp || "").slice(0, 160),
    attachmentSha256,
    attachmentBytes,
    attachmentB64
  };
  const digestHex = await chatMessageDigestHex(draft);
  const sigHex = (await signer("BIP340_SIGN", {
    skHex: roomSeedHex,
    msgHex: digestHex,
    auxHex: randomHex(32)
  })).sigHex;
  return { ...draft, digestHex, sigHex };
}

export async function verifyChatMessage({
  msg,
  contract,
  contractDigestHex,
  arbiterRoomPubHex = null,
  signer
}) {
  if (!msg || typeof msg !== "object" || msg.format !== CHAT_MSG_FORMAT) {
    throw new Error("CHAT_BAD_FORMAT");
  }
  if (!contract || String(msg.tradeId || "") !== String(contract.tradeId)) {
    throw new Error("CHAT_TRADE_ID_MISMATCH");
  }
  const wantDigest = String(contractDigestHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(wantDigest) || String(msg.contractDigestHex || "").toLowerCase() !== wantDigest) {
    throw new Error("CHAT_CONTRACT_DIGEST_MISMATCH");
  }
  if (!/^[0-9a-f]{32}$/i.test(String(msg.msgId || ""))) throw new Error("CHAT_BAD_MSG_ID");
  const maxAllowedTs = Math.floor(Date.now() / 1000) + 86400;
  if (!Number.isInteger(msg.createdAt) || msg.createdAt <= 0 || msg.createdAt > maxAllowedTs) {
    throw new Error("CHAT_BAD_TIMESTAMP");
  }
  if (typeof msg.stamp === "string" && msg.stamp.length > 160) {
    throw new Error("CHAT_STAMP_TOO_LONG");
  }
  const role = Number(msg.role);
  const sender = String(msg.senderPubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sender)) throw new Error("CHAT_BAD_SENDER");
  if (role === 1 || role === 2) {
    if (sender !== expectedRolePubkey(role, contract)) throw new Error("CHAT_SENDER_CONTRACT_MISMATCH");
  } else if (role === 3) {
    const allowed = expectedRolePubkey(3, contract, arbiterRoomPubHex);
    if (!allowed.includes(sender)) throw new Error("CHAT_ARBITER_KEY_MISMATCH");
  } else {
    throw new Error("CHAT_BAD_ROLE");
  }

  let decodedBytes = null;
  if (msg.msgType === "text" || msg.msgType === "escalate") {
    if (typeof msg.text !== "string" || msg.text.length < 1 || msg.text.length > MAX_CHAT_TEXT_CHARS) {
      throw new Error("CHAT_TEXT_OUT_OF_RANGE");
    }
    if (msg.attachmentB64 || Number(msg.attachmentBytes || 0) !== 0 || msg.attachmentSha256) {
      throw new Error("CHAT_UNEXPECTED_ATTACHMENT");
    }
  } else if (msg.msgType === "receipt") {
    if (typeof msg.text === "string" && msg.text.length > MAX_CHAT_CAPTION_CHARS) {
      throw new Error("CHAT_CAPTION_TOO_LONG");
    }
    if (typeof msg.attachmentB64 !== "string" || msg.attachmentB64.length > 68000) {
      throw new Error("RECEIPT_IMAGE_TOO_LARGE");
    }
  } else {
    throw new Error("CHAT_BAD_MSG_TYPE");
  }

  const digestHex = await chatMessageDigestHex(msg);
  if (msg.digestHex && String(msg.digestHex).toLowerCase() !== digestHex) {
    throw new Error("CHAT_DIGEST_MISMATCH");
  }
  if (!/^[0-9a-f]{128}$/i.test(String(msg.sigHex || ""))) throw new Error("CHAT_BAD_SIGNATURE");
  const ok = await signer("BIP340_VERIFY", {
    pubHex: sender,
    msgHex: digestHex,
    sigHex: String(msg.sigHex).toLowerCase()
  });
  if (!ok || !ok.valid) throw new Error("CHAT_BAD_SIGNATURE");

  if (msg.msgType === "receipt") {
    decodedBytes = base64ToBytes(msg.attachmentB64);
    if (decodedBytes.length < 16 || decodedBytes.length > MAX_RECEIPT_IMAGE_BYTES) {
      throw new Error("RECEIPT_IMAGE_TOO_LARGE");
    }
    if (decodedBytes.length !== Number(msg.attachmentBytes)) {
      throw new Error("CHAT_ATTACHMENT_SIZE_MISMATCH");
    }
    if (hasExifOrGpsMarkers(decodedBytes)) {
      throw new Error("CHAT_RECEIPT_UNSTRIPPED_METADATA");
    }
    const gotSha = bytesToHex(await sha256(decodedBytes));
    if (gotSha !== String(msg.attachmentSha256 || "").toLowerCase()) {
      throw new Error("CHAT_ATTACHMENT_HASH_MISMATCH");
    }
  }
  return { message: { ...canonicalChatBody(msg), attachmentB64: msg.attachmentB64 || "", digestHex, sigHex: String(msg.sigHex).toLowerCase() }, jpegBytes: decodedBytes };
}

export async function wrapChatEnvelope({ msg, fromSeedHex, toPubHex, signer }) {
  if (!/^[0-9a-f]{64}$/i.test(String(toPubHex || ""))) throw new Error("CHAT_BAD_RECIPIENT");
  const outerSeedHex = randomHex(32);
  const ck = await conversationKeyFromSigner({ skHex: outerSeedHex, peerPubHex: toPubHex, signer });
  const content = await nip44Encrypt(JSON.stringify(msg), ck);
  return signNostrEvent({
    event: { kind: 1059, tags: [["p", String(toPubHex).toLowerCase()]], content },
    skHex: outerSeedHex,
    signer
  });
}

function admitPreVerifyBudget(stateHolder, keyField, senderRaw = "", maxPerSender = 60, maxGlobal = 600) {
  const sender = String(senderRaw || "").toLowerCase();
  if (sender && !/^[0-9a-f]{64}$/.test(sender)) return false;
  const now = Date.now();
  const st = (stateHolder[keyField] ??= { global: [], bySender: new Map() });
  st.global = st.global.filter((t) => now - t < 60000);
  if (st.global.length >= maxGlobal) return false;
  if (sender) {
    for (const [k, rec] of st.bySender.entries()) {
      if (now - rec.ts >= 60000) st.bySender.delete(k);
    }
    const cur = st.bySender.get(sender);
    if (cur && cur.count >= maxPerSender) return false;
    if (!cur && st.bySender.size >= 512) {
      const oldest = st.bySender.keys().next().value;
      if (oldest !== undefined) st.bySender.delete(oldest);
    }
    st.bySender.set(sender, { count: cur ? cur.count + 1 : 1, ts: cur ? cur.ts : now });
  }
  st.global.push(now);
  return true;
}

function admitAuthedInnerSender(stateHolder, keyField, authedSenderRaw, maxPerSender = 24) {
  const sender = String(authedSenderRaw || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sender)) return false;
  const now = Date.now();
  const bySender = (stateHolder[keyField] ??= new Map());
  for (const [k, rec] of bySender.entries()) {
    if (now - rec.ts >= 60000) bySender.delete(k);
  }
  const cur = bySender.get(sender);
  if (cur && cur.count >= maxPerSender) return false;
  if (!cur && bySender.size >= 512) {
    const oldest = bySender.keys().next().value;
    if (oldest !== undefined) bySender.delete(oldest);
  }
  bySender.set(sender, { count: cur ? cur.count + 1 : 1, ts: cur ? cur.ts : now });
  return true;
}

export class TradeChatSession {
  constructor({
    tradeId,
    role,
    contract,
    contractDigestHex,
    localRoomSeedHex,
    arbiterRoomPubHex = null,
    disputed = false,
    signer,
    transport,
    onMessage = null
  }) {
    if (![1, 2, 3].includes(Number(role))) throw new Error("CHAT_BAD_ROLE");
    this.tradeId = String(tradeId);
    this.role = Number(role);
    this.contract = contract;
    this.contractDigestHex = String(contractDigestHex).toLowerCase();
    this.localRoomSeedHex = String(localRoomSeedHex).toLowerCase();
    this.localPubHex = null;
    this.arbiterRoomPubHex = arbiterRoomPubHex ? String(arbiterRoomPubHex).toLowerCase() : null;
    this.disputed = Boolean(disputed || this.role === 3);
    this.signer = signer;
    this.transport = transport;
    this.onMessage = onMessage;
    this.messages = [];
    this.byId = new Map();
    this.receiptCount = 0;
    this.roleCounts = new Map();
    this.unsubscribe = null;
  }

  async attach() {
    if (!this.localPubHex) {
      this.localPubHex = String((await this.signer("SECP_XONLY_PUB", { skHex: this.localRoomSeedHex })).pubHex).toLowerCase();
    }
    if (this.unsubscribe || !this.transport) return this.localPubHex;
    this.unsubscribe = this.transport.subscribe(
      this.localPubHex,
      (ev) => this._onEnvelope(ev),
      {
        filter: { kinds: [1059], "#p": [this.localPubHex], limit: 50 },
        subId: `chat-${this.tradeId.slice(-8)}-${this.localPubHex.slice(0, 8)}`,
        verifyEvent: (ev) => verifyNostrEvent(ev, this.signer)
      }
    );
    return this.localPubHex;
  }

  detach() {
    if (this.unsubscribe) {
      try { this.unsubscribe(); } catch (_) {}
      this.unsubscribe = null;
    }
  }

  _recipientPubkeys() {
    const targets = new Set();
    if (this.role !== 1 && this.contract.buyerRoomPubHex) targets.add(this.contract.buyerRoomPubHex.toLowerCase());
    if (this.role !== 2 && this.contract.sellerRoomPubHex) targets.add(this.contract.sellerRoomPubHex.toLowerCase());
    if (this.disputed && this.role !== 3) {
      const arbRoom = this.arbiterRoomPubHex ? String(this.arbiterRoomPubHex).toLowerCase() : "";
      const arbNostr = String(this.contract.arbiterNostrPub || "").toLowerCase();
      if (/^[0-9a-f]{64}$/.test(arbRoom)) targets.add(arbRoom);
      if (/^[0-9a-f]{64}$/.test(arbNostr)) targets.add(arbNostr);
    }
    targets.delete(this.localPubHex);
    return [...targets];
  }

  _recordVerified(verifiedMsg) {
    if (this.byId.has(verifiedMsg.msgId)) return false;
    const role = Number(verifiedMsg.role);
    const counts = this.roleCounts.get(role) || { text: 0, receipt: 0 };
    if (verifiedMsg.msgType === "receipt") {
      if (counts.receipt >= 8) return false;
      counts.receipt += 1;
      this.receiptCount += 1;
    } else {
      if (counts.text >= 80) {
        const idx = this.messages.findIndex((m) => Number(m.role) === role && m.msgType !== "receipt");
        if (idx < 0) return false;
        const [old] = this.messages.splice(idx, 1);
        this.byId.delete(old.msgId);
        counts.text -= 1;
      }
      counts.text += 1;
    }
    this.roleCounts.set(role, counts);
    if (verifiedMsg.msgType === "escalate") {
      this.disputed = true;
    }
    this.byId.set(verifiedMsg.msgId, verifiedMsg);
    this.messages.push(verifiedMsg);
    this.messages.sort((a, b) => a.createdAt - b.createdAt || a.msgId.localeCompare(b.msgId));
    if (typeof this.onMessage === "function") {
      try { this.onMessage(verifiedMsg, this.messages); } catch (_) {}
    }
    return true;
  }

  async _onEnvelope(ev) {
    if (!ev || ev.kind !== 1059 || typeof ev.content !== "string" || ev.content.length > 131072) return false;
    if (!admitPreVerifyBudget(this, "_chatPreWin", ev.pubkey, 60, 600)) return false;
    try {
      if (!(await verifyNostrEvent(ev, this.signer))) return false;
      const ck = await conversationKeyFromSigner({
        skHex: this.localRoomSeedHex,
        peerPubHex: ev.pubkey,
        signer: this.signer
      });
      const plain = await nip44Decrypt(ev.content, ck);
      const parsed = JSON.parse(plain);
      if (!parsed || parsed.format !== CHAT_MSG_FORMAT) return false;
      if (this.byId.has(String(parsed.msgId || ""))) return true;
      const { message } = await verifyChatMessage({
        msg: parsed,
        contract: this.contract,
        contractDigestHex: this.contractDigestHex,
        arbiterRoomPubHex: this.arbiterRoomPubHex,
        signer: this.signer
      });
      if (!admitAuthedInnerSender(this, "_chatAuthedWin", message.senderPubHex, 24)) return false;
      this._recordVerified(message);
      return true;
    } catch (_) {
      return false;
    }
  }

  async _broadcastMessage(signedMsg, recipients = this._recipientPubkeys()) {
    await this.attach();
    this._recordVerified(signedMsg);
    for (const toPubHex of recipients) {
      const env = await wrapChatEnvelope({
        msg: signedMsg,
        fromSeedHex: this.localRoomSeedHex,
        toPubHex,
        signer: this.signer
      });
      await this.transport.publish(env);
    }
    return signedMsg;
  }

  async sendText(text) {
    const signed = await signChatMessage({
      tradeId: this.tradeId,
      contractDigestHex: this.contractDigestHex,
      role: this.role,
      roomSeedHex: this.localRoomSeedHex,
      msgType: "text",
      text,
      signer: this.signer
    });
    return this._broadcastMessage(signed);
  }

  async sendReceipt({ jpegBytes, stamp = "", caption = "" }) {
    const signed = await signChatMessage({
      tradeId: this.tradeId,
      contractDigestHex: this.contractDigestHex,
      role: this.role,
      roomSeedHex: this.localRoomSeedHex,
      msgType: "receipt",
      text: caption,
      stamp,
      jpegBytes,
      signer: this.signer
    });
    return this._broadcastMessage(signed);
  }

  async escalateToDispute({ reason = "Dispute opened: 3-way arbiter chat active", arbiterTargetPubHex = null } = {}) {
    await this.attach();
    if (arbiterTargetPubHex && /^[0-9a-f]{64}$/i.test(arbiterTargetPubHex)) {
      this.arbiterRoomPubHex = arbiterTargetPubHex.toLowerCase();
    }
    this.disputed = true;
    const arbTargets = new Set();
    if (this.arbiterRoomPubHex) arbTargets.add(this.arbiterRoomPubHex);
    if (this.contract.arbiterNostrPub) arbTargets.add(String(this.contract.arbiterNostrPub).toLowerCase());

    // Forward each previously verified BIP-340 signed message/receipt individually to Slot #3
    const prior = [...this.messages];
    for (const msg of prior) {
      for (const arbPub of arbTargets) {
        if (arbPub === this.localPubHex) continue;
        const env = await wrapChatEnvelope({
          msg,
          fromSeedHex: this.localRoomSeedHex,
          toPubHex: arbPub,
          signer: this.signer
        });
        await this.transport.publish(env);
      }
    }

    const marker = await signChatMessage({
      tradeId: this.tradeId,
      contractDigestHex: this.contractDigestHex,
      role: this.role,
      roomSeedHex: this.localRoomSeedHex,
      msgType: "escalate",
      text: reason,
      signer: this.signer
    });
    const allTargets = new Set([...this._recipientPubkeys(), ...arbTargets]);
    allTargets.delete(this.localPubHex);
    await this._broadcastMessage(marker, [...allTargets]);
    return { forwardedCount: prior.length, escalateMsg: marker };
  }

  exportMessages() {
    return this.messages.map((m) => ({ ...m }));
  }

  async restoreMessages(list = []) {
    for (const raw of list || []) {
      try {
        const { message } = await verifyChatMessage({
          msg: raw,
          contract: this.contract,
          contractDigestHex: this.contractDigestHex,
          arbiterRoomPubHex: this.arbiterRoomPubHex,
          signer: this.signer
        });
        this._recordVerified(message);
      } catch (_) {}
    }
  }
}

export class MultiRoomTradeWatcher {
  constructor({
    signer,
    decryptInbox = null,
    onProposalEvent = null,
    onChatMessage = null,
    onRoomPacket = null,
    WebSocketImpl = globalThis.WebSocket
  }) {
    if (typeof signer !== "function") throw new Error("WATCHER_SIGNER_REQUIRED");
    this.signer = signer;
    this.decryptInbox = decryptInbox;
    this.onProposalEvent = onProposalEvent;
    this.onChatMessage = onChatMessage;
    this.onRoomPacket = onRoomPacket;
    this.WebSocketImpl = WebSocketImpl;
    this.relayKey = "";
    this.client = null;
    this.inboxSub = null;
    this.inboxPub = "";
    this.roomSubs = new Map();
  }

  ensureTransport(relays = []) {
    const clean = [...new Set((relays || []).map((r) => String(r || "").trim()).filter(Boolean))].slice(0, 5);
    if (!clean.length || typeof this.WebSocketImpl !== "function") {
      this.close();
      return null;
    }
    const key = clean.join("|");
    if (this.client && this.relayKey === key) return this.client;
    this.close();
    this.relayKey = key;
    this.client = new NostrRelayClient({ relays: clean, WebSocketImpl: this.WebSocketImpl });
    return this.client;
  }

  async sync({ relays = [], identityPubHex = "", trades = new Map(), refreshTradeId = null } = {}) {
    const client = this.ensureTransport(relays);
    if (!client) return;

    const idPub = String(identityPubHex || "").toLowerCase();
    if (/^[0-9a-f]{64}$/.test(idPub) && typeof this.decryptInbox === "function") {
      if (this.inboxPub !== idPub || !this.inboxSub) {
        if (this.inboxSub) { try { this.inboxSub(); } catch (_) {} }
        this.inboxPub = idPub;
        const since = Math.floor(Date.now() / 1000) - 86400;
        this.inboxSub = client.subscribe(
          idPub,
          (ev) => this._handleInboxEvent(ev),
          {
            filter: { kinds: [1059], "#p": [idPub], since, limit: 40 },
            subId: `inbox-${idPub.slice(0, 10)}`,
            verifyEvent: (ev) => verifyNostrEvent(ev, this.signer)
          }
        );
      }
    }

    const activeTradeIds = new Set();
    const list = trades instanceof Map ? [...trades.values()] : (Array.isArray(trades) ? trades : []);
    for (const rec of list) {
      if (!rec || !rec.tradeId || !rec.localRoomSeedHex) continue;
      if (rec.state === "RELEASED_2_OF_3" || rec.state === "REFUNDED_0_FEE" || rec.state === "DECLINED_BY_MAKER") {
        continue;
      }
      if (!rec.localRoomPubHex || !/^[0-9a-f]{64}$/i.test(rec.localRoomPubHex)) {
        try {
          rec.localRoomPubHex = String((await this.signer("SECP_XONLY_PUB", { skHex: rec.localRoomSeedHex })).pubHex).toLowerCase();
        } catch (_) { continue; }
      }
      const roomPub = rec.localRoomPubHex.toLowerCase();
      activeTradeIds.add(rec.tradeId);
      const existing = this.roomSubs.get(rec.tradeId);
      if (existing && existing.roomPub === roomPub && rec.tradeId !== refreshTradeId) {
        existing.rec = rec;
        continue;
      }
      if (existing) { try { existing.unsub(); } catch (_) {} }
      const entry = { roomPub, rec, unsub: null };
      entry.unsub = client.subscribe(
        roomPub,
        (ev) => this._handleRoomEvent(entry.rec, ev),
        {
          filter: { kinds: [1059], "#p": [roomPub], limit: 50 },
          subId: `watch-${String(rec.tradeId).slice(-8)}-${roomPub.slice(0, 8)}`,
          verifyEvent: (ev) => verifyNostrEvent(ev, this.signer)
        }
      );
      this.roomSubs.set(rec.tradeId, entry);
    }

    for (const [tid, entry] of this.roomSubs.entries()) {
      if (!activeTradeIds.has(tid)) {
        try { entry.unsub(); } catch (_) {}
        this.roomSubs.delete(tid);
      }
    }
  }

  async _handleInboxEvent(ev) {
    if (!ev || ev.kind !== 1059 || typeof ev.content !== "string" || ev.content.length > 131072) return false;
    if ((this._activeInboxDecrypts || 0) >= 8 || !admitPreVerifyBudget(this, "_inboxPreWin", ev.pubkey, 60, 600)) return false;
    this._activeInboxDecrypts = (this._activeInboxDecrypts || 0) + 1;
    try {
      if (!(await verifyNostrEvent(ev, this.signer))) return false;
      const plain = await this.decryptInbox(ev.pubkey, ev.content);
      if (!plain) return false;
      const parsed = JSON.parse(plain);
      if (!parsed || typeof parsed !== "object") return false;
      if (typeof this.onProposalEvent === "function") {
        await this.onProposalEvent(parsed, ev);
      }
      return true;
    } catch (_) {
      return false;
    } finally {
      this._activeInboxDecrypts = Math.max(0, (this._activeInboxDecrypts || 1) - 1);
    }
  }

  async _handleRoomEvent(rec, ev) {
    if (!rec || !ev || ev.kind !== 1059 || typeof ev.content !== "string" || ev.content.length > 131072) return false;
    if (!admitPreVerifyBudget(this, "_roomPreWin", ev.pubkey, 60, 600)) return false;
    try {
      if (!(await verifyNostrEvent(ev, this.signer))) return false;
      const ck = await conversationKeyFromSigner({
        skHex: rec.localRoomSeedHex,
        peerPubHex: ev.pubkey,
        signer: this.signer
      });
      const plain = await nip44Decrypt(ev.content, ck);
      const parsed = JSON.parse(plain);
      if (!parsed || typeof parsed !== "object") return false;

      if (parsed.format === CHAT_MSG_FORMAT) {
        if (!rec.contract || !rec.contractDigestHex) return false;
        const arbPeer = rec.ceremony?.peers?.find((p) => Number(p.role) === 3) || null;
        const { message } = await verifyChatMessage({
          msg: parsed,
          contract: rec.contract,
          contractDigestHex: rec.contractDigestHex,
          arbiterRoomPubHex: arbPeer ? arbPeer.roomPubHex : null,
          signer: this.signer
        });
        if (!admitAuthedInnerSender(this, "_roomAuthedWin", message.senderPubHex, 24)) return false;
        if (!Array.isArray(rec.chatMessages)) rec.chatMessages = [];
        if (rec.chatMessages.some((m) => m.msgId === message.msgId)) return true;
        const role = Number(message.role);
        const roleText = rec.chatMessages.filter((m) => Number(m.role) === role && m.msgType !== "receipt").length;
        const roleRecs = rec.chatMessages.filter((m) => Number(m.role) === role && m.msgType === "receipt").length;
        if (message.msgType === "receipt" && roleRecs >= 8) return false;
        if (message.msgType !== "receipt" && roleText >= 80) {
          const idx = rec.chatMessages.findIndex((m) => Number(m.role) === role && m.msgType !== "receipt");
          if (idx >= 0) rec.chatMessages.splice(idx, 1);
        }
        rec.chatMessages.push(message);
        rec.chatMessages.sort((a, b) => a.createdAt - b.createdAt || a.msgId.localeCompare(b.msgId));
        if (message.msgType === "escalate") rec.disputed = true;
        if (typeof this.onChatMessage === "function") {
          await this.onChatMessage(rec, message);
        }
        return true;
      }

      const senderPub = String(ev.pubkey || "").toLowerCase();
      const knownSenders = new Set(
        [
          rec.counterpartyPubHex,
          rec.arbiterPubHex,
          rec.contract?.buyerNostrPub,
          rec.contract?.sellerNostrPub,
          rec.contract?.arbiterNostrPub,
          rec.contract?.buyerRoomPubHex,
          rec.contract?.sellerRoomPubHex,
          ...(Array.isArray(rec.ceremony?.peers) ? rec.ceremony.peers.map((p) => p?.roomPubHex) : [])
        ]
          .map((x) => String(x || "").toLowerCase())
          .filter((x) => /^[0-9a-f]{64}$/.test(x) && x !== String(rec.localRoomPubHex || "").toLowerCase())
      );
      let packetAuthed = knownSenders.has(senderPub);
      if (parsed.format === FUNDS_RECEIVED_FORMAT) {
        packetAuthed = await applyFundsReceived(rec, parsed, this.signer);
      } else if (!packetAuthed && parsed.format === "monerosouk-contract-signed-v1" && !rec.awaitingMakerAccept && parsed.contract && parsed.signatures) {
        const { canonicalAnyTradeContract, anyTradeContractDigestHex } = await import("./protocol.mjs");
        const canon = canonicalAnyTradeContract(parsed.contract);
        const localRole = Number(rec.ceremony?.roleIndex || rec.roleIndex || 0);
        if (localRole === 1 || localRole === 2) {
          const peerKey = localRole === 1 ? "seller" : "buyer";
          const peerPub = localRole === 1 ? canon.sellerNostrPub : canon.buyerNostrPub;
          const expectedPeer = String(rec.counterpartyPubHex || "").toLowerCase();
          const sigHex = String(parsed.signatures[peerKey] || "").toLowerCase();
          if ((!expectedPeer || peerPub === expectedPeer) && /^[0-9a-f]{128}$/.test(sigHex)) {
            const dHex = await anyTradeContractDigestHex(canon);
            const ok = await this.signer("BIP340_VERIFY", { pubHex: peerPub, msgHex: dHex, sigHex });
            packetAuthed = Boolean(ok && ok.valid);
          }
        }
      } else if (!packetAuthed && parsed.format === "monerosouk-trade-decline-v1" && /^[0-9a-f]{64}$/i.test(rec.counterpartyPubHex || "")) {
        const sigHex = String(parsed.sigHex || "").toLowerCase();
        if (String(parsed.tradeId || "") === String(rec.tradeId || "") && /^[0-9a-f]{128}$/.test(sigHex)) {
          const bodyStr = JSON.stringify({ format: "monerosouk-trade-decline-v1", tradeId: rec.tradeId, declinedAt: Number(parsed.declinedAt || 0) });
          const dBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(bodyStr)));
          const msgHex = Array.from(dBytes, (b) => b.toString(16).padStart(2, "0")).join("");
          const ok = await this.signer("BIP340_VERIFY", { pubHex: String(rec.counterpartyPubHex).toLowerCase(), msgHex, sigHex });
          packetAuthed = Boolean(ok && ok.valid);
        }
      }
      if (!packetAuthed) return false;

      if (typeof this.onRoomPacket === "function") {
        await this.onRoomPacket(rec, parsed, ev);
      }
      return true;
    } catch (_) {
      return false;
    }
  }

  close() {
    if (this.inboxSub) { try { this.inboxSub(); } catch (_) {} this.inboxSub = null; }
    this.inboxPub = "";
    for (const entry of this.roomSubs.values()) {
      try { entry.unsub(); } catch (_) {}
    }
    this.roomSubs.clear();
    if (this.client) { try { this.client.close(); } catch (_) {} this.client = null; }
    this.relayKey = "";
  }
}
