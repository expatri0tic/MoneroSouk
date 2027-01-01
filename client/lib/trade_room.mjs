import { bytesToHex, hexToBytes, sha256, utf8Bytes } from "./ed25519.mjs";
import { conversationKeyFromSigner, encrypt as nip44Encrypt, decrypt as nip44Decrypt } from "./nip44.mjs";
import { PROTOCOL_FEE_BPS_NUM, PROTOCOL_FEE_ADDRESS } from "./protocol.mjs";
import { verifyNostrEvent } from "./nostr_transport.mjs";
export const KIND_ROOM_RUMOR = 24200;
export const KIND_GIFT_WRAP = 1059;
export const ROLE_INDEX = { BUYER: 1, SELLER: 2, ARBITER: 3 };
export const ROLE_NAME = { 1: "BUYER", 2: "SELLER", 3: "ARBITER" };
export const CEREMONY_ROUNDS = [
  "ID_PUB",
  "DKG_R1",
  "DKG_R2",
  "DKG_FINALIZED",
  "SIGN_PROPOSAL",
  "SIGN_PREPROCESS",
  "SIGN_SHARE",
  "SIGN_COMPLETE",
  "TX_PROPOSAL",
  "TX_PREPROCESS",
  "TX_SHARE",
  "TX_COMPLETE",
  "ESCROW_PROPOSAL",
  "ESCROW_PREPROCESS",
  "ESCROW_SHARE",
  "ESCROW_COMPLETE"
];
export function randomHex32() {
  const b = new Uint8Array(32);
  globalThis.crypto.getRandomValues(b);
  return bytesToHex(b);
}

export function combineLiveInputsHex(blobsHex) {
  if (!Array.isArray(blobsHex) || blobsHex.length === 0 || blobsHex.length > 8) {
    throw new Error("BAD_INPUTS_LIST");
  }
  const records = [];
  const seenRealKeys = new Set();
  let totalAtomic = 0n;
  for (const hex of blobsHex) {
    const buf = hexToBytes(hex);
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    if (buf.length < 4) throw new Error("BAD_INPUTS");
    const n = dv.getUint32(0, true);
    if (n < 1 || n > 8) throw new Error("BAD_INPUTS");
    let off = 4;
    for (let i = 0; i < n; i++) {
      const start = off;
      if (off + 4 > buf.length) throw new Error("BAD_INPUTS");
      const count = dv.getUint32(off, true);
      off += 4;
      if (count < 1 || count > 20 || off + count * 72 + 76 > buf.length) {
        throw new Error("BAD_INPUTS");
      }
      const ringStart = off;
      off += count * 72;
      const realIndex = dv.getUint32(off, true);
      if (realIndex >= count) throw new Error("BAD_INPUTS_REAL_INDEX");
      const keyOff = ringStart + realIndex * 72 + 8;
      const realKeyHex = bytesToHex(buf.subarray(keyOff, keyOff + 32));
      if (seenRealKeys.has(realKeyHex)) throw new Error("DUPLICATE_FUNDING_OUTPUT");
      seenRealKeys.add(realKeyHex);
      off += 4 + 32 + 32;
      const amt = dv.getBigUint64(off, true);
      if (amt <= 0n) throw new Error("BAD_INPUTS");
      totalAtomic += amt;
      off += 8;
      records.push(buf.subarray(start, off));
    }
    if (off !== buf.length) throw new Error("BAD_INPUTS_TRAILING");
  }
  if (records.length > 8) throw new Error("TOO_MANY_INPUTS");
  const totalBytes = 4 + records.reduce((acc, r) => acc + r.length, 0);
  const out = new Uint8Array(totalBytes);
  new DataView(out.buffer).setUint32(0, records.length, true);
  let pos = 4;
  for (const r of records) {
    out.set(r, pos);
    pos += r.length;
  }
  return { inputsHex: bytesToHex(out), count: records.length, totalAtomic };
}

function sumBuildInputsAtomic(inputsHex) {
  const buf = hexToBytes(inputsHex);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (buf.length < 4) throw new Error("BAD_INPUTS");
  const n = dv.getUint32(0, true);
  if (n < 1 || n > 8) throw new Error("BAD_INPUTS");
  let off = 4;
  let total = 0n;
  for (let i = 0; i < n; i++) {
    if (off + 4 > buf.length) throw new Error("BAD_INPUTS");
    const count = dv.getUint32(off, true);
    off += 4;
    const recBytes = count * 72 + 4 + 32 + 32;
    if (count < 1 || count > 20 || off + recBytes + 8 > buf.length) throw new Error("BAD_INPUTS");
    off += recBytes;
    const amt = dv.getBigUint64(off, true);
    if (amt <= 0n) throw new Error("BAD_INPUTS");
    total += amt;
    off += 8;
  }
  if (off !== buf.length) throw new Error("BAD_INPUTS");
  return total;
}
/** In-process relay bus for tests and single-device demos. */
export class LocalRelayBus {
  constructor() {
    this.inboxes = new Map();
    this.log = [];
  }
  subscribe(pubHex, handler) {
    if (!this.inboxes.has(pubHex)) this.inboxes.set(pubHex, new Set());
    this.inboxes.get(pubHex).add(handler);
    return () => this.inboxes.get(pubHex) && this.inboxes.get(pubHex).delete(handler);
  }
  async publish(event) {
    this.log.push(event);
    const recipients = new Set();
    for (const tag of event.tags || []) {
      if (tag[0] === "p" && tag[1]) recipients.add(tag[1]);
    }
    for (const r of recipients) {
      const set = this.inboxes.get(r);
      if (!set) continue;
      for (const handler of [...set]) await handler(event);
    }
  }
}
export class TradeRoomCeremony {
  constructor({ tradeId, role, signer, transport, journal = null, tipBps = PROTOCOL_FEE_BPS_NUM, onPayoutReview = null, feeRouting = "PROTOCOL", contractDigestHex = null, roundTimeoutMs = 45000 }) {
    this.tradeId = tradeId;
    this.roleIndex = typeof role === "number" ? role : ROLE_INDEX[role];
    if (!this.roleIndex) throw new Error("BAD_ROLE");
    this.role = ROLE_NAME[this.roleIndex];
    this.signer = signer;
    this.transport = transport;
    this.journal = journal;
    this.onPayoutReview = onPayoutReview;
    this.tipBps = Number(tipBps || 0);
    if (this.tipBps < 0 || this.tipBps > 250) throw new Error("TIP_BPS_OUT_OF_RANGE");
    if (!["PROTOCOL", "ARBITER"].includes(feeRouting)) throw new Error("BAD_FEE_ROUTING");
    this.feeRouting = feeRouting;
    this.contractDigestHex = contractDigestHex;
    this.roundTimeoutMs = Number(roundTimeoutMs || 45000);
    this.depositReady = false;
    this.roomSeedHex = null;
    this.roomPubHex = null;
    this.peers = [];
    this.seq = 0;
    this.state = "OFFER_ACCEPTED";
    this.received = new Map();
    this.waiters = [];
    this.idPrivHex = randomHex32();
    this.idPubHex = null;
    this.pinsHex = null;
    this.dkgHandle = null;
    this.keysHex = null;
    this.groupPubHex = null;
    this.viewScalarHex = null;
    this.depositAddress = null;
    this.unsubscribe = null;
  }
  async initRoomKey() {
    this.roomSeedHex = randomHex32();
    const p = await this.signer("SECP_XONLY_PUB", { skHex: this.roomSeedHex });
    this.roomPubHex = p.pubHex;
    return this.roomPubHex;
  }
  setPeers(peerList) {
    this.peers = peerList.map((p) => ({ role: p.role, roomPubHex: p.roomPubHex }));
    const self = this.peers.find((p) => p.role === this.roleIndex);
    if (!self) throw new Error("SELF_NOT_IN_PEERS");
    this.roomPubHex = self.roomPubHex;
  }
  attach() {
    if (this.unsubscribe) return this.unsubscribe;
    this.unsubscribe = this.transport.subscribe(this.roomPubHex, (env) => this._onEnvelope(env), {
      verifyEvent: (ev) => verifyNostrEvent(ev, this.signer)
    });
    return this.unsubscribe;
  }
  detach() {
    if (this.unsubscribe) this.unsubscribe();
    this.unsubscribe = null;
  }
  _info() {
    return new TextEncoder().encode(`xmr-counter-room:${this.tradeId}`);
  }
  _key(round, role, attempt) {
    return `${round}|${attempt || ""}|${role}`;
  }
  _validRoundAttempt(round, attempt) {
    if (round === "ID_PUB" || round === "DKG_R1" || round === "DKG_R2" || round === "DKG_FINALIZED") {
      return attempt === "";
    }
    if (
      round === "TX_PROPOSAL" || round === "TX_PREPROCESS" || round === "TX_SHARE" || round === "TX_COMPLETE" ||
      round === "ESCROW_PROPOSAL" || round === "ESCROW_PREPROCESS" || round === "ESCROW_SHARE" || round === "ESCROW_COMPLETE"
    ) {
      return typeof attempt === "string" && /^[0-9a-f]{16}$/.test(attempt);
    }
    if (round === "SIGN_PROPOSAL" || round === "SIGN_PREPROCESS" || round === "SIGN_SHARE" || round === "SIGN_COMPLETE") {
      return attempt === "" || (typeof attempt === "string" && /^[0-9a-f]{16}$/.test(attempt));
    }
    return false;
  }
  _anyAttempt(round, role) {
    for (const k of this.received.keys()) {
      const parts = k.split("|");
      if (parts.length !== 3) continue;
      if (parts[0] === round && Number(parts[2]) === role) return parts[1];
    }
    return null;
  }
  _anyPayload(round, role) {
    const att = this._anyAttempt(round, role);
    return att === null ? null : this.received.get(this._key(round, role, att));
  }
  _ready(w) {
    if (w.attempt === null) {
      return w.roles.every((r) => this._anyAttempt(w.round, r) !== null);
    }
    return w.roles.every((r) => this.received.has(this._key(w.round, r, w.attempt || "")));
  }
  _put(round, role, payload, attempt = "", releaseOrder = null) {
    if (!this._validRoundAttempt(round, attempt)) return;
    const rNum = Number(role);
    if (![1, 2, 3].includes(rNum)) return;
    if (this.depositReady && (round === "ID_PUB" || round === "DKG_R1" || round === "DKG_R2" || round === "DKG_FINALIZED")) return;
    if (Array.isArray(this._activeCoalition) && /^(?:TX|ESCROW|SIGN)_/.test(round) && !this._activeCoalition.includes(rNum)) {
      return;
    }
    const k = this._key(round, rNum, attempt);
    if (this.received.has(k)) return;
    if (releaseOrder) {
      const previous = this.latestRelease;
      if (previous && (previous.attempt === attempt || previous.sentAt > releaseOrder.sentAt ||
          (previous.sentAt === releaseOrder.sentAt && previous.seq >= releaseOrder.seq))) return;
      if (previous) this._clearCompletedAttempt(previous.attempt);
    }
    const nowPut = Date.now();
    const tsMap = (this.receivedAt ??= new Map());
    if (attempt) {
      for (const ek of [...this.received.keys()]) {
        const ps = ek.split("|");
        if (ps[0] === round && Number(ps[2]) === rNum && ps[1] && nowPut - (tsMap.get(ek) || nowPut) > 90000) {
          this.received.delete(ek);
          tsMap.delete(ek);
        }
      }
    }
    let sameBucketCount = 0;
    let sameRoleCount = 0;
    for (const ek of this.received.keys()) {
      const ps = ek.split("|");
      if (Number(ps[2]) === rNum) {
        sameRoleCount += 1;
        if (ps[0] === round) sameBucketCount += 1;
      }
    }
    if (sameBucketCount >= 4 || sameRoleCount >= 20 || this.received.size >= 64) return;
    this.received.set(k, payload);
    tsMap.set(k, nowPut);
    if (releaseOrder) {
      this.latestRelease = { ...releaseOrder, attempt };
      for (const w of this.waiters.filter((w) => w.followRelease && w.attempt !== attempt)) {
        this.waiters = this.waiters.filter((x) => x !== w);
        clearTimeout(w.timer);
        w.reject(new Error("ESCROW_PROPOSAL_SUPERSEDED"));
      }
    }
    const remaining = this.waiters.filter(
      (w) => w.round === round && (w.attempt === null || (w.attempt || "") === attempt)
    );
    for (const w of remaining) {
      if (this._ready(w)) {
        this.waiters = this.waiters.filter((x) => x !== w);
        if (w.timer) clearTimeout(w.timer);
        w.resolve();
      }
    }
  }
  _waitFor(round, roles, attempt = "", followRelease = false) {
    return new Promise((resolve, reject) => {
      if (followRelease && this.latestRelease.attempt !== attempt) {
        reject(new Error("ESCROW_PROPOSAL_SUPERSEDED"));
        return;
      }
      const w = { round, roles, attempt, followRelease, resolve, reject, timer: null };
      if (this._ready(w)) {
        resolve();
        return;
      }
      if (this.roundTimeoutMs > 0) {
        w.timer = setTimeout(() => {
          this.waiters = this.waiters.filter((x) => x !== w);
          reject(new Error(`CEREMONY_ROUND_TIMEOUT:${round}`));
        }, this.roundTimeoutMs);
        if (w.timer && typeof w.timer.unref === "function") w.timer.unref();
      }
      this.waiters.push(w);
    });
  }
  _rolePayload(round, role, attempt = "") {
    return this.received.get(this._key(round, role, attempt));
  }
  async _publishToPeers(round, payload, attempt, peers) {
    if (round === "ESCROW_PROPOSAL") this.seq = Math.max(this.seq, Date.now());
    const rumor = {
      kind: KIND_ROOM_RUMOR,
      trade_id: this.tradeId,
      role: this.roleIndex,
      round,
      ...(round === "ESCROW_PROPOSAL" ? { sentAt: Math.floor(Date.now() / 1000) } : {}),
      seq: ++this.seq,
      attempt: attempt || "",
      tags: [["d", this.tradeId], ["round", round], ["from", String(this.roleIndex)]],
      payload
    };
    const plaintext = new TextEncoder().encode(JSON.stringify(rumor));
    for (const peer of peers) {
      if (peer.role === this.roleIndex) continue;
      const ck = await conversationKeyFromSigner({
        skHex: this.roomSeedHex,
        peerPubHex: peer.roomPubHex,
        signer: this.signer
      });
      const content = await nip44Encrypt(plaintext, ck);
      const outerSeedHex = randomHex32();
      const outerPub = (await this.signer("SECP_XONLY_PUB", { skHex: outerSeedHex })).pubHex;
      const baseEvent = {
        kind: KIND_GIFT_WRAP,
        pubkey: outerPub,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["p", peer.roomPubHex]],
        content
      };
      const id = bytesToHex(await sha256(utf8Bytes(JSON.stringify([
        0,
        baseEvent.pubkey,
        baseEvent.created_at,
        baseEvent.kind,
        baseEvent.tags,
        baseEvent.content
      ]))));
      const sig = (await this.signer("BIP340_SIGN", {
        skHex: outerSeedHex,
        msgHex: id,
        auxHex: randomHex32()
      })).sigHex;
      await this.transport.publish({ ...baseEvent, id, sig });
    }
  }
  async _send(round, payload, attempt = "") {
    this._put(round, this.roleIndex, payload, attempt);
    await this._publishToPeers(round, payload, attempt, this.peers);
    await this._persist(`ROUND_${round}`);
  }
  async _sendDkgR2(r2Hex) {
    if (typeof r2Hex !== "string" || r2Hex.length === 0 || r2Hex.length % 328 !== 0) {
      throw new Error("DKG_R2_BAD_PACKETS");
    }
    this._put("DKG_R2", this.roleIndex, { r2Hex: "" }, "");
    for (let off = 0; off < r2Hex.length; off += 328) {
      const packetHex = r2Hex.slice(off, off + 328);
      const head = hexToBytes(packetHex.slice(0, 8));
      const from = head[0] | (head[1] << 8);
      const to = head[2] | (head[3] << 8);
      if (from !== this.roleIndex) throw new Error("DKG_R2_FROM_MISMATCH");
      if (to === this.roleIndex) throw new Error("DKG_R2_SELF_PACKET");
      const peer = this.peers.find((p) => p.role === to);
      if (!peer) throw new Error("DKG_R2_UNKNOWN_TARGET");
      await this._publishToPeers("DKG_R2", { r2Hex: packetHex }, "", [peer]);
    }
    await this._persist("ROUND_DKG_R2");
  }
  _clearCompletedAttempt(attempt) {
    if (!attempt) return;
    for (const ek of [...this.received.keys()]) {
      if (ek.split("|")[1] === attempt) {
        this.received.delete(ek);
        this.receivedAt?.delete(ek);
      }
    }
  }
  async _onEnvelope(env) {
    if (!env || env.kind !== KIND_GIFT_WRAP || typeof env.content !== "string" || env.content.length > 131072) return false;
    const nowEnv = Date.now();
    this._envPreWin = (this._envPreWin || []).filter((t) => nowEnv - t < 60000);
    if (this._envPreWin.length >= 600) return false;
    const outerPub = typeof env.pubkey === "string" ? env.pubkey.toLowerCase() : "";
    if (outerPub) {
      const sMap = (this._envPreBySender ??= new Map());
      for (const [k, r] of sMap.entries()) { if (nowEnv - r.ts >= 60000) sMap.delete(k); }
      const cur = sMap.get(outerPub);
      if (cur && cur.count >= 60) return false;
      if (!cur && sMap.size >= 512) sMap.delete(sMap.keys().next().value);
      sMap.set(outerPub, { count: cur ? cur.count + 1 : 1, ts: cur ? cur.ts : nowEnv });
    }
    this._envPreWin.push(nowEnv);
    if (typeof env.sig === "string" && !(this.transport && this.transport.subscriptions instanceof Map)) {
      if (!(await verifyNostrEvent(env, this.signer))) return false;
    }
    for (const peer of this.peers) {
      if (peer.role === this.roleIndex) continue;
      try {
        const ck = await conversationKeyFromSigner({
          skHex: this.roomSeedHex,
          peerPubHex: peer.roomPubHex,
          signer: this.signer
        });
        const plain = await nip44Decrypt(env.content, ck);
        if (plain.length > 98304) return false;
        const rumor = JSON.parse(plain);
        if (rumor.trade_id !== this.tradeId) return false;
        if (rumor.role !== peer.role) return false;
        if (rumor.role === this.roleIndex) return false;
        const attempt = typeof rumor.attempt === "string" ? rumor.attempt : "";
        if (!this._validRoundAttempt(rumor.round, attempt)) return false;
        let releaseOrder = null;
        if (this.roleIndex === ROLE_INDEX.SELLER && peer.role === ROLE_INDEX.BUYER && rumor.round === "ESCROW_PROPOSAL") {
          // Compare only this buyer's proposals. Older clients timestamp the outer event.
          const sentAt = rumor.sentAt ?? env.created_at;
          if (!Number.isSafeInteger(sentAt) || rumor.payload?.attempt !== attempt) return false;
          releaseOrder = { sentAt, seq: Number.isSafeInteger(rumor.seq) ? rumor.seq : 0 };
        }
        let payload = rumor.payload;
        if (rumor.round === "ID_PUB" && !/^[0-9a-f]{64}$/i.test(String(payload && payload.idPubHex || ""))) {
          throw new Error("ID_PUB_BAD_PACKET");
        }
        if (rumor.round === "DKG_R1" && !/^[0-9a-f]{524}$/i.test(String(payload && payload.packetHex || ""))) {
          throw new Error("DKG_R1_BAD_PACKET");
        }
        if (rumor.round === "DKG_R2") {
          const r2Hex = String(rumor.payload && rumor.payload.r2Hex || "");
          if (!/^[0-9a-f]{328}$/i.test(r2Hex)) throw new Error("DKG_R2_BAD_PACKET");
          const head = hexToBytes(r2Hex.slice(0, 8));
          const from = head[0] | (head[1] << 8);
          const to = head[2] | (head[3] << 8);
          if (from !== peer.role || to !== this.roleIndex) throw new Error("DKG_R2_ROUTING_MISMATCH");
          payload = { ...rumor.payload, r2Hex };
        }
        this._put(rumor.round, rumor.role, payload, attempt, releaseOrder);
        return true;
      } catch (_) {
      }
    }
    return false;
  }
  async _persist(step) {
    if (!this.journal) return;
    await this.journal.saveCheckpoint(this.tradeId, step, {
      tradeId: this.tradeId,
      localRoomSeedHex: this.roomSeedHex,
      ceremony: {
        state: this.state,
        role: this.role,
        roleIndex: this.roleIndex,
        peers: this.peers,
        groupPubHex: this.groupPubHex,
        keysHex: this.keysHex,
        viewScalarHex: this.viewScalarHex,
        depositAddress: this.depositAddress,
        depositReady: this.depositReady,
        pinsHex: this.pinsHex,
        idPubHex: this.idPubHex,
        idPrivHex: this.idPrivHex,
        roomPubHex: this.roomPubHex,
        contractDigestHex: this.contractDigestHex
      }
    }, { round: true });
  }
  async runDkg() {
    this.attach();
    const id = await this.signer("DKG_ID_PUB", { idPrivHex: this.idPrivHex });
    this.idPubHex = id.pubHex;
    await this._send("ID_PUB", { idPubHex: this.idPubHex });
    await this._waitFor("ID_PUB", [1, 2, 3]);
    this.pinsHex = [1, 2, 3]
      .map((r) => this._rolePayload("ID_PUB", r).idPubHex)
      .join("");
    this.state = "DKG_R1";
    const r1 = await this.signer("DKG_R1", {
      index: this.roleIndex,
      t: 2,
      n: 3,
      seedHex: randomHex32(),
      idPrivHex: this.idPrivHex
    });
    this.dkgHandle = r1.handle;
    await this._send("DKG_R1", { packetHex: r1.packetHex });
    await this._waitFor("DKG_R1", [1, 2, 3]);
    const r1Hex = [1, 2, 3].map((r) => this._rolePayload("DKG_R1", r).packetHex).join("");
    this.state = "DKG_R2";
    const r2 = await this.signer("DKG_R2", {
      handle: this.dkgHandle,
      seedHex: randomHex32(),
      r1Hex,
      pinsHex: this.pinsHex
    });
    await this._sendDkgR2(r2.r2Hex);
    await this._waitFor("DKG_R2", [1, 2, 3]);
    const r2Hex = [1, 2, 3].map((r) => this._rolePayload("DKG_R2", r).r2Hex).join("");
    const fin = await this.signer("DKG_FINALIZE", {
      handle: this.dkgHandle,
      r1Hex,
      pinsHex: this.pinsHex,
      r2Hex
    });
    this.keysHex = fin.keysHex;
    this.groupPubHex = fin.groupPubHex;
    this.viewScalarHex = fin.viewScalarHex;
    const addr = await this.signer("ENCODE_ADDRESS", {
      net: 0,
      spendPubHex: this.groupPubHex,
      viewScalarHex: this.viewScalarHex
    });
    this.depositAddress = addr.address;
    await this._send("DKG_FINALIZED", {
      groupPubHex: this.groupPubHex,
      depositAddress: this.depositAddress,
      contractDigestHex: this.contractDigestHex || ""
    });
    await this._waitFor("DKG_FINALIZED", [1, 2, 3]);
    for (const r of [1, 2, 3]) {
      const p = this._rolePayload("DKG_FINALIZED", r);
      if (p.groupPubHex !== this.groupPubHex || p.depositAddress !== this.depositAddress || (p.contractDigestHex || "") !== (this.contractDigestHex || "")) {
        throw new Error("DKG_FINALIZED_MISMATCH");
      }
    }
    this.depositReady = true;
    this.state = "DKG_FINALIZED";
    await this._persist("DKG_FINALIZED");
    return fin;
  }
  async runTxCeremony({
    coalition: coalitionInput,
    recipient,
    tip = PROTOCOL_FEE_ADDRESS,
    tipBps = this.tipBps,
    hf = 16,
    net = 0,
    inputsHex,
    ovkHex,
    feePerWeight = 20000,
    feeMask = 10000
  }) {
    const coalition = [...coalitionInput].sort((a, b) => a - b);
    if (!coalition.includes(this.roleIndex)) throw new Error("NOT_IN_COALITION");
    this._activeCoalition = coalition;
    try {
    if (coalition.length < 2) throw new Error("SIGNING_BELOW_THRESHOLD");
    if (!this.keysHex || !this.depositAddress) throw new Error("DKG_NOT_FINALIZED");
    if (Number(tipBps) < PROTOCOL_FEE_BPS_NUM || Number(tipBps) > 250) {
      throw new Error("PROTOCOL_FEE_BPS_OUT_OF_RANGE");
    }
    if ((this.feeRouting === "PROTOCOL" || !coalition.includes(ROLE_INDEX.ARBITER)) && tip !== PROTOCOL_FEE_ADDRESS) {
      throw new Error("PROTOCOL_FEE_ADDRESS_MISMATCH");
    }
    if (!/^[0-9a-f]{64}$/i.test(ovkHex || "")) throw new Error("BAD_OVK");
    if (typeof inputsHex !== "string" || inputsHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(inputsHex)) {
      throw new Error("BAD_INPUTS");
    }
    const localInputTotal = sumBuildInputsAtomic(inputsHex);
    this.attach();
    const proposer = coalition[0];
    let attempt;
    if (this.roleIndex === proposer) {
      attempt = randomHex32().slice(0, 16);
      const built = await this.signer("BUILD_TX", {
        hf, net, ovkHex, inputsHex, recipient, tip, tipBps,
        change: this.depositAddress, feePerWeight, feeMask
      });
      await this._send("TX_PROPOSAL", { ...built, attempt, recipient, feeAddress: tip, feeBps: tipBps }, attempt);
    } else {
      await this._waitFor("TX_PROPOSAL", [proposer], null);
      attempt = this._anyPayload("TX_PROPOSAL", proposer).attempt;
      if (typeof attempt !== "string" || !/^[0-9a-f]{16}$/.test(attempt)) {
        throw new Error("TX_PROPOSAL_BAD_ATTEMPT");
      }
    }
    await this._waitFor("TX_PROPOSAL", [proposer], attempt);
    const proposal = this._rolePayload("TX_PROPOSAL", proposer, attempt);
    if (proposal.attempt !== attempt) throw new Error("TX_PROPOSAL_ATTEMPT_MISMATCH");
    if (!/^[0-9a-f]{40,}$/i.test(proposal.txHex || "")) throw new Error("TX_PROPOSAL_BAD_TX");
    if (!/^[0-9a-f]{64}$/i.test(proposal.txLockDigestHex || "")) throw new Error("TX_PROPOSAL_BAD_LOCK_DIGEST");
    if (proposal.recipient !== recipient) throw new Error("TX_PROPOSAL_RECIPIENT_MISMATCH");
    if (proposal.feeAddress !== tip) throw new Error("TX_PROPOSAL_FEE_ADDRESS_MISMATCH");
    if (Number(proposal.feeBps) !== Number(tipBps)) throw new Error("TX_PROPOSAL_FEE_BPS_MISMATCH");
    if (BigInt(proposal.principal || "0") !== localInputTotal) {
      throw new Error("TX_PROPOSAL_PRINCIPAL_MISMATCH");
    }
    const expectedFee = (localInputTotal * BigInt(tipBps)) / 10_000n;
    if (BigInt(proposal.tip || "0") !== expectedFee) throw new Error("TX_PROPOSAL_FEE_AMOUNT_MISMATCH");
    const feeCheck = await this.signer("TX_NECESSARY_FEE", { txHex: proposal.txHex });
    if (!feeCheck || BigInt(feeCheck.minerFee || "0") !== BigInt(proposal.minerFee || "0")) {
      throw new Error("TX_PROPOSAL_MINER_FEE_MISMATCH");
    }
    if (typeof this.onPayoutReview === "function") {
      await this.onPayoutReview({
        tradeId: this.tradeId,
        role: this.role,
        recipient: proposal.recipient,
        feeAddress: proposal.feeAddress,
        feeBps: Number(proposal.feeBps),
        feeAmount: proposal.tip,
        feeRouting: this.feeRouting,
        feeRoutingLabel: this.feeRouting === "ARBITER" ? "Arbiter" : "Protocol",
        feeDestinationKind: this.feeRouting === "ARBITER" ? "Arbiter 100 bps dispute fee" : "Protocol 100 bps fee",
        principal: proposal.principal,
        minerFee: feeCheck.minerFee,
        txLockDigestHex: proposal.txLockDigestHex
      });
    }
    this.state = "TX_PREPROCESS";
    const pre = await this.signer("TX_PREPROCESS", {
      keysHex: this.keysHex,
      txHex: proposal.txHex,
      txLockDigestHex: proposal.txLockDigestHex,
      recipient,
      feeAddress: tip,
      change: this.depositAddress,
      feeBps: Number(tipBps),
      minPrincipal: localInputTotal.toString(),
      seedHex: randomHex32()
    });
    this.signHandle = pre.handle;
    await this._send("TX_PREPROCESS", { attempt, preprocessHex: pre.preprocessHex }, attempt);
    await this._waitFor("TX_PREPROCESS", coalition, attempt);
    const others = coalition
      .filter((r) => r !== this.roleIndex)
      .map((r) => ({ participant: r, bytesHex: this._rolePayload("TX_PREPROCESS", r, attempt).preprocessHex }));
    this.state = "TX_SHARE";
    const share = await this.signer("TX_SHARE", { handle: this.signHandle, others });
    await this._send("TX_SHARE", { attempt, shareHex: share.shareHex }, attempt);
    await this._waitFor("TX_SHARE", coalition, attempt);
    const shares = coalition
      .filter((r) => r !== this.roleIndex)
      .map((r) => ({ participant: r, bytesHex: this._rolePayload("TX_SHARE", r, attempt).shareHex }));
    this.state = "TX_COMPLETE";
    const done = await this.signer("TX_COMPLETE", { handle: this.signHandle, shares });
    await this._send("TX_COMPLETE", { attempt, txidHex: done.txidHex }, attempt);
    await this._waitFor("TX_COMPLETE", coalition, attempt);
    this._clearCompletedAttempt(attempt);
    this.state = "TX_SIGNED";
    await this._persist("TX_SIGNED");
    return {
      coalition,
      txidHex: done.txidHex,
      txHex: done.txHex,
      minerFee: feeCheck.minerFee,
      principal: proposal.principal,
      tip: proposal.tip,
      txKeys: proposal.txKeys,
      txLockDigestHex: proposal.txLockDigestHex,
      depositAddress: this.depositAddress
    };
    } finally {
      this._activeCoalition = null;
    }
  }
  async runEscrowTxCeremony({
    coalition: coalitionInput,
    primaryRecipient,
    secondaryRecipient = "",
    secondaryAmount = "0",
    feeAddress = PROTOCOL_FEE_ADDRESS,
    feeBps = PROTOCOL_FEE_BPS_NUM,
    feeBaseAmount = "0",
    hf = 16,
    net = 0,
    inputsHex,
    ovkHex,
    feePerWeight = 20000,
    feeMask = 10000
  }) {
    if (!this.keysHex || !this.depositAddress) throw new Error("DKG_NOT_FINALIZED");
    const coalition = [...new Set((coalitionInput || []).map(Number))].sort((a, b) => a - b);
    if (coalition.length !== 2 || !coalition.every((r) => [1, 2, 3].includes(r))) {
      throw new Error("BAD_COALITION");
    }
    if (!coalition.includes(this.roleIndex)) throw new Error("SELF_NOT_IN_COALITION");
    this._activeCoalition = coalition;
    try {
    if (!primaryRecipient) throw new Error("PRIMARY_RECIPIENT_REQUIRED");
    const secAmt = BigInt(secondaryAmount || 0);
    const secAddr = String(secondaryRecipient || "");
    if (Boolean(secAddr) !== (secAmt > 0n)) throw new Error("ESCROW_SECONDARY_MISMATCH");
    const fBps = Number(feeBps || 0);
    const fBase = BigInt(feeBaseAmount || 0);
    const fAddr = String(feeAddress || "");
    if (fBps === 0) {
      if (!coalition.includes(ROLE_INDEX.ARBITER)) throw new Error("ZERO_FEE_REFUND_REQUIRES_ARBITER");
      if (fAddr !== "" || fBase !== 0n) throw new Error("ZERO_FEE_PARAMS_MISMATCH");
    } else {
      if (fBps < PROTOCOL_FEE_BPS_NUM || fBps > 250) throw new Error("PROTOCOL_FEE_BPS_OUT_OF_RANGE");
      if (fBase <= 0n) throw new Error("FEE_BASE_AMOUNT_REQUIRED");
      if ((this.feeRouting === "PROTOCOL" || !coalition.includes(ROLE_INDEX.ARBITER)) && fAddr !== PROTOCOL_FEE_ADDRESS) {
        throw new Error("PROTOCOL_FEE_ADDRESS_MISMATCH");
      }
    }
    if (!/^[0-9a-f]{64}$/i.test(ovkHex || "")) throw new Error("BAD_OVK");
    if (typeof inputsHex !== "string" || inputsHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(inputsHex)) {
      throw new Error("BAD_INPUTS");
    }
    const localInputTotal = sumBuildInputsAtomic(inputsHex);
    this.attach();
    const proposer = coalition[0];
    const followRelease = this.roleIndex === ROLE_INDEX.SELLER && proposer === ROLE_INDEX.BUYER;
    for (let retries = 0; ; retries++) {
      let attempt;
      if (this.roleIndex === proposer) {
        attempt = randomHex32().slice(0, 16);
      } else {
        await this._waitFor("ESCROW_PROPOSAL", [proposer], null);
        attempt = this._anyPayload("ESCROW_PROPOSAL", proposer).attempt;
        if (typeof attempt !== "string" || !/^[0-9a-f]{16}$/.test(attempt)) {
          throw new Error("ESCROW_PROPOSAL_BAD_ATTEMPT");
        }
      }
      try {
        return await this._runEscrowTxAttempt({
          coalition, proposer, attempt, followRelease, hf, net, ovkHex, inputsHex,
          primaryRecipient, secAddr, secAmt, fAddr, fBps, fBase, feePerWeight, feeMask, localInputTotal
        });
      } catch (err) {
        // Bound restarts in one click. Each round uses a fresh signer handle.
        if (!followRelease || !attempt || attempt === this.latestRelease.attempt || retries >= 3) throw err;
      }
    }
    } finally {
      this._activeCoalition = null;
    }
  }
  async _runEscrowTxAttempt({
    coalition, proposer, attempt, followRelease, hf, net, ovkHex, inputsHex,
    primaryRecipient, secAddr, secAmt, fAddr, fBps, fBase, feePerWeight, feeMask, localInputTotal
  }) {
    if (this.roleIndex === proposer) {
      const built = await this.signer("BUILD_ESCROW_TX", {
        hf, net, ovkHex, inputsHex,
        primaryRecipient,
        secondaryRecipient: secAddr,
        secondaryAmount: secAmt.toString(),
        feeAddress: fAddr,
        feeBps: fBps,
        feeBaseAmount: fBase.toString(),
        change: this.depositAddress,
        feePerWeight,
        feeMask
      });
      await this._send("ESCROW_PROPOSAL", {
        ...built,
        attempt,
        primaryRecipient,
        secondaryRecipient: secAddr,
        secondaryAmount: secAmt.toString(),
        feeAddress: fAddr,
        feeBps: fBps,
        feeBaseAmount: fBase.toString()
      }, attempt);
    }
    await this._waitFor("ESCROW_PROPOSAL", [proposer], attempt, followRelease);
    const proposal = this._rolePayload("ESCROW_PROPOSAL", proposer, attempt);
    if (proposal.attempt !== attempt) throw new Error("ESCROW_PROPOSAL_ATTEMPT_MISMATCH");
    if (!/^[0-9a-f]{40,}$/i.test(proposal.txHex || "")) throw new Error("ESCROW_PROPOSAL_BAD_TX");
    if (!/^[0-9a-f]{64}$/i.test(proposal.txLockDigestHex || "")) throw new Error("ESCROW_PROPOSAL_BAD_LOCK_DIGEST");
    if (proposal.primaryRecipient !== primaryRecipient) throw new Error("ESCROW_PRIMARY_MISMATCH");
    if ((proposal.secondaryRecipient || "") !== secAddr) throw new Error("ESCROW_SECONDARY_ADDR_MISMATCH");
    if (BigInt(proposal.secondaryAmount || "0") !== secAmt) throw new Error("ESCROW_SECONDARY_AMT_MISMATCH");
    if ((proposal.feeAddress || "") !== fAddr) throw new Error("ESCROW_FEE_ADDR_MISMATCH");
    if (Number(proposal.feeBps) !== fBps) throw new Error("ESCROW_FEE_BPS_MISMATCH");
    if (BigInt(proposal.feeBaseAmount || "0") !== fBase) throw new Error("ESCROW_FEE_BASE_MISMATCH");
    if (BigInt(proposal.inputTotal || "0") !== localInputTotal) throw new Error("ESCROW_INPUT_TOTAL_MISMATCH");
    const expectedFee = fBps === 0 ? 0n : (fBase * BigInt(fBps)) / 10_000n;
    if (BigInt(proposal.feeAmount || "0") !== expectedFee) throw new Error("ESCROW_FEE_AMOUNT_MISMATCH");
    const feeCheck = await this.signer("TX_NECESSARY_FEE", { txHex: proposal.txHex });
    if (!feeCheck || BigInt(feeCheck.minerFee || "0") !== BigInt(proposal.minerFee || "0")) {
      throw new Error("ESCROW_PROPOSAL_MINER_FEE_MISMATCH");
    }

    if (typeof this.onPayoutReview === "function") {
      await this.onPayoutReview({
        tradeId: this.tradeId,
        role: this.role,
        recipient: proposal.primaryRecipient,
        secondaryRecipient: secAddr,
        secondaryAmount: secAmt.toString(),
        feeAddress: fAddr,
        feeBps: fBps,
        feeAmount: proposal.feeAmount,
        feeBaseAmount: fBase.toString(),
        feeRouting: fBps === 0 ? "REFUND" : "PROTOCOL",
        principal: fBase > 0n ? fBase.toString() : proposal.inputTotal,
        inputTotal: proposal.inputTotal,
        minerFee: feeCheck.minerFee,
        txLockDigestHex: proposal.txLockDigestHex
      });
    }
    this.state = "ESCROW_PREPROCESS";
    const pre = await this.signer("TX_PREPROCESS_ESCROW", {
      keysHex: this.keysHex,
      txHex: proposal.txHex,
      txLockDigestHex: proposal.txLockDigestHex,
      primaryRecipient,
      secondaryRecipient: secAddr,
      secondaryAmount: secAmt.toString(),
      feeAddress: fAddr,
      feeBps: fBps,
      feeBaseAmount: fBase.toString(),
      change: this.depositAddress,
      minInputTotal: localInputTotal.toString(),
      seedHex: randomHex32()
    });
    await this._send("ESCROW_PREPROCESS", { attempt, preprocessHex: pre.preprocessHex }, attempt);
    await this._waitFor("ESCROW_PREPROCESS", coalition, attempt, followRelease);
    const others = coalition
      .filter((r) => r !== this.roleIndex)
      .map((r) => ({ participant: r, bytesHex: this._rolePayload("ESCROW_PREPROCESS", r, attempt).preprocessHex }));
    this.state = "ESCROW_SHARE";
    const share = await this.signer("TX_SHARE", { handle: pre.handle, others });
    await this._send("ESCROW_SHARE", { attempt, shareHex: share.shareHex }, attempt);
    await this._waitFor("ESCROW_SHARE", coalition, attempt, followRelease);
    const shares = coalition
      .filter((r) => r !== this.roleIndex)
      .map((r) => ({ participant: r, bytesHex: this._rolePayload("ESCROW_SHARE", r, attempt).shareHex }));
    this.state = "ESCROW_COMPLETE";
    const done = await this.signer("TX_COMPLETE", { handle: pre.handle, shares });
    await this._send("ESCROW_COMPLETE", { attempt, txidHex: done.txidHex }, attempt);
    await this._waitFor("ESCROW_COMPLETE", coalition, attempt, followRelease);
    this._clearCompletedAttempt(attempt);
    this.state = "TX_SIGNED";
    await this._persist("TX_SIGNED");
    return {
      coalition,
      txidHex: done.txidHex,
      txHex: done.txHex,
      minerFee: feeCheck.minerFee,
      inputTotal: proposal.inputTotal,
      principal: fBase > 0n ? fBase.toString() : proposal.inputTotal,
      feeAmount: proposal.feeAmount,
      tip: proposal.feeAmount,
      secondaryAmount: proposal.secondaryAmount,
      txKeys: proposal.txKeys,
      txLockDigestHex: proposal.txLockDigestHex,
      depositAddress: this.depositAddress
    };
  }
}
