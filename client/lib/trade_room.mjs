// Trade-room ceremony engine: per-party 2-of-3 DKG + CLSAG over a sealed
// relay bus. Zero NPM. Browser worker and the Node integration test drive the
// same signer ABI (client/lib/signer_abi.mjs).
//
// Envelope: kind 1059 gift-wrap shape, one ["p", peerRoomPub] tag,
// NIP-44 v2 content (ABI secp256k1 ECDH + conversation key). Inner rumor:
// kind 24200 JSON with tags [["d", tradeId], ["round", round],
// ["from", roleIndex]] and a payload object. R2 packets are sent one per
// recipient, never as a concatenated shared-room blob.
import { bytesToHex, hexToBytes, sha256, utf8Bytes } from "./ed25519.mjs";
import { conversationKeyFromSigner, encrypt as nip44Encrypt, decrypt as nip44Decrypt } from "./nip44.mjs";
import { PROTOCOL_FEE_BPS_NUM, STAGENET_FEE_ADDRESS } from "./protocol.mjs";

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
  "TX_COMPLETE"
];

export function randomHex32() {
  const b = new Uint8Array(32);
  globalThis.crypto.getRandomValues(b);
  return bytesToHex(b);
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
  constructor({ tradeId, role, signer, transport, journal = null, tipBps = PROTOCOL_FEE_BPS_NUM, onPayoutReview = null, feeRouting = "PROTOCOL" }) {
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

  /** Registration of the three room pubkeys (from the Maker ACCEPT envelope). */
  setPeers(peerList) {
    this.peers = peerList.map((p) => ({ role: p.role, roomPubHex: p.roomPubHex }));
    const self = this.peers.find((p) => p.role === this.roleIndex);
    if (!self) throw new Error("SELF_NOT_IN_PEERS");
    this.roomPubHex = self.roomPubHex;
  }

  attach() {
    if (this.unsubscribe) return this.unsubscribe;
    this.unsubscribe = this.transport.subscribe(this.roomPubHex, (env) => this._onEnvelope(env));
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

  _anyAttempt(round, role) {
    const prefix = `${round}|`;
    for (const k of this.received.keys()) {
      if (!k.startsWith(prefix)) continue;
      const [, att, r] = k.split("|");
      if (Number(r) === role) return att;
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

  _put(round, role, payload, attempt = "") {
    const k = this._key(round, role, attempt);
    if (this.received.has(k)) return; // idempotent duplicate
    this.received.set(k, payload);
    const remaining = this.waiters.filter(
      (w) => w.round === round && (w.attempt === null || (w.attempt || "") === attempt)
    );
    for (const w of remaining) {
      if (this._ready(w)) {
        this.waiters = this.waiters.filter((x) => x !== w);
        w.resolve();
      }
    }
  }

  _waitFor(round, roles, attempt = "") {
    return new Promise((resolve) => {
      const w = { round, roles, attempt, resolve };
      this.waiters.push(w);
      if (this._ready(w)) {
        this.waiters = this.waiters.filter((x) => x !== w);
        resolve();
      }
    });
  }

  _rolePayload(round, role, attempt = "") {
    return this.received.get(this._key(round, role, attempt));
  }

  async _publishToPeers(round, payload, attempt, peers) {
    const rumor = {
      kind: KIND_ROOM_RUMOR,
      trade_id: this.tradeId,
      role: this.roleIndex,
      round,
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

  /** R2 packets are 100 bytes: from u16le | to u16le | 96-byte body. */
  async _sendDkgR2(r2Hex) {
    if (typeof r2Hex !== "string" || r2Hex.length === 0 || r2Hex.length % 200 !== 0) {
      throw new Error("DKG_R2_BAD_PACKETS");
    }
    // Keep only the local completion marker; outgoing packets are never broadcast as one blob.
    this._put("DKG_R2", this.roleIndex, { r2Hex: "" }, "");
    for (let off = 0; off < r2Hex.length; off += 200) {
      const packetHex = r2Hex.slice(off, off + 200);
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

  async _onEnvelope(env) {
    if (!env || env.kind !== KIND_GIFT_WRAP || typeof env.content !== "string") return;
    for (const peer of this.peers) {
      if (peer.role === this.roleIndex) continue;
      try {
        const ck = await conversationKeyFromSigner({
          skHex: this.roomSeedHex,
          peerPubHex: peer.roomPubHex,
          signer: this.signer
        });
        const plain = await nip44Decrypt(env.content, ck);
        const rumor = JSON.parse(plain);
        if (rumor.trade_id !== this.tradeId) return;
        if (rumor.role !== peer.role) return; // MS-02: bind inner role to authenticated sender key
        if (rumor.role === this.roleIndex) return;
        const payload = rumor.round === "DKG_R2"
          ? { ...rumor.payload, r2Hex: String(rumor.payload && rumor.payload.r2Hex || "") }
          : rumor.payload;
        if (rumor.round === "DKG_R2" && payload.r2Hex.length !== 200) {
          throw new Error("DKG_R2_BAD_PACKET");
        }
        this._put(rumor.round, rumor.role, payload, rumor.attempt || "");
        return;
      } catch (_) {
        // wrong peer key or tampered: try the next peer
      }
    }
  }

  async _persist(step) {
    if (!this.journal) return;
    await this.journal.saveCheckpoint(this.tradeId, step, {
      state: this.state,
      role: this.role,
      groupPubHex: this.groupPubHex,
      keysHex: this.keysHex,
      viewScalarHex: this.viewScalarHex,
      depositAddress: this.depositAddress,
      pinsHex: this.pinsHex,
      idPubHex: this.idPubHex,
      idPrivHex: this.idPrivHex,
      roomSeedHex: this.roomSeedHex,
      roomPubHex: this.roomPubHex
    });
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
      net: 1,
      spendPubHex: this.groupPubHex,
      viewScalarHex: this.viewScalarHex
    });
    this.depositAddress = addr.address;
    this.state = "DKG_FINALIZED";
    await this._persist("DKG_FINALIZED");
    return fin;
  }

  _verifyProposal(p, coalition) {
    if (!p || typeof p.attempt !== "string" || !/^[0-9a-f]{16}$/.test(p.attempt)) {
      throw new Error("PROPOSAL_BAD_ATTEMPT");
    }
    if (!/^[0-9a-f]{64}$/.test(p.msgHex || "")) throw new Error("PROPOSAL_BAD_MSG");
    if (!/^[0-9a-f]{64}$/.test(p.maskHex || "")) throw new Error("PROPOSAL_BAD_MASK");
    if (!/^[0-9a-f]{64}$/.test(p.pseudoHex || "")) throw new Error("PROPOSAL_BAD_PSEUDO");
    if (typeof p.ringHex !== "string" || p.ringHex.length < 8) throw new Error("PROPOSAL_BAD_RING");
    const countHex = p.ringHex.slice(0, 8);
    const count = new DataView(hexToBytes(countHex).buffer).getUint32(0, true);
    if (count < 2 || p.ringHex.length !== 8 + count * 144) throw new Error("PROPOSAL_BAD_RING");
    if (!(Number(p.realIndex) >= 0 && Number(p.realIndex) < count)) throw new Error("PROPOSAL_BAD_INDEX");
    if (BigInt(p.amount) <= 0n) throw new Error("PROPOSAL_BAD_AMOUNT");
    return true;
  }

  /**
   * 2-of-3 signing round. `coalition` is the sorted role index list,
   * e.g. [1, 2] for BUYER + SELLER, [1, 3] or [2, 3] on dispute.
   * The lowest role in the coalition proposes the unsigned tx.
   */
  async runSigning(coalitionInput) {
    const coalition = [...coalitionInput].sort((a, b) => a - b);
    if (!coalition.includes(this.roleIndex)) throw new Error("NOT_IN_COALITION");
    if (coalition.length < 2) throw new Error("SIGNING_BELOW_THRESHOLD");
    if (!this.keysHex) throw new Error("DKG_NOT_FINALIZED");
    this.attach();
    const proposer = coalition[0];
    let attempt;

    if (this.roleIndex === proposer) {
      attempt = randomHex32().slice(0, 16); // random 8-byte nonce per attempt
      const seed = BigInt("0x" + randomHex32().slice(0, 15));
      const ring = await this.signer("TEST_RING", { groupPubHex: this.groupPubHex, seed });
      await this._send(
        "SIGN_PROPOSAL",
        {
          attempt,
          ringHex: ring.ringHex,
          maskHex: ring.maskHex,
          pseudoHex: ring.pseudoHex,
          msgHex: ring.msgHex,
          realIndex: ring.realIndex,
          amount: ring.amount
        },
        attempt
      );
    } else {
      // Any proposal from the proposer carries the attempt epoch.
      await this._waitFor("SIGN_PROPOSAL", [proposer], null);
      attempt = this._anyPayload("SIGN_PROPOSAL", proposer).attempt;
      if (typeof attempt !== "string" || !/^[0-9a-f]{16}$/.test(attempt)) {
        throw new Error("PROPOSAL_BAD_ATTEMPT");
      }
    }
    await this._waitFor("SIGN_PROPOSAL", [proposer], attempt);
    const proposal = this._rolePayload("SIGN_PROPOSAL", proposer, attempt);
    this._verifyProposal(proposal, coalition);
    this.state = "SIGN_PREPROCESS";

    const pre = await this.signer("SIGN_PREPROCESS", {
      keysHex: this.keysHex,
      ringHex: proposal.ringHex,
      realIndex: proposal.realIndex,
      maskHex: proposal.maskHex,
      amount: proposal.amount,
      pseudoHex: proposal.pseudoHex,
      msgHex: proposal.msgHex,
      seedHex: randomHex32()
    });
    this.signHandle = pre.handle;
    await this._send("SIGN_PREPROCESS", { attempt, preprocessHex: pre.preprocessHex }, attempt);
    await this._waitFor("SIGN_PREPROCESS", coalition, attempt);
    const others = coalition
      .filter((r) => r !== this.roleIndex)
      .map((r) => ({ participant: r, bytesHex: this._rolePayload("SIGN_PREPROCESS", r, attempt).preprocessHex }));
    this.state = "SIGN_SHARE";

    const share = await this.signer("SIGN_SHARE", {
      handle: this.signHandle,
      others,
      msgHex: proposal.msgHex
    });
    await this._send("SIGN_SHARE", { attempt, shareHex: share.shareHex }, attempt);
    await this._waitFor("SIGN_SHARE", coalition, attempt);
    const shares = coalition
      .filter((r) => r !== this.roleIndex)
      .map((r) => ({ participant: r, bytesHex: this._rolePayload("SIGN_SHARE", r, attempt).shareHex }));
    this.state = "SIGN_COMPLETE";

    const done = await this.signer("SIGN_COMPLETE", { handle: this.signHandle, shares });
    await this._send("SIGN_COMPLETE", { attempt, sigHex: done.sigHex }, attempt);
    this.state = "COMPLETED";
    await this._persist("COMPLETED");
    return { sigHex: done.sigHex, coalition };
  }

  /**
   * Transaction-level 2-of-3 signing: the coalition proposer builds a real
   * `SignableTransaction` (xmr_build_tx) from an input blob, then every
   * coalition member runs TX_PREPROCESS / TX_SHARE / TX_COMPLETE over the sealed
   * bus and each assembles the signed transaction. All signers must derive the
   * same txid.
   *
   * `inputsHex` comes from the host (live: scanned output + get_outs ring).
   * The local demo/test passes the deterministic `TEST_INPUT` fixture.
   */
  async runTxCeremony({
    coalition: coalitionInput,
    recipient,
    tip = STAGENET_FEE_ADDRESS,
    tipBps = this.tipBps,
    hf = 16,
    net = 1,
    inputsHex,
    ovkHex,
    feePerWeight = 20000,
    feeMask = 10000
  }) {
    const coalition = [...coalitionInput].sort((a, b) => a - b);
    if (!coalition.includes(this.roleIndex)) throw new Error("NOT_IN_COALITION");
    if (coalition.length < 2) throw new Error("SIGNING_BELOW_THRESHOLD");
    if (!this.keysHex || !this.depositAddress) throw new Error("DKG_NOT_FINALIZED");
    if (this.feeRouting === "PROTOCOL" && tip !== STAGENET_FEE_ADDRESS) {
      throw new Error("PROTOCOL_FEE_ADDRESS_MISMATCH");
    }
    if (!/^[0-9a-f]{64}$/i.test(ovkHex || "")) throw new Error("BAD_OVK");
    if (typeof inputsHex !== "string" || inputsHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(inputsHex)) {
      throw new Error("BAD_INPUTS");
    }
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
    const expectedFee = (BigInt(proposal.principal) * BigInt(tipBps)) / 10_000n;
    if (BigInt(proposal.tip || "0") !== expectedFee) throw new Error("TX_PROPOSAL_FEE_AMOUNT_MISMATCH");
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
        feeDestinationKind: this.feeRouting === "ARBITER" ? "Arbiter 50 bps dispute fee" : "Protocol 50 bps fee",
        principal: proposal.principal,
        minerFee: proposal.minerFee,
        txLockDigestHex: proposal.txLockDigestHex
      });
    }
    this.state = "TX_PREPROCESS";

    const pre = await this.signer("TX_PREPROCESS", {
      keysHex: this.keysHex,
      txHex: proposal.txHex,
      txLockDigestHex: proposal.txLockDigestHex || "",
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
    this.state = "TX_SIGNED";
    await this._persist("TX_SIGNED");
    return {
      coalition,
      txidHex: done.txidHex,
      txHex: done.txHex,
      minerFee: proposal.minerFee,
      principal: proposal.principal,
      tip: proposal.tip,
      txKeys: proposal.txKeys,
      txLockDigestHex: proposal.txLockDigestHex,
      depositAddress: this.depositAddress
    };
  }
}

/**
 * Full 3-party ceremony on one device: real per-party DKG (all 3 parties) and
 * a 2-of-3 CLSAG signature (happy path [1,2] or dispute [1,3]/[2,3]).
 * Used by the browser demo button and the Node integration test.
 */
export async function runLocalThreePartyCeremony({ signer, tradeId, coalition = [1, 2], journal = null, log = null }) {
  const bus = new LocalRelayBus();
  const roles = [1, 2, 3];
  const parties = [];
  for (const role of roles) {
    const c = new TradeRoomCeremony({ tradeId, role, signer, transport: bus, journal });
    await c.initRoomKey();
    parties.push(c);
  }
  const peerList = parties.map((c) => ({ role: c.roleIndex, roomPubHex: c.roomPubHex }));
  for (const c of parties) c.setPeers(peerList);

  const dkg = await Promise.all(parties.map((c) => c.runDkg()));
  if (log) log(`DKG finalized: ${dkg.map((d) => d.groupPubHex.slice(0, 16)).join(",")}`);

  const signers = parties.filter((c) => coalition.includes(c.roleIndex));
  const sigs = await Promise.all(signers.map((c) => c.runSigning(coalition)));
  const sigHex = sigs[0].sigHex;
  const allEqual = sigs.every((s) => s.sigHex === sigHex);

  return {
    tradeId,
    groupPubHex: dkg[0].groupPubHex,
    groupPubsAgree: dkg.every((d) => d.groupPubHex === dkg[0].groupPubHex),
    viewScalarsAgree: dkg.every((d) => d.viewScalarHex === dkg[0].viewScalarHex),
    keysLen: dkg[0].keysHex.length / 2,
    sigHex,
    sigHexBytes: hexToBytes(sigHex).length,
    coalition,
    sigsAgree: allEqual,
    parties
  };
}

/**
 * Full local trade-room run: real 3-party wasm DKG, deposit address encoding,
 * transaction build and a transaction-level 2-of-3 signature. The ring is the
 * deterministic TEST_INPUT fixture; live spends pass host-built inputsHex.
 */
export async function runThreePartyTxCeremony({
  signer,
  tradeId,
  coalition = [1, 2],
  recipient,
  tip = STAGENET_FEE_ADDRESS,
  tipBps = PROTOCOL_FEE_BPS_NUM,
  feeRouting = "PROTOCOL",
  inputSeed = 42,
  ovkHex = randomHex32(),
  journal = null,
  onPayoutReview = null,
  transportFactory = null
}) {
  const sharedBus = transportFactory ? null : new LocalRelayBus();
  const parties = [];
  for (const role of [1, 2, 3]) {
    const transport = transportFactory ? transportFactory(role) : sharedBus;
    if (!transport || typeof transport.publish !== "function" || typeof transport.subscribe !== "function") {
      throw new Error("TRANSPORT_UNAVAILABLE");
    }
    const c = new TradeRoomCeremony({ tradeId, role, signer, transport, journal, tipBps, onPayoutReview, feeRouting });
    await c.initRoomKey();
    parties.push(c);
  }
  const peerList = parties.map((c) => ({ role: c.roleIndex, roomPubHex: c.roomPubHex }));
  for (const c of parties) c.setPeers(peerList);

  const dkg = await Promise.all(parties.map((c) => c.runDkg()));
  const groupPubHex = dkg[0].groupPubHex;
  const depositAddress = parties[0].depositAddress;
  const { inputsHex } = await signer("TEST_INPUT", { groupPubHex, seed: inputSeed });

  const signers = parties.filter((c) => coalition.includes(c.roleIndex));
  const signed = await Promise.all(
    signers.map((c) =>
      c.runTxCeremony({ coalition, recipient, tip, tipBps, inputsHex, ovkHex })
    )
  );
  const first = signed[0];
  return {
    tradeId,
    groupPubHex,
    depositAddress,
    depositAddressesAgree: dkg.every((_, i) => parties[i].depositAddress === depositAddress),
    groupPubsAgree: dkg.every((d) => d.groupPubHex === groupPubHex),
    viewScalarsAgree: dkg.every((d) => d.viewScalarHex === dkg[0].viewScalarHex),
    coalition,
    txidHex: first.txidHex,
    txidAgree: signed.every((s) => s.txidHex === first.txidHex),
    txHex: first.txHex,
    txBytes: hexToBytes(first.txHex).length,
    minerFee: first.minerFee,
    principal: first.principal,
    tip: first.tip,
    tipAddress: tip,
    tipBps,
    feeRouting,
    txKeys: first.txKeys,
    txLockDigestHex: first.txLockDigestHex,
    parties
  };
}

/** Back-compat wrapper: local in-memory relay bus unless called with transportFactory. */
export async function runLocalThreePartyTxCeremony(opts) {
  return runThreePartyTxCeremony(opts);
}
