// Trade-room ceremony engine: per-party 2-of-3 DKG + CLSAG over a sealed
// relay bus. Zero NPM. Browser worker and the Node integration test drive the
// same signer ABI (client/lib/signer_abi.mjs).
//
// Envelope: kind 1059 gift-wrap shape, one ["p", peerRoomPub] tag, sealed
// content (see room_seal.mjs). Inner rumor: kind 24200 JSON with tags
// [["d", tradeId], ["round", round], ["from", roleIndex]] and a payload object.
import { bytesToHex, hexToBytes, ed25519GetPublicKey } from "./ed25519.mjs";
import { sealToPeer, openFromPeer } from "./room_seal.mjs";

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
  "SIGN_COMPLETE"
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
  constructor({ tradeId, role, signer, transport, journal = null, tipBps = 0 }) {
    this.tradeId = tradeId;
    this.roleIndex = typeof role === "number" ? role : ROLE_INDEX[role];
    if (!this.roleIndex) throw new Error("BAD_ROLE");
    this.role = ROLE_NAME[this.roleIndex];
    this.signer = signer;
    this.transport = transport;
    this.journal = journal;
    this.tipBps = Number(tipBps || 0);
    if (this.tipBps < 0 || this.tipBps > 250) throw new Error("TIP_BPS_OUT_OF_RANGE");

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
    this.unsubscribe = null;
  }

  async initRoomKey() {
    this.roomSeedHex = randomHex32();
    this.roomPubHex = bytesToHex(await ed25519GetPublicKey(hexToBytes(this.roomSeedHex)));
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

  _put(round, role, payload, attempt = "") {
    const k = this._key(round, role, attempt);
    if (this.received.has(k)) return; // idempotent duplicate
    this.received.set(k, payload);
    const remaining = this.waiters.filter((w) => w.round === round && (w.attempt || "") === attempt);
    for (const w of remaining) {
      const ok = w.roles.every((r) => this.received.has(this._key(round, r, attempt)));
      if (ok) {
        this.waiters = this.waiters.filter((x) => x !== w);
        w.resolve();
      }
    }
  }

  _waitFor(round, roles, attempt = "") {
    return new Promise((resolve) => {
      this.waiters.push({ round, roles, attempt, resolve });
      const ready = roles.every((r) => this.received.has(this._key(round, r, attempt)));
      if (ready) {
        this.waiters = this.waiters.filter((w) => !(w.round === round && (w.attempt || "") === attempt));
        resolve();
      }
    });
  }

  _rolePayload(round, role, attempt = "") {
    return this.received.get(this._key(round, role, attempt));
  }

  async _send(round, payload, attempt = "") {
    this._put(round, this.roleIndex, payload, attempt);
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
    for (const peer of this.peers) {
      if (peer.role === this.roleIndex) continue;
      const content = await sealToPeer({
        plaintext,
        mySeed32: hexToBytes(this.roomSeedHex),
        peerPub32: hexToBytes(peer.roomPubHex),
        info: this._info()
      });
      const outerSeed = hexToBytes(randomHex32());
      const outerPub = bytesToHex(await ed25519GetPublicKey(outerSeed));
      await this.transport.publish({
        kind: KIND_GIFT_WRAP,
        pubkey: outerPub,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["p", peer.roomPubHex]],
        content
      });
    }
    await this._persist(`ROUND_${round}`);
  }

  async _onEnvelope(env) {
    if (!env || env.kind !== KIND_GIFT_WRAP || typeof env.content !== "string") return;
    for (const peer of this.peers) {
      if (peer.role === this.roleIndex) continue;
      try {
        const pt = await openFromPeer({
          sealedB64: env.content,
          mySeed32: hexToBytes(this.roomSeedHex),
          peerPub32: hexToBytes(peer.roomPubHex),
          info: this._info()
        });
        const rumor = JSON.parse(new TextDecoder().decode(pt));
        if (rumor.trade_id !== this.tradeId) return;
        if (rumor.role === this.roleIndex) return;
        this._put(rumor.round, rumor.role, rumor.payload, rumor.attempt || "");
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
    await this._send("DKG_R2", { r2Hex: r2.r2Hex });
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
    this.state = "DKG_FINALIZED";
    await this._persist("DKG_FINALIZED");
    return fin;
  }

  _verifyProposal(p, coalition) {
    if (!p || p.attempt !== coalition.join("-")) throw new Error("PROPOSAL_ATTEMPT_MISMATCH");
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
    const attempt = coalition.join("-");
    const proposer = coalition[0];

    if (this.roleIndex === proposer) {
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
