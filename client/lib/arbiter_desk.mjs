// Remote Slot #3 arbiter desk and live 3-party trade-room helpers. Lazy-loaded by app.js/portal.
import { bytesToHex, sha256, utf8Bytes } from "./ed25519.mjs";
import {
  PROTOCOL_FEE_ADDRESS,
  PROTOCOL_FEE_BPS_NUM,
  MAINNET_FEE_ADDRESS,
  canonicalTradeContract,
  verifyTradeContract,
  tradeContractDigestHex,
  isDualDepositContract,
  canonicalAnyTradeContract,
  anyTradeContractDigestHex,
  verifyAnyTradeContract,
  computeDualDepositEscrow,
  paymentWindowSec,
  canOpenRefundDispute
} from "./protocol.mjs";
import { verifyProtocolPaymentPayload } from "./receipt.mjs";
import { NostrRelayClient, signNostrEvent, verifyNostrEvent } from "./nostr_transport.mjs";
import { conversationKeyFromSigner, encrypt as nip44Encrypt, decrypt as nip44Decrypt } from "./nip44.mjs";
import { TradeRoomCeremony } from "./trade_room.mjs";

export const INVITE_FORMAT = "monerosouk-trade-invite-v1";
export const DISPUTE_FORMAT = "monerosouk-trade-dispute-v1";
export const ACCEPT_FORMAT = "monerosouk-trade-accept-v1";
export const DESK_BACKUP_FORMAT = "monerosouk-arbiter-desk-backup-v1";
export const CONTRACT_PROPOSAL_FORMAT = "monerosouk-contract-proposal-v1";
export const CONTRACT_SIGNED_FORMAT = "monerosouk-contract-signed-v1";
export const RULING_FORMAT = "monerosouk-arbiter-ruling-v1";
export const RULING_PLAN_KINDS = ["DISPUTE_BUYER_WINS", "DISPUTE_SELLER_WINS", "RETURN_DEPOSITS"];
export const DECLINE_FORMAT = "monerosouk-trade-decline-v1";

function randomHex(n = 32) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return bytesToHex(b);
}

async function roomPub(signer, seedHex) {
  return String((await signer("SECP_XONLY_PUB", { skHex: seedHex })).pubHex).toLowerCase();
}

function getLocalRoomSeed(activeTrade) {
  return activeTrade.localRoomSeedHex || activeTrade.ephemeralRoomSeedHex || "";
}

async function sendKind1059({ to, type, body, fromSeedHex, signer, relayClient }) {
  if (!/^[0-9a-f]{64}$/i.test(String(to || ""))) throw new Error("BAD_KIND1059_RECIPIENT");
  const ck = await conversationKeyFromSigner({ skHex: fromSeedHex, peerPubHex: to, signer });
  const content = await nip44Encrypt(JSON.stringify({ ...body, type }), ck);
  const event = await signNostrEvent({
    event: { kind: 1059, tags: [["p", to]], content },
    skHex: fromSeedHex,
    signer
  });
  const res = await relayClient.publish(event);
  return { event, relaysSent: res ? res.relaysSent : 1, relaysTotal: res ? res.relaysTotal : 1 };
}

const DISPUTE_CANONICAL_FIELDS = [
  "format", "type", "trade_id", "contract", "contractSignatures", "contractDigestHex",
  "disputedByRole", "disputedByNostrPub", "requestedAt", "depositTxid", "buyerDepositTxid",
  "payoutRecipient", "principal", "feeAddress", "requestKind", "tradeState"
];

function hexBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
    throw new Error("BAD_HEX_INPUT");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export async function deriveDeterministicEscrowOvkHex({ contractDigestHex, viewScalarHex }) {
  const cd = String(contractDigestHex || "").toLowerCase();
  const vs = String(viewScalarHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cd) || !/^[0-9a-f]{64}$/.test(vs)) {
    throw new Error("OVK_DERIVATION_INPUT_INVALID");
  }
  return bytesToHex(await sha256(utf8Bytes(`monerosouk-escrow-ovk-v1|${cd}|${vs}`)));
}

export async function computeOvkHashHex(ovkHex) {
  const clean = String(ovkHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("BAD_OVK_HEX");
  return bytesToHex(await sha256(utf8Bytes(`monerosouk-ovk-hash-v1|${clean}`)));
}

export async function computeDepositSetDigest(inputsHex) {
  const buf = hexBytes(inputsHex);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  if (buf.length < 4) throw new Error("BAD_DEPOSIT_INPUTS");
  const n = dv.getUint32(0, true);
  if (n < 1 || n > 8) throw new Error("BAD_DEPOSIT_INPUTS");
  let off = 4;
  const utxos = [];
  for (let i = 0; i < n; i++) {
    if (off + 4 > buf.length) throw new Error("BAD_DEPOSIT_INPUTS");
    const count = dv.getUint32(off, true);
    off += 4;
    if (count < 1 || count > 20 || off + count * 72 + 76 > buf.length) throw new Error("BAD_DEPOSIT_INPUTS");
    const ringStart = off;
    off += count * 72;
    const realIndex = dv.getUint32(off, true);
    if (realIndex >= count) throw new Error("BAD_DEPOSIT_INPUTS");
    const memberOff = ringStart + realIndex * 72;
    const globalPos = dv.getBigUint64(memberOff, true);
    const realKey = bytesToHex(buf.subarray(memberOff + 8, memberOff + 40));
    const realCom = bytesToHex(buf.subarray(memberOff + 40, memberOff + 72));
    off += 4 + 32 + 32;
    const amt = dv.getBigUint64(off, true);
    off += 8;
    utxos.push(`${globalPos.toString()}:${realKey}:${realCom}:${amt.toString()}`);
  }
  if (off !== buf.length) throw new Error("BAD_DEPOSIT_INPUTS");
  utxos.sort();
  return bytesToHex(await sha256(utf8Bytes(`monerosouk-deposit-set-v1|${utxos.join(",")}`)));
}

export function canonicalRulingBody(ruling) {
  if (!ruling || typeof ruling !== "object") throw new Error("BAD_ARBITER_RULING");
  const coal = Array.isArray(ruling.coalition)
    ? [...new Set(ruling.coalition.map(Number))].sort((a, b) => a - b)
    : [];
  return {
    format: RULING_FORMAT,
    tradeId: String(ruling.tradeId || ""),
    contractDigestHex: String(ruling.contractDigestHex || "").toLowerCase(),
    winnerRole: Number(ruling.winnerRole || 0),
    planKind: String(ruling.planKind || ""),
    coalition: coal,
    groupPubHex: String(ruling.groupPubHex || "").toLowerCase(),
    depositAddress: String(ruling.depositAddress || ""),
    ovkHash: String(ruling.ovkHash || "").toLowerCase(),
    depositSetDigest: String(ruling.depositSetDigest || "").toLowerCase(),
    primaryRecipient: String(ruling.primaryRecipient || ""),
    secondaryRecipient: String(ruling.secondaryRecipient || ""),
    secondaryAmount: String(ruling.secondaryAmount || "0"),
    feeAddress: String(ruling.feeAddress || ""),
    feeBps: Number(ruling.feeBps || 0),
    feeBaseAmount: String(ruling.feeBaseAmount || "0"),
    arbiterNostrPub: String(ruling.arbiterNostrPub || "").toLowerCase(),
    issuedAt: Number(ruling.issuedAt || 0)
  };
}

export async function signArbiterRuling({
  tradeId,
  contractDigestHex,
  winnerRole,
  planKind = null,
  plan,
  groupPubHex,
  depositAddress,
  ovkHex = null,
  ovkHash = null,
  depositInputsHex = null,
  depositSetDigest = null,
  arbiterNostrPub,
  skHex = null,
  signDigest = null,
  authSigner = null,
  signer,
  issuedAt = Math.floor(Date.now() / 1000)
}) {
  const win = Number(winnerRole);
  if (![1, 2].includes(win)) throw new Error("BAD_RULING_WINNER");
  const resolvedKind = planKind || (win === 2 ? "DISPUTE_SELLER_WINS" : "DISPUTE_BUYER_WINS");
  if (!RULING_PLAN_KINDS.includes(resolvedKind)) {
    throw new Error("BAD_RULING_PLAN_KIND");
  }
  const expectedCoal = [win, 3];
  const resolvedOvkHash = ovkHash || (ovkHex ? await computeOvkHashHex(ovkHex) : "");
  const resolvedSetDigest = depositSetDigest || (depositInputsHex ? await computeDepositSetDigest(depositInputsHex) : "");
  if (!/^[0-9a-f]{64}$/i.test(String(groupPubHex || ""))) throw new Error("RULING_GROUP_PUB_REQUIRED");
  if (!depositAddress) throw new Error("RULING_DEPOSIT_ADDRESS_REQUIRED");
  if (!/^[0-9a-f]{64}$/i.test(resolvedOvkHash)) throw new Error("RULING_OVK_HASH_REQUIRED");
  if (!/^[0-9a-f]{64}$/i.test(resolvedSetDigest)) throw new Error("RULING_DEPOSIT_SET_REQUIRED");

  const body = canonicalRulingBody({
    tradeId,
    contractDigestHex,
    winnerRole: win,
    planKind: resolvedKind,
    coalition: plan && Array.isArray(plan.coalition) ? plan.coalition : expectedCoal,
    groupPubHex,
    depositAddress,
    ovkHash: resolvedOvkHash,
    depositSetDigest: resolvedSetDigest,
    primaryRecipient: plan.primaryRecipient || plan.recipient || "",
    secondaryRecipient: plan.secondaryRecipient || "",
    secondaryAmount: String(plan.secondaryAmount || "0"),
    feeAddress: plan.feeAddress || "",
    feeBps: Number(plan.feeBps || 0),
    feeBaseAmount: String(plan.feeBaseAmount || "0"),
    arbiterNostrPub,
    issuedAt
  });
  const rulingDigestHex = bytesToHex(await sha256(utf8Bytes(JSON.stringify(body))));
  let rulingSignature;
  if (typeof signDigest === "function") {
    rulingSignature = await signDigest(rulingDigestHex);
  } else if (authSigner && typeof authSigner.signDigest === "function") {
    rulingSignature = await authSigner.signDigest(rulingDigestHex);
  } else if (/^[0-9a-f]{64}$/i.test(String(skHex || ""))) {
    rulingSignature = (await signer("BIP340_SIGN", { skHex, msgHex: rulingDigestHex, auxHex: randomHex(32) })).sigHex;
  } else if (authSigner && typeof authSigner.signEvent === "function") {
    const rulingEvent = await authSigner.signEvent({
      kind: 38386,
      created_at: body.issuedAt,
      tags: [["t", "monerosouk-v1"], ["d", `monerosouk-v1:ruling:${body.tradeId}:${rulingDigestHex}`]],
      content: rulingDigestHex
    });
    return { ...body, rulingDigestHex, rulingSignature: String(rulingEvent.sig || "").toLowerCase(), rulingEvent };
  } else {
    throw new Error("RULING_SIGNER_REQUIRED");
  }
  return { ...body, rulingDigestHex, rulingSignature };
}

export async function verifyArbiterRuling({
  ruling,
  contract,
  contractDigestHex,
  plan = null,
  expectedPlanKind = null,
  groupPubHex = null,
  depositAddress = null,
  ovkHex = null,
  depositInputsHex = null,
  signer
}) {
  if (!ruling || typeof ruling !== "object" || ruling.format !== RULING_FORMAT) {
    throw new Error("ARBITER_RULING_REQUIRED");
  }
  const body = canonicalRulingBody(ruling);
  if (body.tradeId !== String(contract.tradeId)) throw new Error("RULING_TRADE_ID_MISMATCH");
  if (body.contractDigestHex !== String(contractDigestHex || "").toLowerCase()) throw new Error("RULING_CONTRACT_MISMATCH");
  if (body.arbiterNostrPub !== String(contract.arbiterNostrPub || "").toLowerCase()) throw new Error("RULING_ARBITER_MISMATCH");
  if (![1, 2].includes(body.winnerRole)) throw new Error("BAD_RULING_WINNER");
  const wantKind = body.planKind === "RETURN_DEPOSITS" ? body.planKind : body.winnerRole === 2 ? "DISPUTE_SELLER_WINS" : "DISPUTE_BUYER_WINS";
  const wantCoal = [body.winnerRole, 3];
  if (body.planKind !== wantKind) throw new Error("RULING_PLAN_MISMATCH");
  if (expectedPlanKind && body.planKind !== expectedPlanKind) throw new Error("RULING_PLAN_MISMATCH");
  if (JSON.stringify(body.coalition) !== JSON.stringify(wantCoal)) throw new Error("RULING_COALITION_MISMATCH");
  if (!/^[0-9a-f]{64}$/.test(body.groupPubHex) || !body.depositAddress) throw new Error("RULING_CEREMONY_MISSING");
  if (!/^[0-9a-f]{64}$/.test(body.ovkHash) || !/^[0-9a-f]{64}$/.test(body.depositSetDigest)) {
    throw new Error("RULING_BINDING_MISSING");
  }
  if (groupPubHex && body.groupPubHex !== String(groupPubHex).toLowerCase()) throw new Error("RULING_GROUP_PUB_MISMATCH");
  if (depositAddress && body.depositAddress !== String(depositAddress)) throw new Error("RULING_DEPOSIT_ADDRESS_MISMATCH");
  if (ovkHex && body.ovkHash !== (await computeOvkHashHex(ovkHex))) throw new Error("RULING_OVK_MISMATCH");
  if (depositInputsHex && body.depositSetDigest !== (await computeDepositSetDigest(depositInputsHex))) {
    throw new Error("RULING_DEPOSIT_SET_MISMATCH");
  }
  if (plan) {
    if (Array.isArray(plan.coalition) && JSON.stringify([...plan.coalition].sort((a, b) => a - b)) !== JSON.stringify(body.coalition)) {
      throw new Error("RULING_PLAN_MISMATCH");
    }
    if (body.primaryRecipient !== String(plan.primaryRecipient || plan.recipient || "")) throw new Error("RULING_PLAN_MISMATCH");
    if (body.secondaryRecipient !== String(plan.secondaryRecipient || "")) throw new Error("RULING_PLAN_MISMATCH");
    if (body.secondaryAmount !== String(plan.secondaryAmount || "0")) throw new Error("RULING_PLAN_MISMATCH");
    if (body.feeAddress !== String(plan.feeAddress || "")) throw new Error("RULING_PLAN_MISMATCH");
    if (body.feeBps !== Number(plan.feeBps || 0)) throw new Error("RULING_PLAN_MISMATCH");
    if (body.feeBaseAmount !== String(plan.feeBaseAmount || "0")) throw new Error("RULING_PLAN_MISMATCH");
  }
  const expectedDigest = bytesToHex(await sha256(utf8Bytes(JSON.stringify(body))));
  if (String(ruling.rulingDigestHex || "").toLowerCase() !== expectedDigest) throw new Error("BAD_RULING_DIGEST");
  if (ruling.rulingEvent && typeof ruling.rulingEvent === "object") {
    const ev = ruling.rulingEvent;
    if (String(ev.pubkey || "").toLowerCase() !== body.arbiterNostrPub) throw new Error("BAD_RULING_SIGNATURE");
    if (Number(ev.kind) !== 38386 || String(ev.content || "").toLowerCase() !== expectedDigest) {
      throw new Error("BAD_RULING_DIGEST");
    }
    if (!(await verifyNostrEvent(ev, signer))) throw new Error("BAD_RULING_SIGNATURE");
    return { ...body, rulingDigestHex: expectedDigest };
  }
  if (!/^[0-9a-f]{128}$/i.test(String(ruling.rulingSignature || ""))) throw new Error("BAD_RULING_SIGNATURE");
  const ok = await signer("BIP340_VERIFY", {
    pubHex: body.arbiterNostrPub,
    msgHex: expectedDigest,
    sigHex: String(ruling.rulingSignature).toLowerCase()
  });
  if (!ok || !ok.valid) throw new Error("BAD_RULING_SIGNATURE");
  return { ...body, rulingDigestHex: expectedDigest };
}

function canonicalDisputeBody(ticket) {
  const out = {};
  for (const k of DISPUTE_CANONICAL_FIELDS) {
    if (k in ticket) out[k] = ticket[k];
  }
  return out;
}


export async function publishArbiterRuling({
  ruling,
  contract,
  authSigner = null,
  arbiterSkHex = null,
  signer = null,
  relayClient
}) {
  if (!ruling || ruling.format !== RULING_FORMAT) throw new Error("ARBITER_RULING_REQUIRED");
  if (!contract || !relayClient) throw new Error("RULING_DELIVERY_ARGS_REQUIRED");
  const targets = [...new Set([contract.buyerRoomPubHex, contract.sellerRoomPubHex]
    .map((p) => String(p || "").toLowerCase())
    .filter((p) => /^[0-9a-f]{64}$/.test(p)))];
  let relaysSent = 0;
  for (const peerPub of targets) {
    let ev;
    if (authSigner && typeof authSigner.nip44Encrypt === "function" && typeof authSigner.signEvent === "function") {
      const content = await authSigner.nip44Encrypt(peerPub, JSON.stringify(ruling));
      ev = await authSigner.signEvent({
        kind: 1059,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["p", peerPub]],
        content
      });
    } else if (arbiterSkHex && signer) {
      const ck = await conversationKeyFromSigner({ skHex: arbiterSkHex, peerPubHex: peerPub, signer });
      ev = await signNostrEvent({
        event: { kind: 1059, tags: [["p", peerPub]], content: await nip44Encrypt(JSON.stringify(ruling), ck) },
        skHex: arbiterSkHex,
        signer
      });
    } else {
      throw new Error("RULING_SIGNER_REQUIRED");
    }
    const pub = await relayClient.publish(ev);
    relaysSent += Number(pub?.relaysSent || 0);
  }
  return { ruling, targets, relaysSent };
}

export function subscribeArbiterRuling({
  client,
  tradeId,
  localRoomSeedHex,
  localRoomPubHex,
  contract,
  contractDigestHex,
  groupPubHex = null,
  depositAddress = null,
  ovkHex = null,
  depositInputsHex = null,
  signer,
  onRuling
}) {
  const expectedArbiter = String(contract?.arbiterNostrPub || "").toLowerCase();
  return client.subscribe(localRoomPubHex, async (ev) => {
    if (!ev || ev.kind !== 1059 || String(ev.pubkey || "").toLowerCase() !== expectedArbiter) return false;
    try {
      if (!(await verifyNostrEvent(ev, signer))) return false;
      const ck = await conversationKeyFromSigner({ skHex: localRoomSeedHex, peerPubHex: expectedArbiter, signer });
      const msg = JSON.parse(await nip44Decrypt(ev.content, ck));
      if (!msg || msg.format !== RULING_FORMAT || String(msg.tradeId) !== String(tradeId)) return false;
      await verifyArbiterRuling({
        ruling: msg,
        contract,
        contractDigestHex,
        groupPubHex,
        depositAddress,
        ovkHex,
        depositInputsHex,
        signer
      });
      if (typeof onRuling === "function") onRuling(msg);
      return true;
    } catch (_) {
      return false;
    }
  }, {
    filter: { kinds: [1059], "#p": [localRoomPubHex], limit: 20 },
    subId: `ruling-${String(tradeId).slice(0, 12)}`,
    verifyEvent: (ev) => verifyNostrEvent(ev, signer)
  });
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

export function serializeCeremony(ceremony) {
  return {
    role: ceremony.role,
    roleIndex: ceremony.roleIndex,
    state: ceremony.state,
    groupPubHex: ceremony.groupPubHex,
    viewScalarHex: ceremony.viewScalarHex,
    depositAddress: ceremony.depositAddress,
    depositReady: Boolean(ceremony.depositReady),
    keysHex: ceremony.keysHex,
    peers: ceremony.peers || [],
    roomPubHex: ceremony.roomPubHex,
    contractDigestHex: ceremony.contractDigestHex || null
  };
}

export function hydrateCeremony({ activeTrade, signer, transport, onPayoutReview = null, journal = null }) {
  const c = activeTrade && activeTrade.ceremony;
  if (!c) throw new Error("TRADE_ROOM_NOT_READY");
  if (typeof c.runTxCeremony === "function") {
    if (typeof onPayoutReview === "function" && !c.onPayoutReview) c.onPayoutReview = onPayoutReview;
    return c;
  }
  const seed = getLocalRoomSeed(activeTrade);
  if (!/^[0-9a-f]{64}$/i.test(seed)) throw new Error("TRADE_ROOM_NOT_READY");
  const inst = new TradeRoomCeremony({
    tradeId: activeTrade.tradeId,
    role: c.roleIndex || c.role,
    signer,
    transport,
    feeRouting: activeTrade.feeRouting === "ARBITER" ? "ARBITER" : "PROTOCOL",
    contractDigestHex: activeTrade.contractDigestHex || c.contractDigestHex || null,
    onPayoutReview,
    journal
  });
  inst.roomSeedHex = seed;
  inst.roomPubHex = c.roomPubHex || activeTrade.localRoomPubHex || null;
  inst.keysHex = c.keysHex || null;
  inst.groupPubHex = c.groupPubHex || null;
  inst.viewScalarHex = c.viewScalarHex || null;
  inst.depositAddress = c.depositAddress || null;
  inst.depositReady = Boolean(c.depositReady);
  inst.state = c.state || "OFFER_ACCEPTED";
  if (Array.isArray(c.peers) && c.peers.length) inst.setPeers(c.peers);
  return inst;
}

function canonicalBucketInProposal(b) {
  if (!b || typeof b !== "object") return null;
  const nc = b.nameCommitment && typeof b.nameCommitment === "object" ? {
    format: String(b.nameCommitment.format || ""),
    ...(b.nameCommitment.version ? { version: Number(b.nameCommitment.version) } : {}),
    commitmentHex: String(b.nameCommitment.commitmentHex || "").toLowerCase(),
    saltHex: String(b.nameCommitment.saltHex || "").toLowerCase(),
    committedAt: Number(b.nameCommitment.committedAt || 0),
    tokenCount: Number(b.nameCommitment.tokenCount || 1)
  } : null;
  return {
    railId: String(b.railId || ""),
    currency: String(b.currency || "").toUpperCase(),
    requiresNameMatch: Boolean(b.requiresNameMatch),
    committedHolderName: b.committedHolderName ? String(b.committedHolderName) : null,
    accountDetails: String(b.accountDetails || ""),
    addressNote: b.addressNote ? String(b.addressNote) : null,
    commitmentHex: b.commitmentHex ? String(b.commitmentHex).toLowerCase() : null,
    ...(b.accountCommitmentHex ? { accountCommitmentHex: String(b.accountCommitmentHex).toLowerCase() } : {}),
    nameCommitment: nc
  };
}

function canonicalProposalCore(p) {
  return {
    format: CONTRACT_PROPOSAL_FORMAT,
    tradeId: String(p.tradeId || ""),
    offerEventId: String(p.offerEventId || ""),
    offerId: String(p.offerId || ""),
    initiatorRole: Number(p.initiatorRole || 0),
    initiatorNostrPub: String(p.initiatorNostrPub || "").toLowerCase(),
    initiatorRoomPubHex: String(p.initiatorRoomPubHex || "").toLowerCase(),
    initiatorAddress: String(p.initiatorAddress || ""),
    arbiterNostrPub: String(p.arbiterNostrPub || "").toLowerCase(),
    arbiterFeeAddress: String(p.arbiterFeeAddress || PROTOCOL_FEE_ADDRESS),
    amountAtomic: String(p.amountAtomic || "0"),
    feeBps: Number(p.feeBps || PROTOCOL_FEE_BPS_NUM),
    protocolFeeAddress: String(p.protocolFeeAddress || PROTOCOL_FEE_ADDRESS),
    paymentWindowSec: Number(p.paymentWindowSec || 5400),
    depositBps: Number(p.depositBps ?? 1500),
    isTier0: Boolean(p.isTier0),
    currency: String(p.currency || "USD").toUpperCase(),
    railName: String(p.railName || ""),
    ...(p.baseFiat != null ? { baseFiat: Number(p.baseFiat) } : {}),
    fiatAmount: Number(p.fiatAmount || 0),
    takerCommitWindowMins: Number(p.takerCommitWindowMins || 60),
    initiatorBucketPayload: canonicalBucketInProposal(p.initiatorBucketPayload)
  };
}

export async function buildContractProposal({ activeTrade, nostrPubHex, signer, signDigest = null }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!/^[0-9a-f]{64}$/i.test(String(nostrPubHex || ""))) throw new Error("NOSTR_IDENTITY_NOT_READY");
  let localSeed = getLocalRoomSeed(activeTrade);
  if (!localSeed) localSeed = randomHex(32);
  activeTrade.localRoomSeedHex = localSeed;
  const localPub = await roomPub(signer, localSeed);
  activeTrade.localRoomPubHex = localPub;
  const localRole = activeTrade.ceremony?.roleIndex || activeTrade.roleIndex;
  if (localRole !== 1 && localRole !== 2) throw new Error("BAD_LOCAL_ROLE");
  const proposal = {
    format: CONTRACT_PROPOSAL_FORMAT,
    tradeId: String(activeTrade.tradeId),
    offerEventId: String(activeTrade.offerEventId || activeTrade.tradeId),
    offerId: String(activeTrade.offerId || activeTrade.offerEventId || ""),
    offerGroupId: activeTrade.offerGroupId ? String(activeTrade.offerGroupId) : null,
    initiatorRole: localRole,
    initiatorNostrPub: String(nostrPubHex).toLowerCase(),
    initiatorRoomPubHex: localPub,
    initiatorAddress: String(activeTrade.receiveAddress || ""),
    arbiterNostrPub: String(activeTrade.arbiterPubHex || "").toLowerCase(),
    arbiterFeeAddress: String(activeTrade.arbiterFeeAddress || PROTOCOL_FEE_ADDRESS),
    amountAtomic: String(activeTrade.principalPiconero || "0"),
    feeBps: PROTOCOL_FEE_BPS_NUM,
    protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
    paymentWindowSec: paymentWindowSec(activeTrade),
    currency: String(activeTrade.code || "USD").toUpperCase(),
    railName: String(activeTrade.rail?.name || activeTrade.rail || ""),
    ...(activeTrade.baseFiat != null ? { baseFiat: Number(activeTrade.baseFiat) } : {}),
    fiatAmount: Number(activeTrade.jitter?.exactAmountToSend || 0),
    takerCommitWindowMins: Number(activeTrade.takerCommitWindowMins || 60),
    initiatorBucketPayload: activeTrade.protocolBucketPayload || null
  };
  if (activeTrade.depositBps != null || activeTrade.isTier0 != null) {
    proposal.depositBps = Number(activeTrade.depositBps || 1500);
    proposal.isTier0 = Boolean(activeTrade.isTier0);
  }
  const proposalDigestHex = bytesToHex(await sha256(utf8Bytes(JSON.stringify(canonicalProposalCore(proposal)))));
  proposal.proposalDigestHex = proposalDigestHex;
  if (typeof signDigest === "function") {
    proposal.proposalSigHex = await signDigest(proposalDigestHex);
  }
  activeTrade.outboundPacket = proposal;
  return proposal;
}

export async function verifyContractProposal({ packet, signer, requireSignature = true }) {
  if (!packet || packet.format !== CONTRACT_PROPOSAL_FORMAT) throw new Error("BAD_PROPOSAL_FORMAT");
  const core = canonicalProposalCore(packet);
  if (!core.tradeId || core.tradeId.length > 64) throw new Error("BAD_PROPOSAL_TRADE_ID");
  if (![1, 2].includes(core.initiatorRole)) throw new Error("BAD_PROPOSAL_ROLE");
  if (!/^[0-9a-f]{64}$/.test(core.initiatorNostrPub) || !/^[0-9a-f]{64}$/.test(core.initiatorRoomPubHex)) {
    throw new Error("BAD_PROPOSAL_PUBKEY");
  }
  if (!/^\d{1,20}$/.test(core.amountAtomic) || BigInt(core.amountAtomic) <= 0n) throw new Error("BAD_PROPOSAL_AMOUNT");
  if (core.baseFiat != null && (!Number.isFinite(core.baseFiat) || core.baseFiat <= 0)) throw new Error("BAD_PROPOSAL_FIAT");
  const addrOk = await signer("VALIDATE_ADDRESS", { net: 0, address: core.initiatorAddress });
  if (!addrOk || !addrOk.valid) throw new Error("BAD_PROPOSAL_ADDRESS");
  const digestHex = bytesToHex(await sha256(utf8Bytes(JSON.stringify(core))));
  const sigHex = String(packet.proposalSigHex || "").toLowerCase();
  if (requireSignature || sigHex) {
    if (!/^[0-9a-f]{128}$/.test(sigHex)) throw new Error("MISSING_PROPOSAL_SIGNATURE");
    const ok = await signer("BIP340_VERIFY", { pubHex: core.initiatorNostrPub, msgHex: digestHex, sigHex });
    if (!ok || !ok.valid) throw new Error("BAD_PROPOSAL_SIGNATURE");
  }
  const verifiedBucket = core.initiatorBucketPayload
    ? await verifyProtocolPaymentPayload(core.initiatorBucketPayload)
    : null;
  return { core, digestHex, verifiedBucket };
}

export async function wrapGiftPacket({ payload, toPubHex, signer }) {
  const dest = String(toPubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(dest)) throw new Error("BAD_GIFT_RECIPIENT");
  const outerSeedHex = randomHex(32);
  const ck = await conversationKeyFromSigner({ skHex: outerSeedHex, peerPubHex: dest, signer });
  const content = await nip44Encrypt(JSON.stringify(payload), ck);
  return signNostrEvent({
    event: { kind: 1059, tags: [["p", dest]], content },
    skHex: outerSeedHex,
    signer
  });
}

export async function prepareTradeRoom({ activeTrade, signer, relays = [], transport = null }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!activeTrade.contract || !activeTrade.contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
  if (!/^[0-9a-f]{64}$/i.test(String(activeTrade.contract.arbiterNostrPub || ""))) throw new Error("MISSING_ARBITER_PUBKEY");
  if (!transport && !relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  const verified = await verifyAnyTradeContract({ contract: activeTrade.contract, signatures: activeTrade.contractSignatures, signer });
  const contract = verified.contract;
  const localRole = activeTrade.ceremony?.roleIndex || activeTrade.roleIndex;
  if (localRole !== 1 && localRole !== 2) throw new Error("BAD_LOCAL_ROLE");
  let localSeed = getLocalRoomSeed(activeTrade);
  if (!localSeed) { localSeed = randomHex(32); activeTrade.localRoomSeedHex = localSeed; }
  const localPub = await roomPub(signer, localSeed);
  const expectedLocalPub = localRole === 1 ? contract.buyerRoomPubHex : contract.sellerRoomPubHex;
  if (localPub !== expectedLocalPub) throw new Error("ROOM_PUBKEY_CONTRACT_MISMATCH");
  activeTrade.localRoomPubHex = localPub;
  activeTrade.buyerRoomPubHex = contract.buyerRoomPubHex;
  activeTrade.sellerRoomPubHex = contract.sellerRoomPubHex;
  activeTrade.contractDigestHex = verified.digestHex;
  const invite = buildTradeInvite({
    tradeId: activeTrade.tradeId,
    contract,
    contractSignatures: activeTrade.contractSignatures
  });
  const client = transport || new NostrRelayClient({ relays });
  try {
    const sent = await sendKind1059({
      to: contract.arbiterNostrPub,
      type: "trade-invite",
      body: invite,
      fromSeedHex: localSeed,
      signer,
      relayClient: client
    });
    return { localRole, buyerRoomPubHex: contract.buyerRoomPubHex, sellerRoomPubHex: contract.sellerRoomPubHex, inviteEventId: sent.event.id, relaysSent: sent.relaysSent };
  } finally {
    if (!transport) client.close();
  }
}

export async function waitForArbiterAccept({
  client,
  tradeId,
  localRoomSeedHex,
  localRoomPubHex,
  expectedArbiterPubHex,
  contractDigestHex = null,
  signer,
  attempts = 20
}) {
  const wantArbiter = String(expectedArbiterPubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(wantArbiter)) throw new Error("EXPECTED_ARBITER_PUBKEY_REQUIRED");
  for (let i = 0; i < attempts; i++) {
    const events = await client.queryOnce({
      filter: { kinds: [1059], authors: [wantArbiter], "#p": [localRoomPubHex], limit: 50 },
      timeoutMs: 1200
    });
    for (const ev of events) {
      try {
        if (!ev || String(ev.pubkey || "").toLowerCase() !== wantArbiter) continue;
        if (!(await verifyNostrEvent(ev, signer))) continue;
        const ck = await conversationKeyFromSigner({ skHex: localRoomSeedHex, peerPubHex: wantArbiter, signer });
        const msg = JSON.parse(await nip44Decrypt(ev.content, ck));
        if ((msg.type === "trade-accept" || msg.format === ACCEPT_FORMAT)
          && msg.trade_id === tradeId
          && (!contractDigestHex || msg.contractDigestHex === contractDigestHex)
          && /^[0-9a-f]{64}$/i.test(msg.arbiterRoomPubHex || "")) {
          return String(msg.arbiterRoomPubHex).toLowerCase();
        }
      } catch (_) {}
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("ARBITER_ACCEPT_TIMEOUT");
}

export async function completeAndRunLiveDkg({
  activeTrade,
  packet,
  nostrPubHex,
  signDigest,
  signer,
  relays = [],
  transport = null,
  journal = null,
  onContractAccepted = null
}) {
  if (!activeTrade || !packet || typeof packet !== "object") throw new Error("BAD_HANDSHAKE_PACKET");
  if (typeof signDigest !== "function") throw new Error("SIGN_DIGEST_REQUIRED");
  if (!/^[0-9a-f]{64}$/i.test(String(nostrPubHex || ""))) throw new Error("NOSTR_IDENTITY_NOT_READY");
  const localRole = activeTrade.ceremony?.roleIndex || activeTrade.roleIndex;
  if (localRole !== 1 && localRole !== 2) throw new Error("BAD_LOCAL_ROLE");
  let localSeed = getLocalRoomSeed(activeTrade);
  if (!localSeed) { localSeed = randomHex(32); activeTrade.localRoomSeedHex = localSeed; }
  const localPub = await roomPub(signer, localSeed);
  activeTrade.localRoomPubHex = localPub;
  const roleKey = localRole === 1 ? "buyer" : "seller";

  let contract;
  let signatures;
  if (packet.format === CONTRACT_PROPOSAL_FORMAT) {
    if (Number(packet.initiatorRole) === localRole) throw new Error("SAME_ROLE_HANDSHAKE");
    if (activeTrade.tradeId && String(packet.tradeId || "") !== String(activeTrade.tradeId)) {
      throw new Error("PROPOSAL_TRADE_ID_MISMATCH");
    }
    const wantArbPub = String(activeTrade.arbiterPubHex || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(wantArbPub)) throw new Error("LOCAL_ARBITER_REQUIRED");
    if (String(packet.arbiterNostrPub || "").toLowerCase() !== wantArbPub) {
      throw new Error("PROPOSAL_ARBITER_MISMATCH");
    }
    if (String(packet.initiatorNostrPub || "").toLowerCase() === wantArbPub || String(nostrPubHex).toLowerCase() === wantArbPub) {
      throw new Error("PROPOSAL_ARBITER_SELF_DEALING");
    }
    const wantArbFee = String(activeTrade.arbiterFeeAddress || PROTOCOL_FEE_ADDRESS);
    if (packet.arbiterFeeAddress && String(packet.arbiterFeeAddress) !== wantArbFee) {
      throw new Error("PROPOSAL_ARBITER_FEE_MISMATCH");
    }
    const { core: pCore } = await verifyContractProposal({ packet, signer, requireSignature: true });
    if (activeTrade.principalPiconero && String(pCore.amountAtomic) !== String(activeTrade.principalPiconero)) {
      throw new Error("PROPOSAL_AMOUNT_MISMATCH");
    }
    const buyerIsLocal = localRole === 1;
    const rawContract = {
      tradeId: activeTrade.tradeId || pCore.tradeId,
      offerEventId: activeTrade.offerEventId || pCore.offerEventId || activeTrade.tradeId || pCore.tradeId,
      buyerNostrPub: buyerIsLocal ? nostrPubHex : pCore.initiatorNostrPub,
      sellerNostrPub: buyerIsLocal ? pCore.initiatorNostrPub : nostrPubHex,
      arbiterNostrPub: wantArbPub,
      buyerRoomPubHex: buyerIsLocal ? localPub : pCore.initiatorRoomPubHex,
      sellerRoomPubHex: buyerIsLocal ? pCore.initiatorRoomPubHex : localPub,
      buyerPayoutAddress: buyerIsLocal ? activeTrade.receiveAddress : pCore.initiatorAddress,
      sellerRefundAddress: buyerIsLocal ? pCore.initiatorAddress : activeTrade.receiveAddress,
      amountAtomic: String(activeTrade.principalPiconero || pCore.amountAtomic),
      feeBps: PROTOCOL_FEE_BPS_NUM,
      protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
      arbiterFeeAddress: wantArbFee,
      paymentWindowSec: paymentWindowSec({ ...activeTrade, isTier0: activeTrade.isTier0 ?? pCore.isTier0 }, pCore.paymentWindowSec)
    };
    if (activeTrade.depositBps != null || activeTrade.isTier0 != null || "depositBps" in packet || "isTier0" in packet) {
      if (activeTrade.depositBps != null && packet.depositBps != null && Number(packet.depositBps) !== Number(activeTrade.depositBps)) {
        throw new Error("PROPOSAL_DEPOSIT_BPS_MISMATCH");
      }
      if (activeTrade.isTier0 != null && packet.isTier0 != null && Boolean(packet.isTier0) !== Boolean(activeTrade.isTier0)) {
        throw new Error("PROPOSAL_TIER0_MISMATCH");
      }
      rawContract.depositBps = Number(activeTrade.depositBps ?? packet.depositBps ?? 1500);
      rawContract.isTier0 = Boolean(activeTrade.isTier0 ?? packet.isTier0 ?? false);
    }
    contract = canonicalAnyTradeContract(rawContract);
    const digestHex = await anyTradeContractDigestHex(contract);
    const sigHex = await signDigest(digestHex);
    signatures = { [roleKey]: sigHex };
    const halfSigned = { format: CONTRACT_SIGNED_FORMAT, contract, signatures };
    activeTrade.tradeId = contract.tradeId;
    activeTrade.contract = contract;
    activeTrade.contractSignatures = signatures;
    activeTrade.contractDigestHex = digestHex;
    activeTrade.outboundPacket = halfSigned;
    return { status: "AWAITING_COUNTERPARTY_COSIGN", packet: halfSigned, contract, digestHex };
  }

  if (packet.format !== CONTRACT_SIGNED_FORMAT || !packet.contract || !packet.signatures) {
    throw new Error("UNSUPPORTED_HANDSHAKE_PACKET");
  }
  contract = canonicalAnyTradeContract(packet.contract);
  const localNostr = String(nostrPubHex).toLowerCase();
  const expectedLocalNostr = localRole === 1 ? contract.buyerNostrPub : contract.sellerNostrPub;
  if (expectedLocalNostr !== localNostr) throw new Error("CONTRACT_LOCAL_IDENTITY_MISMATCH");
  const peerNostr = localRole === 1 ? contract.sellerNostrPub : contract.buyerNostrPub;
  if (activeTrade.counterpartyPubHex && peerNostr !== String(activeTrade.counterpartyPubHex).toLowerCase()) {
    throw new Error("CONTRACT_COUNTERPARTY_MISMATCH");
  }
  if (activeTrade.tradeId && contract.tradeId !== String(activeTrade.tradeId)) {
    throw new Error("CONTRACT_TRADE_ID_MISMATCH");
  }
  const wantArbPub = String(activeTrade.arbiterPubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(wantArbPub)) throw new Error("LOCAL_ARBITER_REQUIRED");
  if (contract.arbiterNostrPub !== wantArbPub) {
    throw new Error("CONTRACT_ARBITER_MISMATCH");
  }
  const expectedLocalRoom = localRole === 1 ? contract.buyerRoomPubHex : contract.sellerRoomPubHex;
  if (expectedLocalRoom !== localPub) {
    throw new Error("CONTRACT_LOCAL_ROOM_MISMATCH");
  }
  const expectedLocalAddr = localRole === 1 ? contract.buyerPayoutAddress : contract.sellerRefundAddress;
  if (activeTrade.receiveAddress && expectedLocalAddr !== String(activeTrade.receiveAddress)) {
    throw new Error("CONTRACT_LOCAL_ADDRESS_MISMATCH");
  }
  if (activeTrade.arbiterFeeAddress && contract.arbiterFeeAddress !== String(activeTrade.arbiterFeeAddress)) {
    throw new Error("CONTRACT_ARBITER_FEE_MISMATCH");
  }
  if (activeTrade.principalPiconero && contract.amountAtomic !== String(activeTrade.principalPiconero)) {
    throw new Error("CONTRACT_AMOUNT_MISMATCH");
  }
  if ((activeTrade.depositBps != null || activeTrade.isTier0 != null) && !isDualDepositContract(contract)) {
    throw new Error("CONTRACT_DOWNGRADE_REJECTED");
  }
  if (activeTrade.depositBps != null && Number(contract.depositBps) !== Number(activeTrade.depositBps)) {
    throw new Error("CONTRACT_DEPOSIT_BPS_MISMATCH");
  }
  if (activeTrade.isTier0 != null && Boolean(contract.isTier0) !== Boolean(activeTrade.isTier0)) {
    throw new Error("CONTRACT_TIER0_MISMATCH");
  }
  if ((activeTrade.winMins != null || activeTrade.isTier0) && Number(contract.paymentWindowSec) !== paymentWindowSec(activeTrade)) {
    throw new Error("CONTRACT_PAYMENT_WINDOW_MISMATCH");
  }
  signatures = { ...packet.signatures };
  const digestHex = await anyTradeContractDigestHex(contract);
  const peerRoleKey = localRole === 1 ? "seller" : "buyer";
  const peerSig = String(signatures[peerRoleKey] || "").toLowerCase();
  if (!/^[0-9a-f]{128}$/.test(peerSig)) throw new Error("CONTRACT_MISSING_COUNTERPARTY_SIG");
  const peerOk = await signer("BIP340_VERIFY", { pubHex: peerNostr, msgHex: digestHex, sigHex: peerSig });
  if (!peerOk || !peerOk.valid) throw new Error("CONTRACT_BAD_COUNTERPARTY_SIG");
  const addedSecondSig = !signatures[roleKey];
  if (addedSecondSig) {
    signatures[roleKey] = await signDigest(digestHex);
  }
  const verified = await verifyAnyTradeContract({ contract, signatures, signer });
  activeTrade.tradeId = verified.contract.tradeId;
  activeTrade.contract = verified.contract;
  activeTrade.contractSignatures = signatures;
  activeTrade.contractDigestHex = verified.digestHex;
  activeTrade.outboundPacket = { format: CONTRACT_SIGNED_FORMAT, contract: verified.contract, signatures };
  if (journal) await journal.saveCheckpoint(activeTrade.tradeId, activeTrade.state, activeTrade);
  if (typeof onContractAccepted === "function") { try { onContractAccepted(activeTrade); } catch (_) {} }

  if (!transport && !relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  const client = transport || new NostrRelayClient({ relays });
  try {
    if (addedSecondSig) {
      const peerRoomPub = localRole === 1 ? verified.contract.sellerRoomPubHex : verified.contract.buyerRoomPubHex;
      try {
        const dualEv = await wrapGiftPacket({ payload: activeTrade.outboundPacket, toPubHex: peerRoomPub, signer });
        await client.publish(dualEv);
      } catch (_) {}
    }
    await prepareTradeRoom({ activeTrade, signer, relays, transport: client });
    const arbiterRoomPubHex = await waitForArbiterAccept({
      client,
      tradeId: verified.contract.tradeId,
      localRoomSeedHex: localSeed,
      localRoomPubHex: localPub,
      expectedArbiterPubHex: verified.contract.arbiterNostrPub,
      contractDigestHex: verified.digestHex,
      signer
    });
    const ceremony = new TradeRoomCeremony({
      tradeId: verified.contract.tradeId,
      role: localRole,
      signer,
      transport: client,
      feeRouting: activeTrade.feeRouting === "ARBITER" ? "ARBITER" : "PROTOCOL",
      contractDigestHex: verified.digestHex,
      journal
    });
    ceremony.roomSeedHex = localSeed;
    ceremony.roomPubHex = localPub;
    ceremony.setPeers([
      { role: 1, roomPubHex: verified.contract.buyerRoomPubHex },
      { role: 2, roomPubHex: verified.contract.sellerRoomPubHex },
      { role: 3, roomPubHex: arbiterRoomPubHex }
    ]);
    await ceremony.runDkg();
    const snap = serializeCeremony(ceremony);
    ceremony.detach();
    activeTrade.ceremony = snap;
    return { status: "DKG_FINALIZED", ceremony: snap, contract: verified.contract, signatures, digestHex: verified.digestHex };
  } finally {
    if (!transport) client.close();
  }
}

export async function verifyDisputeTicket({ ticket, trade = null, signerCall }) {
  if (!ticket || typeof ticket !== "object") throw new Error("BAD_DISPUTE_TICKET");
  if (!ticket.contract || !ticket.contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
  const verified = await verifyAnyTradeContract({
    contract: ticket.contract,
    signatures: ticket.contractSignatures,
    signer: signerCall
  });
  if (String(ticket.trade_id || "") !== verified.contract.tradeId) {
    throw new Error("DISPUTE_TRADE_ID_MISMATCH");
  }
  if (trade && trade.contractDigestHex && verified.digestHex !== trade.contractDigestHex) {
    throw new Error("DISPUTE_CONTRACT_MISMATCH");
  }
  const disputedBy = String(ticket.disputedByNostrPub || "").toLowerCase();
  const c = verified.contract;
  if (disputedBy !== c.buyerNostrPub && disputedBy !== c.sellerNostrPub) {
    throw new Error("DISPUTE_SIGNER_NOT_PARTY");
  }
  const digest = bytesToHex(await sha256(utf8Bytes(JSON.stringify(canonicalDisputeBody(ticket)))));
  if (!ticket.disputeSignature || digest !== ticket.disputeDigestHex) {
    throw new Error("BAD_DISPUTE_SIGNATURE");
  }
  const sigOk = await signerCall("BIP340_VERIFY", {
    pubHex: disputedBy,
    msgHex: digest,
    sigHex: ticket.disputeSignature
  });
  if (!sigOk.valid) throw new Error("BAD_DISPUTE_SIGNATURE");
  return { contract: c, digestHex: verified.digestHex, disputedBy };
}

export async function sendDisputeTicket({ activeTrade, signer, relays = [], nostrIdentitySkHex = null, signDigest = null, transport = null, requestKind = null }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!activeTrade.contract || !activeTrade.contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
  const contract = activeTrade.contract;
  const localRole = activeTrade.ceremony && activeTrade.ceremony.roleIndex;
  if (localRole !== 1 && localRole !== 2) throw new Error("BAD_LOCAL_ROLE");
  const fromSeedHex = getLocalRoomSeed(activeTrade);
  if (!fromSeedHex) throw new Error("TRADE_ROOM_NOT_READY");
  const payout = activeTrade.split?.outputs || [];
  const feeOut = payout.find((o) => o.role === "ARBITER_FEE" || o.role === "PROTOCOL_FEE");
  const refundRequest = requestKind === "REFUND";
  if (refundRequest && !canOpenRefundDispute(activeTrade)) throw new Error("REFUND_REQUEST_STATE_INVALID");
  const ticket = {
    format: DISPUTE_FORMAT,
    type: "trade-dispute",
    trade_id: activeTrade.tradeId,
    contract,
    contractSignatures: activeTrade.contractSignatures,
    contractDigestHex: activeTrade.contractDigestHex || await anyTradeContractDigestHex(contract),
    disputedByRole: localRole,
    disputedByNostrPub: localRole === 1 ? contract.buyerNostrPub : contract.sellerNostrPub,
    requestedAt: new Date().toISOString(),
    depositTxid: activeTrade.depositTxid || "",
    buyerDepositTxid: activeTrade.buyerDepositTxid || "",
    payoutRecipient: localRole === 1 ? contract.buyerPayoutAddress : contract.sellerRefundAddress,
    principal: String(contract.amountAtomic || "0"),
    feeAddress: contract.arbiterFeeAddress || feeOut?.address || ""
  };
  if (refundRequest) {
    ticket.requestKind = "REFUND";
    ticket.tradeState = String(activeTrade.state || "");
  }
  const digest = bytesToHex(await sha256(utf8Bytes(JSON.stringify(canonicalDisputeBody(ticket)))));
  if (typeof signDigest === "function") {
    ticket.disputeDigestHex = digest;
    ticket.disputeSignature = await signDigest(digest);
  } else if (nostrIdentitySkHex) {
    ticket.disputeDigestHex = digest;
    ticket.disputeSignature = (await signer("BIP340_SIGN", {
      skHex: nostrIdentitySkHex, msgHex: digest, auxHex: randomHex(32)
    })).sigHex;
  } else {
    throw new Error("DISPUTE_SIGNER_REQUIRED");
  }
  const client = transport || new NostrRelayClient({ relays });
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
    if (!transport) client.close();
  }
}

export async function runRelease({ activeTrade, signer, relays = [], onPayoutReview = null, transport = null, mode = null, journal = null }) {
  if (!activeTrade || !activeTrade.tradeId) throw new Error("MISSING_TRADE");
  if (!activeTrade.contract || !activeTrade.contractSignatures) throw new Error("MISSING_TRADE_CONTRACT");
  const verified = await verifyAnyTradeContract({ contract: activeTrade.contract, signatures: activeTrade.contractSignatures, signer });
  let client = null;
  let ceremony = activeTrade.ceremony;
  const needsHydrate = !ceremony || typeof ceremony.runTxCeremony !== "function";
  try {
    if (needsHydrate) {
      if (!transport && !relays.length) throw new Error("NO_RELAYS_CONFIGURED");
      if (!transport) client = new NostrRelayClient({ relays });
      ceremony = hydrateCeremony({
        activeTrade,
        signer,
        transport: transport || client,
        onPayoutReview,
        journal
      });
    } else if (typeof onPayoutReview === "function" && !ceremony.onPayoutReview) {
      ceremony.onPayoutReview = onPayoutReview;
    }
    if (!ceremony.roomSeedHex || !ceremony.roomPubHex) throw new Error("TRADE_ROOM_NOT_READY");
    if (!ceremony.depositReady) await ceremony.runDkg();
    if (typeof activeTrade.depositInputsHex !== "string" || !/^[0-9a-f]+$/i.test(activeTrade.depositInputsHex)) {
      throw new Error("DEPOSIT_INPUTS_REQUIRED");
    }
    const contract = verified.contract;
    if (isDualDepositContract(contract)) {
      const feeAddrForPlan = (activeTrade.disputed || activeTrade.feeRouting === "ARBITER")
        ? (contract.arbiterFeeAddress || PROTOCOL_FEE_ADDRESS)
        : PROTOCOL_FEE_ADDRESS;
      const escrow = computeDualDepositEscrow({
        principalPiconero: BigInt(contract.amountAtomic),
        depositBps: contract.depositBps,
        isTier0: contract.isTier0,
        buyerPayoutAddress: contract.buyerPayoutAddress,
        sellerRefundAddress: contract.sellerRefundAddress,
        feeAddress: feeAddrForPlan
      });
      const resolvedOvkHex = activeTrade.ovkHex || (ceremony.viewScalarHex
        ? await deriveDeterministicEscrowOvkHex({ contractDigestHex: verified.digestHex, viewScalarHex: ceremony.viewScalarHex })
        : randomHex(32));
      let plan;
      if (mode === "CANCEL_REFUND") {
        const st = String(activeTrade.state || "");
        if (
          st === "FIAT_MARKED_SENT"
          || st === "FIAT_RECEIVED_HOLD_ACTIVE"
          || st === "FIAT_RECEIVED_READY_TO_RELEASE"
          || (activeTrade.cancelLocked && st !== "MUTUAL_REFUND_READY")
        ) {
          throw new Error("CANCEL_LOCKED_AFTER_FIAT_SENT");
        }
        const nowCancelSec = Math.floor(Date.now() / 1000);
        const payDeadline = Number(activeTrade.arrivalDeadlineUnix ?? activeTrade.paymentDeadlineUnix ?? 0);
        const expiredUnpaid = (st === "DEPOSIT_LOCKED_10_CONFS" || st === "EXPIRED_REFUND_UNLOCKED" || st === "EXPIRED_UNPAID_CANCELABLE")
          && payDeadline > 0 && nowCancelSec > payDeadline;
        if (st !== "EXPIRED_UNPAID_CANCELABLE" && st !== "EXPIRED_REFUND_UNLOCKED" && st !== "MUTUAL_REFUND_READY" && !expiredUnpaid) {
          throw new Error("CANCEL_REFUND_WINDOW_ACTIVE");
        }
        plan = { ...escrow.plans.preFiatCancel, coalition: [ceremony.roleIndex, 3] };
      } else if (activeTrade.disputed || activeTrade.feeRouting === "ARBITER") {
        const ruling = activeTrade.arbiterRuling || null;
        if (!ruling || ruling.format !== RULING_FORMAT) {
          throw new Error("ARBITER_RULING_REQUIRED");
        }
        plan = ruling.planKind === "DISPUTE_SELLER_WINS"
          ? escrow.plans.disputeSellerWins
          : ruling.planKind === "DISPUTE_BUYER_WINS"
            ? escrow.plans.disputeBuyerWins
            : null;
        if (!plan) throw new Error("BAD_RULING_PLAN_KIND");
        await verifyArbiterRuling({
          ruling,
          contract,
          contractDigestHex: verified.digestHex,
          plan,
          groupPubHex: ceremony.groupPubHex,
          depositAddress: ceremony.depositAddress,
          ovkHex: resolvedOvkHex,
          depositInputsHex: activeTrade.depositInputsHex,
          signer
        });
        if (!plan.coalition.includes(ceremony.roleIndex)) {
          throw new Error("LOCAL_PARTY_NOT_RULING_WINNER");
        }
      } else {
        plan = escrow.plans.happyRelease;
      }
      const res = await ceremony.runEscrowTxCeremony({
        coalition: plan.coalition,
        primaryRecipient: plan.primaryRecipient,
        secondaryRecipient: plan.secondaryRecipient,
        secondaryAmount: plan.secondaryAmount.toString(),
        feeAddress: plan.feeAddress,
        feeBps: plan.feeBps,
        feeBaseAmount: plan.feeBaseAmount.toString(),
        inputsHex: activeTrade.depositInputsHex,
        ovkHex: resolvedOvkHex
      });
      return { ...res, groupPubHex: ceremony.groupPubHex, txBytes: res.txHex.length / 2 };
    }
    const feeRouting = activeTrade.feeRouting === "ARBITER" ? "ARBITER" : "PROTOCOL";
    const coalition = feeRouting === "ARBITER" ? (ceremony.roleIndex === 2 ? [2, 3] : [1, 3]) : [1, 2];
    const isSellerRefund = coalition[0] === 2 && coalition[1] === 3;
    const recipient = isSellerRefund ? contract.sellerRefundAddress : contract.buyerPayoutAddress;
    const tip = feeRouting === "ARBITER" ? contract.arbiterFeeAddress : contract.protocolFeeAddress;
    const res = await ceremony.runTxCeremony({
      coalition,
      recipient,
      tip,
      tipBps: PROTOCOL_FEE_BPS_NUM,
      inputsHex: activeTrade.depositInputsHex,
      ovkHex: activeTrade.ovkHex || randomHex(32)
    });
    return { ...res, groupPubHex: ceremony.groupPubHex, txBytes: res.txHex.length / 2 };
  } finally {
    if (needsHydrate && ceremony) ceremony.detach();
    if (client) client.close();
  }
}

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

// Dispute and refund tickets used to live only in memory: a desk reload dropped every
// open ticket while the trader, already marked disputed, could not re-send. Persist the
// verified tickets encrypted to self, same as the share, and restore them on mount.
export const DESK_TICKETS_FORMAT = "monerosouk-desk-tickets-v1";
const DESK_TICKETS_ID = "__desk_tickets__";
const DESK_TICKETS_CAP = 200;

export async function saveDeskTickets(authSigner, tickets) {
  if (!authSigner || typeof authSigner.nip44Encrypt !== "function" || !tickets || !tickets.size) return false;
  const items = [...tickets.values()]
    .sort((a, b) => String(a.trade_id || "").localeCompare(String(b.trade_id || "")))
    .slice(-DESK_TICKETS_CAP);
  const ciphertext = await authSigner.nip44Encrypt(authSigner.pubkey, JSON.stringify({ format: DESK_TICKETS_FORMAT, items }));
  await saveDeskRecord({ tradeId: DESK_TICKETS_ID, kind: "tickets", pubkey: authSigner.pubkey, ciphertext, updatedAt: new Date().toISOString() });
  return true;
}

export async function loadDeskTickets(authSigner) {
  if (!authSigner || typeof authSigner.nip44Decrypt !== "function") return [];
  const records = await listDeskRecords();
  const rec = records.find((r) => r && r.kind === "tickets"
    && String(r.pubkey || "").toLowerCase() === String(authSigner.pubkey || "").toLowerCase());
  if (!rec) return [];
  try {
    const data = JSON.parse(await authSigner.nip44Decrypt(authSigner.pubkey, rec.ciphertext));
    if (!data || data.format !== DESK_TICKETS_FORMAT || !Array.isArray(data.items)) return [];
    return data.items.filter((t) => t && typeof t === "object" && String(t.trade_id || "").trim());
  } catch (_) {
    return [];
  }
}

async function persistEncryptedShare(authSigner, ceremony, trade) {
  const payload = {
    tradeId: ceremony.tradeId,
    role: 3,
    keysHex: ceremony.keysHex,
    groupPubHex: ceremony.groupPubHex,
    viewScalarHex: ceremony.viewScalarHex,
    depositAddress: ceremony.depositAddress,
    roomSeedHex: ceremony.roomSeedHex,
    roomPubHex: ceremony.roomPubHex,
    peers: ceremony.peers,
    contract: trade.contract || null,
    contractSignatures: trade.contractSignatures || null,
    contractDigestHex: trade.contractDigestHex || null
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

export async function mountArbiterDesk({
  root,
  authSigner,
  signerCall,
  relays = [],
  t = null,
  getArbiterFeeAddress = null,
  verifyDeposit = null,
  broadcastTx = null,
  verifyEvent = null,
  onPayoutReview = null,
  journal = null
}) {
  if (activeDesk && activeDesk.close) activeDesk.close();
  if (!root) throw new Error("DESK_ROOT_REQUIRED");
  if (!authSigner || typeof authSigner.nip44Decrypt !== "function") throw new Error("ARBITER_SIGNER_REQUIRED");
  if (!signerCall) throw new Error("SIGNER_CALL_REQUIRED");
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  if (typeof t === "function") deskTr = t;
  const client = new NostrRelayClient({ relays });
  const checkEvent = typeof verifyEvent === "function"
    ? verifyEvent
    : (ev) => verifyNostrEvent(ev, signerCall);
  const desk = {
    trades: new Map(),
    tickets: new Map(),
    inflightInvites: new Set(),
    senderInviteCounts: new Map(),
    activeDkgs: 0,
    status: deskTr("arbiter_desk_listening", "Listening for encrypted trade invites and dispute tickets."),
    destroy() {}
  };
  activeDesk = desk;
  root.textContent = "";

  async function restoreDeskShares() {
    try {
      const records = await listDeskRecords();
      for (const rec of records) {
        if (!rec || rec.kind === "tickets" || String(rec.pubkey || "").toLowerCase() !== authSigner.pubkey.toLowerCase()) continue;
        try {
          const plain = await authSigner.nip44Decrypt(authSigner.pubkey, rec.ciphertext);
          const data = JSON.parse(plain);
          if (!data || !data.tradeId || !data.keysHex || !data.roomSeedHex) continue;
          const ceremony = new TradeRoomCeremony({
            tradeId: data.tradeId,
            role: 3,
            signer: signerCall,
            transport: client,
            feeRouting: "ARBITER",
            contractDigestHex: data.contractDigestHex || null,
            journal
          });
          ceremony.roomSeedHex = data.roomSeedHex;
          ceremony.roomPubHex = data.roomPubHex;
          ceremony.keysHex = data.keysHex;
          ceremony.groupPubHex = data.groupPubHex;
          ceremony.viewScalarHex = data.viewScalarHex;
          ceremony.depositAddress = data.depositAddress;
          ceremony.depositReady = true;
          ceremony.state = "DKG_FINALIZED";
          if (Array.isArray(data.peers) && data.peers.length) ceremony.setPeers(data.peers);
          desk.trades.set(data.tradeId, {
            tradeId: data.tradeId,
            initiator: rec.summary?.initiator || "",
            contract: data.contract || null,
            contractSignatures: data.contractSignatures || null,
            contractDigestHex: data.contractDigestHex || null,
            depositAddress: data.depositAddress,
            keysHex: data.keysHex,
            ceremony,
            status: deskTr("arbiter_desk_dkg_stored", "Slot #3 share stored encrypted in IndexedDB")
          });
        } catch (_) {}
      }
      if (desk.trades.size) render();
    } catch (_) {}
  }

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
      }, deskTr("arbiter_export_backup", "Export Encrypted Backup")),
      (() => {
        const inp = el("input", { type: "file", accept: "application/json", class: "hidden" });
        inp.addEventListener("change", async () => {
          const f = inp.files && inp.files[0];
          if (!f) return;
          try {
            const parsed = JSON.parse(await f.text());
            if (!parsed || parsed.format !== DESK_BACKUP_FORMAT || !Array.isArray(parsed.records)) {
              throw new Error("BAD_DESK_BACKUP_FORMAT");
            }
            let imported = 0;
            for (const r of parsed.records) {
              if (r && r.tradeId && r.ciphertext && String(r.pubkey || "").toLowerCase() === authSigner.pubkey.toLowerCase()) {
                await saveDeskRecord(r);
                imported += 1;
              }
            }
            await restoreDeskShares();
            desk.status = `Imported ${imported} encrypted trade share(s).`;
            render();
          } catch (err) {
            desk.status = `Backup import failed: ${String(err?.message || err)}`;
            render();
          }
        });
        return el("label", { class: "btn-ghost small" }, deskTr("arbiter_import_backup", "Import Encrypted Backup"), inp);
      })()
    ));
    const tradeRows = [...desk.trades.values()].map((t) => el("div", { class: "portal-app" },
      el("strong", { text: `${deskTr("arbiter_desk_trade", "Trade")} ${t.tradeId}` }),
      el("span", { class: "sub mono", dir: "ltr", text: t.depositAddress || t.status }),
      el("span", { class: "sub", text: t.keysHex ? deskTr("arbiter_desk_dkg_stored", "Slot #3 share stored encrypted in IndexedDB") : deskTr("arbiter_desk_dkg_progress", "DKG in progress") })
    ));
    if (tradeRows.length) root.append(el("div", {}, el("h4", {}, deskTr("arbiter_trades", "Arbiter Trades")), ...tradeRows));
    const ticketRows = [...desk.tickets.values()].map((ticket) => {
      const refundReq = String(ticket.requestKind || "") === "REFUND";
      const tRec = desk.trades.get(ticket.trade_id);
      const chatBox = el("div", { class: "summary mono" });
      const msgs = (tRec && Array.isArray(tRec.chatMessages)) ? tRec.chatMessages : [];
      if (!msgs.length) {
        chatBox.append(el("span", { class: "sub", text: "No signed chat messages forwarded yet." }));
      } else {
        for (const m of msgs) {
          const who = m.role === 1 ? "BUYER" : m.role === 2 ? "SELLER" : "ARBITER";
          const row = el("div", {}, el("span", { text: `[${who}] ${m.msgType === "receipt" ? (m.text || "Receipt image") : m.text}` }));
          if (m.msgType === "receipt" && m.blobUrl) {
            row.append(el("img", { src: m.blobUrl, alt: "Verified trade receipt", class: "receipt-thumb" }));
          }
          chatBox.append(row);
        }
      }
      const replyInp = el("input", {
        type: "text",
        maxlength: "2000",
        placeholder: deskTr("arbiter_chat_ph", "Message buyer and seller...")
      });
      const replyRow = el("div", { class: "actions" },
        replyInp,
        el("button", {
          class: "btn-ghost small",
          type: "button",
          onclick: async () => {
            const txt = (replyInp.value || "").trim();
            if (!txt || !tRec || !tRec.ceremony?.roomSeedHex || !tRec.contract || !tRec.contractDigestHex) return;
            try {
              const chatMod = await import("./trade_chat.mjs");
              const signed = await chatMod.signChatMessage({
                tradeId: ticket.trade_id,
                contractDigestHex: tRec.contractDigestHex,
                role: 3,
                roomSeedHex: tRec.ceremony.roomSeedHex,
                msgType: "text",
                text: txt,
                signer: signerCall
              });
              const targets = [tRec.contract.buyerRoomPubHex, tRec.contract.sellerRoomPubHex]
                .map((p) => String(p || "").toLowerCase())
                .filter((p) => /^[0-9a-f]{64}$/.test(p));
              for (const toPubHex of targets) {
                const env = await chatMod.wrapChatEnvelope({
                  msg: signed,
                  fromSeedHex: tRec.ceremony.roomSeedHex,
                  toPubHex,
                  signer: signerCall
                });
                await client.publish(env);
              }
              if (!Array.isArray(tRec.chatMessages)) tRec.chatMessages = [];
              tRec.chatMessages.push(signed);
              replyInp.value = "";
              render();
            } catch (err) {
              desk.status = `Chat send failed: ${String(err?.message || err)}`;
              render();
            }
          }
        }, deskTr("arbiter_chat_send", "Send"))
      );
      return el("div", { class: "portal-app" },
      el("strong", { text: `${refundReq ? deskTr("arbiter_desk_refund_request", "Refund request") : deskTr("arbiter_desk_dispute", "Dispute")} ${ticket.trade_id}` }),
      el("span", { class: "sub", text: `${deskTr("arbiter_desk_opened_by", "Opened by role")} ${ticket.disputedByRole || "?"}${refundReq && ticket.tradeState ? ` (${ticket.tradeState})` : ""}` }),
      el("span", { class: "sub mono", dir: "ltr", text: ticket.payoutRecipient || "" }),
      chatBox,
      replyRow,
      el("div", { class: "actions" },
        el("button", {
          class: "btn-primary small", type: "button",
          onclick: () => { void resolveTicket(ticket, "buyer"); }
        }, deskTr("arbiter_release_buyer", "Release to Buyer")),
        el("button", {
          class: "btn-ghost small", type: "button",
          onclick: () => { void resolveTicket(ticket, "seller"); }
        }, deskTr("arbiter_refund_seller", "Refund to Seller")),
        ...(refundReq ? [el("button", { class: "btn-primary small", type: "button", onclick: () => { void resolveTicket(ticket, "return"); } }, deskTr("arbiter_return_deposits", "Return Deposits"))] : [])
      )
    );
    });
    if (ticketRows.length) root.append(el("div", {}, el("h4", {}, deskTr("arbiter_disputes", "Active Dispute Tickets")), ...ticketRows));
  }

  async function resolveTicket(ticket, side) {
    const tid = String(ticket.trade_id || "").trim();
    const trade = desk.trades.get(tid);
    if (!trade || !trade.ceremony || !trade.ceremony.keysHex) {
      desk.status = `${deskTr("arbiter_desk_no_share", "Dispute has no finalized DKG share on this desk")}: ${tid}`;
      render();
      return;
    }
    const isReturn = side === "return";
    const actionLabel = isReturn
      ? deskTr("arbiter_return_deposits", "Return Deposits")
      : side === "buyer" ? deskTr("arbiter_release_buyer", "Release to Buyer") : deskTr("arbiter_refund_seller", "Refund to Seller");
    try {
      const verified = await verifyDisputeTicket({ ticket, trade, signerCall });
      const c = verified.contract;
      const requesterRole = Number(ticket.disputedByRole);
      if (isReturn && (ticket.requestKind !== "REFUND" || !isDualDepositContract(c) || ![1, 2].includes(requesterRole))) {
        throw new Error("REFUND_REQUEST_REQUIRED");
      }
      const recipient = side === "buyer" ? c.buyerPayoutAddress : c.sellerRefundAddress;
      if (!recipient) throw new Error("TICKET_MISSING_ADDRESS");
      const configuredFee = typeof getArbiterFeeAddress === "function" ? String(getArbiterFeeAddress() || "").trim() : "";
      const feeAddress = configuredFee || MAINNET_FEE_ADDRESS;
      if (!isReturn && c.arbiterFeeAddress !== feeAddress) throw new Error("DISPUTE_ARBITER_FEE_MISMATCH");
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
      const reviewSummary = [
        `Arbiter Co-Sign Review (${actionLabel})`,
        `Trade ID     : ${c.tradeId}`,
        isReturn
          ? `Return each party's own deposit (0 fee), requested by role ${requesterRole} (claimed state ${ticket.tradeState || "?"}): seller ${c.sellerRefundAddress}, buyer ${c.buyerPayoutAddress}. Only if no fiat was sent.`
          : `Recipient    : ${recipient}\nArbiter Fee  : ${feeAddress} (${PROTOCOL_FEE_BPS_NUM} bps)`,
        `Amount Atomic: ${c.amountAtomic}`,
        `Contract Hash: ${verified.digestHex}`
      ].join("\n");
      if (typeof onPayoutReview === "function") {
        await onPayoutReview({ tradeId: c.tradeId, side, recipient, feeAddress: isReturn ? "" : feeAddress, feeBps: isReturn ? 0 : PROTOCOL_FEE_BPS_NUM, amountAtomic: c.amountAtomic, contractDigestHex: verified.digestHex });
      } else if (typeof globalThis.confirm === "function" && !globalThis.confirm(reviewSummary)) {
        throw new Error("ARBITER_PAYOUT_REVIEW_REJECTED");
      }
      let res;
      if (isDualDepositContract(c)) {
        const escrow = computeDualDepositEscrow({
          principalPiconero: BigInt(c.amountAtomic),
          depositBps: c.depositBps,
          isTier0: c.isTier0,
          buyerPayoutAddress: c.buyerPayoutAddress,
          sellerRefundAddress: c.sellerRefundAddress,
          feeAddress
        });
        const plan = isReturn ? { ...escrow.plans.preFiatCancel, coalition: [requesterRole, 3] } : escrow.plans[side === "buyer" ? "disputeBuyerWins" : "disputeSellerWins"];
        const resolvedOvkHex = trade.ovkHex || (trade.ceremony.viewScalarHex
          ? await deriveDeterministicEscrowOvkHex({ contractDigestHex: verified.digestHex, viewScalarHex: trade.ceremony.viewScalarHex })
          : randomHex(32));
        const ruling = await signArbiterRuling({
          tradeId: c.tradeId,
          contractDigestHex: verified.digestHex,
          winnerRole: isReturn ? requesterRole : side === "buyer" ? 1 : 2,
          planKind: isReturn ? "RETURN_DEPOSITS" : null,
          plan,
          groupPubHex: trade.ceremony.groupPubHex,
          depositAddress: trade.ceremony.depositAddress,
          ovkHex: resolvedOvkHex,
          depositInputsHex: inputsHex,
          arbiterNostrPub: authSigner.pubkey,
          authSigner,
          signer: signerCall
        });
        trade.arbiterRuling = ruling;
        await publishArbiterRuling({ ruling, contract: c, authSigner, relayClient: client });
        desk.status = `${actionLabel}: ${deskTr("arbiter_desk_waiting_requester", "ruling published, waiting for the requester to tap")} (${Math.round(Number(trade.ceremony.roundTimeoutMs || 45000) / 1000)} s)`;
        render();
        res = await trade.ceremony.runEscrowTxCeremony({
          coalition: plan.coalition,
          primaryRecipient: plan.primaryRecipient,
          secondaryRecipient: plan.secondaryRecipient,
          secondaryAmount: plan.secondaryAmount.toString(),
          feeAddress: plan.feeAddress,
          feeBps: plan.feeBps,
          feeBaseAmount: plan.feeBaseAmount.toString(),
          inputsHex,
          ovkHex: resolvedOvkHex
        });
      } else {
        res = await trade.ceremony.runTxCeremony({
            coalition: side === "buyer" ? [1, 3] : [2, 3],
            recipient,
            tip: feeAddress,
            tipBps: PROTOCOL_FEE_BPS_NUM,
            inputsHex,
            ovkHex: trade.ovkHex || randomHex(32)
        });
      }
      let bcNote = "";
      if (typeof broadcastTx === "function") {
        const bc = await broadcastTx({ txHex: res.txHex, txid: res.txidHex });
        if (bc && bc.broadcastNode) bcNote = ` via ${bc.broadcastNode}`;
      }
      desk.status = `${actionLabel}: ${res.txidHex.slice(0, 16)}...${bcNote}`;
      render();
    } catch (err) {
      desk.status = `Co-sign failed: ${String(err?.message || err)}`;
      render();
    }
  }

  async function handleInvite(msg, ev) {
    const tradeId = String((msg && msg.trade_id) || "").trim();
    if (!tradeId || tradeId.length > 96 || desk.trades.has(tradeId) || desk.inflightInvites.has(tradeId)) return;
    if (!msg.contract || !msg.contractSignatures) return;
    if (desk.activeDkgs >= 3 || (desk.verifyingInvites || 0) >= 4) return;
    const nowAdm = Date.now();
    desk.globalInviteTimes = (desk.globalInviteTimes || []).filter((t) => nowAdm - t < 60000);
    if (desk.globalInviteTimes.length >= 16) return;
    const sender = String((ev && ev.pubkey) || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(sender)) return;
    desk.verifyingInvites = (desk.verifyingInvites || 0) + 1;
    let check;
    try {
      check = await verifyAnyTradeContract({ contract: msg.contract, signatures: msg.contractSignatures, signer: signerCall });
    } catch (_) {
      return;
    } finally {
      desk.verifyingInvites = Math.max(0, (desk.verifyingInvites || 1) - 1);
    }
    const isPersistedPartner = [...desk.trades.values()].some(
      (t) => t?.persisted === true && (
        t.contract?.buyerNostrPub === check.contract.buyerNostrPub
        || t.contract?.sellerNostrPub === check.contract.buyerNostrPub
        || t.contract?.buyerNostrPub === check.contract.sellerNostrPub
        || t.contract?.sellerNostrPub === check.contract.sellerNostrPub
      )
    );
    const partyBusy = (desk.partyActiveDkgs ??= new Map());
    if ((partyBusy.get(check.contract.buyerNostrPub) || 0) >= 1 || (partyBusy.get(check.contract.sellerNostrPub) || 0) >= 1) {
      return;
    }
    const nowSlot = Date.now();
    desk.freshInviteTimes = (desk.freshInviteTimes || []).filter((t) => nowSlot - t < 60000);
    const freshActiveDkgs = desk.freshActiveDkgs || 0;
    if (desk.activeDkgs >= 3 || desk.inflightInvites.has(tradeId)) return;
    if (!isPersistedPartner && (freshActiveDkgs >= 2 || desk.freshInviteTimes.length >= 4)) return;
    if (!isPersistedPartner) {
      desk.freshActiveDkgs = freshActiveDkgs + 1;
      desk.freshInviteTimes.push(nowSlot);
    }
    partyBusy.set(check.contract.buyerNostrPub, (partyBusy.get(check.contract.buyerNostrPub) || 0) + 1);
    partyBusy.set(check.contract.sellerNostrPub, (partyBusy.get(check.contract.sellerNostrPub) || 0) + 1);
    desk.inflightInvites.add(tradeId);
    desk.activeDkgs += 1;
    let stored = false;
    try {
      const contract = check.contract;
      if (contract.buyerNostrPub === contract.sellerNostrPub || contract.buyerRoomPubHex === contract.sellerRoomPubHex) {
        throw new Error("INVITE_SELF_TRADE_REJECTED");
      }
      const allowedSenders = [
        contract.buyerRoomPubHex, contract.sellerRoomPubHex,
        contract.buyerNostrPub, contract.sellerNostrPub
      ].map((x) => String(x || "").toLowerCase());
      if (!allowedSenders.includes(sender)) throw new Error("INVITE_SENDER_NOT_CONTRACT_PARTY");
      const now = Date.now();
      for (const [k, rec] of desk.senderInviteCounts.entries()) {
        if (now - rec.ts > 600000) desk.senderInviteCounts.delete(k);
      }
      for (const party of [contract.buyerNostrPub, contract.sellerNostrPub]) {
        const cur = desk.senderInviteCounts.get(party);
        if (cur && cur.count >= 4) throw new Error("INVITE_PARTY_RATE_LIMITED");
      }
      if (desk.senderInviteCounts.size < 256) {
        for (const party of [contract.buyerNostrPub, contract.sellerNostrPub]) {
          const cur = desk.senderInviteCounts.get(party);
          desk.senderInviteCounts.set(party, { count: (cur ? cur.count : 0) + 1, ts: cur ? cur.ts : now });
        }
      }
      if (contract.tradeId !== tradeId) throw new Error("INVITE_TRADE_CONTRACT_MISMATCH");
      const selfPub = authSigner.pubkey.toLowerCase();
      if (contract.arbiterNostrPub !== selfPub) throw new Error("INVITE_WRONG_ARBITER");
      if (!msg.arbiterPubHex || String(msg.arbiterPubHex).toLowerCase() !== selfPub) throw new Error("INVITE_WRONG_ARBITER");
      const expectedFeeAddr = (typeof getArbiterFeeAddress === "function" ? String(getArbiterFeeAddress() || "").trim() : "") || MAINNET_FEE_ADDRESS;
      if (contract.arbiterFeeAddress !== expectedFeeAddr) throw new Error("INVITE_FEE_ADDRESS_MISMATCH");
      if (desk.trades.has(tradeId)) return;
      if (desk.trades.size >= 64) {
        for (const [oldId, oldRec] of desk.trades) {
          if (oldRec?.persisted && !desk.tickets.has(oldId)) {
            desk.trades.delete(oldId);
            break;
          }
        }
        if (desk.trades.size >= 64) return;
      }
      desk.globalInviteTimes.push(Date.now());
      const trade = {
        tradeId,
        createdAtMs: Date.now(),
        persisted: false,
        initiator: ev.pubkey,
        contract,
        contractSignatures: msg.contractSignatures,
        contractDigestHex: check.digestHex,
        status: deskTr("arbiter_desk_running_dkg", "Running Slot #3 DKG")
      };
      desk.trades.set(tradeId, trade);
      stored = true;
      render();
      const arbiterRoomSeedHex = randomHex(32);
      const arbiterRoomPubHex = await roomPub(signerCall, arbiterRoomSeedHex);
      const ceremony = new TradeRoomCeremony({
        tradeId,
        role: 3,
        signer: signerCall,
        transport: client,
        feeRouting: "ARBITER",
        contractDigestHex: check.digestHex,
        journal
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
        const acceptBody = {
          format: ACCEPT_FORMAT,
          type: "trade-accept",
          trade_id: tradeId,
          buyerRoomPubHex: contract.buyerRoomPubHex,
          sellerRoomPubHex: contract.sellerRoomPubHex,
          arbiterRoomPubHex,
          arbiterSlot: 3,
          contractDigestHex: check.digestHex
        };
        const content = await authSigner.nip44Encrypt(peer.roomPubHex, JSON.stringify(acceptBody));
        const acceptEv = await authSigner.signEvent({
          kind: 1059,
          created_at: Math.floor(Date.now() / 1000),
          tags: [["p", peer.roomPubHex]],
          content
        });
        await client.publish(acceptEv);
      }
      let dkgTimer = null;
      try {
        await Promise.race([
          ceremony.runDkg(),
          new Promise((_, rej) => { dkgTimer = setTimeout(() => rej(new Error("ARBITER_DKG_TIMEOUT")), 30000); })
        ]);
      } catch (dkgErr) {
        try { ceremony.detach(); } catch (_) {}
        throw dkgErr;
      } finally {
        if (dkgTimer) clearTimeout(dkgTimer);
      }
      trade.ceremony = ceremony;
      trade.depositAddress = ceremony.depositAddress;
      trade.keysHex = ceremony.keysHex;
      await persistEncryptedShare(authSigner, ceremony, trade);
      trade.persisted = true;
      trade.status = deskTr("arbiter_desk_dkg_stored", "Slot #3 share stored encrypted in IndexedDB");
      desk.status = `${deskTr("arbiter_desk_finalized", "Slot #3 DKG finalized")}: ${ceremony.depositAddress}`;
      render();
    } catch (err) {
      if (stored && desk.trades.has(tradeId)) desk.trades.delete(tradeId);
      desk.status = `${deskTr("arbiter_desk_failed", "DKG failed")}: ${String(err?.message || err)}`;
      render();
    } finally {
      desk.inflightInvites.delete(tradeId);
      desk.activeDkgs = Math.max(0, desk.activeDkgs - 1);
      if (!isPersistedPartner) desk.freshActiveDkgs = Math.max(0, (desk.freshActiveDkgs || 1) - 1);
      for (const pk of [check.contract.buyerNostrPub, check.contract.sellerNostrPub]) {
        const rem = (partyBusy.get(pk) || 1) - 1;
        if (rem <= 0) partyBusy.delete(pk); else partyBusy.set(pk, rem);
      }
    }
  }

  function admitDeskAuthedSender(innerPub, cap = 16) {
    const pk = String(innerPub || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return false;
    const nowEv = Date.now();
    const sMap = (desk.evAuthedWin ??= new Map());
    for (const [k, r] of sMap.entries()) { if (nowEv - r.ts >= 60000) sMap.delete(k); }
    const sCur = sMap.get(pk);
    if (sCur && sCur.count >= cap) return false;
    if (!sCur && sMap.size >= 512) sMap.delete(sMap.keys().next().value);
    sMap.set(pk, { count: sCur ? sCur.count + 1 : 1, ts: sCur ? sCur.ts : nowEv });
    return true;
  }

  async function onEvent(ev) {
    if (!ev || ev.kind !== 1059 || typeof ev.content !== "string" || ev.content.length > 131072) return false;
    if ((desk.activeEventVerifies || 0) >= 8) return false;
    const outerSender = String(ev.pubkey || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(outerSender)) return false;
    const nowPreEv = Date.now();
    desk.evPreVerifyTimes = (desk.evPreVerifyTimes || []).filter((t) => nowPreEv - t < 60000);
    if (desk.evPreVerifyTimes.length >= 600) return false;
    const preMap = (desk.evPreBySender ??= new Map());
    for (const [k, r] of preMap.entries()) { if (nowPreEv - r.ts >= 60000) preMap.delete(k); }
    const preCur = preMap.get(outerSender);
    if (preCur && preCur.count >= 60) return false;
    if (!preCur && preMap.size >= 512) preMap.delete(preMap.keys().next().value);
    preMap.set(outerSender, { count: preCur ? preCur.count + 1 : 1, ts: preCur ? preCur.ts : nowPreEv });
    desk.evPreVerifyTimes.push(nowPreEv);
    desk.activeEventVerifies = (desk.activeEventVerifies || 0) + 1;
    try {
      if (!(await checkEvent(ev))) return false;
      const plain = await authSigner.nip44Decrypt(ev.pubkey, ev.content);
      const msg = JSON.parse(plain);
      if (msg.type === "trade-invite" || msg.format === INVITE_FORMAT) {
        void handleInvite(msg, ev);
      } else if (msg.type === "trade-dispute" || msg.format === DISPUTE_FORMAT) {
        const tid = String(msg.trade_id || "").trim();
        const trade = desk.trades.get(tid);
        if (!trade) return true;
        const vDisp = await verifyDisputeTicket({ ticket: msg, trade, signerCall });
        if (!admitDeskAuthedSender(vDisp.disputedBy, 8)) return false;
        desk.tickets.set(tid, { ...msg, trade_id: tid });
        void saveDeskTickets(authSigner, desk.tickets);
        desk.status = `${deskTr("arbiter_desk_dispute_received", "Dispute ticket received")}: ${tid}`;
        render();
      } else if (msg.format === "monerosouk-chat-msg-v1") {
        const tid = String(msg.tradeId || "").trim();
        const trade = desk.trades.get(tid);
        if (!trade || !trade.contract || !trade.contractDigestHex) return true;
        const chatMod = await import("./trade_chat.mjs");
        const arbRoom = trade.ceremony ? trade.ceremony.roomPubHex : null;
        const { message, jpegBytes } = await chatMod.verifyChatMessage({
          msg,
          contract: trade.contract,
          contractDigestHex: trade.contractDigestHex,
          arbiterRoomPubHex: arbRoom,
          signer: signerCall
        });
        if (!admitDeskAuthedSender(message.senderPubHex, 24)) return false;
        if (!Array.isArray(trade.chatMessages)) trade.chatMessages = [];
        const roleCount = trade.chatMessages.filter((x) => Number(x.role) === Number(message.role) && x.msgType !== "receipt").length;
        const roleReceipts = trade.chatMessages.filter((x) => Number(x.role) === Number(message.role) && x.msgType === "receipt").length;
        const overText = message.msgType !== "receipt" && roleCount >= 80;
        const overReceipt = message.msgType === "receipt" && roleReceipts >= 8;
        const duplicate = trade.chatMessages.some((x) => x.msgId === message.msgId);
        if (!duplicate && !overReceipt) {
          if (overText) {
            const idx = trade.chatMessages.findIndex((x) => Number(x.role) === Number(message.role) && x.msgType !== "receipt");
            if (idx >= 0) trade.chatMessages.splice(idx, 1);
          }
          if (jpegBytes && typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
            message.blobUrl = URL.createObjectURL(new Blob([jpegBytes], { type: "image/jpeg" }));
          }
          trade.chatMessages.push(message);
          trade.chatMessages.sort((a, b) => a.createdAt - b.createdAt);
          render();
        }
      }
      return true;
    } catch (_) {
      return false;
    } finally {
      desk.activeEventVerifies = Math.max(0, (desk.activeEventVerifies || 1) - 1);
    }
  }

  await restoreDeskShares();
  for (const t of await loadDeskTickets(authSigner)) {
    const tid = String(t.trade_id || "").trim();
    if (tid && !desk.tickets.has(tid)) desk.tickets.set(tid, { ...t, trade_id: tid, restored: true });
  }
  const unsub = client.subscribe(authSigner.pubkey, onEvent, {
    filter: { kinds: [1059], "#p": [authSigner.pubkey], limit: 50 },
    subId: `desk-${authSigner.pubkey.slice(0, 10)}`,
    verifyEvent: checkEvent
  });
  const close = () => {
    try { unsub(); } catch (_) {}
    client.close();
  };
  desk.resolveTicket = resolveTicket;
  desk.close = close;
  desk.destroy = close;
  render();
  return desk;
}
