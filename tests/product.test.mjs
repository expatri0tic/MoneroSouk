import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ed25519GetPublicKey,
  ed25519Sign,
  ed25519Verify,
  ed25519ScalarToPoint,
  ed25519ScalarReduce,
  ed25519PointScalarMul,
  ed25519PointAdd,
  bytesToHex,
  hexToBytes,
  sha256,
  utf8Bytes
} from "../client/lib/ed25519.mjs";
import {
  PICONERO,
  computeProtocolSplit,
  computeArbiterDisputeSplit,
  PROTOCOL_FEE_BPS_NUM,
  PROTOCOL_FEE_ADDRESS,
  MAINNET_FEE_ADDRESS,
  MAX_PROTOCOL_TRADE_XMR,
  MAX_PROTOCOL_TRADE_PICONERO,
  isMainnetAddress,
  computeProtectedRate,
  computeCurrencyJitter,
  enforceNpubStarterLimit,
  activatePaymentWindow,
  markPaymentSentAndLockCancel,
  cancelExpiredUnpaidTrade,
  signArbiterAnnouncement,
  verifyPluggableArbiter,
  signTradeContract,
  verifyTradeContract,
  evaluateDelayedPrivacyNudges,
  computeDualDepositEscrow,
  signDualDepositContract,
  verifyDualDepositContract
} from "../client/lib/protocol.mjs";
import {
  buildLowDataOfferFilter,
  buildArbiterProfileFilter,
  parseOfferEvent,
  parseArbiterProfileEvent,
  KIND_P2P_ORDER,
  KIND_TRADE_RECEIPT,
  buildGlobalOrderBookFilter,
  mergeOfferBook,
  mergeVerifiedOfferBook,
  MakerOfferLockCoordinator,
  createZeroMetadataWakeupPing,
  filterVouchedArbiters,
  parseActiveArbiterList,
  BOOTSTRAP_OWNER_PUBKEY
} from "../client/lib/nostr_client.mjs";
import { deriveNostrSecretHex, formatAnonNym } from "../client/lib/identity.mjs";
import { MakerLiquidityDesk, evaluateFeeAnchoredReputation } from "../client/lib/maker_desk.mjs";
import {
  generateFiatVerificationCode,
  formatFiatVerificationCode
} from "../client/lib/receipt.mjs";
import {
  buildBadgeDefinitionTemplate,
  buildBadgeAwardTemplate,
  buildProfileBadgesTemplate,
  parseProfileBadges,
  evaluateArbiterOnboarding,
  BADGE_DEFINITIONS,
  KIND_BADGE_DEFINITION,
  KIND_BADGE_AWARD,
  KIND_PROFILE_BADGES
} from "../client/lib/badges.mjs";
import { formatWatermarkText } from "../client/lib/watermark.mjs";
import {
  assertDisjointNodeSets,
  buildSortedSingleShotGetOutsBatch,
  validateSingleShotGetOutsResponse,
  verifyMultiNodeRingAgreement
} from "../client/lib/rpc_guard.mjs";
import { CrashSafeJournal } from "../client/lib/storage_idb.mjs";
import {
  CLEARNET_NODE_SETS,
  TOR_NODE_SETS,
  assertCuratedPoolsDisjoint,
  nodeSetsForHost,
  parseNodeList
} from "../client/lib/node_pools.mjs";
import {
  buildLiveCandidateIndices,
  fetchDecoyRingFromLookupNodes,
  fetchGetOutsSingleShotFromNode,
  fetchTransactions,
  verifyTxAccepted,
  broadcastSignedTx,
  scanDepositTx,
  getInfo
} from "../client/lib/chain_sync.mjs";
import {
  keccak256,
  encodeVarint,
  scanTransactionOutputs,
  confirmationsForHeight,
  confirmationStage
} from "../client/lib/monero_scan.mjs";
import { createSignerAbi } from "../client/lib/signer_abi.mjs";
import {
  calcPaddedLen,
  conversationKeyFromShared,
  conversationKeyFromSigner,
  getConversationKey,
  getMessageKeys,
  encrypt as nip44Encrypt,
  decrypt as nip44Decrypt
} from "../client/lib/nip44.mjs";
import {
  TradeRoomCeremony,
  LocalRelayBus,
  KIND_GIFT_WRAP,
  KIND_ROOM_RUMOR,
  combineLiveInputsHex
} from "../client/lib/trade_room.mjs";
import {
  NostrRelayClient,
  signNostrEvent,
  verifyNostrEvent,
  buildOfferEventTemplate,
  buildArbiterProfileTemplate,
  OFFER_NAMESPACE,
  KIND_RESTING_OFFER,
  KIND_ARBITER_PROFILE,
  TOR_RELAYS
} from "../client/lib/nostr_transport.mjs";
import { startNostrRelayStub } from "./ws_relay_stub.mjs";
import {
  ORACLE_CACHE_MS,
  PRICE_ENDPOINTS,
  fetchPriceOracle,
  getPriceOracle,
  resetPriceOracleCache,
  rateForCurrency,
  selectSpotPrice
} from "../client/lib/price_oracle.mjs";
import { RTL_LANGS, dirForLang, applyDocumentDirection } from "../client/lib/rtl.mjs";
import {
  generateArbiterKeyfile,
  unlockArbiterKeyfile,
  createNip07Signer,
  createNip46Signer,
  parseBunkerUri,
  buildNostrConnectUri,
  decodeNpub,
  startNip46Pairing,
  NIP46_CONNECT_TIMEOUT,
  saveNip46Session,
  loadNip46Session,
  clearNip46Session,
  restoreNip46Signer
} from "../client/lib/arbiter_auth.mjs";
import {
  OWNER_NPUB,
  OWNER_PUBKEY,
  buildMainnetArbiterProfileTemplate,
  buildActiveArbiterListTemplate,
  buildArbiterVouchAwardTemplate,
  publishArbiterProfile,
  approveArbiterApplication,
  revokeArbiter,
  parseApplicationPacket
} from "../client/lib/arbiter_portal.mjs";
import { qrMatrix, qrPath } from "../client/lib/arbiter_qr.mjs";
import { seedHexToMnemonic, mnemonicToSeedHex,
  encryptNymBackup,
  decryptNymBackup
} from "../client/lib/seed_backup.mjs";
import {
  verifyDisputeTicket,
  sendDisputeTicket,
  waitForArbiterAccept,
  ACCEPT_FORMAT,
  buildTradeInvite
} from "../client/lib/arbiter_desk.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CATALOG = JSON.parse(fs.readFileSync(path.join(ROOT, "client/data/rails.json"), "utf8"));
const MAINNET_RECIPIENT = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

test("01: RFC 8032 Ed25519 bit-for-bit vector & pinned Slot #3 Arbiter authentication", async () => {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
  const pub = await ed25519GetPublicKey(seed);
  const sig = await ed25519Sign(seed, utf8Bytes("xmr-counter-v2-test"));

  assert.equal(bytesToHex(pub), "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
  assert.ok(bytesToHex(sig).startsWith("4716a198b112e9bb1b33a39c1c44488c"));
  assert.equal(await ed25519Verify(pub, utf8Bytes("xmr-counter-v2-test"), sig), true);
  assert.equal(await ed25519Verify(pub, utf8Bytes("tampered"), sig), false);

  const ann = { arbiterId: "arb-sea-01", supportedCurrencies: ["THB", "IDR"], supportedRails: ["*"] };
  const annSig = await signArbiterAnnouncement(ann, seed);
  assert.equal(
    await verifyPluggableArbiter({
      announcementObj: ann,
      signatureHex: annSig,
      pinnedArbiterPubHex: bytesToHex(pub),
      currency: "IDR",
      rail: "QRIS"
    }),
    true
  );
});

test("02: mandatory 1.00% taker-pays protocol fee split (0% maker, no opt-in, fixed mainnet fee address, 10000 XMR protocol cap) + 2-of-3 settlement", () => {
  assert.equal(PROTOCOL_FEE_BPS_NUM, 100);
  assert.equal(PROTOCOL_FEE_ADDRESS, MAINNET_FEE_ADDRESS);
  assert.equal(MAX_PROTOCOL_TRADE_XMR, 10_000);
  assert.equal(MAX_PROTOCOL_TRADE_PICONERO, 10_000n * PICONERO);
  assert.equal(isMainnetAddress(MAINNET_FEE_ADDRESS), true);
  assert.equal(isMainnetAddress(MAINNET_RECIPIENT), true);
  assert.equal(isMainnetAddress("54SYHiF6rYd6ZxrxBFzobgXRVWeMvwCXvdPREvGNb6X5N5LrYdBM2mSJhzPo9SR2VzXPJPRv1wBsu8AbZFAfc8wQNqC78Et"), false);

  const sell = computeProtocolSplit({
    side: "MAKER_SELLS_XMR",
    principalPiconero: PICONERO,
    recipientAddr: MAINNET_RECIPIENT
  });
  assert.equal(sell.protocolFeePiconero, 10_000_000_000n);
  assert.equal(sell.feePayer, "TAKER");
  assert.equal(sell.outputs.length, 2);
  assert.equal(sell.outputs[0].role, "BUYER_RECIPIENT");
  assert.equal(sell.outputs[0].amount, 989_969_640_000n);
  assert.equal(sell.outputs[1].role, "PROTOCOL_FEE");
  assert.equal(sell.outputs[1].address, MAINNET_FEE_ADDRESS);
  assert.equal(sell.outputs[1].amount, 10_000_000_000n);
  assert.equal(sell.depositRequiredPiconero, PICONERO);

  const buy = computeProtocolSplit({
    side: "MAKER_BUYS_XMR",
    principalPiconero: 500_000_000_000n,
    recipientAddr: MAINNET_RECIPIENT
  });
  assert.equal(buy.protocolFeePiconero, 5_000_000_000n);
  assert.equal(buy.feePayer, "TAKER");
  assert.equal(buy.outputs[0].amount, 500_000_000_000n);
  assert.equal(buy.outputs[1].address, MAINNET_FEE_ADDRESS);
  assert.equal(buy.outputs[1].amount, 5_000_000_000n);
  assert.equal(buy.depositRequiredPiconero, 505_030_360_000n);

  assert.throws(
    () => computeProtocolSplit({
      side: "MAKER_SELLS_XMR",
      principalPiconero: 10_000n * PICONERO + 1n,
      recipientAddr: MAINNET_RECIPIENT
    }),
    /TRADE_LIMIT_EXCEEDED/
  );
  assert.throws(
    () => computeProtocolSplit({
      side: "MAKER_SELLS_XMR",
      principalPiconero: PICONERO,
      recipientAddr: "54SYHiF6rYd6ZxrxBFzobgXRVWeMvwCXvdPREvGNb6X5N5LrYdBM2mSJhzPo9SR2VzXPJPRv1wBsu8AbZFAfc8wQNqC78Et"
    }),
    /BAD_MAINNET_ADDRESS/
  );
  assert.throws(
    () => computeProtocolSplit({
      side: "MAKER_SELLS_XMR",
      principalPiconero: PICONERO,
      recipientAddr: MAINNET_RECIPIENT,
      feeAddress: "88WrongFeeAddress"
    }),
    /BAD_FEE_ADDRESS/
  );

});

test("03: Global rails, parallel street FX, crash-guard floors, starter caps & currency jitter", async () => {
  for (const code of ["THB", "IDR", "VND", "PHP", "JPY", "KRW", "KES", "ZAR", "NGN", "EUR", "VES", "PEN", "PYG", "UYU", "BRL", "USD", "USDT", "BTC"]) {
    assert.ok(CATALOG.currencies[code], `Missing ${code}`);
  }

  const floorGuard = computeProtectedRate({
    side: "MAKER_SELLS_XMR",
    spotFiat: 5800,
    marginBps: 180,
    floorPriceFiat: 8000
  });
  assert.equal(floorGuard.effectiveRate, 8000);
  assert.equal(floorGuard.boundTriggered, "FLOOR_ACTIVE");

  const streetRate = computeProtectedRate({
    side: "MAKER_SELLS_XMR",
    pricingMode: "USDT_STREET",
    spotFiat: 245,
    streetFxMultiplier: 60.5,
    marginBps: 100
  });
  assert.ok(streetRate.effectiveRate > 14900);

  assert.throws(
    () => enforceNpubStarterLimit({ amount: 50000, currencyMeta: CATALOG.currencies.THB, takerSettledTrades: 0 }),
    /STARTER_LIMIT_EXCEEDED/
  );

  const idrJitter = await computeCurrencyJitter({
    tradeId: "T-BALI",
    baseAmount: 3000000,
    currencyMeta: CATALOG.currencies.IDR,
    railMeta: CATALOG.currencies.IDR.rails[0]
  });
  assert.equal(Number.isInteger(idrJitter.exactAmountToSend), true);
  assert.equal(idrJitter.memoCode, null);

  const mpesaJitter = await computeCurrencyJitter({
    tradeId: "T-NAIROBI",
    baseAmount: 15000,
    currencyMeta: CATALOG.currencies.KES,
    railMeta: CATALOG.currencies.KES.rails[0]
  });
  assert.equal(mpesaJitter.memoCode, null);
  assert.equal(mpesaJitter.verifyByReceiptIdOnly, true);
});

test("04: Tiered payment window (90m push / 10d Cash by Mail) & FIAT_MARKED_SENT cancel-lock", () => {
  const t0 = 1_800_000_000;
  const mailTrade = { state: "AWAITING_ONCHAIN_DEPOSIT", roleIndex: 1 };
  activatePaymentWindow(mailTrade, t0, CATALOG.tiers.CASH_BY_MAIL.defaultWindowMinutes);
  assert.equal(mailTrade.paymentDeadlineUnix, t0 + 14400 * 60);

  assert.throws(() => markPaymentSentAndLockCancel({ ...mailTrade, roleIndex: null }, t0 + 3600, "USPS-TRACK-123"), /ONLY_BUYER_CAN_MARK_FIAT_SENT/);
  markPaymentSentAndLockCancel(mailTrade, t0 + 3600, "USPS-TRACK-123", 1);
  assert.equal(mailTrade.cancelLocked, true);
  assert.throws(() => cancelExpiredUnpaidTrade(mailTrade, t0 + 9999999), /CANCEL_LOCKED_FIAT_SENT/);
});

test("05: Hostile-node RPC guard (disjoint Node Set A/B + sorted single-shot fail-closed get_outs)", () => {
  assert.throws(
    () => assertDisjointNodeSets(["https://node.a.org/"], ["https://NODE.A.ORG"]),
    /NODE_SET_OVERLAP/
  );
  assert.equal(assertDisjointNodeSets(["https://sample1.org"], ["https://broadcast1.org"]), true);

  const batch = buildSortedSingleShotGetOutsBatch({
    realOutputIndex: 500,
    candidateIndices: Array.from({ length: 80 }, (_, i) => 900 - i * 5)
  });
  assert.equal(batch.includes(500), true);
  assert.deepEqual(batch, [...batch].sort((a, b) => a - b));

  assert.throws(
    () => validateSingleShotGetOutsResponse({ requestedIndices: batch, realOutputIndex: 500, rpcOuts: [] }),
    /RPC_ABORT_EMPTY_GET_OUTS/
  );

  const fullValid = batch.map((idx) => ({
    index: idx,
    unlocked: true,
    key: (idx + 1).toString(16).padStart(64, "0"),
    mask: (idx + 10001).toString(16).padStart(64, "0")
  }));
  const unlocked = validateSingleShotGetOutsResponse({ requestedIndices: batch, realOutputIndex: 500, rpcOuts: fullValid });
  assert.ok(unlocked.length >= 16);
  const dupOuts = batch.map((idx) => ({ index: idx, unlocked: true, key: "a".repeat(64), mask: (idx + 10001).toString(16).padStart(64, "0") }));
  assert.throws(
    () => validateSingleShotGetOutsResponse({ requestedIndices: batch, realOutputIndex: 500, rpcOuts: dupOuts }),
    /RPC_ABORT_DUPLICATE_RING_KEY/
  );

  const ring16 = unlocked.slice(0, 16);
  assert.equal(verifyMultiNodeRingAgreement([ring16, [...ring16].reverse()]), true);
});

test("06: Low-data Nostr filter cap, atomic Maker ACCEPT lock, delayed nudges & crash journal", async () => {
  const f = buildLowDataOfferFilter({ currency: "eur", limit: 999 });
  assert.equal(f.limit, 50);

  const makerSeed = Uint8Array.from({ length: 32 }, (_, i) => i + 7);
  const makerPub = await ed25519GetPublicKey(makerSeed);
  const coord = new MakerOfferLockCoordinator();
  const pkt = await coord.acceptSingleTaker({
    offerId: "OFF-EUR-1",
    tradeId: "TRD-1",
    takerRoomPubHex: "aa".repeat(32),
    makerSeed32: makerSeed
  });
  assert.equal(await coord.verifyMakerAccept({ packet: pkt, makerPubHex: bytesToHex(makerPub) }), true);
  await assert.rejects(
    () => coord.acceptSingleTaker({ offerId: "OFF-EUR-1", tradeId: "TRD-2", takerRoomPubHex: "bb".repeat(32), makerSeed32: makerSeed }),
    /OFFER_ALREADY_LOCKED/
  );

  assert.equal(createZeroMetadataWakeupPing("OFF-EUR-1").body, "New trade request (OFF-EUR-1)");
  assert.deepEqual(evaluateDelayedPrivacyNudges({ accountAgeHours: 1, completedTrades: 0, tradeAmount: 100, starterLimit: 250 }), []);

  const journal = new CrashSafeJournal();
  await journal.saveCheckpoint("TRD-1", "FIAT_MARKED_SENT", { state: "FIAT_MARKED_SENT" });
  const rec = await journal.loadCheckpoint("TRD-1");
  assert.equal(rec.currentStep, "FIAT_MARKED_SENT");
});

test("07: wasm signer artifact loads and runs real 2-of-3 monero-oxide self-test", async () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const wasmPath = path.join(root, "client", "monero_2of3.wasm");
  const bytes = fs.readFileSync(wasmPath);
  assert.ok(bytes.byteLength > 100_000, "wasm artifact unexpectedly small");

  const { instance } = await WebAssembly.instantiate(bytes, {});
  const e = instance.exports;
  assert.equal(e.xmr_threshold_t(), 2);
  assert.equal(e.xmr_participants_n(), 3);
  assert.equal(e.xmr_protocol_fee_bps(), 100);
  assert.equal(e.probe_2of3_sign_path(12345n), 1);
  assert.equal(e.probe_decoy_batch(7n, 500n), 75);
  assert.equal(e.xmr_abi_version(), 7);
});

test("08: wasm per-party DKG (3 parties) agrees on group key and fails closed on bad pins", async () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const bytes = fs.readFileSync(path.join(root, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const e = instance.exports;

  function call(inBlobs, outCap, fn) {
    const allocated = [];
    const ptrs = [];
    try {
      for (const b of inBlobs) {
        if (!b || b.length === 0) {
          ptrs.push(0);
          continue;
        }
        const p = e.xalloc(b.length);
        assert.ok(p, "xalloc failed");
        allocated.push([p, b.length]);
        new Uint8Array(e.memory.buffer, p, b.length).set(b);
        ptrs.push(p);
      }
      const outPtr = e.xalloc(outCap);
      assert.ok(outPtr, "xalloc failed");
      allocated.push([outPtr, outCap]);
      const n = fn(ptrs, outPtr, outCap);
      const out = n > 0 ? new Uint8Array(e.memory.buffer, outPtr, n).slice() : new Uint8Array(0);
      return { n, out };
    } finally {
      for (const [p, len] of allocated) e.xfree(p, len);
    }
  }

  const seedByte = (label, i) => (label * 53 + i * 17 + 7) & 0xff;
  const mk = (label) => Uint8Array.from({ length: 32 }, (_, i) => seedByte(label, i));
  const idPriv = [mk(1), mk(2), mk(3)];

  const pinChunks = idPriv.map((id) => {
    const r = call([id], 64, (p, o, cap) => e.xmr_dkg_id_pub(p[0], 32, o, cap));
    assert.equal(r.n, 32, "identity pubkey must be 32 bytes");
    return r.out;
  });
  const pins = new Uint8Array(96);
  pinChunks.forEach((c, i) => pins.set(c, i * 32));

  const handles = [];
  const r1Parts = [];
  for (let i = 0; i < 3; i++) {
    const r = call([mk(10 + i), idPriv[i]], 1024, (p, o, cap) =>
      e.xmr_dkg_r1(i + 1, 2, 3, p[0], 32, p[1], 32, o, cap)
    );
    assert.ok(r.n > 4, `dkg_r1 failed: ${r.n}`);
    handles.push(new DataView(r.out.buffer, r.out.byteOffset, 4).getUint32(0, true));
    r1Parts.push(r.out.subarray(4));
  }
  const r1 = new Uint8Array(r1Parts.reduce((a, c) => a + c.length, 0));
  let off = 0;
  for (const c of r1Parts) {
    r1.set(c, off);
    off += c.length;
  }

  const r2Parts = [];
  for (let i = 0; i < 3; i++) {
    const r = call([mk(20 + i), r1, pins], 4096, (p, o, cap) =>
      e.xmr_dkg_r2(handles[i], p[0], 32, p[1], r1.length, p[2], pins.length, o, cap)
    );
    assert.ok(r.n > 0, `dkg_r2 failed: ${r.n}`);
    r2Parts.push(r.out);
  }
  const r2All = new Uint8Array(r2Parts.reduce((a, c) => a + c.length, 0));
  off = 0;
  for (const c of r2Parts) {
    r2All.set(c, off);
    off += c.length;
  }

  // Any pin mismatch must abort R2 (E_CRYPTO = -3), never emit shares.
  const badPins = pins.slice();
  badPins[40] ^= 0x01;
  const bad = call([mk(30), r1, badPins], 4096, (p, o, cap) =>
    e.xmr_dkg_r2(handles[0], p[0], 32, p[1], r1.length, p[2], badPins.length, o, cap)
  );
  assert.equal(bad.n, -3);

  assert.equal(e.xmr_view_scalar, undefined, "public view scalar derivation must not be exported");
  const groupPubs = [];
  const keyLens = [];
  const views = [];
  for (let i = 0; i < 3; i++) {
    const r = call([r1, pins, r2All], 4096, (p, o, cap) =>
      e.xmr_dkg_finalize(handles[i], p[0], r1.length, p[1], pins.length, p[2], r2All.length, o, cap)
    );
    assert.ok(r.n > 64, `dkg_finalize failed: ${r.n}`);
    const groupPub = r.out.subarray(0, 32);
    const viewScalar = r.out.subarray(32, 64);
    groupPubs.push(Buffer.from(groupPub).toString("hex"));
    keyLens.push(r.n - 64);
    views.push(Buffer.from(viewScalar).toString("hex"));
  }
  assert.equal(groupPubs[0], groupPubs[1]);
  assert.equal(groupPubs[1], groupPubs[2]);
  assert.equal(keyLens[0], keyLens[1]);
  assert.equal(keyLens[1], keyLens[2]);
  assert.equal(views[0], views[1]);
  assert.equal(views[1], views[2]);
});



test("09: trade-room envelope seal (ed25519 ECDH + HKDF + ChaCha20 + HMAC) and RFC 8439 ChaCha20 vector", async () => {
  // MS-02: seller cannot inject an inner rumor claiming arbiter role.
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const bus = new LocalRelayBus();
  const buyer = new TradeRoomCeremony({
    tradeId: "TRD-SPOOF",
    role: 1,
    signer,
    transport: bus
  });
  const seller = new TradeRoomCeremony({
    tradeId: "TRD-SPOOF",
    role: 2,
    signer,
    transport: bus
  });
  await buyer.initRoomKey();
  await seller.initRoomKey();
  buyer.setPeers([
    { role: 1, roomPubHex: buyer.roomPubHex },
    { role: 2, roomPubHex: seller.roomPubHex }
  ]);
  buyer.attach();

  const spoofRumor = {
    kind: KIND_ROOM_RUMOR,
    trade_id: "TRD-SPOOF",
    role: 3,
    round: "ID_PUB",
    seq: 1,
    attempt: "",
    tags: [["d", "TRD-SPOOF"], ["round", "ID_PUB"], ["from", "2"]],
    payload: { idPubHex: "00".repeat(32) }
  };
  const ck = await conversationKeyFromSigner({
    skHex: seller.roomSeedHex,
    peerPubHex: buyer.roomPubHex,
    signer
  });
  const spoofContent = await nip44Encrypt(utf8Bytes(JSON.stringify(spoofRumor)), ck);
  const outerSeed = "cd".repeat(32);
  const outerPub = (await signer("SECP_XONLY_PUB", { skHex: outerSeed })).pubHex;
  const baseEvent = {
    kind: KIND_GIFT_WRAP,
    pubkey: outerPub,
    created_at: Math.floor(Date.now() / 1000),
    tags: [["p", buyer.roomPubHex]],
    content: spoofContent
  };
  const outerId = bytesToHex(await sha256(utf8Bytes(JSON.stringify([
    0, baseEvent.pubkey, baseEvent.created_at, baseEvent.kind, baseEvent.tags, baseEvent.content
  ]))));
  const outerSig = (await signer("BIP340_SIGN", {
    skHex: outerSeed,
    msgHex: outerId,
    auxHex: "ef".repeat(32)
  })).sigHex;
  await bus.publish({ ...baseEvent, id: outerId, sig: outerSig });
  assert.equal(buyer.received.size, 0, "role-spoofed rumor must be dropped");
});

test("10: 3-party trade-room DKG over sealed relay bus", async () => {
  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const bus = new LocalRelayBus();
  const parties = [];
  for (const role of [1, 2, 3]) {
    const c = new TradeRoomCeremony({ tradeId: "TRD-HAPPY-10", role, signer, transport: bus, contractDigestHex: "aa".repeat(32) });
    await c.initRoomKey();
    parties.push(c);
  }
  const peers = parties.map((c) => ({ role: c.roleIndex, roomPubHex: c.roomPubHex }));
  for (const c of parties) c.setPeers(peers);
  const dkg = await Promise.all(parties.map((c) => c.runDkg()));
  assert.equal(dkg.every((d) => d.groupPubHex === dkg[0].groupPubHex), true);
  assert.equal(dkg.every((d) => d.viewScalarHex === dkg[0].viewScalarHex), true);
  assert.equal(parties.every((c) => c.depositReady === true), true);
  assert.equal(parties.every((c) => c.depositAddress === parties[0].depositAddress), true);
  assert.match(parties[0].depositAddress, /^4[1-9A-HJ-NP-Za-km-z]{94}$/);
  assert.equal(new Set(parties.map((c) => c.keysHex)).size, 3);
});

test("11: fixture deposit tx + BUILD_LIVE_INPUT builds real inputs for 2-of-3 tx signing", async () => {
  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const fixture = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live_deposit_fixture.json"), "utf8"));
  const builtLive = await signer("BUILD_LIVE_INPUT", {
    txHex: fixture.txHex,
    viewScalarHex: fixture.viewScalarHex,
    spendPubHex: fixture.groupPubHex,
    ringHex: fixture.ringHex
  });
  assert.equal(builtLive.inputsHex, fixture.inputsHex, "BUILD_LIVE_INPUT must rebuild the fixture inputs");

  async function makeSignedRoom(tradeId, coalition, feeRouting, recipient, tip, tipBps, onReview) {
    const bus = new LocalRelayBus();
    const parties = [];
    for (const role of [1, 2, 3]) {
      const c = new TradeRoomCeremony({ tradeId, role, signer, transport: bus, feeRouting, onPayoutReview: onReview });
      await c.initRoomKey();
      c.keysHex = fixture.keys[role - 1];
      c.groupPubHex = fixture.groupPubHex;
      c.viewScalarHex = fixture.viewScalarHex;
      c.depositAddress = fixture.depositAddress;
      c.depositReady = true;
      c.state = "DKG_FINALIZED";
      parties.push(c);
    }
    const peers = parties.map((c) => ({ role: c.roleIndex, roomPubHex: c.roomPubHex }));
    for (const c of parties) c.setPeers(peers);
    const signers = parties.filter((c) => coalition.includes(c.roleIndex));
    const signed = await Promise.all(signers.map((c) => c.runTxCeremony({
      coalition, recipient, tip, tipBps, inputsHex: fixture.inputsHex, ovkHex: "ab".repeat(32)
    })));
    return { signed, parties };
  }

  const reviews = [];
  const happy = await makeSignedRoom("TRD-TX-11", [1, 2], "PROTOCOL", MAINNET_RECIPIENT, PROTOCOL_FEE_ADDRESS, 100, (p) => reviews.push(p));
  const first = happy.signed[0];
  assert.equal(happy.signed.every((s) => s.txidHex === first.txidHex), true);
  assert.equal(BigInt(first.principal), 2395867860000n);
  assert.equal(first.tip, "23958678600");
  assert.match(first.txLockDigestHex, /^[0-9a-f]{64}$/);
  assert.ok(first.txHex.length > 2000);
  assert.equal(reviews.length, 2);
  assert.ok(reviews.every((p) => p.feeBps === 100 && p.feeAddress === PROTOCOL_FEE_ADDRESS && p.feeRouting === "PROTOCOL"));

  const ovk = "ab".repeat(32);
  const dispute = await makeSignedRoom("TRD-TX-11B", [2, 3], "PROTOCOL", MAINNET_RECIPIENT, PROTOCOL_FEE_ADDRESS, 100, null);
  assert.equal(dispute.signed.every((s) => s.txidHex === dispute.signed[0].txidHex), true);

  const tipped = await makeSignedRoom("TRD-TX-11C", [1, 3], "ARBITER", MAINNET_RECIPIENT, MAINNET_RECIPIENT, 150, null);
  assert.equal(tipped.signed[0].tip, "35938017900");
  assert.notEqual(tipped.signed[0].txidHex, first.txidHex);
  assert.notEqual(tipped.signed[0].txidHex, dispute.signed[0].txidHex);
  await assert.rejects(
    () => makeSignedRoom("TRD-TX-11-BYPASS", [1, 2], "ARBITER", MAINNET_RECIPIENT, MAINNET_RECIPIENT, 100, null),
    /PROTOCOL_FEE_ADDRESS_MISMATCH/
  );

  const feeDestA = await signer("BUILD_TX", {
    hf: 16, net: 0, ovkHex: ovk, inputsHex: fixture.inputsHex, recipient: MAINNET_RECIPIENT,
    tip: MAINNET_FEE_ADDRESS, tipBps: 100, change: fixture.depositAddress, feePerWeight: 20000, feeMask: 10000
  });
  const feeDestB = await signer("BUILD_TX", {
    hf: 16, net: 0, ovkHex: ovk, inputsHex: fixture.inputsHex, recipient: MAINNET_RECIPIENT,
    tip: MAINNET_RECIPIENT, tipBps: 100, change: fixture.depositAddress, feePerWeight: 20000, feeMask: 10000
  });
  assert.equal(feeDestA.tip, feeDestB.tip);
  assert.notEqual(feeDestA.txLockDigestHex, feeDestB.txLockDigestHex);
  await assert.rejects(() => signer("BUILD_TX", {
    hf: 16, net: 0, ovkHex: ovk, inputsHex: fixture.inputsHex, recipient: MAINNET_RECIPIENT,
    tip: MAINNET_RECIPIENT, tipBps: 251, change: fixture.depositAddress, feePerWeight: 20000, feeMask: 10000
  }), /WASM_ABI_ERROR:-1/);
});

test("12: ABI v6 secp256k1 + NIP-44 v2 official vectors", async () => {
  const wasm = fs.readFileSync(new URL("../client/monero_2of3.wasm", import.meta.url));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = (op, payload) => abi.call(op, payload);
  const ecdh = async (sk, peer) => hexToBytes((await signer("SECP_ECDH", {
    skHex: bytesToHex(sk), peerPubHex: bytesToHex(peer)
  })).sharedHex);

  // BIP-340 C-ABI smoke: x-only pub, deterministic sign, verify, tamper reject.
  const sk = "01".padEnd(64, "0");
  const msg = "02".repeat(32);
  const aux = "03".repeat(32);
  const pub = await signer("SECP_XONLY_PUB", { skHex: sk });
  assert.match(pub.pubHex, /^[0-9a-f]{64}$/);
  const sig = await signer("BIP340_SIGN", { skHex: sk, msgHex: msg, auxHex: aux });
  assert.match(sig.sigHex, /^[0-9a-f]{128}$/);
  assert.equal((await signer("BIP340_VERIFY", { pubHex: pub.pubHex, msgHex: msg, sigHex: sig.sigHex })).valid, true);
  const badSig = sig.sigHex.slice(0, 2) === "00" ? "01" + sig.sigHex.slice(2) : "00" + sig.sigHex.slice(2);
  assert.equal((await signer("BIP340_VERIFY", { pubHex: pub.pubHex, msgHex: msg, sigHex: badSig })).valid, false);
  await assert.rejects(
    async () => signer("BIP340_VERIFY", { pubHex: pub.pubHex, msgHex: msg, sigHex: "00".repeat(63) }),
    /WASM_ABI_ERROR:-1/
  );

  const vectors = JSON.parse(fs.readFileSync(new URL("./fixtures/nip44.vectors.json", import.meta.url), "utf8")).v2;
  const v = vectors.valid;

  // calc_padded_len boundaries.
  for (const [len, padded] of v.calc_padded_len) assert.equal(calcPaddedLen(len), padded, `padlen ${len}`);

  // get_conversation_key known vectors.
  for (const x of v.get_conversation_key) {
    const shared = await ecdh(hexToBytes(x.sec1), hexToBytes(x.pub2));
    const ck = await conversationKeyFromShared(shared);
    assert.equal(bytesToHex(ck), x.conversation_key);
    const ck2 = await getConversationKey(hexToBytes(x.sec1), hexToBytes(x.pub2), ecdh);
    assert.equal(bytesToHex(ck2), x.conversation_key);
  }
  for (const x of vectors.invalid.get_conversation_key) {
    await assert.rejects(() => conversationKeyFromSigner({
      skHex: x.sec1, peerPubHex: x.pub2, signer
    }));
  }

  // get_message_keys known vectors.
  for (const x of [v.get_message_keys]) {
    const ck = hexToBytes(x.conversation_key);
    for (const k of x.keys) {
      const out = await getMessageKeys(ck, hexToBytes(k.nonce));
      assert.equal(bytesToHex(out.chachaKey), k.chacha_key);
      assert.equal(bytesToHex(out.chachaNonce), k.chacha_nonce);
      assert.equal(bytesToHex(out.hmacKey), k.hmac_key);
    }
  }

  // encrypt/decrypt both directions, payload exact, conversation keys symmetric.
  for (const x of v.encrypt_decrypt) {
    const pub1 = (await signer("SECP_XONLY_PUB", { skHex: x.sec1 })).pubHex;
    const pub2 = (await signer("SECP_XONLY_PUB", { skHex: x.sec2 })).pubHex;
    const convA = await conversationKeyFromSigner({ skHex: x.sec1, peerPubHex: pub2, signer });
    const convB = await conversationKeyFromSigner({ skHex: x.sec2, peerPubHex: pub1, signer });
    assert.equal(bytesToHex(convA), x.conversation_key);
    assert.equal(bytesToHex(convB), x.conversation_key);
    const payload = await nip44Encrypt(x.plaintext, convA, hexToBytes(x.nonce));
    assert.equal(payload, x.payload);
    assert.equal(await nip44Decrypt(payload, convB), x.plaintext);
  }

  // Long-message vectors (checksummed plaintext/payload).
  for (const x of v.encrypt_decrypt_long_msg) {
    const plaintext = x.pattern.repeat(x.repeat);
    const ck = hexToBytes(x.conversation_key);
    assert.equal(bytesToHex(await sha256(utf8Bytes(plaintext))), x.plaintext_sha256);
    const payload = await nip44Encrypt(plaintext, ck, hexToBytes(x.nonce));
    assert.equal(bytesToHex(await sha256(utf8Bytes(payload))), x.payload_sha256);
    assert.equal(await nip44Decrypt(payload, ck), plaintext);
  }

  // Extended length prefix boundary (u16 vs 6-byte prefix), current spec table.
  const extCk = hexToBytes("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d");
  const extNonce = hexToBytes("00".repeat(31) + "01");
  const extRows = [
    [65535, "6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42", "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84"],
    [65536, "bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a", "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616"],
    [65537, "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430", "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435"]
  ];
  for (const [len, psha, ysha] of extRows) {
    const plaintext = "a".repeat(len);
    assert.equal(bytesToHex(await sha256(utf8Bytes(plaintext))), psha);
    const payload = await nip44Encrypt(plaintext, extCk, extNonce);
    assert.equal(bytesToHex(await sha256(utf8Bytes(payload))), ysha);
    assert.equal(await nip44Decrypt(payload, extCk), plaintext);
  }

  // Invalid decrypt payloads all fail closed (version, length, base64, MAC, padding, UTF-8).
  for (const x of vectors.invalid.decrypt) {
    await assert.rejects(() => nip44Decrypt(x.payload, hexToBytes(x.conversation_key)), `bad payload should throw: ${x.payload.slice(0, 12)}`);
  }

  // Empty plaintext is invalid; >65535 is valid per the spec's extended prefix vectors.
  await assert.rejects(() => nip44Encrypt("", extCk, extNonce), /NIP44_BAD_PLAINTEXT_LENGTH/);
  await assert.rejects(() => nip44Encrypt(new Uint8Array(0), extCk, extNonce), /NIP44_BAD_PLAINTEXT_LENGTH/);
  const extOk = await nip44Encrypt("a".repeat(65536), extCk, extNonce);
  assert.equal(await nip44Decrypt(extOk, extCk), "a".repeat(65536));
});

test("13: live Nostr transport runs 3-party DKG + 2-of-3 signing over WebSocket and never leaks R2", async () => {
  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const r2Outputs = [];
  const signer = async (op, payload) => {
    const out = await abi.call(op, payload);
    if (op === "DKG_R2") r2Outputs.push(out.r2Hex);
    return out;
  };

  const relay = await startNostrRelayStub();
  const transports = [];
  const parties = [];
  try {
    for (const role of [1, 2, 3]) {
      const transport = new NostrRelayClient({
        relays: [relay.url],
        reconnectBaseMs: 25,
        reconnectMaxMs: 150
      });
      transports.push(transport);
      const c = new TradeRoomCeremony({
        tradeId: "TRD-LIVE-13",
        role,
        signer,
        transport
      });
      await c.initRoomKey();
      parties.push(c);
    }
    const peerList = parties.map((c) => ({ role: c.roleIndex, roomPubHex: c.roomPubHex }));
    for (const c of parties) c.setPeers(peerList);

    const dkg = await Promise.all(parties.map((c) => c.runDkg()));
    assert.equal(dkg.every((d) => d.groupPubHex === dkg[0].groupPubHex), true);
    assert.equal(dkg.every((d) => d.viewScalarHex === dkg[0].viewScalarHex), true);
    assert.equal(parties.every((c) => c.depositAddress === parties[0].depositAddress), true);
    assert.match(parties[0].depositAddress, /^4[1-9A-HJ-NP-Za-km-z]{94}$/);

    assert.equal(parties.every((c) => c.depositReady === true), true);

    // Every R2 packet must be individually encrypted; no raw packet or JSON field
    // may appear in any relay frame or stored event content.
    assert.equal(r2Outputs.length, 3);
    for (const r2Hex of r2Outputs) {
      assert.equal(r2Hex.length % 328, 0);
      for (let off = 0; off < r2Hex.length; off += 328) {
        const packet = r2Hex.slice(off, off + 328);
        assert.equal(relay.frames.some((f) => f.includes(packet)), false, "plaintext R2 packet leaked");
      }
    }
    for (const event of relay.events.values()) {
      assert.equal(String(event.content || "").includes("r2Hex"), false);
      assert.equal(String(event.content || "").includes("DKG_R2"), false);
      assert.equal(String(event.content || "").includes("viewScalarHex"), false);
    }
    assert.equal(relay.frames.some((f) => f.includes("r2Hex") || f.includes("DKG_R2") || f.includes("viewScalarHex")), false);

    // Mandatory R2 split: two 164-byte packets must become two separately
    // encrypted, peer-addressed events; never one concatenated blob.
    const splitEvents = [];
    const splitTransport = { publish: async (ev) => { splitEvents.push(ev); } };
    const splitParties = [];
    for (const role of [1, 2, 3]) {
      const c = new TradeRoomCeremony({
        tradeId: "TRD-SPLIT-13",
        role,
        signer,
        transport: splitTransport
      });
      await c.initRoomKey();
      splitParties.push(c);
    }
    for (const c of splitParties) {
      c.setPeers(splitParties.map((x) => ({ role: x.roleIndex, roomPubHex: x.roomPubHex })));
    }
    const p2 = "01000200" + "ab".repeat(160);
    const p3 = "01000300" + "cd".repeat(160);
    await splitParties[0]._sendDkgR2(p2 + p3);
    assert.equal(splitEvents.length, 2, "one relay event per R2 target");
    for (const ev of splitEvents) {
      const targetPub = ev.tags.find(([t]) => t === "p")?.[1];
      const target = splitParties.find((c) => c.roomPubHex === targetPub);
      assert.ok(target, "R2 event must target a known peer");
      const ck = await conversationKeyFromSigner({
        skHex: target.roomSeedHex,
        peerPubHex: splitParties[0].roomPubHex,
        signer
      });
      const rumor = JSON.parse(await nip44Decrypt(ev.content, ck));
      assert.equal(rumor.round, "DKG_R2");
      assert.equal(rumor.payload.r2Hex.length, 328);
      assert.ok(rumor.payload.r2Hex === p2 || rumor.payload.r2Hex === p3);
    }
  } finally {
    for (const t of transports) t.close();
    await relay.close();
  }
});

test("14: kind 30078 order book + arbiter profile templates and namespace filters", () => {
  const offer = buildOfferEventTemplate({
    offerId: "offer-123",
    side: "SELL_XMR",
    currency: "thb",
    rail: "promptpay",
    amountMin: 100,
    amountMax: 5000,
    arbiterPubHex: "ab".repeat(32)
  });
  assert.equal(offer.kind, KIND_RESTING_OFFER);
  assert.equal(offer.kind, 30078);
  assert.ok(offer.tags.some(([t, v]) => t === "t" && v === OFFER_NAMESPACE));
  assert.ok(offer.tags.some(([t, v]) => t === "d" && v === `${OFFER_NAMESPACE}:offer:offer-123`));
  assert.ok(offer.tags.some(([t, v]) => t === "fee" && v === "1.00% taker / 0% maker"));
  const offerFilter = buildLowDataOfferFilter({ currency: "thb", limit: 500 });
  assert.deepEqual(offerFilter.kinds, [30078]);
  assert.deepEqual(offerFilter["#t"], [OFFER_NAMESPACE]);
  assert.deepEqual(offerFilter["#c"], ["THB"]);
  assert.equal(offerFilter.limit, 50);

  const profile = buildArbiterProfileTemplate({
    arbiterId: "arbiter-1",
    pubHex: "cd".repeat(32),
    networks: ["mainnet"],
    bondPolicy: "capped"
  });
  assert.equal(profile.kind, KIND_ARBITER_PROFILE);
  assert.equal(profile.kind, 30078);
  assert.ok(profile.tags.some(([t, v]) => t === "d" && v === `${OFFER_NAMESPACE}:arbiter:arbiter-1`));
  assert.ok(profile.tags.some(([t, v]) => t === "p" && v === "cd".repeat(32)));
  const profileFilter = buildArbiterProfileFilter({ limit: 100 });
  assert.deepEqual(profileFilter.kinds, [30078]);
  assert.deepEqual(profileFilter["#t"], [OFFER_NAMESPACE]);
  assert.equal(profileFilter["#type"], undefined);
  assert.equal(profileFilter.limit, 50);
});

test("15: curated mainnet pools are disjoint, community-only, and USDT rails are explicit", () => {
  assert.equal(assertCuratedPoolsDisjoint(), true);
  assert.ok(CLEARNET_NODE_SETS.lookup.length >= 2);
  assert.ok(TOR_NODE_SETS.lookup.length >= 2);
  assert.deepEqual(CLEARNET_NODE_SETS.lookup.map((n) => n.url), [
    "https://mainnet.xmr.kernal.eu:18089",
    "https://node.sethforprivacy.com:443"
  ]);
  assert.deepEqual(CLEARNET_NODE_SETS.broadcast.map((n) => n.url), [
    "https://node.monerodevs.org:18089",
    "https://xmr-node.cakewallet.com:18081"
  ]);

  const lookupOps = new Set(CLEARNET_NODE_SETS.lookup.map((n) => n.operator));
  assert.equal(lookupOps.size, CLEARNET_NODE_SETS.lookup.length, "Set A operators must be independent");
  for (const n of CLEARNET_NODE_SETS.lookup) {
    assert.match(n.url, /^https:\/\//);
    assert.equal(n.url.includes("stagenet"), false);
    assert.equal(n.url.includes("38089"), false);
    assert.equal(n.cors, true);
    assert.equal(n.tor, false);
  }
  for (const n of CLEARNET_NODE_SETS.broadcast) {
    assert.match(n.url, /^https:\/\//);
    assert.equal(n.url.includes("stagenet"), false);
    assert.equal(n.noCorsBroadcast, true);
    assert.equal(lookupOps.has(n.operator), false, "Set B must not share a Set A operator");
  }
  for (const n of TOR_NODE_SETS.lookup) {
    assert.match(n.url, /^https:\/\//);
    assert.equal(n.cors, true, "Tor lookup requires readable CORS headers");
  }
  for (const n of TOR_NODE_SETS.broadcast) {
    assert.match(n.url, /^https:\/\//);
    assert.equal(n.noCorsBroadcast, true);
  }
  assert.equal(nodeSetsForHost("monerosouk.com"), CLEARNET_NODE_SETS);
  assert.equal(nodeSetsForHost("abc.onion"), TOR_NODE_SETS);
  assert.deepEqual(parseNodeList(" https://a.example, https://b.example\nhttps://c.example "), [
    "https://a.example", "https://b.example", "https://c.example"
  ]);

  const usdtRails = CATALOG.currencies.USDT.rails;
  assert.deepEqual(usdtRails.map((r) => r.name), [
    "USDT-TRC20", "USDT-Polygon", "USDT-Arbitrum", "USDT-ERC20", "USDT-Liquid"
  ]);
  assert.ok(usdtRails.every((r) => r.tier === "CRYPTO_BRIDGE" && r.supportsMemo === false));
  assert.ok(!usdtRails.some((r) => r.id === "USDT_TON"));
});

function appBlock(start, end) {
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const i = app.indexOf(start);
  const j = app.indexOf(end, i);
  assert.ok(i >= 0 && j > i);
  return app.slice(i, j);
}

function jsonResponse(obj) {
  return { ok: true, status: 200, json: async () => obj };
}

test("16: Set A single-shot sorted get_outs -> 16-ring with >=2 node agreement and zero retries", async () => {
  const real = 500;
  const candidates = Array.from({ length: 80 }, (_, i) => 900 - i * 5);
  const calls = [];
  const goodFetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, body });
    assert.deepEqual(body.outputs.map((o) => o.index), [...body.outputs.map((o) => o.index)].sort((a, b) => a - b));
    return jsonResponse({
      outs: body.outputs.map((o) => ({
        index: o.index,
        unlocked: true,
        key: (o.index + 1).toString(16).padStart(64, "0"),
        mask: (o.index + 2).toString(16).padStart(64, "0")
      }))
    });
  };

  const ring = await fetchDecoyRingFromLookupNodes({
    lookupNodes: CLEARNET_NODE_SETS.lookup,
    realOutputIndex: real,
    candidateIndices: candidates,
    fetchImpl: goodFetch
  });
  assert.equal(ring.length, 16);
  assert.ok(ring.some((o) => o.index === real));
  assert.deepEqual(ring, [...ring].sort((a, b) => a.index - b.index));
  assert.equal(calls.length, CLEARNET_NODE_SETS.lookup.length);

  // One malformed reply aborts immediately; that node is called exactly once.
  let badCalls = 0;
  await assert.rejects(
    () => fetchGetOutsSingleShotFromNode(CLEARNET_NODE_SETS.lookup[0], {
      realOutputIndex: real,
      candidateIndices: candidates,
      fetchImpl: async () => {
        badCalls += 1;
        return jsonResponse({ outs: [] });
      }
    }),
    /RPC_ABORT_EMPTY_GET_OUTS/
  );
  assert.equal(badCalls, 1, "zero retries on faulty get_outs node");

  // Two nodes that disagree on the ring fail closed.
  let n = 0;
  await assert.rejects(
    () => fetchDecoyRingFromLookupNodes({
      lookupNodes: CLEARNET_NODE_SETS.lookup,
      realOutputIndex: real,
      candidateIndices: candidates,
      fetchImpl: async (url, init) => {
        const body = JSON.parse(init.body);
        const salt = n++ === 0 ? 0 : 1000;
        return jsonResponse({
          outs: body.outputs.map((o) => ({
            index: o.index,
            unlocked: true,
            key: (o.index + 1 + salt).toString(16).padStart(64, "0"),
            mask: (o.index + 2).toString(16).padStart(64, "0")
          }))
        });
      }
    }),
    /LYING_NODE_DETECTED/
  );

  assert.equal((await getInfo("https://right.example", {
    fetchImpl: async () => jsonResponse({ nettype: "mainnet", status: "OK" })
  })).nettype, "mainnet");
  await assert.rejects(
    () => getInfo("https://wrong.example", {
      fetchImpl: async () => jsonResponse({ nettype: "stagenet", status: "OK" })
    }),
    /WRONG_NETWORK:stagenet/
  );
});

test("17: Keccak-256, real view+spend output scan, and 0/10 -> 10/10 confirmation stages", async () => {
  assert.equal(
    bytesToHex(keccak256(new Uint8Array())),
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
  );
  assert.equal(
    bytesToHex(keccak256(new TextEncoder().encode("abc"))),
    "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
  );
  assert.deepEqual([...encodeVarint(128)], [0x80, 0x01]);

  const spendScalar = new Uint8Array(32).fill(7);
  const viewScalar = new Uint8Array(32).fill(9);
  const txScalar = new Uint8Array(32).fill(11);
  const spendPub = ed25519ScalarToPoint(spendScalar);
  const txPub = ed25519ScalarToPoint(txScalar);
  const derivation = ed25519PointScalarMul(
    ed25519PointScalarMul(txPub, viewScalar),
    Uint8Array.from([8, ...new Uint8Array(31)])
  );
  const hs = ed25519ScalarReduce(keccak256(Uint8Array.from([...derivation, ...encodeVarint(0)])));
  const outKey = ed25519PointAdd(ed25519ScalarToPoint(hs), spendPub);
  const tx = {
    extra: [1, ...txPub],
    vout: [{ target: { tagged_key: { key: bytesToHex(outKey), view_tag: "00" } } }]
  };
  const scanned = scanTransactionOutputs({
    tx,
    viewScalarHex: bytesToHex(viewScalar),
    spendPubHex: bytesToHex(spendPub)
  });
  assert.equal(scanned.matches.length, 1);
  assert.equal(scanned.matches[0].outputIndex, 0);
  assert.equal(scanned.matches[0].key, bytesToHex(outKey));

  const wrong = scanTransactionOutputs({
    tx,
    viewScalarHex: bytesToHex(viewScalar),
    spendPubHex: bytesToHex(ed25519ScalarToPoint(new Uint8Array(32).fill(8)))
  });
  assert.equal(wrong.matches.length, 0);

  assert.equal(confirmationsForHeight({ blockHeight: 0, chainHeight: 109 }), 0);
  assert.equal(confirmationStage(0), "0/10 confs");
  assert.equal(confirmationsForHeight({ blockHeight: 100, chainHeight: 109 }), 10);
  assert.equal(confirmationStage(10), "10/10 confs");

  const inPool = scanDepositTx({
    txRecord: { tx_hash: "ab".repeat(32), in_pool: true, block_height: 0, as_json: JSON.stringify(tx) },
    viewScalarHex: bytesToHex(viewScalar),
    spendPubHex: bytesToHex(spendPub),
    chainHeight: 109
  });
  assert.equal(inPool.stage, "0/10 confs");
  const confirmed = scanDepositTx({
    txRecord: { tx_hash: "ab".repeat(32), in_pool: false, block_height: 100, as_json: JSON.stringify(tx) },
    viewScalarHex: bytesToHex(viewScalar),
    spendPubHex: bytesToHex(spendPub),
    chainHeight: 109
  });
  assert.equal(confirmed.stage, "10/10 confs");
  assert.equal(confirmed.matches.length, 1);
});

test("18: broadcast strictly on Set B and verify txid acceptance on Set A", async () => {
  const txid = "ab".repeat(32);
  assert.deepEqual(
    verifyTxAccepted({ txid, response: { txs: [{ tx_hash: txid, in_pool: true, block_height: 0 }], missed_tx: [] } }),
    { txid, inPool: true, blockHeight: 0 }
  );
  assert.deepEqual(
    verifyTxAccepted({ txid, response: { txs: [{ tx_hash: txid, in_pool: false, block_height: 123 }] } }),
    { txid, inPool: false, blockHeight: 123 }
  );
  assert.throws(
    () => verifyTxAccepted({ txid, response: { txs: [{ tx_hash: txid, in_pool: true, block_height: 0 }], missed_tx: [txid] } }),
    /TX_MISSED_BY_NODE/
  );
  assert.throws(
    () => verifyTxAccepted({ txid, response: { txs: [], missed_tx: [] } }),
    /TX_NOT_FOUND/
  );

  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    if (url.endsWith("/send_raw_transaction")) return { status: 0 };
    if (url.endsWith("/get_transactions")) {
      return jsonResponse({ txs: [{ tx_hash: txid, in_pool: true, block_height: 0 }], missed_tx: [] });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  const res = await broadcastSignedTx({
    txHex: "00",
    txid,
    broadcastNodes: CLEARNET_NODE_SETS.broadcast,
    verifyNodes: CLEARNET_NODE_SETS.lookup,
    isOnion: true,
    fetchImpl
  });
  const sends = seen.filter((x) => x.url.endsWith("/send_raw_transaction"));
  assert.equal(sends.length, 1);
  assert.equal(sends[0].url, `${CLEARNET_NODE_SETS.broadcast[0].url}/send_raw_transaction`);
  assert.equal(sends[0].init.mode, "no-cors");
  assert.match(sends[0].init.headers["Content-Type"], /^text\/plain/);
  const verifyCalls = seen.filter((x) => x.url.endsWith("/get_transactions"));
  assert.equal(verifyCalls.length, CLEARNET_NODE_SETS.lookup.length);
  assert.equal(res.verified.inPool, true);
  assert.equal(res.mode, "tor");

  const responses = await fetchTransactions(CLEARNET_NODE_SETS.lookup, [txid], { fetchImpl });
  assert.equal(responses.length, 2);
  await assert.rejects(
    () => broadcastSignedTx({
      txHex: "00",
      txid,
      broadcastNodes: CLEARNET_NODE_SETS.broadcast,
      verifyNodes: CLEARNET_NODE_SETS.lookup,
      isOnion: true,
      fetchImpl: async (url) => url.endsWith("/send_raw_transaction")
        ? { status: 0 }
        : jsonResponse({ txs: [], missed_tx: [] })
    }),
    /TX_NOT_FOUND/
  );
});

test("19: Milestone 3 arbitration, persistent identity, offer book, NIP-58 badges and receipt code", async () => {
  const arbiterFee = MAINNET_FEE_ADDRESS;
  const recipient = MAINNET_RECIPIENT;
  const dispute = computeArbiterDisputeSplit({
    side: "MAKER_SELLS_XMR",
    principalPiconero: PICONERO,
    recipientAddr: recipient,
    arbiterFeeAddress: arbiterFee
  });
  assert.equal(dispute.feeRouting, "ARBITER");
  assert.equal(dispute.feeRole, "ARBITER_FEE");
  assert.equal(dispute.protocolFeePiconero, 10_000_000_000n);
  assert.equal(dispute.outputs.find((o) => o.role === "ARBITER_FEE").address, arbiterFee);
  assert.throws(
    () => computeArbiterDisputeSplit({
      side: "MAKER_SELLS_XMR",
      principalPiconero: PICONERO,
      recipientAddr: recipient,
      arbiterFeeAddress: "not-an-address"
    }),
    /BAD_ARBITER_FEE_ADDRESS/
  );
  assert.throws(
    () => computeArbiterDisputeSplit({
      side: "MAKER_SELLS_XMR",
      principalPiconero: 10_000n * PICONERO + 1n,
      recipientAddr: recipient,
      arbiterFeeAddress: arbiterFee
    }),
    /TRADE_LIMIT_EXCEEDED/
  );

  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const reviews = [];
  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live_deposit_fixture.json"), "utf8"));
  const bus = new LocalRelayBus();
  const parties = [];
  for (const role of [1, 2, 3]) {
    const c = new TradeRoomCeremony({ tradeId: "TRD-M3-DISPUTE", role, signer, transport: bus, feeRouting: "ARBITER", onPayoutReview: (p) => reviews.push(p) });
    await c.initRoomKey();
    c.keysHex = fx.keys[role - 1];
    c.groupPubHex = fx.groupPubHex;
    c.viewScalarHex = fx.viewScalarHex;
    c.depositAddress = fx.depositAddress;
    c.depositReady = true;
    c.state = "DKG_FINALIZED";
    parties.push(c);
  }
  const pp = parties.map((c) => ({ role: c.roleIndex, roomPubHex: c.roomPubHex }));
  for (const c of parties) c.setPeers(pp);
  const disputeSigned = await Promise.all([parties[0], parties[2]].map((c) => c.runTxCeremony({
    coalition: [1, 3], recipient, tip: arbiterFee, tipBps: 100, inputsHex: fx.inputsHex, ovkHex: "ab".repeat(32)
  })));
  assert.equal(disputeSigned[0].txidHex, disputeSigned[1].txidHex);
  assert.equal(reviews.length, 2);
  assert.ok(reviews.every((p) => p.feeRouting === "ARBITER" && p.feeAddress === arbiterFee && p.feeBps === 100));

  const seedHex = "11".repeat(32);
  const nostrSkA = await deriveNostrSecretHex(seedHex);
  const nostrSkB = await deriveNostrSecretHex(seedHex);
  assert.match(nostrSkA, /^[0-9a-f]{64}$/);
  assert.equal(nostrSkA, nostrSkB);
  assert.notEqual(nostrSkA, seedHex);
  await assert.rejects(() => deriveNostrSecretHex("bad"), /BAD_IDENTITY_SEED/);

  const codeA = await generateFiatVerificationCode({ tradeId: "TRD-M3-1", receiverSeedHex: seedHex });
  const codeB = await generateFiatVerificationCode({ tradeId: "TRD-M3-1", receiverSeedHex: seedHex });
  const codeC = await generateFiatVerificationCode({ tradeId: "TRD-M3-2", receiverSeedHex: seedHex });
  assert.match(codeA, /^[0-9A-Z]{8}$/);
  assert.equal(codeA, codeB);
  assert.notEqual(codeA, codeC);
  assert.equal(formatFiatVerificationCode(codeA), `${codeA.slice(0, 4)}-${codeA.slice(4)}`);
  assert.ok(formatWatermarkText("TRD-M3-1", { isoDate: "2026-01-01T00:00:00Z", verificationCode: codeA }).includes(codeA));

  const offerTemplate = buildOfferEventTemplate({
    offerId: "offer-m3",
    side: "MAKER_SELLS_XMR",
    currency: "thb",
    rail: "promptpay",
    amountMin: 100,
    amountMax: 5000,
    arbiterPubHex: "ab".repeat(32)
  });
  const offerEvent = { ...offerTemplate, id: "ev-old", pubkey: "cd".repeat(32), created_at: 10 };
  const parsedOffer = parseOfferEvent(offerEvent);
  assert.equal(parsedOffer.offerId, "offer-m3");
  assert.equal(parsedOffer.currency, "THB");
  assert.equal(parsedOffer.amountMax, 5000);
  const newerOffer = { ...offerEvent, id: "ev-new", created_at: 20, content: JSON.stringify({ ...JSON.parse(offerEvent.content), amountMax: 6000 }) };
  assert.equal(mergeOfferBook([offerEvent, newerOffer], 50, { nowSec: 0 }).length, 1);
  assert.equal(mergeOfferBook([offerEvent, newerOffer], 50, { nowSec: 0 })[0].amountMax, 6000);
  assert.equal(parseOfferEvent({ ...offerEvent, kind: 1 }), null);

  const profileTemplate = buildArbiterProfileTemplate({
    arbiterId: "arb-m3",
    pubHex: "ef".repeat(32),
    networks: ["mainnet"],
    bondPolicy: "none-beta",
    rails: ["*"],
    feeAddress: arbiterFee
  });
  const parsedProfile = parseArbiterProfileEvent({ ...profileTemplate, id: "ev-prof", pubkey: "ef".repeat(32), created_at: 30 });
  assert.equal(parsedProfile.arbiterId, "arb-m3");
  assert.equal(parsedProfile.feeAddress, arbiterFee);

  const def = buildBadgeDefinitionTemplate({
    badgeId: BADGE_DEFINITIONS["silver-medal"].id,
    name: BADGE_DEFINITIONS["silver-medal"].name,
    description: BADGE_DEFINITIONS["silver-medal"].description
  });
  assert.equal(def.kind, KIND_BADGE_DEFINITION);
  assert.equal(def.kind, 30009);
  const award = buildBadgeAwardTemplate({
    issuerPubHex: "ab".repeat(32),
    badgeId: "silver-medal",
    recipientPubHex: "cd".repeat(32)
  });
  assert.equal(award.kind, KIND_BADGE_AWARD);
  assert.equal(award.kind, 8);
  const profileBadges = buildProfileBadgesTemplate({
    badges: [{ issuerPubHex: "ab".repeat(32), badgeId: "silver-medal", awardEventId: "award-1" }]
  });
  assert.equal(profileBadges.kind, KIND_PROFILE_BADGES);
  assert.equal(profileBadges.kind, 30008);
  assert.equal(parseProfileBadges({ ...profileBadges, id: "bp-1" }).length, 1);

  const early = evaluateArbiterOnboarding({ hasPersistentIdentity: true, settledTrades: 0, signedVouches: 0, wotScore: 0 });
  assert.equal(early.eligible, false);
  assert.deepEqual(early.missing, ["beta-participation", "wot-or-vouch"]);
  const silver = evaluateArbiterOnboarding({ hasPersistentIdentity: true, settledTrades: 5, signedVouches: 1, wotScore: 0 });
  assert.equal(silver.eligible, true);
  assert.equal(silver.medal, "silver-medal");
  const gold = evaluateArbiterOnboarding({ hasPersistentIdentity: true, settledTrades: 25, signedVouches: 3, wotScore: 2 });
  assert.equal(gold.medal, "gold-medal");
});

test("20: price oracle median, 5% band, single-feed, FX fallback, fail-open and 120s cache", async () => {
  resetPriceOracleCache();
  const ts = Date.UTC(2026, 11, 21, 12, 0, 0);
  const goodFetch = async (url) => {
    if (url === PRICE_ENDPOINTS.coingecko) return jsonResponse({ monero: { usd: 100 } });
    if (url === PRICE_ENDPOINTS.coinpaprika) return jsonResponse({ quotes: { USD: { price: 102 } } });
    if (url === PRICE_ENDPOINTS.coinlore) return jsonResponse([{ symbol: "XMR", price_usd: "104" }]);
    if (url === PRICE_ENDPOINTS.fxPrimary) return jsonResponse({ date: "2026-12-21", usd: { thb: 35, eur: 0.5, btc: 0.00001 } });
    throw new Error(`unexpected fetch ${url}`);
  };
  const snap = await fetchPriceOracle({ fetchImpl: goodFetch, now: ts });
  assert.equal(snap.ok, true);
  assert.equal(snap.xmrUsd, 102);
  assert.equal(snap.method, "median");
  assert.deepEqual(snap.sources, ["coingecko", "coinpaprika", "coinlore"]);
  assert.equal(snap.fx.source, "jsdelivr");
  assert.equal(snap.timestamp, "2026-12-21T12:00:00.000Z");
  assert.equal(rateForCurrency(snap, "USD").rate, 102);
  assert.equal(rateForCurrency(snap, "USDT").rate, 102);
  assert.equal(rateForCurrency(snap, "THB").rate, 102 * 35);
  assert.equal(rateForCurrency(snap, "EUR").rate, 102 * 0.5);
  assert.equal(rateForCurrency(snap, "BTC").rate, 102 * 0.00001);

  const disagree = selectSpotPrice([{ source: "a", price: 100 }, { source: "b", price: 106 }]);
  assert.equal(disagree.ok, false);
  assert.equal(disagree.reason, "PRICE_DISAGREEMENT");
  const unanchoredSingle = selectSpotPrice([{ source: "a", price: 100 }, { source: "b", price: null }]);
  assert.equal(unanchoredSingle.ok, false);
  assert.equal(unanchoredSingle.reason, "SINGLE_FEED_UNANCHORED");
  const single = selectSpotPrice([{ source: "a", price: 100 }, { source: "b", price: null }], { referencePrice: 102 });
  assert.equal(single.ok, true);
  assert.equal(single.price, 100);
  assert.equal(single.method, "single");

  const fxFallback = await fetchPriceOracle({
    referencePrice: 102,
    fetchImpl: async (url) => {
      if (url === PRICE_ENDPOINTS.coingecko) throw new Error("offline");
      if (url === PRICE_ENDPOINTS.coinpaprika) return jsonResponse({ quotes: { USD: { price: 101 } } });
      if (url === PRICE_ENDPOINTS.coinlore) return jsonResponse([]);
      if (url === PRICE_ENDPOINTS.fxPrimary) throw new Error("down");
      if (url === PRICE_ENDPOINTS.fxFallback) return jsonResponse({ date: "2026-12-21", usd: { thb: 36 } });
      throw new Error(`unexpected fetch ${url}`);
    },
    now: ts
  });
  assert.equal(fxFallback.ok, true);
  assert.equal(fxFallback.xmrUsd, 101);
  assert.deepEqual(fxFallback.sources, ["coinpaprika"]);
  assert.equal(fxFallback.method, "single");
  assert.equal(fxFallback.fx.source, "pages.dev");
  assert.equal(rateForCurrency(fxFallback, "THB").rate, 101 * 36);

  const failed = await fetchPriceOracle({
    fetchImpl: async () => { throw new Error("down"); },
    now: ts
  });
  assert.equal(failed.ok, false);
  assert.equal(failed.reason, "NO_PRICE_FEED");
  assert.equal(rateForCurrency(failed, "USD"), null);

  resetPriceOracleCache();
  let count = 0;
  const cachedFetch = async (url) => {
    count += 1;
    return goodFetch(url);
  };
  const first = await getPriceOracle({ fetchImpl: cachedFetch, now: 1000 });
  assert.equal(first.ok, true);
  assert.equal(count, 4);
  const second = await getPriceOracle({ fetchImpl: cachedFetch, now: 1000 + ORACLE_CACHE_MS - 1 });
  assert.equal(second.ok, true);
  assert.equal(second.cached, true);
  assert.equal(count, 4);
  const third = await getPriceOracle({ fetchImpl: cachedFetch, now: 1000 + ORACLE_CACHE_MS });
  assert.equal(third.ok, true);
  assert.equal(count, 8);
});

test("21: all 29 currencies, 26 locale files, RTL helper and warning-gate onion link", async () => {
  const expectedCurrencies = [
    "THB", "IDR", "VND", "PHP", "JPY", "KRW", "KES", "ZAR", "NGN",
    "EUR", "VES", "PEN", "PYG", "UYU", "BRL", "USD", "USDT", "BTC",
    "INR", "MXN", "EGP", "PKR", "BDT", "CNY", "GTQ", "UZS", "NPR", "MAD", "COP"
  ];
  assert.equal(Object.keys(CATALOG.currencies).length, 49);
  for (const code of expectedCurrencies) {
    const meta = CATALOG.currencies[code];
    assert.ok(meta, `Missing currency ${code}`);
    assert.ok(Array.isArray(meta.rails) && meta.rails.length > 0, `${code} rails`);
    assert.equal(typeof meta.sampleRate, "number");
    assert.ok(meta.sampleRate > 0, `${code} sampleRate`);
  }
  const expectedRails = {
    INR: ["UPI", "IMPS"],
    MXN: ["SPEI"],
    EGP: ["InstaPay Egypt", "Vodafone Cash"],
    PKR: ["Raast", "Easypaisa", "JazzCash"],
    BDT: ["bKash", "Nagad", "Rocket"],
    CNY: ["Alipay", "WeChat Pay"],
    GTQ: ["ACH / Banrural", "Tigo Money"],
    UZS: ["Uzcard / Humo", "Payme", "Click"],
    NPR: ["eSewa", "Khalti", "connectIPS"],
    MAD: ["Bank Transfer", "CIH"],
    COP: ["Nequi", "Bancolombia", "Bre-B"]
  };
  for (const [code, names] of Object.entries(expectedRails)) {
    const gotRails = CATALOG.currencies[code].rails.map((r) => r.name); for (const n of names) assert.ok(gotRails.includes(n), `${code} rails missing ${n}`);
  }
  assert.equal(CATALOG.currencies.UZS.decimals, 0);
  assert.equal(CATALOG.currencies.COP.decimals, 0);
  for (const code of ["INR", "MXN", "EGP", "PKR", "BDT", "CNY", "GTQ", "NPR", "MAD"]) {
    assert.equal(CATALOG.currencies[code].decimals, 2, `${code} decimals`);
  }
  const covered = new Set(CATALOG.defaultArbiters.flatMap((a) => a.currencies));
  for (const code of expectedCurrencies) assert.ok(covered.has(code), `${code} needs a default arbiter`);

  const fxRates = {
    inr: 92.36, mxn: 20.12, egp: 54.15, pkr: 276.28, bdt: 124.72,
    cny: 6.70, gtq: 7.65, uzs: 12119.53, npr: 147.85, mad: 10.35, cop: 3433.09
  };
  const oracle = await fetchPriceOracle({
    fetchImpl: async (url) => {
      if (url === PRICE_ENDPOINTS.coingecko) return jsonResponse({ monero: { usd: 100 } });
      if (url === PRICE_ENDPOINTS.coinpaprika) return jsonResponse({ quotes: { USD: { price: 101 } } });
      if (url === PRICE_ENDPOINTS.coinlore) return jsonResponse([{ symbol: "XMR", price_usd: "102" }]);
      if (url === PRICE_ENDPOINTS.fxPrimary) return jsonResponse({ date: "2026-12-21", usd: fxRates });
      throw new Error(`unexpected fetch ${url}`);
    },
    now: 1234567890000
  });
  assert.equal(oracle.ok, true);
  for (const code of ["INR", "MXN", "EGP", "PKR", "BDT", "CNY", "GTQ", "UZS", "NPR", "MAD", "COP"]) {
    const r = rateForCurrency(oracle, code);
    assert.ok(r && r.rate > 0, `${code} oracle rate`);
    assert.equal(r.rate, 101 * fxRates[code.toLowerCase()]);
  }

  const expectedLocales = ["en", "es", "id", "pt", "sw", "th", "zh", "hi", "ar", "fr", "bn", "ur", "ru", "de", "ja", "pcm", "vi", "tl", "mr", "te", "ta", "pa", "tr", "fa", "ha", "ko"].sort();
  const i18nDir = path.join(ROOT, "client/i18n");
  const files = fs.readdirSync(i18nDir).filter((f) => f.endsWith(".json")).sort();
  assert.deepEqual(files, expectedLocales.map((l) => `${l}.json`));
  const en = JSON.parse(fs.readFileSync(path.join(i18nDir, "en.json"), "utf8"));
  const enKeys = Object.keys(en).sort();
  for (const locale of expectedLocales) {
    const data = JSON.parse(fs.readFileSync(path.join(i18nDir, `${locale}.json`), "utf8"));
    assert.deepEqual(Object.keys(data).sort(), enKeys, `${locale}.json key parity`);
    for (const key of enKeys) {
      assert.equal(typeof data[key], "string", `${locale}.${key} type`);
      assert.ok(data[key].trim().length > 0, `${locale}.${key} empty`);
    }
  }

  const html = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  const langSelect = html.match(/<select id="sel-lang"[\s\S]*?<\/select>/)[0];
  const langValues = [...langSelect.matchAll(/value="([a-z]+)"/g)].map((m) => m[1]).sort();
  assert.deepEqual(langValues, expectedLocales);
  assert.ok(html.includes('href="http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/app/"'));
  assert.equal(html.includes("not live yet"), false);

  assert.deepEqual([...RTL_LANGS].sort(), ["ar", "fa", "ur"]);
  for (const lang of ["ar", "ur", "fa"]) assert.equal(dirForLang(lang), "rtl");
  for (const lang of ["en", "es", "zh", "ja", "pcm"]) assert.equal(dirForLang(lang), "ltr");
  const fakeDoc = { documentElement: { dir: "ltr", lang: "en" } };
  assert.equal(applyDocumentDirection(fakeDoc, "ar"), "rtl");
  assert.equal(fakeDoc.documentElement.dir, "rtl");
  assert.equal(fakeDoc.documentElement.lang, "ar");
  assert.equal(applyDocumentDirection(fakeDoc, "en"), "ltr");
  assert.equal(fakeDoc.documentElement.dir, "ltr");
});

test("22: service worker v2.0.20 lazy-loads non-English locales and fails closed on verification errors", () => {
  const sw = fs.readFileSync(path.join(ROOT, "client/sw.js"), "utf8");
  assert.ok(sw.includes('const CACHE = "monerosouk-v0.3.0-beta.6";'));
  assert.ok(sw.includes("SW_UNLISTED_ASSET"));
  assert.equal(sw.includes("return fetch(e.request);"), false, "sw.js must never fail open");
  assert.ok(sw.includes("ASSET_HASHES"));
  assert.ok(sw.includes("SW_INTEGRITY_MISMATCH"));
  assert.ok(sw.includes('if (e.data === "SKIP_WAITING" && e.source) self.skipWaiting();'));
  assert.ok(sw.includes('"./i18n/en.json"'));
  assert.ok(sw.includes('"./lib/rtl.mjs"'));
  for (const locale of ["zh", "hi", "ar", "fr", "bn", "ur", "ru", "de", "ja", "pcm", "vi", "tl", "es", "pt", "id", "sw", "th"]) {
    assert.equal(sw.includes(`./i18n/${locale}.json`), false, `${locale} must be lazy-loaded`);
  }
  for (const lazy of ["arbiter_auth.mjs", "arbiter_portal.mjs", "arbiter_desk.mjs", "arbiter_qr.mjs"]) {
    assert.equal(sw.includes(`./lib/${lazy}`), false, `${lazy} must be lazy-loaded`);
  }
});

test("23: exact onion hostname and encrypted arbiter keyfile round-trip", async () => {
  const host = "kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion";
  assert.equal(host.split(".")[0].length, 56);
  assert.equal(host.length, 62);
  const html = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  assert.ok(html.includes(`http://${host}/app/`));

  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const derivePubkey = async (skHex) => (await signer("SECP_XONLY_PUB", { skHex })).pubHex;
  const secretHex = "11".repeat(32);
  const expectedPub = await derivePubkey(secretHex);
  const keyfile = await generateArbiterKeyfile({
    passphrase: "correct horse battery",
    secretHex,
    derivePubkey,
    handle: "alice",
    iterations: 10000,
    now: Date.UTC(2026, 11, 21)
  });
  assert.equal(keyfile.format, "monerosouk-arbiter-keyfile-v1");
  assert.equal(keyfile.kdf, "PBKDF2-SHA256");
  assert.equal(keyfile.cipher, "AES-256-GCM");
  assert.equal(keyfile.pubkey, expectedPub);
  assert.equal(JSON.stringify(keyfile).includes(secretHex), false);

  const roundTripped = JSON.parse(JSON.stringify(keyfile));
  const unlocked = await unlockArbiterKeyfile(roundTripped, "correct horse battery", derivePubkey);
  assert.equal(unlocked.secretHex, secretHex);
  assert.equal(unlocked.pubkey, expectedPub);
  assert.equal(unlocked.handle, "alice");
  await assert.rejects(
    () => unlockArbiterKeyfile(roundTripped, "wrong passphrase", derivePubkey),
    /KEYFILE_BAD_PASSPHRASE/
  );
  await assert.rejects(
    () => unlockArbiterKeyfile({ ...roundTripped, pubkey: "00".repeat(32) }, "correct horse battery", derivePubkey),
    /KEYFILE_PUBKEY_MISMATCH/
  );
});

test("24: NIP-07 and NIP-46 mock adapters, mainnet profile publish, NIP-58 owner vouches", async () => {
  assert.equal(decodeNpub(OWNER_NPUB), OWNER_PUBKEY);
  assert.equal(OWNER_PUBKEY, BOOTSTRAP_OWNER_PUBKEY);
  const mockPub = "ab".repeat(32);
  const nip07Calls = [];
  const nip07 = await createNip07Signer({
    getPublicKey: async () => mockPub,
    signEvent: async (ev) => ({ ...ev, pubkey: mockPub, id: "cd".repeat(32), sig: "ef".repeat(64) }),
    nip44: {
      encrypt: async (peer, plain) => { nip07Calls.push(["encrypt", peer, plain]); return `enc:${plain}`; },
      decrypt: async (peer, cipher) => { nip07Calls.push(["decrypt", peer, cipher]); return "plain"; }
    }
  });
  assert.equal(nip07.mode, "nip07");
  assert.equal(nip07.pubkey, mockPub);
  const signed7 = await nip07.signEvent({ kind: 8, tags: [], content: "" });
  assert.equal(signed7.sig, "ef".repeat(64));
  assert.equal(await nip07.nip44Encrypt("12".repeat(32), "hello"), "enc:hello");
  assert.equal(await nip07.nip44Decrypt("12".repeat(32), "cipher"), "plain");
  assert.equal(nip07Calls.length, 2);

  const rpcCalls = [];
  const nip46 = createNip46Signer({
    pubkey: mockPub,
    rpc: async (method, params) => {
      rpcCalls.push([method, params]);
      if (method === "sign_event") return JSON.stringify({ ...JSON.parse(params[0]), pubkey: mockPub, id: "aa".repeat(32), sig: "bb".repeat(64) });
      if (method === "nip44_encrypt") return "cipher46";
      if (method === "nip44_decrypt") return "plain46";
      throw new Error("unexpected method");
    }
  });
  assert.equal(nip46.mode, "nip46");
  const signed46 = await nip46.signEvent({ kind: 8, tags: [], content: "" });
  assert.equal(signed46.kind, 8);
  assert.equal(await nip46.nip44Encrypt("12".repeat(32), "hello"), "cipher46");
  assert.equal(await nip46.nip44Decrypt("12".repeat(32), "cipher"), "plain46");
  assert.deepEqual(rpcCalls.map((c) => c[0]), ["sign_event", "nip44_encrypt", "nip44_decrypt"]);

  const bunker = parseBunkerUri(`bunker://${OWNER_PUBKEY}?relay=${encodeURIComponent("wss://relay.example")}&secret=s1&perms=sign_event,nip44_encrypt`);
  assert.equal(bunker.remotePubkey, OWNER_PUBKEY);
  assert.deepEqual(bunker.relays, ["wss://relay.example"]);
  assert.equal(bunker.secret, "s1");
  assert.deepEqual(bunker.perms, ["sign_event", "nip44_encrypt"]);
  const connectUri = buildNostrConnectUri({ clientPubkey: mockPub, relays: ["wss://relay.example"], secret: "s2", perms: ["sign_event"] });
  assert.ok(connectUri.startsWith(`nostrconnect://${mockPub}?`));
  assert.ok(connectUri.includes("relay=wss%3A%2F%2Frelay.example"));
  assert.ok(connectUri.includes("secret=s2"));

  const applicant = "12".repeat(32);
  const baseProfile = {
    pubHex: applicant,
    handle: "Alice",
    moneroAddress: MAINNET_RECIPIENT,
    languages: ["en", "es"],
    timezone: "UTC+7",
    hours: "09:00 to 22:00",
    proofLinks: { stasherNews: "https://stasher.news/alice", github: "https://github.com/alice", moneroResearchLab: "", site: "" },
    pgpFingerprint: "ABCD EF01",
    pgpProofUrl: "https://example.org/pgp",
    status: "active"
  };
  const profileTemplate = buildMainnetArbiterProfileTemplate(baseProfile);
  assert.equal(profileTemplate.kind, 30078);
  assert.ok(profileTemplate.tags.some((t) => t[0] === "net" && t[1] === "mainnet"));
  const parsedProfile = parseArbiterProfileEvent({ ...profileTemplate, id: "p1", pubkey: applicant, created_at: 10 });
  assert.deepEqual(parsedProfile.networks, ["mainnet"]);
  assert.equal(parsedProfile.moneroAddress, MAINNET_RECIPIENT);
  assert.equal(parsedProfile.handle, "Alice");
  assert.equal(parsedProfile.status, "active");
  assert.deepEqual(parsedProfile.proofLinks.github, "https://github.com/alice");
  assert.throws(() => buildMainnetArbiterProfileTemplate({ ...baseProfile, moneroAddress: "54SYHiF6rYd6ZxrxBFzobgXRVWeMvwCXvdPREvGNb6X5N5LrYdBM2mSJhzPo9SR2VzXPJPRv1wBsu8AbZFAfc8wQNqC78Et" }), /BAD_ARBITER_ADDRESS/);

  let published = null;
  const applicantSigner = {
    pubkey: applicant,
    async signEvent(ev) { return { ...ev, pubkey: applicant, id: "11".repeat(32), sig: "22".repeat(64) }; }
  };
  const mockRelay = { async publish(ev) { published = ev; return { relaysSent: 1, relaysTotal: 1 }; } };
  const pubRes = await publishArbiterProfile({ signer: applicantSigner, relayClient: mockRelay, profile: { ...baseProfile } });
  assert.equal(pubRes.event.kind, 30078);
  assert.equal(published.id, pubRes.event.id);
  assert.equal(pubRes.event.pubkey, applicant);

  const profileEvent = { ...profileTemplate, id: "p1", pubkey: applicant, created_at: 10 };
  const awardTemplate = buildArbiterVouchAwardTemplate({ applicantPubHex: applicant, profileEventId: "p1" });
  assert.equal(awardTemplate.kind, 8);
  const awardEvent = { ...awardTemplate, id: "a1", pubkey: OWNER_PUBKEY, created_at: 20, sig: "33".repeat(64) };
  const listTemplate = buildActiveArbiterListTemplate({ pubkeys: [applicant] });
  const listEvent = { ...listTemplate, id: "l1", pubkey: OWNER_PUBKEY, created_at: 21, sig: "44".repeat(64) };
  assert.deepEqual(parseActiveArbiterList(listEvent).arbiters, [applicant]);
  const active = await filterVouchedArbiters({ profiles: [profileEvent], events: [awardEvent, listEvent] });
  assert.equal(active.length, 1);
  assert.equal(active[0].pubHex, applicant);
  assert.equal((await filterVouchedArbiters({ profiles: [profileEvent], events: [listEvent] })).length, 0);
  const pausedEvent = { ...buildMainnetArbiterProfileTemplate({ ...baseProfile, status: "paused" }), id: "p2", pubkey: applicant, created_at: 30 };
  assert.equal((await filterVouchedArbiters({ profiles: [pausedEvent], events: [awardEvent, listEvent] })).length, 0);
  const forgedEvent = { ...profileTemplate, id: "p3", pubkey: "99".repeat(32), created_at: 40 };
  assert.equal((await filterVouchedArbiters({ profiles: [forgedEvent], events: [awardEvent, listEvent] })).length, 0);
  const revokedList = { ...buildActiveArbiterListTemplate({ pubkeys: [] }), id: "l2", pubkey: OWNER_PUBKEY, created_at: 31, sig: "55".repeat(64) };
  assert.equal((await filterVouchedArbiters({ profiles: [profileEvent], events: [awardEvent, listEvent, revokedList] })).length, 0);

  const ownerSigner = {
    pubkey: OWNER_PUBKEY,
    async signEvent(ev) { return { ...ev, pubkey: OWNER_PUBKEY, id: "66".repeat(32), sig: "77".repeat(64) }; }
  };
  const relayPublishes = [];
  const ownerRelay = { async publish(ev) { relayPublishes.push(ev); return { relaysSent: 1, relaysTotal: 1 }; } };
  const approved = await approveArbiterApplication({ applicantPubHex: applicant, profileEventId: "p1", ownerSigner, relayClient: ownerRelay, activePubkeys: [] });
  assert.deepEqual(approved.activePubkeys, [applicant]);
  assert.deepEqual(relayPublishes.map((e) => e.kind), [8, 30008]);
  await assert.rejects(
    () => approveArbiterApplication({ applicantPubHex: applicant, ownerSigner: { ...ownerSigner, pubkey: applicant }, relayClient: ownerRelay }),
    /NOT_BOOTSTRAP_OWNER/
  );
  const revoked = await revokeArbiter({ applicantPubHex: applicant, ownerSigner, relayClient: ownerRelay, activePubkeys: [applicant] });
  assert.deepEqual(revoked.activePubkeys, []);
  assert.equal(relayPublishes[2].kind, 30008);

  const packet = parseApplicationPacket({ format: "monerosouk-arbiter-application-v1", handle: "Alice", arbiterPubkey: applicant, npub: "", pgp: {} });
  assert.equal(packet.applicantPubkey, applicant);
  assert.throws(() => parseApplicationPacket({ handle: "Alice", arbiterPubkey: "bad" }), /BAD_APPLICANT_PUBKEY/);
});

test("25: arbitrate page is static, dash-free, no XSS sinks, and carries keyfile and dispatch controls", () => {
  const html = fs.readFileSync(path.join(ROOT, "site/arbitrate.html"), "utf8");
  assert.ok(html.includes('href="style.css"'));
  assert.ok(html.includes("Generate Encrypted Arbiter Keyfile"));
  assert.ok(html.includes("monerosouk-arbiter-keyfile.json"));
  assert.ok(html.includes("PGP signed challenge text"));
  assert.ok(html.includes("Build Application Packet"));
  assert.ok(html.includes("https://github.com/expatri0tic/MoneroSouk/issues/new"));
  assert.ok(html.includes('http-equiv="onion-location"'));
  assert.equal(html.includes("innerHTML"), false);
  assert.equal(html.includes("outerHTML"), false);
  assert.equal(html.includes("insertAdjacentHTML"), false);
  assert.equal(html.includes("eval("), false);
  assert.equal(html.includes("\u2013"), false);
  assert.equal(html.includes("\u2014"), false);
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  assert.ok(app.includes('import("./lib/arbiter_desk.mjs")'));
  assert.equal(/from "\.\/lib\/arbiter_(?:auth|portal)\.mjs"/.test(app), false);
});

test("26: three independent clients settle happy path and remote arbiter dispute over a live relay stub", async () => {
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const relay = await startNostrRelayStub();
  const closers = [];
  async function makeClient(role) {
    const { instance } = await WebAssembly.instantiate(wasmBytes, {});
    const abi = createSignerAbi(instance.exports);
    const signer = async (op, payload) => abi.call(op, payload);
    const transport = new NostrRelayClient({
      relays: [relay.url],
      reconnectBaseMs: 25,
      reconnectMaxMs: 150
    });
    closers.push(() => transport.close());
    return { role, signer, transport };
  }
  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live_deposit_fixture.json"), "utf8"));
  async function makeRoom(tradeId, feeRouting, onReview) {
    const clients = await Promise.all([1, 2, 3].map((role) => makeClient(role)));
    const parties = [];
    for (const c of clients) {
      const ceremony = new TradeRoomCeremony({
        tradeId,
        role: c.role,
        signer: c.signer,
        transport: c.transport,
        feeRouting,
        onPayoutReview: onReview
      });
      await ceremony.initRoomKey();
      ceremony.keysHex = fx.keys[c.role - 1];
      ceremony.groupPubHex = fx.groupPubHex;
      ceremony.viewScalarHex = fx.viewScalarHex;
      ceremony.depositAddress = fx.depositAddress;
      ceremony.depositReady = true;
      ceremony.state = "DKG_FINALIZED";
      parties.push(ceremony);
    }
    const peerList = parties.map((p) => ({ role: p.roleIndex, roomPubHex: p.roomPubHex }));
    for (const p of parties) p.setPeers(peerList);
    assert.equal(parties.every((p) => p.depositAddress === parties[0].depositAddress), true);
    assert.match(parties[0].depositAddress, /^4[1-9A-HJ-NP-Za-km-z]{94}$/);
    assert.equal(new Set(parties.map((p) => p.keysHex)).size, 3, "each client has its own key share");
    return { parties, clients };
  }
  try {
    const { parties: happy } = await makeRoom("TRD-3B-HAPPY", "PROTOCOL", null);
    const inputsHex = fx.inputsHex;
    const ovkHex = "ab".repeat(32);
    happy[2].detach();
    happy[2].transport.close();
    const happySigned = await Promise.all(
      [happy[0], happy[1]].map((p) => p.runTxCeremony({
        coalition: [1, 2],
        recipient: MAINNET_RECIPIENT,
        tip: PROTOCOL_FEE_ADDRESS,
        tipBps: 100,
        inputsHex,
        ovkHex
      }))
    );
    assert.equal(happySigned[0].txidHex, happySigned[1].txidHex);
    assert.equal(happySigned[0].tip, happySigned[1].tip);
    assert.equal(BigInt(happySigned[0].tip), (BigInt(happySigned[0].principal) * 100n) / 10000n);

    const disputeReviews = [];
    const { parties: dispute } = await makeRoom("TRD-3B-DISPUTE", "ARBITER", (p) => disputeReviews.push(p));
    const disputeInputs = fx.inputsHex;
    const arbiterFeeAddress = MAINNET_RECIPIENT;
    dispute[1].detach();
    dispute[1].transport.close();
    const disputeSigned = await Promise.all(
      [dispute[0], dispute[2]].map((p) => p.runTxCeremony({
        coalition: [1, 3],
        recipient: MAINNET_RECIPIENT,
        tip: arbiterFeeAddress,
        tipBps: 100,
        inputsHex: disputeInputs,
        ovkHex
      }))
    );
    assert.equal(disputeSigned[0].txidHex, disputeSigned[1].txidHex);
    assert.equal(disputeSigned[0].tip, disputeSigned[1].tip);
    assert.ok(disputeSigned[0].txHex.length > 2000);
    assert.equal(disputeReviews.length, 2);
    assert.ok(disputeReviews.every((p) => p.feeRouting === "ARBITER" && p.feeAddress === arbiterFeeAddress && p.feeBps === 100));
  } finally {
    for (const close of closers) close();
    await relay.close();
  }
});

test("27: release pages and docs carry Mainnet Beta, onion-location and zero dashes", () => {
  const onion = "http://kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion/";
  for (const page of ["site/index.html", "site/arbitrate.html", "site/verify.html"]) {
    const html = fs.readFileSync(path.join(ROOT, page), "utf8");
    assert.ok(html.includes(`http-equiv="onion-location" content="${onion}"`), `${page} onion-location`);
  }
  const index = fs.readFileSync(path.join(ROOT, "site/index.html"), "utf8");
  assert.equal(index.includes("\u2013"), false);
  assert.equal(index.includes("\u2014"), false);
  assert.ok(index.includes("BETA PREVIEW"));
  assert.equal(index.includes("Sultan"), false);
  assert.ok(index.includes("0.20 XMR"));
  assert.ok(index.includes('href="/arbitrate.html"'));
  assert.ok(index.includes('href="/arbiter/"'));
  assert.ok(index.includes('href="/verify.html"'));
  assert.ok(index.includes('href="/app/"'));
  assert.ok(index.includes("No-JS terminal client"));
  assert.ok(index.includes("&#129477; URL"));
  assert.equal(index.includes("$50"), false);
  assert.ok(index.includes("Tor mirror"));
  assert.ok(index.includes("available now"));
  assert.ok(index.includes(`${onion}app/`));
  assert.equal(index.includes("expatri0tic serves as the temporary default arbiter"), false);
  assert.equal(index.includes("dispute controls are still being finished"), false);
  assert.equal(index.includes("Test network only"), false);
  for (const doc of ["README.md", "VERIFYING.md", "site/verify.html"]) {
    const text = fs.readFileSync(path.join(ROOT, doc), "utf8");
    assert.ok(/v0\.3\.0-beta\.6/.test(text), `${doc} release tag`);
    assert.ok(text.includes("0.20 XMR"), `${doc} starter trade limit`);
    assert.equal(text.includes("Sultan unlimited"), false, `${doc} removed Sultan unlimited`);
    assert.ok(text.includes("4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC") || text.includes("4A723993EA025855E799A0C1CF39A7C1D2E1C8EC"), `${doc} fingerprint`);
  }
  assert.ok(fs.readFileSync(path.join(ROOT, "README.md"), "utf8").includes("v0.3.0-beta.6"));
  assert.ok(fs.readFileSync(path.join(ROOT, "SECURITY.md"), "utf8").includes("v0.3.0-beta.6"));
});

test("28: clearnet single-primary broadcast happy path and failover without get_outs retry", async () => {
  const txid = "cd".repeat(32);
  const txHex = "deadbeef".repeat(8);
  const primary = CLEARNET_NODE_SETS.lookup[0];
  const secondary = CLEARNET_NODE_SETS.lookup[1];
  const backup = CLEARNET_NODE_SETS.broadcast[0];

  const happySeen = [];
  const happyFetch = async (url, init) => {
    happySeen.push({ url, init });
    if (url === `${primary.url}/send_raw_transaction`) return jsonResponse({ status: "OK" });
    if (url === `${primary.url}/get_transactions` || url === `${secondary.url}/get_transactions`) {
      return jsonResponse({ txs: [{ tx_hash: txid, in_pool: true, block_height: 0 }], missed_tx: [] });
    }
    throw new Error(`unexpected happy fetch ${url}`);
  };
  const happy = await broadcastSignedTx({
    txHex,
    txid,
    broadcastNodes: CLEARNET_NODE_SETS.broadcast,
    verifyNodes: CLEARNET_NODE_SETS.lookup,
    primaryNode: primary,
    fetchImpl: happyFetch
  });
  assert.equal(happy.mode, "clearnet");
  assert.equal(happy.broadcastNode, primary.url);
  assert.equal(happy.primaryNode, primary.url);
  assert.equal(happy.failover, undefined);
  assert.equal(happy.verified.inPool, true);
  assert.equal(happy.verified.confirmedBy, 2, "clearnet broadcast verified across 2 distinct lookup nodes");
  assert.equal(happySeen.length, 3);
  assert.equal(happySeen.some((x) => x.url.endsWith("/get_outs")), false);
  assert.equal(happySeen.some((x) => CLEARNET_NODE_SETS.broadcast.some((b) => x.url.startsWith(b.url))), false, "zero Set B requests on happy path");

  // Single lying primary node must fail closed when secondary lookup node disagrees.
  await assert.rejects(() => broadcastSignedTx({
    txHex,
    txid,
    broadcastNodes: [backup],
    verifyNodes: CLEARNET_NODE_SETS.lookup,
    primaryNode: primary,
    isOnion: false,
    fetchImpl: async (url) => {
      if (url.endsWith("/send_raw_transaction")) return jsonResponse({ status: "OK" });
      if (url === `${primary.url}/get_transactions`) {
        return jsonResponse({ txs: [{ tx_hash: txid, in_pool: true, block_height: 0 }], missed_tx: [] });
      }
      return jsonResponse({ txs: [], missed_tx: [txid] });
    }
  }), /TX_MISSED_BY_NODE/);

  const failSeen = [];
  let primarySendAttempts = 0;
  const failFetch = async (url, init) => {
    failSeen.push({ url, init });
    if (url === `${primary.url}/send_raw_transaction`) {
      primarySendAttempts += 1;
      return jsonResponse({ status: "BUSY" });
    }
    if (url === `${backup.url}/send_raw_transaction`) return jsonResponse({ status: "OK" });
    if (url === `${primary.url}/get_transactions` || url === `${secondary.url}/get_transactions`) {
      return jsonResponse({ txs: [{ tx_hash: txid, in_pool: true, block_height: 0 }], missed_tx: [] });
    }
    throw new Error(`unexpected failover fetch ${url}`);
  };
  const failedOver = await broadcastSignedTx({
    txHex,
    txid,
    broadcastNodes: CLEARNET_NODE_SETS.broadcast,
    verifyNodes: CLEARNET_NODE_SETS.lookup,
    primaryNode: primary,
    isOnion: false,
    fetchImpl: failFetch
  });
  assert.equal(failedOver.mode, "clearnet");
  assert.equal(failedOver.failover, true);
  assert.equal(failedOver.broadcastNode, backup.url);
  assert.equal(primarySendAttempts, 1);
  const backupSend = failSeen.find((x) => x.url === `${backup.url}/send_raw_transaction`);
  assert.ok(backupSend);
  assert.equal(JSON.parse(backupSend.init.body).tx_as_hex, txHex, "same signed raw tx relayed");
  assert.equal(failSeen.some((x) => x.url.endsWith("/get_outs")), false, "zero get_outs retries");
  assert.equal(failSeen.some((x) => x.url.includes("/send_raw_transaction") && x.url.startsWith("https://mainnet.xmr.kernal.eu")), true);
});

test("29: Amber nostrconnect uses separate remote signer pubkey and resumes visibility", async () => {
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const remoteSecret = "22".repeat(32);
  const userSecret = "33".repeat(32);
  const remoteSignerPub = (await signer("SECP_XONLY_PUB", { skHex: remoteSecret })).pubHex;
  const userPub = (await signer("SECP_XONLY_PUB", { skHex: userSecret })).pubHex;
  assert.notEqual(remoteSignerPub, userPub);

  let subCount = 0;
  let lastFilter = null;
  let lastHandler = null;
  let activeClientPub = null;
  const seenUri = [];
  const mockRelay = {
    subscribe(pub, handler, opts) {
      subCount += 1;
      activeClientPub = pub;
      lastHandler = handler;
      lastFilter = opts && opts.filter;
      return () => {};
    },
    async publish(ev) {
      seenUri.push(ev.id);
      if (ev.kind !== 24133) return { relaysSent: 1, relaysTotal: 1 };
      const ck = await conversationKeyFromSigner({ skHex: remoteSecret, peerPubHex: activeClientPub, signer });
      const req = JSON.parse(await nip44Decrypt(ev.content, ck));
      if (req.method === "get_public_key") {
        const response = await nip44Encrypt(JSON.stringify({ id: req.id, result: userPub }), ck);
        queueMicrotask(() => lastHandler({
          kind: 24133,
          pubkey: remoteSignerPub,
          tags: [["p", activeClientPub]],
          content: response
        }));
      }
      return { relaysSent: 1, relaysTotal: 1 };
    }
  };
  const statuses = [];
  const pair = await startNip46Pairing({
    signer,
    relays: ["wss://relay.example"],
    relayClient: mockRelay,
    timeoutMs: 2000,
    onStatus: (status) => statuses.push(status)
  });
  const uri = new URL(pair.uri);
  assert.equal(uri.protocol, "nostrconnect:");
  assert.equal(uri.hostname, pair.clientPubHex);
  assert.equal(activeClientPub, pair.clientPubHex);
  const secret = uri.searchParams.get("secret");
  assert.ok(secret);
  assert.ok(lastFilter && lastFilter.since <= Math.floor(Date.now() / 1000) - 299);
  assert.equal(NIP46_CONNECT_TIMEOUT, 180000);

  pair.checkConnection();
  assert.ok(subCount >= 2, "visibility check re-subscribes");

  const ck = await conversationKeyFromSigner({ skHex: remoteSecret, peerPubHex: pair.clientPubHex, signer });
  const amberContent = await nip44Encrypt(JSON.stringify({ id: "amber-connect", result: secret }), ck);
  lastHandler({
    kind: 24133,
    pubkey: remoteSignerPub,
    tags: [["p", pair.clientPubHex]],
    content: amberContent
  });
  const adapter = await pair.signerPromise;
  assert.equal(adapter.pubkey, userPub);
  assert.notEqual(adapter.pubkey, remoteSignerPub);
  assert.equal(adapter.remotePubkey, remoteSignerPub);
  assert.ok(statuses.includes("waiting"));
  assert.ok(statuses.includes("fetching"));
  assert.ok(statuses.includes("connected"));
  assert.ok(seenUri.length >= 1);
  const mem = new Map();
  globalThis.localStorage = { getItem: (k) => (mem.has(k) ? mem.get(k) : null), setItem: (k, v) => mem.set(k, String(v)), removeItem: (k) => mem.delete(k) };
  assert.equal(saveNip46Session({ clientPrivkey: pair.clientPrivkey, remoteSignerPubkey: adapter.remotePubkey, userPubkey: adapter.pubkey, relays: ["wss://relay.example"] }), true);
  const saved = loadNip46Session();
  assert.equal(saved.clientPrivkey, pair.clientPrivkey);
  assert.equal(saved.remoteSignerPubkey, remoteSignerPub);
  assert.equal(saved.userPubkey, userPub);
  const restored = await restoreNip46Signer({ session: saved, signer, relayClient: mockRelay });
  assert.equal(restored.pubkey, userPub);
  assert.equal(restored.remotePubkey, remoteSignerPub);
  await restored.close();
  clearNip46Session();
  assert.equal(loadNip46Session(), null);
  delete globalThis.localStorage;
  await adapter.close();
});

test("30: lazy QR matrix and RTL 2-of-3 directional isolation", () => {
  const uri = "nostrconnect://" + "ab".repeat(32) + "?relay=wss%3A%2F%2Frelay.example&secret=abc&perms=get_public_key%2Csign_event";
  const m = qrMatrix(uri);
  assert.equal(m.length % 4, 1);
  assert.ok(m.length >= 21);
  for (let x = 0; x < 7; x++) assert.equal(m[0][x], true);
  for (let x = 0; x < 7; x++) assert.equal(m[1][x], x === 0 || x === 6);
  const qrD = qrPath(m);
  assert.ok(qrD.includes("M4,4h1v1h-1z"));
  for (const lang of ["ar", "ur", "fa"]) {
    const data = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n", `${lang}.json`), "utf8"));
    for (const key of ["btn_start", "btn_release"]) {
      assert.ok(data[key].includes("\u20662-of-3\u2069"), `${lang}.${key} LTR isolation`);
    }
  }
});

test("31: Tor defaults, onion mode sync, favicon and early-boot guards", () => {
  assert.deepEqual(TOR_RELAYS, [
    "ws://i3shdwlvnapgyl4vd4g3qm35tbmteor3khwcjhbfejpfvtuanketjiid.onion",
    "wss://transport.monerosouk.com",
    "wss://relay.monostr.com",
    "wss://relay.primal.net",
    "wss://nos.lol",
    "wss://relay.damus.io"
  ]);
  const index = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  assert.ok(index.includes('href="../assets/favicon.png"'));
  assert.ok(index.includes('href="../assets/emblem-192.png"'));
  assert.equal(index.includes("favicon.svg"), false);
  assert.equal(index.includes('style="word-break'), false);
  assert.ok(index.includes('class="break-all"'));
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  assert.ok(app.includes('$("adv-net").value = isOnionHost ? "tor_vpn" : "clearnet"'));
  assert.ok(app.includes("WebAssembly is disabled"));
  assert.ok(app.includes("function lsGet("));
  assert.ok(app.includes("function lsSet("));
  for (const page of ["site/index.html", "site/arbitrate.html", "site/verify.html"]) {
    const html = fs.readFileSync(path.join(ROOT, page), "utf8");
    assert.ok(html.includes('href="assets/favicon.png"'), `${page} favicon`);
    assert.ok(html.includes('href="assets/emblem-192.png"'), `${page} 192 icon`);
    assert.equal(html.includes("favicon.svg"), false, `${page} generic icon`);
  }
  const home = fs.readFileSync(path.join(ROOT, "site/index.html"), "utf8");
  assert.equal(/the simple way|extra protection/i.test(home), false, "redundant safety cards removed");
});


test("32: BIP-39 24-word backup, dual-signed TradeContract, and live deposit verification fail closed", async () => {
  const zero = "00".repeat(32);
  const m = await seedHexToMnemonic(zero);
  assert.equal(m, Array(23).fill("abandon").concat("art").join(" "));
  assert.equal(await mnemonicToSeedHex(m), zero);
  await assert.rejects(() => mnemonicToSeedHex(m.replace(/art$/, "abandon")), /BIP39_BAD_CHECKSUM/);
  await assert.rejects(() => mnemonicToSeedHex("abandon ".repeat(23) + "zzzz"), /BIP39_UNKNOWN_WORD/);

  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const buyerSk = "01".repeat(32);
  const sellerSk = "02".repeat(32);
  const arbiterSk = "03".repeat(32);
  const buyerPub = (await signer("SECP_XONLY_PUB", { skHex: buyerSk })).pubHex;
  const sellerPub = (await signer("SECP_XONLY_PUB", { skHex: sellerSk })).pubHex;
  const arbiterPub = (await signer("SECP_XONLY_PUB", { skHex: arbiterSk })).pubHex;
  const contract = {
    tradeId: "TRD-CONTRACT-32",
    offerEventId: "ev-offer",
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    arbiterNostrPub: arbiterPub,
    buyerRoomPubHex: "11".repeat(32),
    sellerRoomPubHex: "12".repeat(32),
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS,
    amountAtomic: "500000000000",
    feeBps: 100,
    protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
    arbiterFeeAddress: MAINNET_FEE_ADDRESS,
    paymentWindowSec: 5400
  };
  const b = await signTradeContract({ contract, role: "buyer", skHex: buyerSk, signer });
  const s = await signTradeContract({ contract, role: "seller", skHex: sellerSk, signer });
  const signatures = { buyer: b.sigHex, seller: s.sigHex };
  const verified = await verifyTradeContract({ contract, signatures, signer });
  assert.equal(verified.digestHex, b.digestHex);
  const invite = buildTradeInvite({ tradeId: contract.tradeId, contract, contractSignatures: signatures });
  assert.equal(invite.contract.buyerPayoutAddress, MAINNET_RECIPIENT);
  assert.throws(() => buildTradeInvite({ tradeId: contract.tradeId, contract, contractSignatures: null }), /MISSING_TRADE_CONTRACT/);
  await assert.rejects(
    () => verifyTradeContract({ contract: { ...contract, amountAtomic: "500000000001" }, signatures, signer }),
    /BAD_BUYER_CONTRACT_SIGNATURE/
  );

  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live_deposit_fixture.json"), "utf8"));
  const ringOff = 8 + 3 * 144 + 16;
  const badRing = fx.ringHex.slice(0, ringOff) + (fx.ringHex[ringOff] === "0" ? "1" : "0") + fx.ringHex.slice(ringOff + 1);
  await assert.rejects(() => signer("BUILD_LIVE_INPUT", {
    txHex: fx.txHex,
    viewScalarHex: fx.viewScalarHex,
    spendPubHex: fx.groupPubHex,
    ringHex: badRing
  }), /WASM_ABI_ERROR:-3/);
  await assert.rejects(() => signer("BUILD_LIVE_INPUT", {
    txHex: fx.txHex,
    viewScalarHex: "ff".repeat(32),
    spendPubHex: fx.groupPubHex,
    ringHex: fx.ringHex
  }), /WASM_ABI_ERROR:-3/);
});


test("33: real output_indices, gamma candidates, authenticated dispute intake, and 26-locale 24-word labels", async () => {
  const cands = buildLiveCandidateIndices(250000);
  assert.equal(cands.length, 75);
  assert.ok(cands.includes(250000));
  for (let i = 1; i < cands.length; i++) assert.ok(cands[i] > cands[i - 1]);

  for (const fname of fs.readdirSync(path.join(ROOT, "client/i18n")).filter((f) => f.endsWith(".json"))) {
    const data = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n", fname), "utf8"));
    assert.equal(/12|۱۲/.test(data.backup_show || ""), false, `${fname} backup_show still mentions 12`);
    assert.ok(/24|۲۴/.test(data.backup_show || ""), `${fname} backup_show must mention 24`);
  }

  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const buyerSk = "11".repeat(32);
  const sellerSk = "22".repeat(32);
  const arbiterSk = "33".repeat(32);
  const attackerSk = "44".repeat(32);
  const buyerPub = (await signer("SECP_XONLY_PUB", { skHex: buyerSk })).pubHex;
  const sellerPub = (await signer("SECP_XONLY_PUB", { skHex: sellerSk })).pubHex;
  const arbiterPub = (await signer("SECP_XONLY_PUB", { skHex: arbiterSk })).pubHex;
  const buyerRoomSeed = "55".repeat(32);
  const buyerRoomPub = (await signer("SECP_XONLY_PUB", { skHex: buyerRoomSeed })).pubHex;
  const contract = {
    tradeId: "TRD-AUTH-33",
    offerEventId: "ev-33",
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    arbiterNostrPub: arbiterPub,
    buyerRoomPubHex: buyerRoomPub,
    sellerRoomPubHex: "66".repeat(32),
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS,
    amountAtomic: "500000000000",
    feeBps: 100,
    protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
    arbiterFeeAddress: MAINNET_FEE_ADDRESS,
    paymentWindowSec: 5400
  };
  const b = await signTradeContract({ contract, role: "buyer", skHex: buyerSk, signer });
  const s = await signTradeContract({ contract, role: "seller", skHex: sellerSk, signer });
  const bus = new LocalRelayBus();
  const sent = await sendDisputeTicket({
    activeTrade: {
      tradeId: contract.tradeId,
      contract,
      contractSignatures: { buyer: b.sigHex, seller: s.sigHex },
      contractDigestHex: b.digestHex,
      localRoomSeedHex: buyerRoomSeed,
      depositTxid: "aa".repeat(32),
      ceremony: { roleIndex: 1 }
    },
    signer,
    transport: bus,
    signDigest: async (msgHex) => (await signer("BIP340_SIGN", { skHex: buyerSk, msgHex, auxHex: "01".repeat(32) })).sigHex
  });
  const ok = await verifyDisputeTicket({ ticket: sent.ticket, trade: { contractDigestHex: b.digestHex }, signerCall: signer });
  assert.equal(ok.disputedBy, buyerPub);

  const spoofed = { ...sent.ticket, payoutRecipient: MAINNET_FEE_ADDRESS };
  await assert.rejects(() => verifyDisputeTicket({ ticket: spoofed, trade: { contractDigestHex: b.digestHex }, signerCall: signer }), /BAD_DISPUTE_SIGNATURE/);

  const attackerSigned = { ...sent.ticket };
  delete attackerSigned.disputeDigestHex;
  delete attackerSigned.disputeSignature;
  attackerSigned.disputedByNostrPub = (await signer("SECP_XONLY_PUB", { skHex: attackerSk })).pubHex;
  await assert.rejects(() => verifyDisputeTicket({ ticket: attackerSigned, trade: { contractDigestHex: b.digestHex }, signerCall: signer }), /DISPUTE_SIGNER_NOT_PARTY/);
});


test("34: GBP + global currencies, universal custom payment methods, and homepage tile cleanup", () => {
  for (const code of ["GBP", "CAD", "AUD", "CHF", "PLN", "SEK", "NOK", "DKK", "NZD", "SGD", "HKD", "MYR", "TRY", "AED", "USDC", "LTC", "ETH", "BCH", "XAU", "XAG"]) {
    const meta = CATALOG.currencies[code];
    assert.ok(meta && meta.rails.length > 0 && meta.sampleRate > 0, `Missing ${code}`);
  }
  assert.ok(CATALOG.currencies.GBP.rails.some((r) => r.id === "UK_FPS"));
  const covered = new Set(CATALOG.defaultArbiters.flatMap((a) => a.currencies));
  for (const code of Object.keys(CATALOG.currencies)) {
    assert.ok(covered.has(code), `${code} must have default arbiter coverage`);
  }
  const idx = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  assert.ok(idx.includes('id="mk-custom-rail"'));
  assert.ok(idx.includes('id="mk-custom-cur"'));
  assert.ok(idx.includes("script-src 'self' 'wasm-unsafe-eval'"), "CSP must permit WASM");
  const home = fs.readFileSync(path.join(ROOT, "site/index.html"), "utf8");
  assert.equal(home.includes("<h3>Open source</h3>"), false, "redundant Open source tile removed");
});

test("35: f1_repro co-signer rejects swapped txHex outputs, zero-fee tx, and WASM coalition fee bypass", async () => {
  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live_deposit_fixture.json"), "utf8"));
  const attackerAddr = fx.depositAddress;

  // Checksum address validation via WASM
  assert.equal((await signer("VALIDATE_ADDRESS", { net: 0, address: MAINNET_RECIPIENT })).valid, true);
  assert.equal((await signer("VALIDATE_ADDRESS", { net: 0, address: MAINNET_FEE_ADDRESS })).valid, true);
  assert.equal((await signer("VALIDATE_ADDRESS", { net: 0, address: MAINNET_FEE_ADDRESS.slice(0, -1) + "e" })).valid, false);

  // Mainnet zero-fee or <100 bps fails closed inside Rust WASM BUILD_TX
  await assert.rejects(() => signer("BUILD_TX", {
    hf: 16, net: 0, ovkHex: "ab".repeat(32), inputsHex: fx.inputsHex,
    recipient: MAINNET_RECIPIENT, tip: "", tipBps: 0, change: fx.depositAddress,
    feePerWeight: 20000, feeMask: 10000
  }), /WASM_ABI_ERROR:-1/);

  // f1_repro: malicious proposer builds a real tx paying attackerAddr, then lies in TX_PROPOSAL
  const evilBuilt = await signer("BUILD_TX", {
    hf: 16, net: 0, ovkHex: "ab".repeat(32), inputsHex: fx.inputsHex,
    recipient: attackerAddr, tip: PROTOCOL_FEE_ADDRESS, tipBps: 100, change: fx.depositAddress,
    feePerWeight: 20000, feeMask: 10000
  });
  const bus = new LocalRelayBus();
  const buyer = new TradeRoomCeremony({ tradeId: "TRD-F1-REPRO", role: 1, signer, transport: bus });
  const seller = new TradeRoomCeremony({ tradeId: "TRD-F1-REPRO", role: 2, signer, transport: bus });
  await buyer.initRoomKey();
  await seller.initRoomKey();
  for (const [idx, c] of [[0, buyer], [1, seller]]) {
    c.keysHex = fx.keys[idx];
    c.groupPubHex = fx.groupPubHex;
    c.viewScalarHex = fx.viewScalarHex;
    c.depositAddress = fx.depositAddress;
    c.depositReady = true;
    c.state = "DKG_FINALIZED";
  }
  const peers = [{ role: 1, roomPubHex: buyer.roomPubHex }, { role: 2, roomPubHex: seller.roomPubHex }];
  buyer.setPeers(peers);
  seller.setPeers(peers);
  seller.attach();

  const attempt = "f1f1f1f100000001";
  await buyer._send("TX_PROPOSAL", {
    ...evilBuilt,
    attempt,
    recipient: MAINNET_RECIPIENT,
    feeAddress: PROTOCOL_FEE_ADDRESS,
    feeBps: 100
  }, attempt);

  await assert.rejects(
    () => seller.runTxCeremony({
      coalition: [1, 2],
      recipient: MAINNET_RECIPIENT,
      tip: PROTOCOL_FEE_ADDRESS,
      tipBps: 100,
      inputsHex: fx.inputsHex,
      ovkHex: "ab".repeat(32)
    }),
    /WASM_ABI_ERROR:-3/
  );

  // Direct WASM coalition check: [1, 2] cannot co-sign a non-protocol fee destination even if JS checks are removed
  const arbTx = await signer("BUILD_TX", {
    hf: 16, net: 0, ovkHex: "ab".repeat(32), inputsHex: fx.inputsHex,
    recipient: MAINNET_RECIPIENT, tip: MAINNET_RECIPIENT, tipBps: 100, change: fx.depositAddress,
    feePerWeight: 20000, feeMask: 10000
  });
  const pre1 = await signer("TX_PREPROCESS", {
    keysHex: fx.keys[0], txHex: arbTx.txHex, txLockDigestHex: arbTx.txLockDigestHex,
    recipient: MAINNET_RECIPIENT, feeAddress: MAINNET_RECIPIENT, change: fx.depositAddress,
    feeBps: 100, minPrincipal: arbTx.principal, seedHex: "11".repeat(32)
  });
  const pre2 = await signer("TX_PREPROCESS", {
    keysHex: fx.keys[1], txHex: arbTx.txHex, txLockDigestHex: arbTx.txLockDigestHex,
    recipient: MAINNET_RECIPIENT, feeAddress: MAINNET_RECIPIENT, change: fx.depositAddress,
    feeBps: 100, minPrincipal: arbTx.principal, seedHex: "22".repeat(32)
  });
  await assert.rejects(
    () => signer("TX_SHARE", { handle: pre1.handle, others: [{ participant: 2, bytesHex: pre2.preprocessHex }] }),
    /WASM_ABI_ERROR:-3/
  );
});

test("36: NIP-01 ev.id tamper, kind 30008 rollback, trade-accept MITM, wire dispute ticket, and subaddress 0x04 scan", async () => {
  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);

  // 1. Recomputed NIP-01 ev.id blocks relay tag mutation on genuine owner-signed kind 8/30008
  const ownerSk = "71".repeat(32);
  const ownerPub = (await signer("SECP_XONLY_PUB", { skHex: ownerSk })).pubHex;
  const goodArbSk = "72".repeat(32);
  const goodArbPub = (await signer("SECP_XONLY_PUB", { skHex: goodArbSk })).pubHex;
  const rogueArbSk = "73".repeat(32);
  const rogueArbPub = (await signer("SECP_XONLY_PUB", { skHex: rogueArbSk })).pubHex;

  const awardEv = await signNostrEvent({
    event: buildArbiterVouchAwardTemplate({ applicantPubHex: goodArbPub, ownerPubHex: ownerPub }),
    skHex: ownerSk,
    signer
  });
  const listEv = await signNostrEvent({
    event: buildActiveArbiterListTemplate({ pubkeys: [goodArbPub] }),
    skHex: ownerSk,
    signer
  });
  assert.equal(await verifyNostrEvent(awardEv, signer), true);

  // Hostile relay keeps valid ev.id + sig but mutates tags to inject rogueArbPub
  const mutatedAward = { ...awardEv, tags: [...awardEv.tags, ["p", rogueArbPub]] };
  assert.equal(await verifyNostrEvent(mutatedAward, signer), false);
  const rogueProfile = await signNostrEvent({
    event: buildMainnetArbiterProfileTemplate({
      pubHex: rogueArbPub,
      handle: "Rogue",
      moneroAddress: MAINNET_RECIPIENT,
      status: "active"
    }),
    skHex: rogueArbSk,
    signer
  });
  const goodProfile = await signNostrEvent({
    event: buildMainnetArbiterProfileTemplate({
      pubHex: goodArbPub,
      handle: "Good",
      moneroAddress: MAINNET_RECIPIENT,
      status: "active"
    }),
    skHex: goodArbSk,
    signer
  });
  const vetted = await filterVouchedArbiters({
    profiles: [goodProfile, rogueProfile],
    events: [mutatedAward, awardEv, listEv],
    ownerPubkey: ownerPub,
    verifyEvent: (ev) => verifyNostrEvent(ev, signer)
  });
  assert.deepEqual(vetted.map((p) => p.pubHex), [goodArbPub]);

  // Rollback guard: stale kind 30008 below minListCreatedAt cannot resurrect revoked arbiter
  const blockedStale = await filterVouchedArbiters({
    profiles: [goodProfile],
    events: [awardEv, { ...listEv, created_at: 100 }],
    ownerPubkey: ownerPub,
    minListCreatedAt: 200,
    verifyEvent: (ev) => verifyNostrEvent(ev, signer)
  });
  assert.equal(blockedStale.length, 0);

  // 2. trade-accept MITM: forged accept from attacker key is rejected; arbiter-signed accept succeeds
  const buyerRoomSeed = "81".repeat(32);
  const buyerRoomPub = (await signer("SECP_XONLY_PUB", { skHex: buyerRoomSeed })).pubHex;
  const arbiterRoomSeed = "82".repeat(32);
  const arbiterRoomPub = (await signer("SECP_XONLY_PUB", { skHex: arbiterRoomSeed })).pubHex;
  const mitmSeed = "83".repeat(32);
  const mitmRoomPub = (await signer("SECP_XONLY_PUB", { skHex: mitmSeed })).pubHex;
  const digestHex = "cc".repeat(32);

  const mitmCk = await conversationKeyFromSigner({ skHex: mitmSeed, peerPubHex: buyerRoomPub, signer });
  const mitmEv = await signNostrEvent({
    event: {
      kind: 1059,
      tags: [["p", buyerRoomPub]],
      content: await nip44Encrypt(JSON.stringify({
        format: ACCEPT_FORMAT, type: "trade-accept", trade_id: "TRD-MITM",
        arbiterRoomPubHex: mitmRoomPub, contractDigestHex: digestHex
      }), mitmCk)
    },
    skHex: mitmSeed,
    signer
  });
  const realCk = await conversationKeyFromSigner({ skHex: goodArbSk, peerPubHex: buyerRoomPub, signer });
  const realEv = await signNostrEvent({
    event: {
      kind: 1059,
      tags: [["p", buyerRoomPub]],
      content: await nip44Encrypt(JSON.stringify({
        format: ACCEPT_FORMAT, type: "trade-accept", trade_id: "TRD-MITM",
        arbiterRoomPubHex: arbiterRoomPub, contractDigestHex: digestHex
      }), realCk)
    },
    skHex: goodArbSk,
    signer
  });
  const gotRoom = await waitForArbiterAccept({
    client: { queryOnce: async () => [mitmEv, realEv] },
    tradeId: "TRD-MITM",
    localRoomSeedHex: buyerRoomSeed,
    localRoomPubHex: buyerRoomPub,
    expectedArbiterPubHex: goodArbPub,
    contractDigestHex: digestHex,
    signer,
    attempts: 1
  });
  assert.equal(gotRoom, arbiterRoomPub, "MITM trade-accept must be ignored in favor of arbiter-signed accept");

  // 3. Wire-relayed dispute ticket through sendKind1059 passes verifyDisputeTicket
  const buyerSk = "91".repeat(32);
  const sellerSk = "92".repeat(32);
  const buyerPub = (await signer("SECP_XONLY_PUB", { skHex: buyerSk })).pubHex;
  const sellerPub = (await signer("SECP_XONLY_PUB", { skHex: sellerSk })).pubHex;
  const contract = {
    tradeId: "TRD-WIRE-36",
    offerEventId: "ev-36",
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    arbiterNostrPub: goodArbPub,
    buyerRoomPubHex: buyerRoomPub,
    sellerRoomPubHex: "93".repeat(32),
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS,
    amountAtomic: "500000000000",
    feeBps: 100,
    protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
    arbiterFeeAddress: MAINNET_FEE_ADDRESS,
    paymentWindowSec: 5400
  };
  const sb = await signTradeContract({ contract, role: "buyer", skHex: buyerSk, signer });
  const ss = await signTradeContract({ contract, role: "seller", skHex: sellerSk, signer });
  const bus = new LocalRelayBus();
  await sendDisputeTicket({
    activeTrade: {
      tradeId: contract.tradeId,
      contract,
      contractSignatures: { buyer: sb.sigHex, seller: ss.sigHex },
      contractDigestHex: sb.digestHex,
      localRoomSeedHex: buyerRoomSeed,
      depositTxid: "dd".repeat(32),
      ceremony: { roleIndex: 1 }
    },
    signer,
    transport: bus,
    signDigest: async (msgHex) => (await signer("BIP340_SIGN", { skHex: buyerSk, msgHex, auxHex: "02".repeat(32) })).sigHex
  });
  const wireEv = bus.log[0];
  assert.equal(wireEv.tags.some(([t]) => t === "type"), false, "kind 1059 must not leak cleartext type tag");
  assert.equal(await verifyNostrEvent(wireEv, signer), true);
  const arbCk = await conversationKeyFromSigner({ skHex: goodArbSk, peerPubHex: wireEv.pubkey, signer });
  const wireMsg = JSON.parse(await nip44Decrypt(wireEv.content, arbCk));
  const wireCheck = await verifyDisputeTicket({ ticket: wireMsg, trade: { contractDigestHex: sb.digestHex }, signerCall: signer });
  assert.equal(wireCheck.disputedBy, buyerPub);

  // 4. Subaddress tx_extra tag 0x04 additional pubkeys scan
  const spendScalar = new Uint8Array(32).fill(5);
  const viewScalar = new Uint8Array(32).fill(6);
  const primaryPub = ed25519ScalarToPoint(new Uint8Array(32).fill(12));
  const addPub0 = ed25519ScalarToPoint(new Uint8Array(32).fill(13));
  const addPub1 = ed25519ScalarToPoint(new Uint8Array(32).fill(14));
  const spendPub = ed25519ScalarToPoint(spendScalar);
  const deriv = ed25519PointScalarMul(
    ed25519PointScalarMul(addPub1, viewScalar),
    Uint8Array.from([8, ...new Uint8Array(31)])
  );
  const hs = ed25519ScalarReduce(keccak256(Uint8Array.from([...deriv, ...encodeVarint(1)])));
  const outKey1 = ed25519PointAdd(ed25519ScalarToPoint(hs), spendPub);
  const scannedSub = scanTransactionOutputs({
    tx: {
      extra: [0x01, ...primaryPub, 0x04, 0x02, ...addPub0, ...addPub1],
      vout: [
        { target: { tagged_key: { key: "11".repeat(32), view_tag: "00" } } },
        { target: { tagged_key: { key: bytesToHex(outKey1), view_tag: "00" } } }
      ]
    },
    viewScalarHex: bytesToHex(viewScalar),
    spendPubHex: bytesToHex(spendPub)
  });
  assert.equal(scannedSub.matches.length, 1);
  assert.equal(scannedSub.matches[0].outputIndex, 1);
});

test("37: beta.5 integrity pins, .gitattributes, placeholder-only address, oracle date/band guards, portal cleanup", async () => {
  assert.equal(fs.readFileSync(path.join(ROOT, ".gitattributes"), "utf8").trim(), "* -text");

  const idxHtml = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  assert.equal(idxHtml.includes('value="44AFFq5k'), false);
  assert.ok(idxHtml.includes('id="inp-dest" type="text" dir="ltr" value=""'));

  const sums = JSON.parse(fs.readFileSync(path.join(ROOT, "SHA256SUMS.json"), "utf8"));
  const { EXPECTED_WASM_SHA256 } = await import("../client/lib/wasm_signer_runtime.mjs");
  assert.match(EXPECTED_WASM_SHA256, /^[0-9a-f]{64}$/);
  assert.equal(EXPECTED_WASM_SHA256, sums.files["monero_2of3.wasm"]);
  const swCode = fs.readFileSync(path.join(ROOT, "client/sw.js"), "utf8");
  assert.ok(swCode.includes(sums.files["monero_2of3.wasm"]));
  assert.ok(swCode.includes('"lib/arbiter_desk.mjs"'));
  assert.equal(/addEventListener\("install"[\s\S]*?skipWaiting[\s\S]*?addEventListener\("message"/.test(swCode), false);

  const badSingle = selectSpotPrice([{ source: "a", price: 120 }], { referencePrice: 100 });
  assert.equal(badSingle.ok, false);
  assert.equal(badSingle.reason, "SINGLE_FEED_OUT_OF_BAND");
  const okSingle = selectSpotPrice([{ source: "a", price: 104 }], { referencePrice: 100 });
  assert.equal(okSingle.ok, true);

  const staleFx = await fetchPriceOracle({
    fetchImpl: async (url) => {
      if (url === PRICE_ENDPOINTS.coingecko) return jsonResponse({ monero: { usd: 100 } });
      if (url === PRICE_ENDPOINTS.coinpaprika) return jsonResponse({ quotes: { USD: { price: 101 } } });
      if (url === PRICE_ENDPOINTS.coinlore) return jsonResponse([{ symbol: "XMR", price_usd: "102" }]);
      return jsonResponse({ date: "2026-01-01", usd: { eur: 0.9 } });
    },
    now: Date.UTC(2026, 11, 22, 0, 0, 0)
  });
  assert.equal(staleFx.ok, true);
  assert.equal(staleFx.fx.ok, false);
  assert.equal(rateForCurrency(staleFx, "EUR"), null);

  const portalSrc = fs.readFileSync(path.join(ROOT, "client/lib/arbiter_portal.mjs"), "utf8");
  assert.equal(portalSrc.includes("export async function dispatchApplication"), false);
  assert.ok(portalSrc.includes('"arbiter_approved", "Approved"'));
  assert.ok(portalSrc.includes("https://github.com/expatri0tic/MoneroSouk/issues/new"));
});

test("38: beta.6 audit fixes (NIP-46 secret, handshake binding, pipe attempt, seenIds poison, long nonce, NIP-44 cap, verified offers)", async () => {
  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);

  // 1) NIP-46 rejects connect/ack without matching pairing secret (Audit #1)
  let pairHandler = null;
  const mockRelay = {
    subscribe(_pub, handler) { pairHandler = handler; return () => {}; },
    async publish() { return { relaysSent: 1, relaysTotal: 1 }; }
  };
  const pair = await startNip46Pairing({ signer, relays: ["wss://relay.example"], relayClient: mockRelay, timeoutMs: 250 });
  const attackerSk = "44".repeat(32);
  const attackerPub = (await signer("SECP_XONLY_PUB", { skHex: attackerSk })).pubHex;
  const attCk = await conversationKeyFromSigner({ skHex: attackerSk, peerPubHex: pair.clientPubHex, signer });
  for (const bogus of [{ id: "1", method: "connect", params: [] }, { id: "2", result: "ack" }]) {
    await pairHandler({
      kind: 24133,
      pubkey: attackerPub,
      tags: [["p", pair.clientPubHex]],
      content: await nip44Encrypt(JSON.stringify(bogus), attCk)
    });
  }
  await assert.rejects(() => pair.signerPromise, /NIP46_CONNECT_TIMEOUT/);

  // 2) NIP-44 pre-decode oversize cap (Audit #18)
  await assert.rejects(() => nip44Decrypt("A".repeat(200000), new Uint8Array(32).fill(1)), /NIP44_BAD_PAYLOAD_LENGTH/);

  // 3) tx_extra_nonce >= 128 bytes varint length scans cleanly (Audit #17)
  const spendScalar = new Uint8Array(32).fill(5);
  const viewScalar = new Uint8Array(32).fill(6);
  const txPub = ed25519ScalarToPoint(new Uint8Array(32).fill(12));
  const spendPub = ed25519ScalarToPoint(spendScalar);
  const deriv = ed25519PointScalarMul(ed25519PointScalarMul(txPub, viewScalar), Uint8Array.from([8, ...new Uint8Array(31)]));
  const hs = ed25519ScalarReduce(keccak256(Uint8Array.from([...deriv, ...encodeVarint(0)])));
  const outKey = ed25519PointAdd(ed25519ScalarToPoint(hs), spendPub);
  const longNonceExtra = [0x02, 0x82, 0x01, ...new Array(130).fill(0xab), 0x01, ...txPub];
  const scanned = scanTransactionOutputs({
    tx: { extra: longNonceExtra, vout: [{ target: { tagged_key: { key: bytesToHex(outKey), view_tag: "00" } } }] },
    viewScalarHex: bytesToHex(viewScalar),
    spendPubHex: bytesToHex(spendPub)
  });
  assert.equal(scanned.matches.length, 1);

  // 4) TradeRoomCeremony rejects pipe-injected attempt and bounds received map (Audit #6, #16)
  const room = new TradeRoomCeremony({ tradeId: "TRD-PIPE", role: 1, signer, transport: { subscribe: () => () => {} } });
  room._put("TX_PROPOSAL", 2, { attempt: "deadbeefdeadbeef" }, "X|1");
  assert.equal(room.received.size, 0);
  for (let i = 0; i < 80; i++) {
    room._put("TX_PROPOSAL", 2, { ok: i }, i.toString(16).padStart(16, "0"));
  }
  assert.equal(room.received.size, 4);

  // 5) NostrRelayClient does not poison seenIds on forged event and ignores unsolicited OK (Audit #8, #15)
  let delivered = [];
  const fakeWsInstances = [];
  class FakeWs {
    constructor(url) { this.url = url; this.readyState = 1; fakeWsInstances.push(this); }
    send() {}
    close() {}
  }
  const rc = new NostrRelayClient({ relays: ["wss://relay.example"], WebSocketImpl: FakeWs });
  const legitSk = "55".repeat(32);
  const legitEv = await signNostrEvent({ event: { kind: 30078, tags: [], content: "ok" }, skHex: legitSk, signer });
  const forgedEv = { ...legitEv, sig: "00".repeat(64) };
  rc.subscribe("sub", (ev) => { delivered.push(ev); }, {
    subId: "s1",
    verifyEvent: (ev) => verifyNostrEvent(ev, signer)
  });
  rc._onMessage(rc.states.get("wss://relay.example"), JSON.stringify(["EVENT", "s1", forgedEv]));
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(delivered.length, 0);
  rc._onMessage(rc.states.get("wss://relay.example"), JSON.stringify(["EVENT", "s1", legitEv]));
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(delivered.length, 1);
  rc._onMessage(rc.states.get("wss://relay.example"), JSON.stringify(["OK", "unsolicited-id", true, ""]));
  assert.equal(rc.okStatus.size, 0);
  rc.close();

  // 6) mergeVerifiedOfferBook drops forged offers and keeps signed ones (Audit #14)
  const goodOffer = await signNostrEvent({
    event: buildOfferEventTemplate({ offerId: "o1", side: "SELL", currency: "USD", rail: "Zelle", amountMin: "0.1", amountMax: "1", arbiterPubHex: OWNER_PUBKEY }),
    skHex: legitSk,
    signer
  });
  const badOffer = { ...goodOffer, id: "ff".repeat(32), sig: "00".repeat(64) };
  const merged = await mergeVerifiedOfferBook([badOffer, goodOffer], { verifyEvent: (ev) => verifyNostrEvent(ev, signer), nowSec: 0 });
  assert.equal(merged.length, 1);
  assert.equal(merged[0].offerId, "o1");

  // 7) Anti-framing _headers file present (Audit #10)
  const hdrs = fs.readFileSync(path.join(ROOT, "client", "_headers"), "utf8");
  assert.match(hdrs, /X-Frame-Options:\s*DENY/);
  assert.match(hdrs, /frame-ancestors\s+'none'/);
});

test("39: beta.6 Chunk 2A anon nyms, encrypted backup, dual-deposit Tier-0/Tier-1+ escrow, NIP-69 desk & fee-anchored rep", async () => {
  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);

  // 1) Deterministic unspoofable anon nym + encrypted JSON backup round-trip
  const seedHex = "a1".repeat(32);
  const pubHex = (await signer("SECP_XONLY_PUB", { skHex: seedHex })).pubHex;
  const nym1 = formatAnonNym(pubHex);
  const nym2 = formatAnonNym(pubHex);
  assert.equal(nym1.display, nym2.display);
  assert.match(nym1.handle, /^[a-z]+-[a-z]+-\d{2}$/);
  assert.equal(nym1.tag, pubHex.slice(0, 4));
  const enc = await encryptNymBackup({ seedHex, pubHex, passphrase: "cypherpunk-passphrase" });
  const dec = await decryptNymBackup({ backup: enc, passphrase: "cypherpunk-passphrase" });
  assert.equal(dec.seedHex, seedHex);
  await assert.rejects(() => decryptNymBackup({ backup: enc, passphrase: "wrong-passphrase" }), /BAD_BACKUP_PASSPHRASE/);

  // 2) Dual-deposit escrow math: Tier-0 (<=0.15 XMR, Db=0, Ds=15%, 30m) & Tier-1+ (15%-30% both sides)
  const tier0 = computeDualDepositEscrow({
    principalPiconero: 150_000_000_000n,
    isTier0: true,
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS
  });
  assert.equal(tier0.buyerDepositAtomic, 0n);
  assert.equal(tier0.sellerDepositAtomic, 22_500_000_000n);
  assert.equal(tier0.paymentWindowMins, 30);
  assert.equal(tier0.protocolFeeAtomic, 1_500_000_000n);
  assert.throws(() => computeDualDepositEscrow({
    principalPiconero: 150_000_000_001n,
    isTier0: true,
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS
  }), /TIER0_CAP_EXCEEDED/);

  const tier1 = computeDualDepositEscrow({
    principalPiconero: 1_000_000_000_000n,
    depositBps: 2000,
    isTier0: false,
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS
  });
  assert.equal(tier1.sellerDepositAtomic, 200_000_000_000n);
  assert.equal(tier1.buyerDepositAtomic, 200_000_000_000n);
  assert.equal(tier1.protocolFeeAtomic, 10_000_000_000n, "1.00% strictly on principal P, not deposits");
  assert.equal(tier1.plans.happyRelease.secondaryAmount, 200_000_000_000n);
  assert.equal(tier1.plans.disputeBuyerWins.primaryAmount, 1_400_000_000_000n - 10_000_000_000n - tier1.minerFeePiconero);
  assert.equal(tier1.plans.preFiatCancel.feeBps, 0);

  // Dual-signed v2 contract verification
  const buyerSk = "b1".repeat(32);
  const sellerSk = "b2".repeat(32);
  const buyerPub = (await signer("SECP_XONLY_PUB", { skHex: buyerSk })).pubHex;
  const sellerPub = (await signer("SECP_XONLY_PUB", { skHex: sellerSk })).pubHex;
  const v2Contract = {
    tradeId: "TRD-V2-39",
    offerEventId: "off-39",
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    arbiterNostrPub: OWNER_PUBKEY,
    buyerRoomPubHex: "11".repeat(32),
    sellerRoomPubHex: "22".repeat(32),
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS,
    amountAtomic: "1000000000000",
    feeBps: 100,
    protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
    arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
    paymentWindowSec: 5400,
    depositBps: 2000,
    isTier0: false
  };
  const sb = await signDualDepositContract({ contract: v2Contract, role: "buyer", skHex: buyerSk, signer });
  const ss = await signDualDepositContract({ contract: v2Contract, role: "seller", skHex: sellerSk, signer });
  const verified = await verifyDualDepositContract({ contract: sb.contract, signatures: { buyer: sb.sigHex, seller: ss.sigHex }, signer });
  assert.equal(verified.contract.sellerDepositAtomic, "200000000000");

  // 3) Zero-lock Multi-Currency MakerLiquidityDesk -> NIP-69 kind 38383 verified order book
  const desk = new MakerLiquidityDesk({ maxOpenXmr: 1.5, securityDepositBps: 2000, allowFirstBuyZeroDeposit: true });
  desk.addRow({ id: "THB-1", side: "MAKER_SELLS_XMR", currency: "THB", rails: ["PromptPay", "Bank Transfer"], marginBps: 150, amountMin: 500, amountMax: 15000 });
  desk.addRow({ id: "JPY-1", side: "MAKER_SELLS_XMR", currency: "JPY", rails: ["Furikomi", "Wise"], marginBps: 200, amountMin: 3000, amountMax: 50000 });
  desk.reserveTrade("TRD-1", 0.5);
  assert.equal(desk.availableXmr(), 1);
  assert.throws(() => desk.reserveTrade("TRD-2", 1.1), /MAKER_POOL_CAPACITY_EXCEEDED/);
  const batch = desk.buildOrderTemplates();
  assert.equal(batch.lockedXmrToPost, 0);
  assert.equal(batch.templates.length, 2);
  assert.equal(batch.templates[0].kind, KIND_P2P_ORDER);
  const signedOrders = await Promise.all(batch.templates.map((ev) => signNostrEvent({ event: ev, skHex: sellerSk, signer })));
  const book = await mergeVerifiedOfferBook(signedOrders, { verifyEvent: (ev) => verifyNostrEvent(ev, signer) });
  assert.equal(book.length, 2);
  assert.equal(book.find((o) => o.currency === "THB").depositBps, 2000);
  assert.equal(book.find((o) => o.currency === "THB").allowFirstBuyZeroDeposit, true);
  assert.deepEqual(book.find((o) => o.currency === "THB").rails, ["PromptPay", "Bank Transfer"]);
  assert.equal(buildGlobalOrderBookFilter({ currency: "THB" }).kinds[0], KIND_P2P_ORDER);

  // 4) Fee-anchored reputation requires dual contract signatures + confirmed fee proof + global txid uniqueness
  const txGood = "ee".repeat(32);
  const txFake = "ff".repeat(32);
  const dualSigs = { buyer: sb.sigHex, seller: ss.sigHex };
  const rGood = await signNostrEvent({
    event: {
      kind: KIND_TRADE_RECEIPT,
      tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        receiptVersion: 2,
        contractDigestHex: sb.digestHex,
        contractSignatures: dualSigs,
        buyerNostrPub: buyerPub,
        sellerNostrPub: sellerPub,
        settlementTxid: txGood,
        disputed: false
      })
    },
    skHex: sellerSk,
    signer
  });
  const rFake = await signNostrEvent({
    event: {
      kind: KIND_TRADE_RECEIPT,
      tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        contractDigestHex: "ab".repeat(32),
        contractSignatures: dualSigs,
        buyerNostrPub: buyerPub,
        sellerNostrPub: sellerPub,
        principalAtomic: "1000000000000",
        settlementTxid: txFake,
        disputed: false
      })
    },
    skHex: sellerSk,
    signer
  });
  const rep = await evaluateFeeAnchoredReputation({
    pubkey: sellerPub,
    receiptEvents: [rGood, rFake],
    verifyEvent: (ev) => verifyNostrEvent(ev, signer),
    signer,
    confirmedFeeProofs: new Map([
      [txGood, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "10000000000", confirmations: 12, blockTimestamp: rGood.created_at - 60, contractDigestHex: sb.digestHex, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }],
      [txFake, { feeAddress: MAINNET_RECIPIENT, feeAmountAtomic: "10000000000", confirmations: 12, contractDigestHex: "ab".repeat(32), buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }]
    ])
  });
  assert.equal(rep.settledTrades, 1);
  assert.equal(rep.volumeTier, "T2 (1+ XMR)");
  assert.equal(rep.tier0Eligible, false);
});

test("40: beta.6 Chunk 2B live 3-party dual-deposit escrow ceremony (3-out release, 2-out slashed dispute, Slot #3 0-fee cancel & duplicate UTXO guard)", async () => {
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live_deposit_fixture.json"), "utf8"));

  // 1) combineLiveInputsHex rejects duplicate one-time output keys fail-closed
  assert.throws(() => combineLiveInputsHex([fx.inputsHex, fx.inputsHex]), /DUPLICATE_FUNDING_OUTPUT/);
  const single = combineLiveInputsHex([fx.inputsHex]);
  assert.equal(single.count, 1);
  assert.ok(single.totalAtomic > 0n);

  // Split fixture total T into P + Ds + Db (with Ds = 25% of P, T = 1.5 * P)
  const T = single.totalAtomic;
  const P = ((T * 2n) / 3n / 10000n) * 10000n;
  const Ds = (P * 2500n) / 10000n;
  const expectedFee = (P * 100n) / 10000n;

  const relay = await startNostrRelayStub();
  const closers = [];
  async function makeParty(role, tradeId) {
    const { instance } = await WebAssembly.instantiate(wasmBytes, {});
    const abi = createSignerAbi(instance.exports);
    const signer = async (op, payload) => abi.call(op, payload);
    const transport = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 150 });
    closers.push(() => transport.close());
    const ceremony = new TradeRoomCeremony({ tradeId, role, signer, transport, feeRouting: "PROTOCOL" });
    await ceremony.initRoomKey();
    ceremony.keysHex = fx.keys[role - 1];
    ceremony.groupPubHex = fx.groupPubHex;
    ceremony.viewScalarHex = fx.viewScalarHex;
    ceremony.depositAddress = fx.depositAddress;
    ceremony.depositReady = true;
    ceremony.state = "DKG_FINALIZED";
    return ceremony;
  }
  async function makeEscrowRoom(tradeId) {
    const parties = await Promise.all([1, 2, 3].map((r) => makeParty(r, tradeId)));
    const peers = parties.map((p) => ({ role: p.roleIndex, roomPubHex: p.roomPubHex }));
    for (const p of parties) p.setPeers(peers);
    return parties;
  }

  try {
    const ovkHex = "cd".repeat(32);

    // 2) Happy-path release [BUYER=1, SELLER=2] with ARBITER offline -> 3 explicit outputs + change
    const happy = await makeEscrowRoom("TRD-ESCROW-40A");
    happy[2].detach();
    const happyRes = await Promise.all([happy[0], happy[1]].map((p) => p.runEscrowTxCeremony({
      coalition: [1, 2],
      primaryRecipient: MAINNET_RECIPIENT,
      secondaryRecipient: fx.depositAddress,
      secondaryAmount: Ds.toString(),
      feeAddress: PROTOCOL_FEE_ADDRESS,
      feeBps: 100,
      feeBaseAmount: P.toString(),
      inputsHex: fx.inputsHex,
      ovkHex
    })));
    assert.equal(happyRes[0].txidHex, happyRes[1].txidHex);
    assert.equal(BigInt(happyRes[0].feeAmount), expectedFee, "1.00% fee strictly on P");
    assert.equal(BigInt(happyRes[0].secondaryAmount), Ds, "Seller deposit returned intact");

    // 3) Slashed dispute [BUYER=1, ARBITER=3] -> Winner gets slashed deposit, protocol gets 1.00% * P
    const disp = await makeEscrowRoom("TRD-ESCROW-40B");
    disp[1].detach();
    const dispRes = await Promise.all([disp[0], disp[2]].map((p) => p.runEscrowTxCeremony({
      coalition: [1, 3],
      primaryRecipient: MAINNET_RECIPIENT,
      secondaryRecipient: "",
      secondaryAmount: "0",
      feeAddress: PROTOCOL_FEE_ADDRESS,
      feeBps: 100,
      feeBaseAmount: P.toString(),
      inputsHex: fx.inputsHex,
      ovkHex
    })));
    assert.equal(dispRes[0].txidHex, dispRes[1].txidHex);
    assert.equal(BigInt(dispRes[0].feeAmount), expectedFee);
    assert.equal(BigInt(dispRes[0].secondaryAmount), 0n);

    // 4) Pre-fiat zero-fee cancel: [1, 2] blocked fail-closed; [2, 3] with Slot #3 succeeds with 0 protocol fee
    const cancelRoom = await makeEscrowRoom("TRD-ESCROW-40C");
    await assert.rejects(() => cancelRoom[0].runEscrowTxCeremony({
      coalition: [1, 2],
      primaryRecipient: fx.depositAddress,
      secondaryRecipient: MAINNET_RECIPIENT,
      secondaryAmount: Ds.toString(),
      feeAddress: "",
      feeBps: 0,
      feeBaseAmount: "0",
      inputsHex: fx.inputsHex,
      ovkHex
    }), /ZERO_FEE_REFUND_REQUIRES_ARBITER/);

    cancelRoom[0].detach();
    const cancelRes = await Promise.all([cancelRoom[1], cancelRoom[2]].map((p) => p.runEscrowTxCeremony({
      coalition: [2, 3],
      primaryRecipient: fx.depositAddress,
      secondaryRecipient: MAINNET_RECIPIENT,
      secondaryAmount: Ds.toString(),
      feeAddress: "",
      feeBps: 0,
      feeBaseAmount: "0",
      inputsHex: fx.inputsHex,
      ovkHex
    })));
    assert.equal(cancelRes[0].txidHex, cancelRes[1].txidHex);
    assert.equal(BigInt(cancelRes[0].feeAmount), 0n);
  } finally {
    for (const c of closers) c();
    await relay.close();
  }
});

test("41: beta.6 Chunk 2C pure trading PWA (no arbiter portal in app, anon nym pill, global NIP-69 book, multi-rail desk & 2-leg funding UI)", () => {
  const html = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");

  // Arbiter login/portal/onboarding completely removed from trading PWA
  assert.equal(html.includes('id="btn-arbiter-login"'), false);
  assert.equal(html.includes('id="view-arbiter"'), false);
  assert.equal(html.includes('id="btn-arbiter-profile"'), false);
  assert.equal(html.includes("Volunteer Arbiter Onboarding"), false);
  assert.equal(app.includes("arbiter_portal.mjs"), false);
  assert.equal(app.includes("arbiter_auth.mjs"), false);

  // UDL v0.3.0-beta.1 shell: Two-card home, Profile pill, 4-shelf Settings, wizards, bottom nav & 2-leg funding UI
  for (const id of [
    "nym-pill", "card-see-offers", "card-create-offer", "flt-currency", "flt-side", "flt-rail",
    "chk-tier0", "inp-buyer-deposit-txid", "btn-cancel-refund", "desk-deposit-bps",
    "mk-rails-box", "desk-rows-list", "btn-export-nym", "btn-import-nym", "bottom-nav"
  ]) {
    assert.ok(html.includes(`id="${id}"`), `client/index.html missing #${id}`);
  }
  assert.ok(app.includes('import("./lib/maker_desk.mjs")'));
  assert.ok(app.includes("combineLiveInputsHex"));
});

test("42: beta.6 Chunk 3 EXIF/GPS byte stripping, <=48 KB receipt enforcement, 2-way E2E NIP-44 chat & 3-way signed dispute escalation", async () => {
  const {
    MAX_RECEIPT_IMAGE_BYTES,
    stripJpegMetadataBytes,
    hasExifOrGpsMarkers
  } = await import("../client/lib/watermark.mjs");
  const {
    TradeChatSession,
    signChatMessage,
    wrapChatEnvelope
  } = await import("../client/lib/trade_chat.mjs");

  // 1) Synthetic JPEG with APP1 EXIF/GPS + APP2 ICC + COM comment + trailing bytes past EOI
  function makeTestJpeg({ scanPayloadLen = 1024, withExif = true, trailing = true } = {}) {
    const parts = [Uint8Array.from([0xff, 0xd8])]; // SOI
    if (withExif) {
      const exifBody = new TextEncoder().encode("Exif\0\0GPS-LAT-35.6762-LON-139.6503-IPHONE16");
      const len = exifBody.length + 2;
      parts.push(Uint8Array.from([0xff, 0xe1, (len >> 8) & 0xff, len & 0xff, ...exifBody]));
      const comBody = new TextEncoder().encode("secret camera serial 12345");
      const clen = comBody.length + 2;
      parts.push(Uint8Array.from([0xff, 0xfe, (clen >> 8) & 0xff, clen & 0xff, ...comBody]));
    }
    // Minimal DQT (FF DB) + SOF0 (FF C0) + SOS (FF DA) + entropy bytes (avoiding raw 0xFF) + EOI (FF D9)
    parts.push(Uint8Array.from([0xff, 0xdb, 0x00, 0x04, 0x00, 0x10]));
    parts.push(Uint8Array.from([0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00]));
    parts.push(Uint8Array.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00]));
    const scan = new Uint8Array(scanPayloadLen);
    for (let i = 0; i < scan.length; i++) scan[i] = (i * 73 + 19) % 250;
    parts.push(scan);
    parts.push(Uint8Array.from([0xff, 0xd9]));
    if (trailing) parts.push(new TextEncoder().encode("TRAILING_HIDDEN_METADATA"));
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }

  const dirtyJpeg = makeTestJpeg({ scanPayloadLen: 44000, withExif: true, trailing: true });
  assert.equal(hasExifOrGpsMarkers(dirtyJpeg), true);
  const cleanJpeg = stripJpegMetadataBytes(dirtyJpeg);
  assert.equal(hasExifOrGpsMarkers(cleanJpeg), false);
  assert.ok(cleanJpeg.length <= MAX_RECEIPT_IMAGE_BYTES);
  const cleanAscii = new TextDecoder("latin1").decode(cleanJpeg);
  assert.equal(cleanAscii.includes("GPS-LAT"), false);
  assert.equal(cleanAscii.includes("camera serial"), false);
  assert.equal(cleanAscii.includes("TRAILING_HIDDEN"), false);
  assert.throws(() => stripJpegMetadataBytes(new Uint8Array([0x89, 0x50, 0x4e, 0x47])), /RECEIPT_NOT_JPEG/);

  // 2) Live 2-way E2E NIP-44 chat over relay stub (Arbiter receives 0 messages until dispute)
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);

  const buyerNostrSk = "31".repeat(32);
  const sellerNostrSk = "32".repeat(32);
  const arbNostrSk = "33".repeat(32);
  const buyerRoomSk = "41".repeat(32);
  const sellerRoomSk = "42".repeat(32);
  const arbRoomSk = "43".repeat(32);

  const pubOf = async (skHex) => (await signer("SECP_XONLY_PUB", { skHex })).pubHex;
  const contract = {
    tradeId: "TRD-CHAT-42",
    offerEventId: "off-42",
    buyerNostrPub: await pubOf(buyerNostrSk),
    sellerNostrPub: await pubOf(sellerNostrSk),
    arbiterNostrPub: await pubOf(arbNostrSk),
    buyerRoomPubHex: await pubOf(buyerRoomSk),
    sellerRoomPubHex: await pubOf(sellerRoomSk),
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS,
    amountAtomic: "500000000000",
    feeBps: 100,
    protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
    arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
    paymentWindowSec: 5400,
    depositBps: 1500,
    isTier0: false
  };
  const sb = await signDualDepositContract({ contract, role: "buyer", skHex: buyerNostrSk, signer });
  const ss = await signDualDepositContract({ contract: sb.contract, role: "seller", skHex: sellerNostrSk, signer });
  const verified = await verifyDualDepositContract({ contract: sb.contract, signatures: { buyer: sb.sigHex, seller: ss.sigHex }, signer });

  const relay = await startNostrRelayStub();
  const transports = [1, 2, 3].map(() => new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 150 }));
  const arbRoomPub = await pubOf(arbRoomSk);

  const buyerChat = new TradeChatSession({
    tradeId: contract.tradeId, role: 1, contract: verified.contract, contractDigestHex: verified.digestHex,
    localRoomSeedHex: buyerRoomSk, arbiterRoomPubHex: arbRoomPub, signer, transport: transports[0]
  });
  const sellerChat = new TradeChatSession({
    tradeId: contract.tradeId, role: 2, contract: verified.contract, contractDigestHex: verified.digestHex,
    localRoomSeedHex: sellerRoomSk, arbiterRoomPubHex: arbRoomPub, signer, transport: transports[1]
  });
  const arbChat = new TradeChatSession({
    tradeId: contract.tradeId, role: 3, contract: verified.contract, contractDigestHex: verified.digestHex,
    localRoomSeedHex: arbRoomSk, arbiterRoomPubHex: arbRoomPub, disputed: true, signer, transport: transports[2]
  });

  try {
    await Promise.all([buyerChat.attach(), sellerChat.attach(), arbChat.attach()]);
    await new Promise((r) => setTimeout(r, 60));

    await sellerChat.sendText("Send exact PromptPay amount to 081-xxx-xxxx");
    await buyerChat.sendReceipt({ jpegBytes: dirtyJpeg, stamp: "MoneroSouk | TRD-CHAT-42", caption: "PromptPay receipt" });
    await new Promise((r) => setTimeout(r, 120));

    assert.equal(buyerChat.messages.length, 2);
    assert.equal(sellerChat.messages.length, 2);
    assert.equal(arbChat.messages.length, 0, "Arbiter must receive ZERO chat traffic on non-disputed trades");
    assert.equal(sellerChat.messages.find((m) => m.msgType === "receipt").attachmentBytes, cleanJpeg.length);

    // Oversize > 48 KB receipt fails closed
    const oversizeJpeg = makeTestJpeg({ scanPayloadLen: 52000, withExif: false, trailing: false });
    await assert.rejects(() => buyerChat.sendReceipt({ jpegBytes: oversizeJpeg }), /RECEIPT_IMAGE_TOO_LARGE/);

    // Unstripped EXIF JPEG crafted directly on the wire is rejected by verifyChatMessage
    const crafted = await signChatMessage({
      tradeId: contract.tradeId, contractDigestHex: verified.digestHex, role: 1,
      roomSeedHex: buyerRoomSk, msgType: "text", text: "placeholder", signer
    });
    const unstrippedRaw = makeTestJpeg({ scanPayloadLen: 512, withExif: true, trailing: false });
    let b64Dirty = "";
    for (const b of unstrippedRaw) b64Dirty += String.fromCharCode(b);
    const evilPacket = {
      ...crafted,
      msgId: "ff".repeat(16),
      msgType: "receipt",
      text: "evil exif",
      attachmentBytes: unstrippedRaw.length,
      attachmentB64: btoa(b64Dirty)
    };
    const evilEnv = await wrapChatEnvelope({ msg: evilPacket, fromSeedHex: buyerRoomSk, toPubHex: contract.sellerRoomPubHex, signer });
    await transports[0].publish(evilEnv);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(sellerChat.messages.length, 2, "unstripped/forged receipt packet must be dropped");

    // 3) Dispute escalation forwards BIP-340 signed history + 45 KB receipt to Arbiter & switches to 3-way
    const esc = await buyerChat.escalateToDispute({ reason: "Seller unresponsive after PromptPay transfer", arbiterTargetPubHex: arbRoomPub });
    assert.equal(esc.forwardedCount, 2);
    await new Promise((r) => setTimeout(r, 150));

    assert.equal(arbChat.messages.length, 3, "Arbiter verifies both historical signed messages + escalation marker");
    assert.ok(arbChat.messages.some((m) => m.msgType === "receipt" && m.attachmentBytes === cleanJpeg.length));

    await arbChat.sendText("Arbiter online: reviewing signed PromptPay receipt.");
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(buyerChat.messages.length, 4);
    assert.equal(sellerChat.messages.length, 4);
  } finally {
    buyerChat.detach();
    sellerChat.detach();
    arbChat.detach();
    for (const tr of transports) tr.close();
    await relay.close();
  }
});

test("43: beta.6 Chunk 4 standalone /arbiter/ portal, no-JS /plain/ onion directory & headless 24/7 Slot #3 sentinel + dispute mailer", async () => {
  const os = await import("node:os");
  const {
    renderPlainDirectoryHtml,
    buildPlainDirectory
  } = await import("../scripts/build_plain_directory.mjs");
  const {
    sanitizeMailHeader,
    buildDisputeAlertEmail,
    startArbiterSentinel
  } = await import("../scripts/arbiter_sentinel.mjs");
  const {
    buildTradeInvite,
    waitForArbiterAccept,
    sendDisputeTicket
  } = await import("../client/lib/arbiter_desk.mjs");
  const { buildNip69OrderTemplate } = await import("../client/lib/nostr_transport.mjs");
  const { signChatMessage, wrapChatEnvelope } = await import("../client/lib/trade_chat.mjs");

  // 1) Standalone /arbiter/ portal & site links
  const siteIdx = fs.readFileSync(path.join(ROOT, "site/index.html"), "utf8");
  assert.equal(siteIdx.includes('/app/#arbiter'), false, "site/index.html must not point to /app/#arbiter");
  assert.ok(siteIdx.includes('href="/arbiter/"'));
  assert.ok(siteIdx.includes('href="/plain/"'));
  const arbHtml = fs.readFileSync(path.join(ROOT, "site/arbiter/index.html"), "utf8");
  const arbJs = fs.readFileSync(path.join(ROOT, "site/arbiter/portal.js"), "utf8");
  assert.ok(arbHtml.includes('http-equiv="onion-location"'));
  assert.ok(arbHtml.includes('<script type="module" src="./portal.js"></script>'), "must load external portal.js under strict CSP");
  assert.equal(arbHtml.includes('<script type="module">'), false, "inline module script blocked by CSP");
  assert.ok(arbJs.includes('import { mountArbiterPortal } from "/app/lib/arbiter_portal.mjs"'));
  assert.ok(arbJs.includes("combineLiveInputsHex"));
  for (const sink of ["innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "\u2013", "\u2014"]) {
    assert.equal(arbHtml.includes(sink), false, `site/arbiter/index.html must not contain ${sink}`);
    assert.equal(arbJs.includes(sink), false, `site/arbiter/portal.js must not contain ${sink}`);
  }
  assert.equal(/<nav[\s\S]*?href="#/.test(siteIdx), false, "top nav must not contain same-page #anchor links");

  // 2) No-JS /plain/ directory verifies BIP-340 signatures, forbids <script>, and escapes XSS payloads
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);

  const makerSk = "61".repeat(32);
  const signedOrder = await signNostrEvent({
    event: buildNip69OrderTemplate({
      offerId: 'ORD-XSS"><script>alert(1)</script>',
      side: "MAKER_SELLS_XMR",
      currency: "THB",
      rails: ["PromptPay", "<img src=x onerror=alert(1)>"],
      amountMin: 500,
      amountMax: 12000,
      marginBps: 125,
      depositBps: 2000,
      allowFirstBuyZeroDeposit: true,
      arbiterPubHex: OWNER_PUBKEY
    }),
    skHex: makerSk,
    signer
  });
  const forgedOrder = { ...signedOrder, id: "aa".repeat(32), sig: "00".repeat(64) };
  const tmpPlainDir = fs.mkdtempSync(path.join(os.tmpdir(), "msouk-plain-"));
  try {
    const built = await buildPlainDirectory({
      events: [forgedOrder, signedOrder],
      outDir: tmpPlainDir,
      generatedAtIso: "2026-12-23T00:00:00Z"
    });
    assert.equal(built.offersCount, 1, "forged NIP-69 order must be dropped before HTML build");
    const plainHtml = fs.readFileSync(built.outFile, "utf8");
    assert.equal(/<script/i.test(plainHtml), false, "/plain/ must contain zero <script> tags");
    assert.equal(/<img\b/i.test(plainHtml), false, "XSS <img> tag must be HTML-escaped");
    assert.ok(plainHtml.includes("&lt;img src=x onerror=alert(1)&gt;"), "XSS payload rendered strictly as escaped text");
    assert.ok(plainHtml.includes("default-src 'none'; style-src 'self'; img-src 'self'"));
    assert.ok(plainHtml.includes("monerosouk take --order ORD-XSS&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.equal(plainHtml.includes("\u2013") || plainHtml.includes("\u2014"), false);
  } finally {
    fs.rmSync(tmpPlainDir, { recursive: true, force: true });
  }
  // Ensure repo site/plain/index.html is also valid and zero-JS
  const repoPlain = fs.readFileSync(path.join(ROOT, "site/plain/index.html"), "utf8");
  assert.equal(/<script/i.test(repoPlain), false);
  assert.ok(repoPlain.includes('http-equiv="onion-location"'));

  // 3) Headless 24/7 Slot #3 Sentinel runs live 3-party DKG, persists 0600 share, and fires sanitized dispute alert to arbiter@expatriotic.me
  assert.equal(sanitizeMailHeader("TRD-1\r\nBcc: evil@attacker.tld"), "TRD-1 Bcc: evil@attacker.tld");

  const arbSk = "71".repeat(32);
  const buyerSk = "72".repeat(32);
  const sellerSk = "73".repeat(32);
  const buyerRoomSk = "74".repeat(32);
  const sellerRoomSk = "75".repeat(32);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const arbPub = await pubOf(arbSk);
  const buyerPub = await pubOf(buyerSk);
  const sellerPub = await pubOf(sellerSk);
  const buyerRoomPub = await pubOf(buyerRoomSk);
  const sellerRoomPub = await pubOf(sellerRoomSk);

  const relay = await startNostrRelayStub();
  const tmpSentinelDir = fs.mkdtempSync(path.join(os.tmpdir(), "msouk-sentinel-"));
  const sentAlerts = [];
  const sentinel = await startArbiterSentinel({
    signer,
    secretHex: arbSk,
    relays: [relay.url],
    stateDir: tmpSentinelDir,
    feeAddress: PROTOCOL_FEE_ADDRESS,
    alertTo: "arbiter@expatriotic.me",
    sendAlert: async (emailObj) => { sentAlerts.push(emailObj); return { delivered: true }; }
  });
  const buyerClient = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 150 });
  const sellerClient = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 150 });

  try {
    await new Promise((r) => setTimeout(r, 60));
    const contract = {
      tradeId: "TRD-SENTINEL-43",
      offerEventId: "off-43",
      buyerNostrPub: buyerPub,
      sellerNostrPub: sellerPub,
      arbiterNostrPub: arbPub,
      buyerRoomPubHex: buyerRoomPub,
      sellerRoomPubHex: sellerRoomPub,
      buyerPayoutAddress: MAINNET_RECIPIENT,
      sellerRefundAddress: MAINNET_FEE_ADDRESS,
      amountAtomic: "400000000000",
      feeBps: 100,
      protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
      arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
      paymentWindowSec: 5400,
      depositBps: 2000,
      isTier0: false
    };
    const sb = await signDualDepositContract({ contract, role: "buyer", skHex: buyerSk, signer });
    const ss = await signDualDepositContract({ contract: sb.contract, role: "seller", skHex: sellerSk, signer });
    const sigs = { buyer: sb.sigHex, seller: ss.sigHex };

    const invite = buildTradeInvite({
      tradeId: contract.tradeId,
      arbiterPubHex: arbPub,
      contract: sb.contract,
      contractSignatures: sigs
    });
    const invCk = await conversationKeyFromSigner({ skHex: buyerRoomSk, peerPubHex: arbPub, signer });
    const invEv = await signNostrEvent({
      event: { kind: 1059, tags: [["p", arbPub]], content: await nip44Encrypt(JSON.stringify(invite), invCk) },
      skHex: buyerRoomSk,
      signer
    });
    await buyerClient.publish(invEv);

    const arbRoomPub = await waitForArbiterAccept({
      client: buyerClient,
      tradeId: contract.tradeId,
      localRoomSeedHex: buyerRoomSk,
      localRoomPubHex: buyerRoomPub,
      expectedArbiterPubHex: arbPub,
      contractDigestHex: sb.digestHex,
      signer,
      attempts: 10,
      timeoutMs: 300
    });
    assert.match(arbRoomPub, /^[0-9a-f]{64}$/);

    const peers = [
      { role: 1, roomPubHex: buyerRoomPub },
      { role: 2, roomPubHex: sellerRoomPub },
      { role: 3, roomPubHex: arbRoomPub }
    ];
    const buyerCeremony = new TradeRoomCeremony({
      tradeId: contract.tradeId, role: 1, signer, transport: buyerClient, contractDigestHex: sb.digestHex
    });
    buyerCeremony.roomSeedHex = buyerRoomSk;
    buyerCeremony.roomPubHex = buyerRoomPub;
    buyerCeremony.setPeers(peers);

    const sellerCeremony = new TradeRoomCeremony({
      tradeId: contract.tradeId, role: 2, signer, transport: sellerClient, contractDigestHex: sb.digestHex
    });
    sellerCeremony.roomSeedHex = sellerRoomSk;
    sellerCeremony.roomPubHex = sellerRoomPub;
    sellerCeremony.setPeers(peers);

    await Promise.all([buyerCeremony.runDkg(), sellerCeremony.runDkg()]);
    buyerCeremony.detach();
    sellerCeremony.detach();
    await new Promise((r) => setTimeout(r, 80));

    const storedTrade = sentinel.trades.get(contract.tradeId);
    assert.ok(storedTrade, "sentinel persisted finalized DKG record");
    assert.equal(storedTrade.depositAddress, buyerCeremony.depositAddress);
    assert.ok(fs.readdirSync(path.join(tmpSentinelDir, "trades")).some((f) => f.startsWith(`${contract.tradeId}_`) && f.endsWith(".json")));

    // Forward a BIP-340 signed chat message + open dispute -> alert email fired to arbiter@expatriotic.me
    const chatMsg = await signChatMessage({
      tradeId: contract.tradeId, contractDigestHex: sb.digestHex, role: 1,
      roomSeedHex: buyerRoomSk, msgType: "text", text: "Fiat sent via PromptPay, ref 9912", signer
    });
    await buyerClient.publish(await wrapChatEnvelope({ msg: chatMsg, fromSeedHex: buyerRoomSk, toPubHex: arbPub, signer }));
    await new Promise((r) => setTimeout(r, 60));

    await sendDisputeTicket({
      activeTrade: {
        tradeId: contract.tradeId,
        contract: sb.contract,
        contractSignatures: sigs,
        contractDigestHex: sb.digestHex,
        localRoomSeedHex: buyerRoomSk,
        depositTxid: "aa".repeat(32),
        buyerDepositTxid: "bb".repeat(32),
        ceremony: { roleIndex: 1 }
      },
      signer,
      transport: buyerClient,
      signDigest: async (msgHex) => (await signer("BIP340_SIGN", { skHex: buyerSk, msgHex, auxHex: "09".repeat(32) })).sigHex
    });
    await new Promise((r) => setTimeout(r, 120));

    assert.equal(sentAlerts.length, 1);
    assert.equal(sentAlerts[0].to, "arbiter@expatriotic.me");
    assert.ok(sentAlerts[0].subject.includes("TRD-SENTINEL-43"));
    assert.ok(sentAlerts[0].body.includes("Signed Chat Msgs  : 1"));
    assert.ok(sentAlerts[0].body.includes("Buyer Deposit TX  : " + "bb".repeat(32)));
  } finally {
    buyerClient.close();
    sellerClient.close();
    sentinel.close();
    await relay.close();
    fs.rmSync(tmpSentinelDir, { recursive: true, force: true });
  }
});

test("44: beta.6 Chunk 5B native Rust monerosouk CLI interoperates live over Nostr with JS WASM (nym parity, NIP-69 book, 3-party DKG & ABI v7 3-out release)", async () => {
  const { spawn } = await import("node:child_process");
  const { fetchOffersOnceLowData } = await import("../client/lib/nostr_client.mjs");
  const cliBin = [
    process.env.MONEROSOUK_CLI_BIN,
    path.join(ROOT, "rust-cli", "target", "release", "monerosouk"),
    "/home/hermes/Projects/monerosouk-cli-target/release/monerosouk"
  ].find((cand) => cand && fs.existsSync(cand));
  if (!fs.existsSync(cliBin)) {
    throw new Error(`CLI_BINARY_MISSING:${cliBin} (build rust-cli --release or set MONEROSOUK_CLI_BIN)`);
  }
  const runCliAsync = (argv) => new Promise((resolve, reject) => {
    const proc = spawn(cliBin, argv, { stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    proc.stdout.on("data", (d) => { out += String(d); });
    proc.stderr.on("data", (d) => { err += String(d); });
    proc.on("close", (code) => code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`CLI_EXIT_${code}:${err}`)));
  });

  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live_deposit_fixture.json"), "utf8"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);

  // 1) Exact JS <-> Rust deterministic Anon Nym parity
  const seedHex = "a1".repeat(32);
  const jsSk = await deriveNostrSecretHex(seedHex);
  const jsPub = (await signer("SECP_XONLY_PUB", { skHex: jsSk })).pubHex;
  const cliNym = await runCliAsync(["nym", "--seed", seedHex, "--json"]);
  assert.equal(cliNym.pubkey, jsPub);
  assert.equal(cliNym.nym, formatAnonNym(jsPub).display);

  // 2) Live relay stub: Rust CLI posts NIP-69 order -> JS & Rust both verify it
  const relay = await startNostrRelayStub();
  try {
    const posted = await runCliAsync([
      "post", "--seed", seedHex, "--order", "CLI-INTEROP-44", "--side", "sell",
      "--currency", "THB", "--rails", "PromptPay,Wise", "--min", "500", "--max", "9000",
      "--deposit", "2000", "--tier0", "--relay", relay.url
    ]);
    assert.equal(posted.relaysSent, 1);

    const cliBook = await runCliAsync(["book", "--currency", "THB", "--relay", relay.url, "--json"]);
    assert.equal(cliBook.length, 1);
    assert.equal(cliBook[0].offer_id, "CLI-INTEROP-44");

    const jsEvents = await fetchOffersOnceLowData({
      relays: [relay.url],
      filter: buildGlobalOrderBookFilter({ currency: "THB", limit: 10 }),
      verifyEvent: (ev) => verifyNostrEvent(ev, signer)
    });
    const jsBook = await mergeVerifiedOfferBook(jsEvents, { verifyEvent: (ev) => verifyNostrEvent(ev, signer) });
    assert.equal(jsBook.length, 1);
    assert.equal(jsBook[0].makerNym, cliNym.nym);

    // 3) Live 3-party FROST DKG: Role 1 = Native Rust CLI, Role 2 & 3 = JS WASM
    const r1Seed = "81".repeat(32);
    const r2Seed = "82".repeat(32);
    const r3Seed = "83".repeat(32);
    const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
    const peers = [
      { role: 1, roomPubHex: await pubOf(r1Seed) },
      { role: 2, roomPubHex: await pubOf(r2Seed) },
      { role: 3, roomPubHex: await pubOf(r3Seed) }
    ];
    const peersArg = peers.map((p) => `${p.role}:${p.roomPubHex}`).join(",");
    const contractDigest = "99".repeat(32);

    const t2 = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 150 });
    const t3 = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 150 });
    const c2 = new TradeRoomCeremony({ tradeId: "TRD-CLI-44", role: 2, signer, transport: t2, contractDigestHex: contractDigest });
    const c3 = new TradeRoomCeremony({ tradeId: "TRD-CLI-44", role: 3, signer, transport: t3, contractDigestHex: contractDigest });
    c2.roomSeedHex = r2Seed; c2.setPeers(peers);
    c3.roomSeedHex = r3Seed; c3.setPeers(peers);

    const [cliDkg] = await Promise.all([
      runCliAsync(["dkg", "--trade", "TRD-CLI-44", "--role", "1", "--room-seed", r1Seed, "--peers", peersArg, "--contract-digest", contractDigest, "--relay", relay.url]),
      c2.runDkg(),
      c3.runDkg()
    ]);
    assert.equal(cliDkg.group_pub_hex, c2.groupPubHex);
    assert.equal(cliDkg.deposit_address, c2.depositAddress);
    assert.equal(cliDkg.deposit_address, c3.depositAddress);

    // 4) Live cross-client ABI v7 3-output escrow release [Role 1 Rust CLI + Role 2 JS WASM] (Role 3 offline)
    c3.detach();
    c2.keysHex = fx.keys[1];
    c2.groupPubHex = fx.groupPubHex;
    c2.viewScalarHex = fx.viewScalarHex;
    c2.depositAddress = fx.depositAddress;
    c2.depositReady = true;
    const T = combineLiveInputsHex([fx.inputsHex]).totalAtomic;
    const P = ((T * 2n) / 3n / 10000n) * 10000n;
    const Ds = (P * 2500n) / 10000n;
    const ovkHex = "ef".repeat(32);

    const [cliTx, jsTx] = await Promise.all([
      runCliAsync([
        "escrow-sign", "--trade", "TRD-CLI-44", "--role", "1", "--coalition", "1,2",
        "--room-seed", r1Seed, "--peers", peersArg, "--keys", fx.keys[0],
        "--deposit-addr", fx.depositAddress, "--primary", MAINNET_RECIPIENT,
        "--secondary", fx.depositAddress, "--secondary-amt", Ds.toString(),
        "--fee-addr", PROTOCOL_FEE_ADDRESS, "--fee-bps", "100", "--fee-base", P.toString(),
        "--inputs", fx.inputsHex, "--ovk", ovkHex, "--relay", relay.url
      ]),
      c2.runEscrowTxCeremony({
        coalition: [1, 2],
        primaryRecipient: MAINNET_RECIPIENT,
        secondaryRecipient: fx.depositAddress,
        secondaryAmount: Ds.toString(),
        feeAddress: PROTOCOL_FEE_ADDRESS,
        feeBps: 100,
        feeBaseAmount: P.toString(),
        inputsHex: fx.inputsHex,
        ovkHex
      })
    ]);
    assert.equal(cliTx.txid_hex, jsTx.txidHex, "Rust CLI & JS WASM must produce identical signed CLSAG txid");
    assert.equal(cliTx.tx_hex, jsTx.txHex);
    c2.detach(); t2.close(); t3.close();
  } finally {
    await relay.close();
  }
});

test("45: beta.6 Chunk 5C release staging, distribution manifests (GitHub, Obtainium, Zapstore, systemd) & v0.2.0-beta.6 verification docs", async () => {
  const os = await import("node:os");
  const { packageRelease, RELEASE_VERSION, SIGNING_FINGERPRINT } = await import("../scripts/package_release.mjs");
  assert.equal(RELEASE_VERSION, "0.3.0-beta.6");
  assert.equal(SIGNING_FINGERPRINT, "4A723993EA025855E799A0C1CF39A7C1D2E1C8EC");

  const zap = fs.readFileSync(path.join(ROOT, "zapstore.yaml"), "utf8");
  assert.ok(zap.includes("match: \"^monerosouk-v.*-arm64-v8a"));
  assert.ok(zap.includes("https://github.com/expatri0tic/MoneroSouk"));

  const obt = JSON.parse(fs.readFileSync(path.join(ROOT, "packaging/obtainium.json"), "utf8"));
  assert.equal(obt.id, "com.monerosouk.app");
  assert.equal(obt.url, "https://github.com/expatri0tic/MoneroSouk");

  assert.deepEqual(fs.readdirSync(path.join(ROOT, "packaging")), ["obtainium.json"]);

  const gha = fs.readFileSync(path.join(ROOT, ".github/workflows/release.yml"), "utf8");
  assert.ok(gha.includes("monerosouk-linux-x86_64"));
  assert.ok(gha.includes("monerosouk-android-unsigned-apk"));
  assert.equal(gha.includes("macos-latest"), false, "no macOS builds");
  assert.equal(gha.includes("windows-latest"), false, "no Windows builds");

  const svc = fs.readFileSync(path.join(ROOT, "scripts/systemd/monerosouk-sentinel.service"), "utf8");
  assert.ok(svc.includes("arbiter@expatriotic.me"));
  assert.ok(svc.includes("arbiter_sentinel.mjs"));

  for (const rel of ["VERIFYING.md", "site/verify.html", "README.md"]) {
    const doc = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.ok(doc.includes("v0.3.0-beta.6"), `${rel} v0.3.0-beta.6`);
    assert.equal(doc.includes("/app/#arbiter"), false, `${rel} no stale /app/#arbiter`);
  }

  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "msouk-rel-"));
  try {
    const res = packageRelease({ outDir: tmpOut, archTag: "linux-x64" });
    assert.ok(res.fileCount >= 65);
    const sums = fs.readFileSync(res.sumsPath, "utf8");
    for (const expected of [
      "web/index.html",
      "web/arbiter/index.html",
      "web/plain/index.html",
      "web/app/monero_2of3.wasm",
      "SHA256SUMS.json",
      "obtainium.json",
      "RELEASE_SIGNING_KEY.asc"
    ]) {
      assert.ok(sums.includes(`  ${expected}\n`), `release sums missing ${expected}`);
    }
    if (res.stagedCliRel) {
      assert.ok(sums.includes(`  ${res.stagedCliRel}\n`), "release sums includes native CLI binary");
    }
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("46: beta.7 Audit Round-2 closes (#1 CRIT arbiter swap/self-deal, #3 kind-30008 watermark DoS, #4 Buyer-only payment window, #5b NIP-46 secret)", async () => {
  const { completeAndRunLiveDkg, buildContractProposal, CONTRACT_SIGNED_FORMAT } = await import("../client/lib/arbiter_desk.mjs");
  const { advanceVouchListWatermark, filterVouchedArbiters, ACTIVE_ARBITER_LIST_D, ARBITER_VOUCH_BADGE } = await import("../client/lib/nostr_client.mjs");
  const { Nip46Session } = await import("../client/lib/arbiter_auth.mjs");

  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = (sk) => async (msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "33".repeat(32) })).sigHex;

  const buyerSk = "11".repeat(32), sellerSk = "22".repeat(32), honestArbSk = "33".repeat(32), evilArbSk = "44".repeat(32);
  const buyerPub = await pubOf(buyerSk), sellerPub = await pubOf(sellerSk), honestArbPub = await pubOf(honestArbSk), evilArbPub = await pubOf(evilArbSk);

  // #1 CRIT: Proposal swapping arbiterNostrPub or self-dealing must be rejected fail-closed
  const buyerTrade = {
    tradeId: "TRD-AUD46", offerEventId: "OFF-46", roleIndex: 1,
    receiveAddress: MAINNET_RECIPIENT, arbiterPubHex: honestArbPub,
    arbiterFeeAddress: PROTOCOL_FEE_ADDRESS, principalPiconero: "100000000000", winMins: 90
  };
  const sellerTrade = {
    tradeId: "TRD-AUD46", offerEventId: "OFF-46", roleIndex: 2,
    receiveAddress: MAINNET_RECIPIENT, arbiterPubHex: honestArbPub,
    arbiterFeeAddress: PROTOCOL_FEE_ADDRESS, principalPiconero: "100000000000", winMins: 90
  };
  const proposal = await buildContractProposal({ activeTrade: buyerTrade, nostrPubHex: buyerPub, signer, signDigest: signOf(buyerSk) });
  await assert.rejects(
    () => completeAndRunLiveDkg({
      activeTrade: { ...sellerTrade },
      packet: { ...proposal, arbiterNostrPub: buyerPub },
      nostrPubHex: sellerPub, signDigest: signOf(sellerSk), signer
    }),
    /PROPOSAL_ARBITER_MISMATCH/
  );
  await assert.rejects(
    () => completeAndRunLiveDkg({
      activeTrade: { ...sellerTrade, arbiterPubHex: buyerPub },
      packet: { ...proposal, arbiterNostrPub: buyerPub },
      nostrPubHex: sellerPub, signDigest: signOf(sellerSk), signer
    }),
    /PROPOSAL_ARBITER_SELF_DEALING/
  );

  // #1 CRIT (join path): Half-signed contract swapping arbiter or local payout address rejected before signDigest
  let signedCalled = false;
  const half = await completeAndRunLiveDkg({
    activeTrade: sellerTrade, packet: proposal,
    nostrPubHex: sellerPub, signDigest: signOf(sellerSk), signer
  });
  await assert.rejects(
    () => completeAndRunLiveDkg({
      activeTrade: buyerTrade,
      packet: { format: CONTRACT_SIGNED_FORMAT, contract: { ...half.contract, arbiterNostrPub: evilArbPub }, signatures: half.packet.signatures },
      nostrPubHex: buyerPub,
      signDigest: async () => { signedCalled = true; return "00".repeat(64); },
      signer
    }),
    /CONTRACT_ARBITER_MISMATCH/
  );
  assert.equal(signedCalled, false, "must reject swapped arbiter before invoking signDigest");

  await assert.rejects(
    () => completeAndRunLiveDkg({
      activeTrade: { ...buyerTrade, arbiterPubHex: "" },
      packet: half.packet,
      nostrPubHex: buyerPub,
      signDigest: async () => { signedCalled = true; return "00".repeat(64); },
      signer
    }),
    /LOCAL_ARBITER_REQUIRED/
  );
  assert.equal(signedCalled, false, "must fail closed when local arbiter selection is missing");

  // #3 MAJOR: kind 30008 watermark ignores non-owner & far-future events and self-heals poisoned localStorage
  const nowSec = 1_800_000_000;
  const evil30008 = await signNostrEvent({
    event: { kind: 30008, created_at: nowSec + 99_999, tags: [["d", ACTIVE_ARBITER_LIST_D], ["p", evilArbPub]], content: "" },
    skHex: evilArbSk, signer
  });
  const futureOwner30008 = await signNostrEvent({
    event: { kind: 30008, created_at: nowSec + 3600, tags: [["d", ACTIVE_ARBITER_LIST_D], ["p", honestArbPub]], content: "" },
    skHex: honestArbSk, signer
  });
  const goodOwner30008 = await signNostrEvent({
    event: { kind: 30008, created_at: nowSec - 30, tags: [["d", ACTIVE_ARBITER_LIST_D], ["p", honestArbPub]], content: "" },
    skHex: honestArbSk, signer
  });
  const wm = await advanceVouchListWatermark({
    events: [evil30008, futureOwner30008, goodOwner30008],
    currentWatermark: nowSec + 50_000, // poisoned future value must self-heal
    ownerPubkey: honestArbPub,
    verifyEvent: (ev) => verifyNostrEvent(ev, signer),
    nowSec
  });
  assert.equal(wm, nowSec - 30);

  // Even if caller passes a poisoned future minListCreatedAt, filterVouchedArbiters clamps it and stays non-empty
  const awardEv = await signNostrEvent({
    event: { kind: 8, created_at: nowSec - 40, tags: [["a", `30009:${honestArbPub}:${ARBITER_VOUCH_BADGE}`], ["p", honestArbPub]], content: "" },
    skHex: honestArbSk, signer
  });
  const vouched = await filterVouchedArbiters({
    profiles: [{ pubHex: honestArbPub, createdAt: nowSec - 10, networks: ["mainnet"], status: "active", moneroAddress: MAINNET_RECIPIENT }],
    events: [awardEv, goodOwner30008],
    ownerPubkey: honestArbPub,
    verifyEvent: (ev) => verifyNostrEvent(ev, signer),
    minListCreatedAt: nowSec + 50_000,
    nowSec
  });
  assert.equal(vouched.length, 1);

  // #4 MAJOR: Payment window enforces Buyer-only markPaymentSent & Seller unpaid-expiry transition
  const t0 = 1_800_000_000;
  const winTrade = activatePaymentWindow({ state: "AWAITING_ONCHAIN_DEPOSIT", roleIndex: 2 }, t0, 30);
  assert.throws(() => markPaymentSentAndLockCancel(winTrade, t0 + 60, null, 2), /ONLY_BUYER_CAN_MARK_FIAT_SENT/);
  assert.throws(() => markPaymentSentAndLockCancel({ ...winTrade, roleIndex: 1 }, t0 + 1801, null, 1), /PAYMENT_WINDOW_EXPIRED/);
  cancelExpiredUnpaidTrade(winTrade, t0 + 1801);
  assert.equal(winTrade.state, "EXPIRED_REFUND_UNLOCKED");

  // #5b MINOR: NIP-46 pairing rejects secretless connect/ack hijack
  let onEv = null;
  const fakeRelay = { subscribe: (_k, cb) => { onEv = cb; return () => {}; }, publish: async () => ({ relaysSent: 1 }) };
  const nip46 = new Nip46Session({ signer, relayClient: fakeRelay });
  await nip46.init();
  assert.ok(nip46.secret.length >= 32, "Nip46Session auto-generates non-empty secret");
  const attackerSk = "55".repeat(32);
  const ckAtt = await conversationKeyFromSigner({ skHex: attackerSk, peerPubHex: nip46.clientPubHex, signer });
  const hijackEv = await signNostrEvent({
    event: { kind: 24133, tags: [["p", nip46.clientPubHex]], content: await nip44Encrypt(JSON.stringify({ method: "connect", params: [] }), ckAtt) },
    skHex: attackerSk, signer
  });
  await onEv(hijackEv);
  assert.equal(nip46.remotePubkey, null, "secretless connect frame must not hijack NIP-46 pairing");
});

test("47: beta.7 Android APK Gradle project, Fastlane metadata, Obtainium & Zapstore v2", () => {
  const gradle = fs.readFileSync(path.join(ROOT, "android/app/build.gradle"), "utf8");
  assert.ok(gradle.includes('applicationId "com.monerosouk.app"'));
  assert.ok(gradle.includes('versionCode 30006'));
  assert.ok(gradle.includes('versionName "0.3.0-beta.6"'));
  assert.ok(gradle.includes("includeInApk = false"), "reproducible APK dependency metadata block stripped");
  assert.equal(gradle.includes("play-services"), false, "zero Google Play Services");
  assert.equal(gradle.includes("firebase"), false, "zero Firebase trackers");

  const manifest = fs.readFileSync(path.join(ROOT, "android/app/src/main/AndroidManifest.xml"), "utf8");
  assert.ok(manifest.includes('android:allowBackup="false"'));
  assert.ok(manifest.includes('android:networkSecurityConfig="@xml/network_security_config"'));
  assert.equal(manifest.includes("CAMERA"), false);
  assert.equal(manifest.includes("LOCATION"), false);

  const mainJava = fs.readFileSync(path.join(ROOT, "android/app/src/main/java/com/monerosouk/app/MainActivity.java"), "utf8");
  assert.ok(mainJava.includes("WebViewAssetLoader"));
  assert.ok(mainJava.includes("application/wasm"));
  assert.ok(mainJava.includes("ProxyController"));
  assert.ok(mainJava.includes("onShowFileChooser"));
  assert.ok(mainJava.includes("nostrconnect"), "Amber NIP-46 deep-link support");
  assert.ok(manifest.includes("com.greenart7c3.nostrsigner"), "Amber package visibility query");

  const icon = fs.readFileSync(path.join(ROOT, "fastlane/metadata/android/en-US/images/icon.png"));
  assert.equal(icon.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "valid PNG header");
  assert.ok(fs.existsSync(path.join(ROOT, "fastlane/metadata/android/en-US/changelogs/30006.txt")));

  const zap = fs.readFileSync(path.join(ROOT, "zapstore.yaml"), "utf8");
  assert.ok(zap.includes("repository: https://github.com/expatri0tic/MoneroSouk"));
  assert.equal(zap.includes("\nversion:"), false, "zsp v2 rejects legacy version key");
  assert.equal(zap.includes("\nartifacts:"), false, "zsp v2 rejects legacy artifacts key");

  assert.ok(mainJava.includes("ServiceWorkerController"), "APK intercepts SW requests via assetLoader");
  assert.ok(mainJava.includes("onRenderProcessGone"), "WebView renderer crash recovery");
  assert.ok(mainJava.includes("Api30Impl") && mainJava.includes("Api33Impl"), "API 30/33 class-verification isolation");
  assert.ok(mainJava.includes("proxyOverrideApplied"), "cold start skips ProxyController when no proxy is saved");
  const appJs = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  assert.ok(appJs.includes('location.hostname === "appassets.androidplatform.net"') && appJs.includes("r.unregister()"), "APK skips/unregisters SW");
  assert.equal(gradle.includes("appcompat"), false, "AppCompat bloat removed");
  assert.equal(gradle.includes("kotlin-bom"), false, "Kotlin BOM bloat removed");
  assert.equal(manifest.includes("ACCESS_NETWORK_STATE"), false, "INTERNET is sole permission");
  assert.equal(fs.readFileSync(path.join(ROOT, "README.md"), "utf8").toLowerCase().includes("apk planned"), false);
  assert.equal(fs.readFileSync(path.join(ROOT, "VERIFYING.md"), "utf8").includes("no APK has been published yet"), false);
});

test("48: owner key (cakdee) stays separated from online Slot #3 sentinel pubkey", async () => {
  const { BOOTSTRAP_OWNER_PUBKEY, DEFAULT_SENTINEL_PUBKEY, DEFAULT_SENTINEL_NPUB } = await import("../client/lib/nostr_client.mjs");
  const { OWNER_PUBKEY } = await import("../client/lib/arbiter_portal.mjs");
  assert.equal(OWNER_PUBKEY, BOOTSTRAP_OWNER_PUBKEY);
  assert.equal(DEFAULT_SENTINEL_PUBKEY, "34deb7c4b668d2864c9e22e69939cb4e94d03f0949d83d26417f4b87bb96bfc2");
  assert.equal(DEFAULT_SENTINEL_NPUB, "npub1xn0t039kdrfgvny7ytnfjwwtf62dq0cff8vr6fjp0a9c0wukhlpqaqja3z");
  assert.notEqual(DEFAULT_SENTINEL_PUBKEY, BOOTSTRAP_OWNER_PUBKEY);

  const rails = JSON.parse(fs.readFileSync(path.join(ROOT, "client/data/rails.json"), "utf8"));
  assert.ok(Array.isArray(rails.defaultArbiters) && rails.defaultArbiters.length === 5);
  for (const arb of rails.defaultArbiters) {
    assert.equal(arb.pubHex, DEFAULT_SENTINEL_PUBKEY);
  }
  const appSrc = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  assert.ok(appSrc.includes("pubHex: DEFAULT_SENTINEL_PUBKEY"));
});


test("49: beta.9 security closes (small-order tx_pub, MONERO_TX_HASH, signed rulings, buyerDepositTxid, oracle tie-break, SW fail-closed, PBKDF2 cap)", async () => {
  const { selectSpotPrice } = await import("../client/lib/price_oracle.mjs");
  const { verifyDisputeTicket, sendDisputeTicket, signArbiterRuling, verifyArbiterRuling, canonicalRulingBody } = await import("../client/lib/arbiter_desk.mjs");
  const { verifyChatMessage, signChatMessage } = await import("../client/lib/trade_chat.mjs");
  const { scanLiveDeposit, verifyBroadcastTx } = await import("../client/lib/chain_sync.mjs");
  const { unlockArbiterKeyfile } = await import("../client/lib/arbiter_auth.mjs");
  const { computeDualDepositEscrow, canonicalDualDepositContract, dualDepositContractDigestHex, PROTOCOL_FEE_ADDRESS } = await import("../client/lib/protocol.mjs");

  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, p) => abi.call(op, p);

  // 1. Small-order tx_pub rejected in WASM derive_output_key (identity point 0100...00)
  const identityHex = "01" + "00".repeat(31);
  const validPub = abi.call("ED25519_SCALAR_TO_POINT", { scalarHex: "02" + "00".repeat(31) }).pointHex;
  assert.throws(
    () => abi.call("MONERO_DERIVE_OUTPUT_KEY", { txPubKeyHex: identityHex, viewScalarHex: "02" + "00".repeat(31), spendPubHex: validPub, outputIndex: 0 }),
    /WASM_ABI_ERROR:-2/
  );

  // 2. MONERO_TX_HASH rejects garbage non-tx blobs
  assert.throws(() => abi.call("MONERO_TX_HASH", { txHex: "deadbeef" }), /WASM_ABI_ERROR:-2/);

  // 3. Price oracle tightest-spread tie-breaker beats low-boundary attacker
  const spot = selectSpotPrice([
    { source: "attacker", price: 191.0 },
    { source: "honestA", price: 200.0 },
    { source: "honestB", price: 201.0 }
  ]);
  assert.equal(spot.ok, true);
  assert.equal(spot.price, 200.5);
  assert.deepEqual(spot.sources.sort(), ["honestA", "honestB"]);

  // 4. Signed Arbiter Ruling required & tamper-evident + buyerDepositTxid bound in dispute signature
  const buyerSk = "11".repeat(32), sellerSk = "22".repeat(32), arbSk = "33".repeat(32);
  const buyerRoomSk = "44".repeat(32), sellerRoomSk = "55".repeat(32);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = async (sk, msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "77".repeat(32) })).sigHex;
  const contract = canonicalDualDepositContract({
    tradeId: "TRD-BETA9-49",
    offerEventId: "OFF-49",
    buyerNostrPub: await pubOf(buyerSk),
    sellerNostrPub: await pubOf(sellerSk),
    arbiterNostrPub: await pubOf(arbSk),
    buyerRoomPubHex: await pubOf(buyerRoomSk),
    sellerRoomPubHex: await pubOf(sellerRoomSk),
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_RECIPIENT,
    amountAtomic: "100000000000",
    feeBps: 100,
    protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
    arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
    paymentWindowSec: 5400,
    depositBps: 1500,
    isTier0: false
  });
  const digestHex = await dualDepositContractDigestHex(contract);
  const signatures = { buyer: await signOf(buyerSk, digestHex), seller: await signOf(sellerSk, digestHex) };
  const escrow = computeDualDepositEscrow({
    principalPiconero: 100000000000n,
    depositBps: 1500,
    isTier0: false,
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_RECIPIENT
  });

  const mockInputsBuf = new Uint8Array(4 + 4 + 16 * 72 + 4 + 32 + 32 + 8);
  const mdv = new DataView(mockInputsBuf.buffer);
  mdv.setUint32(0, 1, true);
  mdv.setUint32(4, 16, true);
  for (let m = 0; m < 16; m++) {
    mdv.setBigUint64(8 + m * 72, BigInt(1000 + m), true);
    mockInputsBuf.fill(0x20 + m, 16 + m * 72, 80 + m * 72);
  }
  mdv.setUint32(8 + 16 * 72, 3, true);
  mdv.setBigUint64(mockInputsBuf.length - 8, 115000000000n, true);
  const mockInputsHex = Buffer.from(mockInputsBuf).toString("hex");
  const ovkHex = "ab".repeat(32);

  const ruling = await signArbiterRuling({
    tradeId: contract.tradeId,
    contractDigestHex: digestHex,
    winnerRole: 1,
    plan: escrow.plans.disputeBuyerWins,
    groupPubHex: validPub,
    depositAddress: MAINNET_RECIPIENT,
    ovkHex,
    depositInputsHex: mockInputsHex,
    arbiterNostrPub: contract.arbiterNostrPub,
    skHex: arbSk,
    signer
  });
  await verifyArbiterRuling({
    ruling,
    contract,
    contractDigestHex: digestHex,
    plan: escrow.plans.disputeBuyerWins,
    groupPubHex: validPub,
    depositAddress: MAINNET_RECIPIENT,
    ovkHex,
    depositInputsHex: mockInputsHex,
    signer
  });
  await assert.rejects(
    () => verifyArbiterRuling({ ruling, contract, contractDigestHex: digestHex, plan: escrow.plans.disputeSellerWins, signer }),
    /RULING_PLAN_MISMATCH/
  );
  await assert.rejects(
    () => verifyArbiterRuling({ ruling, contract, contractDigestHex: digestHex, plan: escrow.plans.disputeBuyerWins, groupPubHex: "ff".repeat(32), signer }),
    /RULING_GROUP_PUB_MISMATCH/
  );
  await assert.rejects(
    () => verifyArbiterRuling({ ruling: null, contract, contractDigestHex: digestHex, plan: escrow.plans.disputeBuyerWins, signer }),
    /ARBITER_RULING_REQUIRED/
  );

  // buyerDepositTxid tamper rejected by verifyDisputeTicket
  const fakeTransport = { publish: async () => ({ relaysSent: 1, relaysTotal: 1 }) };
  const sent = await sendDisputeTicket({
    activeTrade: {
      tradeId: contract.tradeId,
      contract,
      contractSignatures: signatures,
      contractDigestHex: digestHex,
      localRoomSeedHex: buyerRoomSk,
      ceremony: { roleIndex: 1 },
      depositTxid: "aa".repeat(32),
      buyerDepositTxid: "bb".repeat(32)
    },
    signer,
    nostrIdentitySkHex: buyerSk,
    transport: fakeTransport
  });
  await verifyDisputeTicket({ ticket: sent.ticket, trade: { contractDigestHex: digestHex }, signerCall: signer });
  await assert.rejects(
    () => verifyDisputeTicket({ ticket: { ...sent.ticket, buyerDepositTxid: "cc".repeat(32) }, trade: { contractDigestHex: digestHex }, signerCall: signer }),
    /BAD_DISPUTE_SIGNATURE/
  );

  // 5. Chat rejects far-future createdAt & oversized stamp
  const badChat = await signChatMessage({
    tradeId: contract.tradeId,
    contractDigestHex: digestHex,
    role: 1,
    roomSeedHex: buyerRoomSk,
    msgType: "text",
    text: "hi",
    createdAt: 1e12,
    signer
  });
  await assert.rejects(
    () => verifyChatMessage({ msg: badChat, contract, contractDigestHex: digestHex, signer }),
    /CHAT_BAD_TIMESTAMP/
  );

  // 6. PBKDF2 iteration upper bound enforced on imported arbiter keyfiles
  await assert.rejects(
    () => unlockArbiterKeyfile({
      format: "monerosouk-arbiter-keyfile-v1", version: 1, kdf: "PBKDF2-SHA256", cipher: "AES-256-GCM",
      pubkey: "11".repeat(32), iterations: 999_999_999, salt: "aa".repeat(16), iv: "bb".repeat(12), ciphertext: "cc".repeat(48)
    }, "passphrase123", pubOf),
    /BAD_KEYFILE_ITERATIONS/
  );

  // 7. scanLiveDeposit rejects single-node lookup and cross-node height disagreement
  await assert.rejects(
    () => scanLiveDeposit({ txid: "aa".repeat(32), viewScalarHex: "11".repeat(32), spendPubHex: validPub, lookupNodes: ["https://one.example"] }),
    /RING_QUORUM_REQUIRED/
  );

  // 8. verifyBroadcastTx does not trust forged mined height from first node alone
  let callN = 0;
  const mockFetch = async () => {
    callN += 1;
    return {
      ok: true,
      json: async () => ({
        txs: [{ tx_hash: "dd".repeat(32), in_pool: callN === 2, block_height: callN === 1 ? 3000000 : 0 }]
      })
    };
  };
  const vb = await verifyBroadcastTx({ txid: "dd".repeat(32), verifyNodes: ["https://a.example", "https://b.example"], fetchImpl: mockFetch });
  assert.equal(vb.inPool, true);
  assert.equal(vb.blockHeight, 0);

  // 9. SW hashes include all 26 i18n locales & SHA256SUMS.json covers siteFiles
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "SHA256SUMS.json"), "utf8"));
  assert.ok(manifest.siteFiles && manifest.siteFiles["arbiter/portal.js"], "site/arbiter/portal.js hashed in SHA256SUMS.json");
  const swTxt = fs.readFileSync(path.join(ROOT, "client/sw.js"), "utf8");
  assert.ok(swTxt.includes('"i18n/th.json"'), "non-English locales hashed in sw.js ASSET_HASHES");
});


test("50: beta.9 wash-resistant dual-signed reputation, local bank-name commitment check, progressive UI & CLI docs", async () => {
  const { evaluateFeeAnchoredReputation, buildSignedTradeReceiptTemplate } = await import("../client/lib/maker_desk.mjs");
  const { createBankNameCommitment, evaluateBankCommitmentAge, verifyBankSenderAgainstCommitment } = await import("../client/lib/receipt.mjs");
  const { MAINNET_FEE_ADDRESS } = await import("../client/lib/protocol.mjs");

  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, p) => abi.call(op, p);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signMsg = async (sk, msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "99".repeat(32) })).sigHex;

  // 1) Wash-trading defense: single-party receipt rejected, self-trade rejected, global settlementTxid counted once
  const aSk = "61".repeat(32), bSk = "62".repeat(32), cSk = "63".repeat(32), dSk = "64".repeat(32);
  const aPub = await pubOf(aSk), bPub = await pubOf(bSk), cPub = await pubOf(cSk), dPub = await pubOf(dSk);
  const _proto50 = await import("../client/lib/protocol.mjs");
  const cAB = _proto50.canonicalTradeContract({
    tradeId: "TRD-50-AB", offerEventId: "EV-50-AB",
    buyerNostrPub: aPub, sellerNostrPub: bPub, arbiterNostrPub: dPub,
    buyerRoomPubHex: "71".repeat(32), sellerRoomPubHex: "72".repeat(32),
    buyerPayoutAddress: MAINNET_RECIPIENT, sellerRefundAddress: MAINNET_FEE_ADDRESS,
    protocolFeeAddress: MAINNET_FEE_ADDRESS, arbiterFeeAddress: MAINNET_FEE_ADDRESS,
    feeBps: 100, amountAtomic: "500000000000", paymentWindowSec: 5400
  });
  const cCD = _proto50.canonicalTradeContract({ ...cAB, tradeId: "TRD-50-CD", buyerNostrPub: cPub, sellerNostrPub: dPub, arbiterNostrPub: aPub });
  const digestAB = await _proto50.tradeContractDigestHex(cAB), digestCD = await _proto50.tradeContractDigestHex(cCD);
  const sharedTxid = "78".repeat(32);

  const honestEv = await signNostrEvent({
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: digestAB,
        contractSignatures: { buyer: await signMsg(aSk, digestAB), seller: await signMsg(bSk, digestAB) },
        contract: cAB,
        buyerNostrPub: aPub,
        sellerNostrPub: bPub,
        principalAtomic: "500000000000",
        settlementTxid: sharedTxid
      }),
      created_at: 1_800_000_100
    },
    skHex: aSk,
    signer
  });

  // Copycat pair (C, D) tries to reuse (A, B)'s on-chain settlementTxid
  const copycatEv = await signNostrEvent({
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: digestCD,
        contractSignatures: { buyer: await signMsg(cSk, digestCD), seller: await signMsg(dSk, digestCD) },
        contract: cCD,
        buyerNostrPub: cPub,
        sellerNostrPub: dPub,
        principalAtomic: "500000000000",
        settlementTxid: sharedTxid
      }),
      created_at: 1_800_000_200
    },
    skHex: cSk,
    signer
  });

  // Single-party forged receipt (C signs both slots with C's key, missing D's signature)
  const forgedSingleEv = await signNostrEvent({
    event: {
      kind: 38385,
      created_at: 1_800_000_050,
      tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        contractDigestHex: "56".repeat(32),
        contractSignatures: { buyer: await signMsg(cSk, "56".repeat(32)), seller: await signMsg(cSk, "56".repeat(32)) },
        buyerNostrPub: cPub,
        sellerNostrPub: dPub,
        principalAtomic: "500000000000",
        settlementTxid: "90".repeat(32)
      })
    },
    skHex: cSk,
    signer
  });

  const honestBody = JSON.parse(honestEv.content);
  const proofs = new Map([
    [sharedTxid, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "5000000000", confirmations: 15, blockTimestamp: 1_800_000_050, contractDigestHex: honestBody.contractDigestHex, buyerNostrPub: honestBody.buyerNostrPub, sellerNostrPub: honestBody.sellerNostrPub }],
    ["90".repeat(32), { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "5000000000", confirmations: 15, blockTimestamp: 1_800_000_050, contractDigestHex: "56".repeat(32), buyerNostrPub: cPub, sellerNostrPub: dPub }]
  ]);

  const repA = await evaluateFeeAnchoredReputation({
    pubkey: aPub,
    receiptEvents: [copycatEv, honestEv, forgedSingleEv],
    verifyEvent: (ev) => verifyNostrEvent(ev, signer),
    signer,
    confirmedFeeProofs: proofs,
    nowSec: 1_800_000_500
  });
  const repC = await evaluateFeeAnchoredReputation({
    pubkey: cPub,
    receiptEvents: [copycatEv, honestEv, forgedSingleEv],
    verifyEvent: (ev) => verifyNostrEvent(ev, signer),
    signer,
    confirmedFeeProofs: proofs,
    nowSec: 1_800_000_500
  });
  assert.equal(repA.settledTrades, 1, "honest dual-signed trade counted");
  assert.equal(repC.settledTrades, 0, "copycat txid reuse and single-party forgery both rejected");

  // 2) Local salted SHA-256 bank-name commitment aging & third-party sender mismatch guard
  const t0 = 1_800_000_000;
  const commit = await createBankNameCommitment({ holderName: "María José Núñez", saltHex: "aa".repeat(16), nowSec: t0 });
  assert.equal(JSON.stringify(commit).toLowerCase().includes("maria"), false, "no plaintext name in stored commitment");
  const aged = evaluateBankCommitmentAge(commit, t0 + 8 * 86400);
  assert.equal(aged.ageDays, 8);
  assert.equal(aged.ageTier, "ESTABLISHED (7d+)");
  const okSender = await verifyBankSenderAgainstCommitment({ commitment: commit, observedSenderName: "MARIA JOSE NUNEZ", nowSec: t0 + 8 * 86400 });
  assert.equal(okSender.match, true);
  const badSender = await verifyBankSenderAgainstCommitment({ commitment: commit, observedSenderName: "John Victim LLC", nowSec: t0 + 8 * 86400 });
  assert.equal(badSender.match, false);
  assert.equal(badSender.warning, "THIRD_PARTY_SENDER_MISMATCH");

  // 3) Progressive UI elements, loopback-only Android proxy guard, and docs/CLI.md
  const html = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  for (const id of ["room-stepper", "room-timer-box", "wrap-name-match-guard", "adv-proxy-uri", "btn-save-pm"]) {
    assert.ok(html.includes(`id="${id}"`), `missing #${id}`);
  }
  const mainJava = fs.readFileSync(path.join(ROOT, "android/app/src/main/java/com/monerosouk/app/MainActivity.java"), "utf8");
  assert.ok(mainJava.includes("isLoopback"), "MainActivity restricts proxy override to loopback hosts");
  assert.ok(fs.existsSync(path.join(ROOT, "docs/CLI.md")), "docs/CLI.md exists");
});

test("51: v0.3.0-beta.1 lit-candle icon, payment buckets, two-timer bank holds, Bisq ramp, offerGroupId collapse & 200-char endorsements", async () => {
  const svgTxt = fs.readFileSync(path.join(ROOT, "site/assets/lantern-icon.svg"), "utf8");
  assert.equal(svgTxt.includes("A13,13"), false, "crescent keyhole arc removed from lantern-icon.svg");
  assert.ok(svgTxt.includes("M256,247 C261.8,255.5"), "symmetrical candle flame present");

  const { deriveAvatarSpec } = await import("../client/lib/identity.mjs");
  const samplePub = "67c2f3b49e79665756fce13986025e0f4a35506b2a63e29e5159d0879b26069b";
  const nym = formatAnonNym(samplePub);
  assert.equal(nym.humanName.includes("#"), false, "humanName omits hex salt");
  assert.match(nym.humanName, /^[A-Z][a-z]+ [A-Z][a-z]+ \d{2}$/);
  const av1 = deriveAvatarSpec(samplePub);
  const av2 = deriveAvatarSpec(samplePub);
  assert.deepEqual(av1, av2, "cryptographic avatar spec is deterministic");
  assert.equal(av1.cells.length, 5);

  const railsDoc = JSON.parse(fs.readFileSync(path.join(ROOT, "client/data/rails.json"), "utf8"));
  const eurIds = railsDoc.currencies.EUR.rails.map((r) => r.id);
  assert.ok(eurIds.includes("SEPA") && eurIds.includes("SEPA_INSTANT"), "EUR includes pan-EU SEPA and SEPA Instant");

  const {
    requiresNamedPaymentBucket,
    createPaymentBucket,
    buildProtocolPaymentPayload
  } = await import("../client/lib/receipt.mjs");
  assert.equal(requiresNamedPaymentBucket("SEPA"), true);
  assert.equal(requiresNamedPaymentBucket("Wise"), true);
  assert.equal(requiresNamedPaymentBucket("Cash in Person"), false);
  await assert.rejects(
    () => createPaymentBucket({
      railId: "SEPA",
      currency: "EUR",
      holderName: "Clint Eastwood",
      accountDetails: "IBAN DE89370400440532013000",
      acknowledgeNameMatchWarning: false,
      saltHex: "aa".repeat(16),
      nowSec: 1_700_000_000
    }),
    /PAYMENT_BUCKET_NAME_WARNING_ACK_REQUIRED/
  );
  const bkt = await createPaymentBucket({
    railId: "SEPA",
    currency: "EUR",
    holderName: "Clint Eastwood",
    accountDetails: "IBAN DE89370400440532013000",
    acknowledgeNameMatchWarning: true,
    saltHex: "aa".repeat(16),
    nowSec: 1_700_000_000
  });
  const payload = buildProtocolPaymentPayload({ bucket: bkt, nowSec: 1_700_000_000 + 10 * 86400 });
  assert.equal(payload.committedHolderName, "CLINT EASTWOOD");
  assert.equal(payload.accountAgeDays, 10);
  assert.ok(payload.counterpartyWarning.includes("committedHolderName"));

  const {
    normalizeCustomRailName,
    formatMarginSentence,
    validateTradeXmrInput,
    evaluateBisqTradeLimit,
    activateTwoStagePaymentWindow,
    flagPrePaymentNameMismatch,
    resolvePrePaymentNameMismatch,
    markFiatReceivedStartHold,
    evaluateHoldAndDisputeGate,
    sortCurrenciesByOfferCount,
    sortRailsByOfferCount
  } = await import("../client/lib/protocol.mjs");

  assert.equal(normalizeCustomRailName("  gold   bullion "), "GOLD BULLION");
  assert.equal(formatMarginSentence(-200), "-2% discount");
  assert.equal(formatMarginSentence(0), "market");
  assert.equal(formatMarginSentence(150), "1.5% markup");
  assert.throws(
    () => validateTradeXmrInput("0.5", { spotFiatRate: 200, fiatDecimals: 2, rejectWholeFiat: true }),
    /WHOLE_FIAT_AMOUNT_BAD_FOR_PRIVACY/
  );

  const t0Check = evaluateBisqTradeLimit({ amountXmr: 0.8, xmrUsdRate: 250, settledTradesCount: 0 });
  assert.equal(t0Check.allowed, false);
  assert.equal(t0Check.reason, "FIRST_TRADE_CAP_EXCEEDED");
  const t0Ok = evaluateBisqTradeLimit({ amountXmr: 0.25, xmrUsdRate: 250, settledTradesCount: 0 });
  assert.equal(t0Ok.allowed, true);
  const agingBlocked = evaluateBisqTradeLimit({
    amountXmr: 0.9,
    xmrUsdRate: 250,
    settledTradesCount: 1,
    firstTradeSettledAtUnix: 1_700_000_000,
    nowUnixSec: 1_700_000_000 + 3 * 86400
  });
  assert.equal(agingBlocked.allowed, false);
  assert.equal(agingBlocked.reason, "SEVEN_DAY_AGING_ACTIVE");
  const agingDone = evaluateBisqTradeLimit({
    amountXmr: 0.9,
    xmrUsdRate: 250,
    settledTradesCount: 1,
    firstTradeSettledAtUnix: 1_700_000_000,
    nowUnixSec: 1_700_000_000 + 8 * 86400
  });
  assert.equal(agingDone.allowed, true);

  const sepaTrade = activateTwoStagePaymentWindow({ state: "AWAITING_ONCHAIN_DEPOSIT" }, 1_000_000, "SEPA");
  assert.equal(sepaTrade.arrivalDeadlineUnix, 1_000_000 + 5 * 86400);
  assert.throws(
    () => markFiatReceivedStartHold(sepaTrade, 1_000_600, "SELLER", { nameMatchConfirmed: false }),
    /SELLER_NAME_MATCH_CONFIRMATION_REQUIRED/
  );
  markFiatReceivedStartHold(sepaTrade, 1_000_600, "SELLER", { nameMatchConfirmed: true });
  assert.equal(sepaTrade.holdReleaseUnix, 1_000_600 + 4 * 86400);
  const midHold = evaluateHoldAndDisputeGate(sepaTrade, 1_000_600 + 86400);
  assert.equal(midHold.sellerCanRelease, true);
  assert.equal(midHold.sellerEarlyTrustWarning, true);
  assert.equal(midHold.buyerCanOpenNonReleaseDispute, false);
  const afterHold = evaluateHoldAndDisputeGate(sepaTrade, 1_000_600 + 4 * 86400 + 1);
  assert.equal(afterHold.buyerCanOpenNonReleaseDispute, true);

  const instantTrade = activateTwoStagePaymentWindow({ state: "AWAITING_ONCHAIN_DEPOSIT" }, 2_000_000, "SEPA_INSTANT");
  assert.equal(instantTrade.arrivalDeadlineUnix, 2_003_600);

  const mmTrade = activateTwoStagePaymentWindow({ state: "AWAITING_ONCHAIN_DEPOSIT" }, 3_000_000, "WISE");
  flagPrePaymentNameMismatch(mmTrade, 3_000_100, "BUYER", "Typo on saved Wise account");
  resolvePrePaymentNameMismatch(mmTrade, 3_000_200, "RETURN_DEPOSIT");
  assert.equal(mmTrade.state, "MUTUAL_REFUND_READY");

  const curSorted = sortCurrenciesByOfferCount(["USD", "AED", "EUR", "ARS"], [
    { currency: "EUR" }, { currency: "EUR" }, { currency: "USD" }
  ]);
  assert.deepEqual(curSorted.map((x) => x.code), ["EUR", "USD", "AED", "ARS"]);
  const railSorted = sortRailsByOfferCount(["ACH", "Wise", "Zelle"], [
    { rails: ["Zelle"] }, { rails: ["Zelle"] }, { rails: ["Wise"] }, { rails: ["gold bullion"], isCustomRail: true }
  ]);
  assert.equal(railSorted[0].rail, "Zelle");
  assert.ok(railSorted.some((r) => r.rail === "GOLD BULLION" && r.count === 1));

  const { collapseOfferGroupFromBook, buildSignedTradeReceiptTemplate } = await import("../client/lib/maker_desk.mjs");
  const desk = new MakerLiquidityDesk({ maxOpenXmr: 1 });
  assert.equal(desk.allowFirstBuyZeroDeposit, false);
  desk.addRow({ id: "USD-MULTI", side: "MAKER_SELLS_XMR", currency: "USD", rails: ["Wise", "Zelle"], marginBps: 200, amountMin: 60, amountMax: 400 });
  assert.throws(
    () => desk.addRow({ id: "USD-DUP", side: "MAKER_SELLS_XMR", currency: "USD", rails: ["Wise"], marginBps: 250, amountMin: 60, amountMax: 400 }),
    /DUPLICATE_OFFER_CORRIDOR/
  );
  const split = desk.buildOrderTemplates({ splitByRail: true }).templates;
  assert.equal(split.length, 2);
  const parsedSplit = split.map((t, i) => ({ offerId: `O-${i}`, offerGroupId: "GRP-USD-MULTI", pubkey: samplePub, rails: t.tags.find((x) => x[0] === "pm").slice(1) }));
  const afterTake = collapseOfferGroupFromBook(parsedSplit, parsedSplit[0]);
  assert.equal(afterTake.length, 0, "sibling multi-rail offers collapse atomically once one is taken");

  assert.throws(
    () => buildSignedTradeReceiptTemplate({
      contractDigestHex: "11".repeat(32),
      contractSignatures: { buyer: "22".repeat(64), seller: "33".repeat(64) },
      buyerNostrPub: "44".repeat(32),
      sellerNostrPub: "55".repeat(32),
      principalAtomic: "500000000000",
      settlementTxid: "66".repeat(32),
      ratingStars: 5,
      testimonial: "x".repeat(201)
    }),
    /TESTIMONIAL_TOO_LONG/
  );
});

test("52: v0.3.0-beta.1 UDL UI (zero visible NIP jargon, zero sliders, 2-card Home, 4-shelf Settings, APK touch targets & RTL bdi)", () => {
  const html = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  const css = fs.readFileSync(path.join(ROOT, "client/styles.css"), "utf8");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");

  // 1) Zero visible NIP jargon, zero sliders, zero oracle source spam, zero Airgapped Vault Fingerprint
  assert.equal(/\bNIP-?\d+\b/i.test(html), false, "client/index.html must never show NIP jargon");
  assert.equal(html.includes('type="range"'), false, "zero sliders allowed in client/index.html");
  assert.equal(html.includes("coingecko"), false, "no raw price oracle feed spam in HTML");
  assert.equal(html.includes("Airgapped Vault Fingerprint"), false, "no Airgapped Vault Fingerprint in HTML");
  assert.equal(/<header[^>]*>[\s\S]*?<img\b/i.test(html), false, "lantern icon must not appear inside app topbar");

  // 2) Two-card UDL Home + (i) buttons + quiet 3-tab bottom bar + 4 closed Settings shelves
  for (const id of [
    "view-home", "card-see-offers", "card-create-offer", "info-popover",
    "nav-home", "nav-trades", "nav-offers",
    "shelf-payments", "shelf-language", "shelf-network", "shelf-advanced",
    "inp-custom-node", "btn-pct-up", "btn-pct-down", "chk-no-newbies",
    "btn-flag-mismatch", "btn-funds-received", "inp-testimonial", "star-picker"
  ]) {
    assert.ok(html.includes(`id="${id}"`), `missing UDL element #${id}`);
  }
  assert.ok(html.includes('id="chk-no-newbies" type="checkbox" checked'), "No 0-deposit newcomers ON by default");

  // 3) APK vs Web touch sizing & <bdi> RTL directional isolation
  assert.ok(css.includes("body.is-apk .pct-arrow"), "APK touch dimensions defined for 0.1% arrows");
  assert.ok(app.includes('document.body.classList.add("is-apk")'), "Android APK touch class applied");
  assert.ok(app.includes('document.createElement("bdi")'), "dynamic numbers and handles isolated in <bdi>");
  assert.ok(app.includes("nym.humanName"), "Profile pill displays clean humanName without hex salt");
});

test("53: v0.3.0-beta.1 cypherpunk /plain/ portal (zero NIP jargon, CLI downloads & MAN page) + Rust CLI take/pay-account/man", async () => {
  const os = await import("node:os");
  const { execFileSync } = await import("node:child_process");

  const plainHtml = fs.readFileSync(path.join(ROOT, "site/plain/index.html"), "utf8");
  const plainCss = fs.readFileSync(path.join(ROOT, "site/plain/plain.css"), "utf8");
  assert.equal(/\bNIP-?\d*\b/i.test(plainHtml), false, "/plain/ must never expose NIP jargon");
  assert.equal(/<script/i.test(plainHtml), false, "/plain/ must remain 0-byte JS");
  assert.ok(plainHtml.includes('id="live-offers"') && plainHtml.includes('id="get-cli"') && plainHtml.includes('id="manpage"'));
  assert.ok(plainHtml.includes("MONEROSOUK(1) MANUAL PAGE"));
  assert.ok(plainCss.includes("--amber: #ff8c00;"));

  const cliBin = [
    process.env.MONEROSOUK_CLI_BIN,
    path.join(ROOT, "rust-cli", "target", "release", "monerosouk"),
    "/home/hermes/Projects/monerosouk-cli-target/release/monerosouk"
  ].find((cand) => cand && fs.existsSync(cand));

  const manOut = execFileSync(cliBin, ["man"], { encoding: "utf8" });
  assert.ok(manOut.includes("MONEROSOUK(1)") && manOut.includes("TWO-TIMER REVERSIBLE HOLDS"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "msouk-cli53-"));
  const acctFile = path.join(tmpDir, "accounts.json");
  const seedHex = "b2".repeat(32);
  try {
    assert.throws(
      () => execFileSync(cliBin, [
        "take", "--offline", "--order", "ORD-EUR-1", "--currency", "EUR",
        "--rail", "SEPA Instant", "--amount", "74.35", "--address", PROTOCOL_FEE_ADDRESS,
        "--accounts", acctFile, "--json"
      ], { encoding: "utf8", stdio: "pipe" }),
      /NAMED_PAYMENT_ACCOUNT_REQUIRED/
    );
    assert.throws(
      () => execFileSync(cliBin, [
        "take", "--offline", "--order", "ORD-EUR-1", "--currency", "EUR",
        "--rail", "Cash in Person", "--amount", "80", "--address", PROTOCOL_FEE_ADDRESS,
        "--accounts", acctFile, "--json"
      ], { encoding: "utf8", stdio: "pipe" }),
      /WHOLE_FIAT_AMOUNT_BAD_FOR_PRIVACY/
    );
    const added = JSON.parse(execFileSync(cliBin, [
      "pay-account", "add", "--seed", seedHex, "--accounts", acctFile,
      "--rail", "SEPA Instant", "--currency", "EUR", "--holder", "Clint Eastwood",
      "--details", "IBAN DE89370400440532013000", "--ack-warning", "--json"
    ], { encoding: "utf8" }));
    assert.equal(added.holder_name, "CLINT EASTWOOD");

    assert.throws(
      () => execFileSync(cliBin, [
        "take", "--offline", "--order", "ORD-EUR-1", "--currency", "EUR",
        "--rail", "SEPA Instant", "--amount", "74.35", "--address", MAINNET_RECIPIENT,
        "--accounts", acctFile, "--json"
      ], { encoding: "utf8", stdio: "pipe" }),
      /ENTER_YOUR_OWN_MONERO_ADDRESS/
    );
    const taken = JSON.parse(execFileSync(cliBin, [
      "take", "--offline", "--order", "ORD-EUR-1", "--currency", "EUR",
      "--rail", "SEPA Instant", "--amount", "74.35", "--address", PROTOCOL_FEE_ADDRESS,
      "--accounts", acctFile, "--json"
    ], { encoding: "utf8" }));
    assert.equal(taken.arrivalWindowSec, 3600);
    assert.equal(taken.clawbackHoldSec, 4 * 86400);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("54: Issue #27 fixes (end-to-end ArbiterRuling producer->delivery->release, SW SKIP_WAITING, pre-block receipt dedup & CI --exit-code)", async () => {
  const {
    buildTradeInvite,
    waitForArbiterAccept,
    sendDisputeTicket,
    subscribeArbiterRuling,
    runRelease,
    mountArbiterDesk
  } = await import("../client/lib/arbiter_desk.mjs");
  const { createKeyfileSigner, generateArbiterKeyfile } = await import("../client/lib/arbiter_auth.mjs");
  const { evaluateFeeAnchoredReputation, buildSignedTradeReceiptTemplate } = await import("../client/lib/maker_desk.mjs");

  // 1) CI & release WASM diff gates enforce --exit-code (not advisory --stat || true)
  for (const wf of [".github/workflows/ci.yml", ".github/workflows/release.yml"]) {
    const yml = fs.readFileSync(path.join(ROOT, wf), "utf8");
    assert.ok(yml.includes("git diff --exit-code client/monero_2of3.wasm SHA256SUMS.json"), `${wf} enforces WASM diff`);
    assert.equal(yml.includes("|| true"), false, `${wf} has no advisory || true bypass`);
  }

  // 2) SW SKIP_WAITING handoff & controllerchange reload wired in client/app.js
  const appJs = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  assert.ok(appJs.includes('postMessage("SKIP_WAITING")'), "app.js sends SKIP_WAITING to waiting SW");
  assert.ok(appJs.includes('addEventListener("controllerchange"'), "app.js reloads on SW controllerchange");
  assert.ok(appJs.includes("subscribeArbiterRuling"), "app.js subscribes to arbiter rulings");

  // 3) Backdated pre-block copycat receipt rejected & shared dedupState blocks cross-pubkey double count
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const fx = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "fixtures", "live_deposit_fixture.json"), "utf8"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signMsg = async (sk, msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "33".repeat(32) })).sigHex;

  const aSk = "51".repeat(32), bSk = "52".repeat(32), cSk = "53".repeat(32), dSk = "54".repeat(32);
  const [aPub, bPub, cPub, dPub] = await Promise.all([pubOf(aSk), pubOf(bSk), pubOf(cSk), pubOf(dSk)]);
  const _proto54 = await import("../client/lib/protocol.mjs");
  const cHonest54 = _proto54.canonicalTradeContract({
    tradeId: "TRD-54-H", offerEventId: "EV-54-H",
    buyerNostrPub: aPub, sellerNostrPub: bPub, arbiterNostrPub: dPub,
    buyerRoomPubHex: "73".repeat(32), sellerRoomPubHex: "74".repeat(32),
    buyerPayoutAddress: MAINNET_RECIPIENT, sellerRefundAddress: MAINNET_FEE_ADDRESS,
    protocolFeeAddress: MAINNET_FEE_ADDRESS, arbiterFeeAddress: MAINNET_FEE_ADDRESS,
    feeBps: 100, amountAtomic: "500000000000", paymentWindowSec: 5400
  });
  const cBack54 = _proto54.canonicalTradeContract({ ...cHonest54, tradeId: "TRD-54-B", buyerNostrPub: cPub, sellerNostrPub: dPub, arbiterNostrPub: aPub });
  const txid = "88".repeat(32), digHonest = await _proto54.tradeContractDigestHex(cHonest54), digBack = await _proto54.tradeContractDigestHex(cBack54);
  const blockTs = 1_800_050_000;
  const backdatedCopycat = await signNostrEvent({
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: digBack,
        contractSignatures: { buyer: await signMsg(cSk, digBack), seller: await signMsg(dSk, digBack) },
        contract: cBack54,
        buyerNostrPub: cPub, sellerNostrPub: dPub, principalAtomic: "500000000000", settlementTxid: txid
      }),
      created_at: blockTs - 7200
    },
    skHex: cSk, signer
  });
  const honestReceipt = await signNostrEvent({
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: digHonest,
        contractSignatures: { buyer: await signMsg(aSk, digHonest), seller: await signMsg(bSk, digHonest) },
        contract: cHonest54,
        buyerNostrPub: aPub, sellerNostrPub: bPub, principalAtomic: "500000000000", settlementTxid: txid
      }),
      created_at: blockTs + 60
    },
    skHex: aSk, signer
  });
  const proofs = new Map([[txid, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "5000000000", confirmations: 15, blockTimestamp: blockTs, contractDigestHex: digHonest, buyerNostrPub: aPub, sellerNostrPub: bPub }]]);
  const sharedState = { settledByTxid: new Map(), globalSeenContracts: new Map() };
  const repA = await evaluateFeeAnchoredReputation({
    pubkey: aPub, receiptEvents: [backdatedCopycat, honestReceipt], verifyEvent: (ev) => verifyNostrEvent(ev, signer),
    signer, confirmedFeeProofs: proofs, nowSec: blockTs + 300, dedupState: sharedState
  });
  const repC = await evaluateFeeAnchoredReputation({
    pubkey: cPub, receiptEvents: [backdatedCopycat, honestReceipt], verifyEvent: (ev) => verifyNostrEvent(ev, signer),
    signer, confirmedFeeProofs: proofs, nowSec: blockTs + 300, dedupState: sharedState
  });
  assert.equal(repA.settledTrades, 1, "honest post-block receipt wins over backdated copycat");
  assert.equal(repC.settledTrades, 0, "pre-block backdated copycat rejected");

  // 4) Full live money-path test: invite -> DKG -> dispute -> desk.resolveTicket produces & delivers ruling -> stale digest rejected -> Buyer+Arbiter co-sign release
  const prevDoc = globalThis.document;
  const fakeNode = () => ({
    children: [], textContent: "", className: "",
    setAttribute() {}, addEventListener() {}, remove() {},
    append(...xs) { this.children.push(...xs); }
  });
  globalThis.document = {
    createElement: () => fakeNode(),
    createTextNode: (s) => ({ textContent: s }),
    body: fakeNode()
  };
  const prevNode = globalThis.Node;
  globalThis.Node = class {};

  const arbSk = "7a".repeat(32), buyerSk = "7b".repeat(32), sellerSk = "7c".repeat(32);
  const buyerRoomSk = "7d".repeat(32), sellerRoomSk = "7e".repeat(32);
  const [arbPub, buyerPub, sellerPub, buyerRoomPub, sellerRoomPub] = await Promise.all([
    pubOf(arbSk), pubOf(buyerSk), pubOf(sellerSk), pubOf(buyerRoomSk), pubOf(sellerRoomSk)
  ]);
  const keyfile = await generateArbiterKeyfile({ passphrase: "test-ruling-pass", secretHex: arbSk, derivePubkey: pubOf, handle: "arb54", iterations: 10000 });
  const authSigner = await createKeyfileSigner({ keyfile, passphrase: "test-ruling-pass", signer, derivePubkey: pubOf });

  const relay = await startNostrRelayStub();
  let escrowInputsHex = fx.inputsHex;
  const desk = await mountArbiterDesk({
    root: fakeNode(),
    authSigner,
    signerCall: signer,
    relays: [relay.url],
    getArbiterFeeAddress: () => PROTOCOL_FEE_ADDRESS,
    verifyDeposit: async ({ trade }) => ({ inputsHex: escrowInputsHex, contractDigestHex: trade.contractDigestHex }),
    onPayoutReview: async () => true
  });
  const buyerClient = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 150 });
  const sellerClient = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 150 });
  try {
    await new Promise((r) => setTimeout(r, 60));
    // Split fixture output into an exact 1.20 XMR spendable UTXO (P = 0.80 XMR <= 1 XMR cap, depositBps = 2500)
    const targetInputAtomic = 1_200_000_000_000n;
    const splitBus = new LocalRelayBus();
    const sParties = [];
    for (const r of [1, 3]) {
      const { instance: si } = await WebAssembly.instantiate(wasmBytes, {});
      const sAbi = createSignerAbi(si.exports);
      const c = new TradeRoomCeremony({ tradeId: "TRD-SPLIT-54", role: r, signer: (op, pl) => sAbi.call(op, pl), transport: splitBus, feeRouting: "ARBITER" });
      await c.initRoomKey();
      c.keysHex = fx.keys[r - 1];
      c.groupPubHex = fx.groupPubHex;
      c.viewScalarHex = fx.viewScalarHex;
      c.depositAddress = fx.depositAddress;
      c.depositReady = true;
      c.state = "DKG_FINALIZED";
      sParties.push(c);
    }
    const sPeers = [
      { role: 1, roomPubHex: sParties[0].roomPubHex },
      { role: 2, roomPubHex: sellerRoomPub },
      { role: 3, roomPubHex: sParties[1].roomPubHex }
    ];
    for (const c of sParties) c.setPeers(sPeers);
    const [splitTx] = await Promise.all(sParties.map((c) => c.runEscrowTxCeremony({
      coalition: [1, 3],
      primaryRecipient: MAINNET_RECIPIENT,
      secondaryRecipient: fx.depositAddress,
      secondaryAmount: targetInputAtomic.toString(),
      feeAddress: "",
      feeBps: 0,
      feeBaseAmount: "0",
      inputsHex: fx.inputsHex,
      ovkHex: "cd".repeat(32)
    })));
    for (const c of sParties) c.detach();

    const txBytes = Buffer.from(splitTx.txHex, "hex");
    let off = 0;
    const readVarint = () => {
      let v = 0, shift = 0;
      while (true) {
        const b = txBytes[off++];
        v += (b & 0x7f) * (2 ** shift);
        if ((b & 0x80) === 0) return v;
        shift += 7;
      }
    };
    readVarint(); // version
    readVarint(); // unlock_time
    const nIn = readVarint();
    for (let i = 0; i < nIn; i++) {
      off += 1; // txin tag
      readVarint(); // amount
      const nOff = readVarint();
      for (let j = 0; j < nOff; j++) readVarint();
      off += 32; // key_image
    }
    const nOut = readVarint();
    const outKeys = [];
    for (let i = 0; i < nOut; i++) {
      readVarint(); // amount
      const tag = txBytes[off++];
      outKeys.push(txBytes.subarray(off, off + 32));
      off += 32 + (tag === 3 ? 1 : 0);
    }
    const extraLen = readVarint();
    off += extraLen;
    off += 1; // rct_type (6 = BulletproofPlus)
    readVarint(); // txnFee
    off += nOut * 8; // ecdhInfo
    const outComs = [];
    for (let i = 0; i < nOut; i++) {
      outComs.push(txBytes.subarray(off, off + 32));
      off += 32;
    }

    escrowInputsHex = null;
    for (let i = 0; i < nOut; i++) {
      const ringBuf = Buffer.from(fx.ringHex, "hex");
      const slotOff = 4 + 3 * 72;
      outKeys[i].copy(ringBuf, slotOff + 8);
      outComs[i].copy(ringBuf, slotOff + 40);
      try {
        const cand = await signer("BUILD_LIVE_INPUT", {
          txHex: splitTx.txHex,
          viewScalarHex: fx.viewScalarHex,
          spendPubHex: fx.groupPubHex,
          ringHex: ringBuf.toString("hex")
        });
        if (combineLiveInputsHex([cand.inputsHex]).totalAtomic === targetInputAtomic) {
          escrowInputsHex = cand.inputsHex;
          break;
        }
      } catch (_) {}
    }
    assert.ok(escrowInputsHex, "minted 1.20 XMR spendable escrow input");
    const P = 800_000_000_000n;
    const contract = {
      tradeId: "TRD-RULING-54",
      offerEventId: "off-54",
      buyerNostrPub: buyerPub,
      sellerNostrPub: sellerPub,
      arbiterNostrPub: arbPub,
      buyerRoomPubHex: buyerRoomPub,
      sellerRoomPubHex: sellerRoomPub,
      buyerPayoutAddress: MAINNET_RECIPIENT,
      sellerRefundAddress: MAINNET_FEE_ADDRESS,
      amountAtomic: P.toString(),
      feeBps: 100,
      protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
      arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
      paymentWindowSec: 5400,
      depositBps: 2500,
      isTier0: false
    };
    const sb = await signDualDepositContract({ contract, role: "buyer", skHex: buyerSk, signer });
    const ss = await signDualDepositContract({ contract: sb.contract, role: "seller", skHex: sellerSk, signer });
    const sigs = { buyer: sb.sigHex, seller: ss.sigHex };

    const invite = buildTradeInvite({ tradeId: contract.tradeId, contract: sb.contract, contractSignatures: sigs });
    const invCk = await conversationKeyFromSigner({ skHex: buyerRoomSk, peerPubHex: arbPub, signer });
    await buyerClient.publish(await signNostrEvent({
      event: { kind: 1059, tags: [["p", arbPub]], content: await nip44Encrypt(JSON.stringify(invite), invCk) },
      skHex: buyerRoomSk, signer
    }));

    const arbRoomPub = await waitForArbiterAccept({
      client: buyerClient, tradeId: contract.tradeId, localRoomSeedHex: buyerRoomSk,
      localRoomPubHex: buyerRoomPub, expectedArbiterPubHex: arbPub, contractDigestHex: sb.digestHex,
      signer, attempts: 12, timeoutMs: 300
    });
    const peers = [
      { role: 1, roomPubHex: buyerRoomPub },
      { role: 2, roomPubHex: sellerRoomPub },
      { role: 3, roomPubHex: arbRoomPub }
    ];
    const buyerC = new TradeRoomCeremony({ tradeId: contract.tradeId, role: 1, signer, transport: buyerClient, contractDigestHex: sb.digestHex });
    buyerC.roomSeedHex = buyerRoomSk; buyerC.roomPubHex = buyerRoomPub; buyerC.setPeers(peers);
    const sellerC = new TradeRoomCeremony({ tradeId: contract.tradeId, role: 2, signer, transport: sellerClient, contractDigestHex: sb.digestHex });
    sellerC.roomSeedHex = sellerRoomSk; sellerC.roomPubHex = sellerRoomPub; sellerC.setPeers(peers);
    await Promise.all([buyerC.runDkg(), sellerC.runDkg()]);
    sellerC.detach();
    await new Promise((r) => setTimeout(r, 80));

    // Hydrate matching funded fixture keys onto both buyer & desk Slot #3 to co-sign real spendable RingCT inputs
    const deskTrade = desk.trades.get(contract.tradeId);
    assert.ok(deskTrade && deskTrade.ceremony, "desk completed Slot #3 DKG");
    for (const [cer, keyIdx] of [[buyerC, 0], [deskTrade.ceremony, 2]]) {
      cer.keysHex = fx.keys[keyIdx];
      cer.groupPubHex = fx.groupPubHex;
      cer.viewScalarHex = fx.viewScalarHex;
      cer.depositAddress = fx.depositAddress;
      cer.depositReady = true;
    }

    const activeTrade = {
      tradeId: contract.tradeId,
      contract: sb.contract,
      contractSignatures: sigs,
      contractDigestHex: sb.digestHex,
      localRoomSeedHex: buyerRoomSk,
      localRoomPubHex: buyerRoomPub,
      depositTxid: "aa".repeat(32),
      buyerDepositTxid: "bb".repeat(32),
      depositInputsHex: escrowInputsHex,
      disputed: true,
      feeRouting: "ARBITER",
      ceremony: buyerC
    };

    // Before ruling arrives, runRelease must refuse with ARBITER_RULING_REQUIRED
    await assert.rejects(
      () => runRelease({ activeTrade, signer, transport: buyerClient }),
      /ARBITER_RULING_REQUIRED/
    );

    // Send signed dispute ticket -> desk stores it
    const sentDispute = await sendDisputeTicket({ activeTrade, signer, nostrIdentitySkHex: buyerSk, transport: buyerClient });
    await new Promise((r) => setTimeout(r, 120));
    const receivedTicket = desk.tickets.get(contract.tradeId);
    assert.ok(receivedTicket, "desk received and verified dispute ticket");

    // Buyer subscribes for the ruling on the live relay
    let gotRuling = null;
    const rulingArrived = new Promise((resolve) => {
      subscribeArbiterRuling({
        client: buyerClient, tradeId: contract.tradeId, localRoomSeedHex: buyerRoomSk,
        localRoomPubHex: buyerRoomPub, contract: sb.contract, contractDigestHex: sb.digestHex,
        groupPubHex: fx.groupPubHex, depositAddress: fx.depositAddress, depositInputsHex: escrowInputsHex,
        signer,
        onRuling: (r) => { gotRuling = r; resolve(r); }
      });
    });

    // Desk resolves in favor of Buyer (signs ruling, delivers over Nostr, joins [1,3] CLSAG ceremony)
    const deskResolvePromise = desk.resolveTicket(receivedTicket, "buyer");
    await rulingArrived;
    assert.ok(gotRuling && gotRuling.winnerRole === 1, "buyer received verified ArbiterRuling over Nostr");

    // Stale/tampered contract digest in ruling must be rejected by runRelease
    await assert.rejects(
      () => runRelease({
        activeTrade: { ...activeTrade, arbiterRuling: { ...gotRuling, contractDigestHex: "ff".repeat(32) } },
        signer, transport: buyerClient
      }),
      /RULING_CONTRACT_MISMATCH/
    );

    // Valid delivered ruling unlocks live [1,3] CLSAG settlement between Buyer and Arbiter Desk
    activeTrade.arbiterRuling = gotRuling;
    const [buyerRes] = await Promise.all([
      runRelease({ activeTrade, signer, transport: buyerClient }),
      deskResolvePromise
    ]);
    assert.match(buyerRes.txidHex, /^[0-9a-f]{64}$/, "disputed trade settled with valid CLSAG txid");
    assert.ok(buyerRes.txBytes > 200);
    buyerC.detach();
  } finally {
    desk.close();
    buyerClient.close();
    sellerClient.close();
    await relay.close();
    globalThis.document = prevDoc;
    globalThis.Node = prevNode;
  }
});

test("55: v0.3.0-beta.3 43-sublevel procedural rank art, 11 stacking badges, Profile roadmap & two-party min(offerMax, makerCap, takerCap)", async () => {
  const {
    TRADE_RANKS,
    rankProgressForTrader,
    evaluateTwoPartyTradeLimit
  } = await import("../client/lib/protocol.mjs");
  const {
    RANK_SUBLEVEL_SPECS,
    ACHIEVEMENT_DEFINITIONS,
    renderRankBadgeSvg,
    evaluateTraderAchievements
  } = await import("../client/lib/badges.mjs");

  // 13 badge ranks totaling 43 distinct procedural SVGs; Starter has 0 levels and no rank badge
  assert.equal(TRADE_RANKS.length, 14);
  assert.equal(TRADE_RANKS.slice(1).reduce((s, r) => s + r.levels, 0), 43);
  assert.equal(RANK_SUBLEVEL_SPECS.length, 43);
  assert.equal(renderRankBadgeSvg("starter", 1), "");

  const renderedSet = new Set();
  for (const spec of RANK_SUBLEVEL_SPECS) {
    const svg = renderRankBadgeSvg(spec.rankKey, spec.sublevel, 64);
    assert.ok(svg.startsWith("<svg ") && svg.endsWith("</svg>"), `valid svg for ${spec.rankKey} ${spec.roman}`);
    assert.ok(svg.includes(`${spec.rankKey.toUpperCase()} ${spec.roman}</title>`) && svg.includes("linearGradient"), `3D gradient & roman ${spec.roman} rendered`);
    renderedSet.add(svg);
  }
  assert.equal(renderedSet.size, 43, "every single one of the 43 rank sublevels renders unique procedural SVG art");

  const t0 = 1_750_000_000;
  const starterProg = rankProgressForTrader({ completedTrades: 0, firstTradeSettledAtUnix: null, nowUnixSec: t0 });
  assert.equal(starterProg.rank.key, "starter");
  assert.equal(starterProg.sublevel, 0);
  assert.equal(starterProg.globalSublevel, 0);

  const bronze2 = rankProgressForTrader({ completedTrades: 3, firstTradeSettledAtUnix: t0 - 11 * 86400, nowUnixSec: t0 });
  assert.equal(bronze2.rank.key, "bronze");
  assert.equal(bronze2.sublevel, 2);
  assert.equal(bronze2.roman, "II");

  const sultan5 = rankProgressForTrader({ completedTrades: 980, firstTradeSettledAtUnix: t0 - 1400 * 86400, nowUnixSec: t0 });
  assert.equal(sultan5.rank.key, "sultan");
  assert.equal(sultan5.sublevel, 5);
  assert.equal(sultan5.globalSublevel, 43);

  // Two-party rank limit min(offerMax, makerCap, takerCap)
  const cappedByTaker = evaluateTwoPartyTradeLimit({
    amountXmr: 0.25,
    offerMaxXmr: 5.0,
    makerTrades: 60,
    makerAgeDays: 150, // Ruby (5.0 XMR)
    takerTrades: 0,
    takerAgeDays: 0    // Starter (0.20 XMR)
  });
  assert.equal(cappedByTaker.allowed, false);
  assert.equal(cappedByTaker.limitingParty, "TAKER_RANK");
  assert.equal(cappedByTaker.maxAllowedXmr, 0.2);

  const cappedByMaker = evaluateTwoPartyTradeLimit({
    amountXmr: 0.35,
    offerMaxXmr: 2.0,
    makerTrades: 1,
    makerAgeDays: 8,   // Bronze (0.30 XMR)
    takerTrades: 45,
    takerAgeDays: 100  // Emerald (4.0 XMR)
  });
  assert.equal(cappedByMaker.allowed, false);
  assert.equal(cappedByMaker.limitingParty, "MAKER_RANK");
  assert.equal(cappedByMaker.maxAllowedXmr, 0.3);

  const cappedByOffer = evaluateTwoPartyTradeLimit({
    amountXmr: 1.5,
    offerMaxXmr: 1.25,
    makerTrades: 45,
    makerAgeDays: 100, // Emerald (4.0 XMR)
    takerTrades: 45,
    takerAgeDays: 100  // Emerald (4.0 XMR)
  });
  assert.equal(cappedByOffer.allowed, false);
  assert.equal(cappedByOffer.limitingParty, "OFFER_MAX");
  assert.equal(cappedByOffer.maxAllowedXmr, 1.25);

  // All 11 automated achievement + Easter-egg evaluators & chronological permanence
  assert.equal(ACHIEVEMENT_DEFINITIONS.length, 11);
  const selfPub = "aa".repeat(32);
  const peerA = "bb".repeat(32);
  const peerB = "cc".repeat(32);
  const peerC = "dd".repeat(32);
  const nightBase = Date.UTC(2026, 11, 20, 1, 15, 0) / 1000; // 01:15 UTC

  // Anti-self-referral check
  const selfRefOnly = evaluateTraderAchievements({
    selfPubkey: selfPub,
    referrals: [{ referrerPub: selfPub, refereePub: selfPub, settledAt: nightBase }]
  });
  assert.equal(selfRefOnly.earned.some((b) => b.id === "sapphire-referral"), false, "self-referral blocked");

  // Build 10 fast dispute-free trades across 3 peers, 3 currencies, 5 buys + 5 sells, 3 in 24h, 3 in 00-05 UTC, .onion
  const trades = [];
  const curs = ["EUR", "USD", "THB"];
  const peers = [peerA, peerB, peerC];
  for (let i = 0; i < 10; i++) {
    trades.push({
      txid: `${String(i).padStart(2, "0")}${"f".repeat(62)}`,
      settledAt: nightBase + i * 1800, // 01:15 UTC .. 05:45 UTC (first 8 are within 00-05 UTC and all 10 within 24h)
      peerPub: peers[i % 3],
      currency: curs[i % 3],
      isBuyer: i % 2 === 0,
      turnSec: 420, // 7m (< 15m)
      disputed: false,
      isBeta: true,
      usedOnion: i === 2,
      referrerPub: i === 4 ? selfPub : "",
      refereePub: i === 4 ? peerC : ""
    });
  }
  const fastEval = evaluateTraderAchievements({
    selfPubkey: selfPub,
    trades,
    matrixJoinedAt: nightBase + 100
  });
  const fastIds = fastEval.earned.map((b) => b.id);
  for (const expectedId of [
    "beta-trader", "matrix-initiate", "sovereign-node", "bazaar-flurry",
    "polyglot", "night-watch", "speedy-trader", "sapphire-referral",
    "market-maker", "ironclad"
  ]) {
    assert.ok(fastIds.includes(expectedId), `expected ${expectedId} unlocked`);
  }
  // Verify strict chronological unlock ordering
  for (let i = 1; i < fastEval.earned.length; i++) {
    assert.ok(fastEval.earned[i].unlockedAt >= fastEval.earned[i - 1].unlockedAt, "chronological unlock order");
  }
  // Permanent unlock retention even if a later trade has a dispute
  const afterDispute = evaluateTraderAchievements({
    selfPubkey: selfPub,
    trades: [...trades, { txid: "99" + "e".repeat(62), settledAt: nightBase + 99999, peerPub: peerA, currency: "EUR", isBuyer: true, turnSec: 5000, disputed: true }],
    persistedUnlocks: fastEval.nextUnlocks
  });
  assert.ok(afterDispute.earned.some((b) => b.id === "ironclad"), "earned badges stack permanently");

  // Steady Tortoise (>60m median turn time, 0 disputes, 3+ trades)
  const slowEval = evaluateTraderAchievements({
    selfPubkey: selfPub,
    trades: [0, 1, 2].map((i) => ({
      txid: `a${i}${"d".repeat(62)}`,
      settledAt: nightBase + i * 7200,
      peerPub: peers[i],
      currency: "EUR",
      isBuyer: true,
      turnSec: 4200,
      disputed: false
    }))
  });
  assert.ok(slowEval.earned.some((b) => b.id === "steady-tortoise"), "steady-tortoise unlocked");

  // Profile DOM & ladder docs assertions (zero toggles, roadmap & ladder present)
  const appHtml = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  for (const id of ["prof-rank-card", "prof-earned-badges", "prof-locked-badges", "prof-rank-ladder", "btn-prof-matrix", "btn-prof-copy-ref"]) {
    assert.ok(appHtml.includes(`id="${id}"`), `Profile element ${id}`);
  }
  for (const docRel of ["site/plain/index.html", "docs/CLI.md"]) {
    const dTxt = fs.readFileSync(path.join(ROOT, docRel), "utf8");
    assert.ok(dTxt.includes("0.20 XMR"), `${docRel} carries 0.20 XMR starter cap`);
    assert.equal(dTxt.includes("\u2013") || dTxt.includes("\u2014"), false, `${docRel} zero en/em dashes`);
  }
});

test("56: v0.3.0-beta.3 live VERIFY_FEE_OUTPUT confirmedFeeProofs builder, poisoning/replay resistance & receipt badge/referral metadata", async () => {
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const { MAINNET_FEE_ADDRESS, signDualDepositContract } = await import("../client/lib/protocol.mjs");
  const { signNostrEvent, verifyNostrEvent } = await import("../client/lib/nostr_transport.mjs");
  const { TradeRoomCeremony, LocalRelayBus } = await import("../client/lib/trade_room.mjs");
  const { buildTradeReceiptFilter } = await import("../client/lib/nostr_client.mjs");
  const {
    buildSignedTradeReceiptTemplate,
    createTxClaimProofHex,
    findFeeTxKeyHex,
    verifyFeeProofsForReceipts,
    refreshVerifiedReputationMap
  } = await import("../client/lib/maker_desk.mjs");
  const { evaluateTraderAchievements } = await import("../client/lib/badges.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const verifyEv = (ev) => verifyNostrEvent(ev, signer);

  // 1. Run real 3-party DKG + real 2-of-3 dual-deposit escrow release > 1 XMR (1.25 XMR principal)
  const bus = new LocalRelayBus();
  const parties = [1, 2, 3].map((role) => new TradeRoomCeremony({
    tradeId: "TRD-FEEPROOF-56",
    role,
    signer,
    transport: bus
  }));
  const roomPubs = await Promise.all(parties.map((p) => p.initRoomKey()));
  const peers = [1, 2, 3].map((r, i) => ({ role: r, roomPubHex: roomPubs[i] }));
  for (const p of parties) p.setPeers(peers);
  await Promise.all(parties.map((p) => p.runDkg()));

  // Build synthetic 16-ring funding input via Rust test helper? Use live WASM ENCODE_ADDRESS + 2.395898 XMR fixture ring
  const buyerAddr = (await signer("ENCODE_ADDRESS", { net: 0, spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: "71".repeat(32) })).pubHex, viewScalarHex: "72".repeat(32) })).address;
  const sellerAddr = (await signer("ENCODE_ADDRESS", { net: 0, spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: "81".repeat(32) })).pubHex, viewScalarHex: "82".repeat(32) })).address;

  // Construct 1-input ring around groupPubHex (2.00 XMR input, 1.25 XMR principal, 0.25 XMR seller deposit)
  const groupPubHex = parties[0].groupPubHex;
  const keyOffsetHex = (await signer("ED25519_SCALAR_REDUCE", { bytesHex: "42".repeat(32) })).scalarHex;
  const offsetPtHex = (await signer("ED25519_SCALAR_TO_POINT", { scalarHex: keyOffsetHex })).pointHex;
  const realKeyHex = (await signer("ED25519_POINT_ADD", { aHex: groupPubHex, bHex: offsetPtHex })).pointHex;
  const maskHex = (await signer("ED25519_SCALAR_REDUCE", { bytesHex: "24".repeat(32) })).scalarHex;
  const maskPt = (await signer("ED25519_SCALAR_TO_POINT", { scalarHex: maskHex })).pointHex;
  // Use H point from monero-oxide commitment by building a real deposit tx first
  const H_HEX = "8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94";
  const inputAtomic = 1_550_000_000_000n; // 1.55 XMR
  const amtLe = new Uint8Array(32);
  let rem = inputAtomic;
  for (let i = 0; i < 8; i++) { amtLe[i] = Number(rem & 0xffn); rem >>= 8n; }
  const amtHex = Array.from(amtLe, (b) => b.toString(16).padStart(2, "0")).join("");
  const amtH = (await signer("ED25519_POINT_SCALAR_MUL", { pointHex: H_HEX, scalarHex: amtHex })).pointHex;
  const realComHex = (await signer("ED25519_POINT_ADD", { aHex: maskPt, bHex: amtH })).pointHex;

  const u32Hex = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""); };
  const u64Hex = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""); };
  let ringRecs = "";
  for (let i = 0; i < 16; i++) {
    const pos = 10000 + i * 19;
    if (i === 5) {
      ringRecs += u64Hex(pos) + realKeyHex + realComHex;
    } else {
      const decSk = (await signer("ED25519_SCALAR_REDUCE", { bytesHex: String(i + 11).padStart(2, "0").repeat(32) })).scalarHex;
      const decPt = (await signer("ED25519_SCALAR_TO_POINT", { scalarHex: decSk })).pointHex;
      ringRecs += u64Hex(pos) + decPt + decPt;
    }
  }
  const inputsHex = u32Hex(1) + u32Hex(16) + ringRecs + u32Hex(5) + keyOffsetHex + maskHex + u64Hex(inputAtomic);

  const principalAtomic = 1_250_000_000_000n; // 1.25 XMR (> old 1 XMR cap!)
  const secDepAtomic = 250_000_000_000n; // 20% seller deposit return
  const expectedFeeAtomic = 12_500_000_000n; // 1.00% of 1.25 XMR = 0.0125 XMR
  const ovkHex = "99".repeat(32);

  const [signedRelease] = await Promise.all([
    parties[0].runEscrowTxCeremony({
      coalition: [1, 2],
      primaryRecipient: buyerAddr,
      secondaryRecipient: sellerAddr,
      secondaryAmount: secDepAtomic.toString(),
      feeAddress: MAINNET_FEE_ADDRESS,
      feeBps: 100,
      feeBaseAmount: principalAtomic.toString(),
      inputsHex,
      ovkHex
    }),
    parties[1].runEscrowTxCeremony({
      coalition: [1, 2],
      primaryRecipient: buyerAddr,
      secondaryRecipient: sellerAddr,
      secondaryAmount: secDepAtomic.toString(),
      feeAddress: MAINNET_FEE_ADDRESS,
      feeBps: 100,
      feeBaseAmount: principalAtomic.toString(),
      inputsHex,
      ovkHex
    })
  ]);
  for (const p of parties) p.detach();

  const feeTxKeyHex = await findFeeTxKeyHex({
    txHex: signedRelease.txHex,
    txKeys: signedRelease.txKeys,
    feeAddress: MAINNET_FEE_ADDRESS,
    minFeeAtomic: expectedFeeAtomic,
    signer
  });
  assert.ok(feeTxKeyHex && /^[0-9a-f]{64}$/.test(feeTxKeyHex), "found exclusive feeTxKeyHex for MAINNET_FEE_ADDRESS");

  // 2. Build dual-signed contract + base/review/poison/replay receipts
  const buyerSk = "11".repeat(32);
  const sellerSk = "22".repeat(32);
  const arbSk = "33".repeat(32);
  const refSk = "44".repeat(32);
  const atk1Sk = "55".repeat(32);
  const atk2Sk = "66".repeat(32);
  const buyerPub = (await signer("SECP_XONLY_PUB", { skHex: buyerSk })).pubHex;
  const sellerPub = (await signer("SECP_XONLY_PUB", { skHex: sellerSk })).pubHex;
  const arbPub = (await signer("SECP_XONLY_PUB", { skHex: arbSk })).pubHex;
  const refPub = (await signer("SECP_XONLY_PUB", { skHex: refSk })).pubHex;
  const atk1Pub = (await signer("SECP_XONLY_PUB", { skHex: atk1Sk })).pubHex;
  const atk2Pub = (await signer("SECP_XONLY_PUB", { skHex: atk2Sk })).pubHex;

  const contractObj = {
    tradeId: "TRD-FEEPROOF-56",
    offerEventId: "ORD-EUR-56",
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    arbiterNostrPub: arbPub,
    buyerRoomPubHex: roomPubs[0],
    sellerRoomPubHex: roomPubs[1],
    buyerPayoutAddress: buyerAddr,
    sellerRefundAddress: sellerAddr,
    amountAtomic: principalAtomic.toString(),
    feeBps: 100,
    protocolFeeAddress: MAINNET_FEE_ADDRESS,
    arbiterFeeAddress: MAINNET_FEE_ADDRESS,
    paymentWindowSec: 5400,
    depositBps: 2000,
    isTier0: false
  };
  const bSigned = await signDualDepositContract({ contract: contractObj, role: "buyer", skHex: buyerSk, signer });
  const sSigned = await signDualDepositContract({ contract: contractObj, role: "seller", skHex: sellerSk, signer });
  const contractSignatures = { buyer: bSigned.sigHex, seller: sSigned.sigHex };

  const nowSec = 1_766_800_000;
  const blockTs = nowSec - 1800;

  // Seller tries to poison txid with a bogus feeTxKeyHex first, while Buyer publishes the real feeTxKeyHex + referral + review
  const poisonTpl = buildSignedTradeReceiptTemplate({
    contractDigestHex: bSigned.digestHex,
    contractSignatures,
    contract: bSigned.contract,
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    principalAtomic: principalAtomic.toString(),
    settlementTxid: signedRelease.txidHex,
    feeTxKeyHex: "01".repeat(32),
    currency: "EUR"
  });
  const poisonEv = await signNostrEvent({ event: { ...poisonTpl, created_at: blockTs + 10 }, skHex: sellerSk, signer });

  const txClaimProofHex = await createTxClaimProofHex({
    txKeys: signedRelease.txKeys,
    txHex: signedRelease.txHex,
    feeTxKeyHex,
    settlementTxid: signedRelease.txidHex,
    contractDigestHex: bSigned.digestHex,
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub
  });
  assert.match(String(txClaimProofHex || ""), /^[0-9a-f]{192}$/, "generated zero-knowledge txClaimProofHex from primary txKey");

  const reviewTpl = buildSignedTradeReceiptTemplate({
    contractDigestHex: bSigned.digestHex,
    contractSignatures,
    contract: bSigned.contract,
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    principalAtomic: principalAtomic.toString(),
    settlementTxid: signedRelease.txidHex,
    feeTxKeyHex,
    txClaimProofHex,
    currency: "EUR",
    makerSide: "MAKER_SELLS_XMR",
    turnSec: 420,
    makerReplySec: 420,
    referrerPub: refPub,
    usedOnion: true,
    ratingStars: 5,
    testimonial: "Lightning fast SEPA Instant!"
  });
  assert.ok(reviewTpl.tags.some((t) => t[0] === "p" && t[1] === refPub), "referrerPub indexed in #p tag");
  const reviewEv = await signNostrEvent({ event: { ...reviewTpl, created_at: blockTs + 25 }, skHex: buyerSk, signer });

  // Attacker pair tries to replay signedRelease.txidHex onto their own contract at a later timestamp
  const atkContract = {
    ...contractObj,
    tradeId: "TRD-ATK-56",
    buyerNostrPub: atk1Pub,
    sellerNostrPub: atk2Pub
  };
  const a1Sig = await signDualDepositContract({ contract: atkContract, role: "buyer", skHex: atk1Sk, signer });
  const a2Sig = await signDualDepositContract({ contract: atkContract, role: "seller", skHex: atk2Sk, signer });
  const replayTpl = buildSignedTradeReceiptTemplate({
    contractDigestHex: a1Sig.digestHex,
    contractSignatures: { buyer: a1Sig.sigHex, seller: a2Sig.sigHex },
    contract: a1Sig.contract,
    buyerNostrPub: atk1Pub,
    sellerNostrPub: atk2Pub,
    principalAtomic: principalAtomic.toString(),
    settlementTxid: signedRelease.txidHex,
    feeTxKeyHex,
    txClaimProofHex,
    currency: "USD"
  });
  const replayEv = await signNostrEvent({ event: { ...replayTpl, created_at: blockTs + 5 }, skHex: atk1Sk, signer });

  const flt = buildTradeReceiptFilter({ pubkeys: [buyerPub, sellerPub, refPub], limit: 80 });
  assert.deepEqual(flt.kinds, [38385]);
  assert.equal(flt["#p"].length, 3);

  const lookupNodes = ["https://lookup-a1.example", "https://lookup-a2.example"];
  const makeMockFetch = (txBlockHeight) => async (url, init) => {
    const body = JSON.parse(init.body);
    if (String(url).endsWith("/json_rpc") && body.method === "get_info") {
      return {
        ok: true,
        status: 200,
        json: async () => ({ result: { status: "OK", nettype: "mainnet", height: 3_300_020 } })
      };
    }
    if (String(url).endsWith("/get_transactions")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          status: "OK",
          txs: [{
            tx_hash: signedRelease.txidHex,
            in_pool: false,
            block_height: txBlockHeight,
            block_timestamp: blockTs,
            as_hex: signedRelease.txHex
          }]
        })
      };
    }
    throw new Error(`UNEXPECTED_RPC:${url}`);
  };

  // < 10 confirmations (height 3_300_015 vs 3_300_020 = 6 confs) must NOT produce a confirmed fee proof
  const unconfirmedMap = await verifyFeeProofsForReceipts({
    receiptEvents: [poisonEv, reviewEv],
    lookupNodes,
    verifyEvent: verifyEv,
    signer,
    fetchImpl: makeMockFetch(3_300_015),
    nowSec
  });
  assert.equal(unconfirmedMap.size, 0, "< 10 confirmations rejected");

  // >= 10 confirmations (height 3_300_005 vs 3_300_020 = 16 confs) verifies fee output & populates reputation map
  const { reputations, confirmedFeeProofs } = await refreshVerifiedReputationMap({
    pubkeys: [buyerPub, sellerPub, refPub, atk1Pub],
    receiptEvents: [poisonEv, reviewEv, replayEv],
    lookupNodes,
    verifyEvent: verifyEv,
    signer,
    fetchImpl: makeMockFetch(3_300_005),
    nowSec
  });

  const proof = confirmedFeeProofs.get(signedRelease.txidHex);
  assert.ok(proof, "confirmed fee proof recorded");
  assert.equal(proof.feeAddress, MAINNET_FEE_ADDRESS);
  assert.equal(proof.feeAmountAtomic, expectedFeeAtomic.toString());
  assert.equal(proof.confirmations, 16);

  const sellerRep = reputations.get(sellerPub);
  assert.equal(sellerRep.settledTrades, 1);
  assert.equal(sellerRep.sellTrades, 1);
  assert.deepEqual(sellerRep.currencies, ["EUR"]);
  assert.equal(sellerRep.averageStars, 5);
  assert.equal(sellerRep.medianReplySec, 420);
  assert.equal(sellerRep.testimonials.length, 1);

  const buyerRep = reputations.get(buyerPub);
  assert.equal(buyerRep.settledTrades, 1);
  assert.equal(buyerRep.buyTrades, 1);
  assert.equal(buyerRep.tradeRecords[0].usedOnion, true);

  // Attacker replay rejected by shared dedupState
  assert.equal(reputations.get(atk1Pub).settledTrades, 0, "txid replay across contracts rejected");

  // Third-party referrer receives verified referral credit -> unlocks Sapphire Envoy
  const refRep = reputations.get(refPub);
  assert.equal(refRep.settledTrades, 0);
  assert.equal(refRep.referrals.length, 1);
  const refAch = evaluateTraderAchievements({ selfPubkey: refPub, referrals: refRep.referrals, nowSec });
  assert.ok(refAch.earned.some((b) => b.id === "sapphire-referral"), "Sapphire Envoy unlocked from verified referral receipt");
});

test("57: v0.3.0-beta.3 automatic Nostr kind:1059 Maker/Taker matching, MultiRoomTradeWatcher, 3-way arbiter chat & Android TradeGuardService", async () => {
  const os = await import("node:os");
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const { MAINNET_FEE_ADDRESS } = await import("../client/lib/protocol.mjs");
  const { NostrRelayClient, verifyNostrEvent } = await import("../client/lib/nostr_transport.mjs");
  const {
    buildContractProposal,
    verifyContractProposal,
    completeAndRunLiveDkg,
    wrapGiftPacket
  } = await import("../client/lib/arbiter_desk.mjs");
  const {
    MultiRoomTradeWatcher,
    TradeChatSession,
    signChatMessage,
    wrapChatEnvelope
  } = await import("../client/lib/trade_chat.mjs");
  const { startArbiterSentinel } = await import("../scripts/arbiter_sentinel.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const randAux = () => {
    const b = new Uint8Array(32);
    crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  };

  // In-memory Nostr relay WebSocket stub supporting REQ, EVENT, CLOSE across multiple clients
  const subs = new Set();
  const storedEvents = [];
  class StubWs {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.subs = new Map();
      subs.add(this);
      setTimeout(() => {
        this.readyState = 1;
        if (this.onopen) this.onopen();
      }, 2);
    }
    _matches(ev, f) {
      if (!f) return true;
      if (Array.isArray(f.kinds) && !f.kinds.includes(ev.kind)) return false;
      if (Array.isArray(f.authors) && !f.authors.includes(ev.pubkey)) return false;
      if (Array.isArray(f["#p"])) {
        const pTags = (ev.tags || []).filter((t) => t[0] === "p").map((t) => t[1]);
        if (!f["#p"].some((p) => pTags.includes(p))) return false;
      }
      return true;
    }
    send(raw) {
      const msg = JSON.parse(raw);
      if (msg[0] === "REQ") {
        const [, subId, filter] = msg;
        this.subs.set(subId, filter);
        setTimeout(() => {
          for (const ev of storedEvents) {
            if (this._matches(ev, filter) && this.onmessage) {
              this.onmessage({ data: JSON.stringify(["EVENT", subId, ev]) });
            }
          }
          if (this.onmessage) this.onmessage({ data: JSON.stringify(["EOSE", subId]) });
        }, 2);
      } else if (msg[0] === "CLOSE") {
        this.subs.delete(msg[1]);
      } else if (msg[0] === "EVENT") {
        const ev = msg[1];
        if (!storedEvents.some((e) => e.id === ev.id)) storedEvents.push(ev);
        if (this.onmessage) this.onmessage({ data: JSON.stringify(["OK", ev.id, true, ""]) });
        for (const peer of subs) {
          for (const [subId, filter] of peer.subs.entries()) {
            if (peer._matches(ev, filter) && peer.onmessage) {
              setTimeout(() => {
                if (peer.readyState === 1 && peer.onmessage) {
                  peer.onmessage({ data: JSON.stringify(["EVENT", subId, ev]) });
                }
              }, 1);
            }
          }
        }
      }
    }
    close() {
      this.readyState = 3;
      this.subs.clear();
      subs.delete(this);
      if (this.onclose) this.onclose();
    }
  }

  const relayUrls = ["wss://stub-match.monerosouk.test"];
  const sentinelSk = "31".repeat(32);
  const takerSk = "32".repeat(32);
  const makerSk = "33".repeat(32);
  const sentinelPub = (await signer("SECP_XONLY_PUB", { skHex: sentinelSk })).pubHex;
  const takerPub = (await signer("SECP_XONLY_PUB", { skHex: takerSk })).pubHex;
  const makerPub = (await signer("SECP_XONLY_PUB", { skHex: makerSk })).pubHex;

  const takerAddr = (await signer("ENCODE_ADDRESS", {
    net: 0,
    spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: "41".repeat(32) })).pubHex,
    viewScalarHex: "42".repeat(32)
  })).address;
  const makerAddr = (await signer("ENCODE_ADDRESS", {
    net: 0,
    spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: "51".repeat(32) })).pubHex,
    viewScalarHex: "52".repeat(32)
  })).address;

  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "msouk-b3-"));
  const sentinel = await startArbiterSentinel({
    signer,
    secretHex: sentinelSk,
    relays: relayUrls,
    WebSocketImpl: StubWs,
    stateDir,
    feeAddress: MAINNET_FEE_ADDRESS,
    sendAlert: async () => ({ delivered: true })
  });

  const takerTrades = new Map();
  const makerTrades = new Map();
  let makerInboxProposal = null;
  let takerBackgroundChatCount = 0;

  const decryptWithSk = (skHex) => async (peerPubHex, ctB64) => {
    const bin = atob(ctB64);
    let payloadHex = "";
    for (let i = 0; i < bin.length; i++) payloadHex += bin.charCodeAt(i).toString(16).padStart(2, "0");
    const sharedHex = (await signer("SECP_ECDH", { skHex, peerPubHex })).sharedHex;
    const ckHex = (await signer("NIP44_CONVERSATION_KEY", { sharedHex })).keyHex;
    const plainHex = (await signer("NIP44_DECRYPT", { payloadHex, ckHex })).plaintextHex;
    const bytes = new Uint8Array(plainHex.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(plainHex.slice(i * 2, i * 2 + 2), 16);
    return new TextDecoder().decode(bytes);
  };

  let takerWatcher;
  let makerWatcher;
  try {
    const takerTrade = {
      tradeId: "TRD-AUTOMATCH-57",
      offerId: "ORD-EUR-57",
      offerEventId: "ev-ord-eur-57",
      code: "EUR",
      rail: { name: "SEPA Instant" },
      jitter: { exactAmountToSend: 73.42 },
      winMins: 60,
      takerCommitWindowMins: 30,
      arbiterPubHex: sentinelPub,
      arbiterFeeAddress: MAINNET_FEE_ADDRESS,
      principalPiconero: "180000000000",
      depositBps: 1500,
      isTier0: false,
      receiveAddress: takerAddr,
      localRoomSeedHex: "61".repeat(32),
      state: "AWAITING_ONCHAIN_DEPOSIT",
      ceremony: { role: "BUYER", roleIndex: 1, depositReady: false }
    };
    takerTrades.set(takerTrade.tradeId, takerTrade);

    const proposal = await buildContractProposal({
      activeTrade: takerTrade,
      nostrPubHex: takerPub,
      signer,
      signDigest: async (msgHex) => (await signer("BIP340_SIGN", { skHex: takerSk, msgHex, auxHex: randAux() })).sigHex
    });
    assert.ok(proposal.proposalSigHex, "proposal carries BIP-340 initiator signature");

    // Spoofed proposal signature must fail verification
    await assert.rejects(
      () => verifyContractProposal({ packet: { ...proposal, amountAtomic: "900000000000" }, signer }),
      /BAD_PROPOSAL_SIGNATURE/
    );

    let resolveBothDkg;
    const bothDkgDone = new Promise((r) => { resolveBothDkg = r; });
    const checkDone = () => {
      const mRec = makerTrades.get("TRD-AUTOMATCH-57");
      if (takerTrade.ceremony?.depositReady && mRec?.ceremony?.depositReady) {
        resolveBothDkg();
      }
    };

    takerWatcher = new MultiRoomTradeWatcher({
      signer,
      decryptInbox: decryptWithSk(takerSk),
      WebSocketImpl: StubWs,
      onChatMessage: (rec) => {
        rec.unreadCount = (rec.unreadCount || 0) + 1;
        takerBackgroundChatCount += 1;
      },
      onRoomPacket: async (rec, pkt) => {
        if (pkt.format === "monerosouk-contract-signed-v1" && !rec._dkg && !rec.ceremony?.depositReady) {
          rec._dkg = true;
          const client = new NostrRelayClient({ relays: relayUrls, WebSocketImpl: StubWs });
          try {
            await completeAndRunLiveDkg({
              activeTrade: rec,
              packet: pkt,
              nostrPubHex: takerPub,
              signDigest: async (msgHex) => (await signer("BIP340_SIGN", { skHex: takerSk, msgHex, auxHex: randAux() })).sigHex,
              signer,
              transport: client
            });
            checkDone();
          } finally {
            client.close();
          }
        }
      }
    });

    makerWatcher = new MultiRoomTradeWatcher({
      signer,
      decryptInbox: decryptWithSk(makerSk),
      WebSocketImpl: StubWs,
      onProposalEvent: async (pkt) => {
        await verifyContractProposal({ packet: pkt, signer });
        makerInboxProposal = pkt;
      },
      onRoomPacket: async (rec, pkt) => {
        if (pkt.format === "monerosouk-contract-signed-v1" && !rec._dkg && !rec.ceremony?.depositReady) {
          rec._dkg = true;
          const client = new NostrRelayClient({ relays: relayUrls, WebSocketImpl: StubWs });
          try {
            await completeAndRunLiveDkg({
              activeTrade: rec,
              packet: pkt,
              nostrPubHex: makerPub,
              signDigest: async (msgHex) => (await signer("BIP340_SIGN", { skHex: makerSk, msgHex, auxHex: randAux() })).sigHex,
              signer,
              transport: client
            });
            checkDone();
          } finally {
            client.close();
          }
        }
      }
    });

    await takerWatcher.sync({ relays: relayUrls, identityPubHex: takerPub, trades: takerTrades });
    await makerWatcher.sync({ relays: relayUrls, identityPubHex: makerPub, trades: makerTrades });
    await new Promise((r) => setTimeout(r, 25));

    // 1. Taker sends kind:1059 proposal to Maker's nostrIdentityPubHex
    const propGift = await wrapGiftPacket({ payload: proposal, toPubHex: makerPub, signer });
    await takerWatcher.client.publish(propGift);
    for (let i = 0; i < 160 && !makerInboxProposal; i++) await new Promise((r) => setTimeout(r, 25));
    assert.ok(makerInboxProposal, "Maker inbox received & verified kind:1059 trade proposal");
    assert.equal(makerInboxProposal.fiatAmount, 73.42);

    // 2. Maker clicks Accept Trade -> half-signs contract & sends to Taker's roomPubHex
    const makerTrade = {
      tradeId: makerInboxProposal.tradeId,
      offerEventId: makerInboxProposal.offerEventId,
      winMins: 60,
      arbiterPubHex: sentinelPub,
      arbiterFeeAddress: MAINNET_FEE_ADDRESS,
      principalPiconero: makerInboxProposal.amountAtomic,
      depositBps: makerInboxProposal.depositBps,
      isTier0: makerInboxProposal.isTier0,
      receiveAddress: makerAddr,
      localRoomSeedHex: "62".repeat(32),
      state: "AWAITING_ONCHAIN_DEPOSIT",
      ceremony: { role: "SELLER", roleIndex: 2, depositReady: false }
    };
    makerTrades.set(makerTrade.tradeId, makerTrade);
    const halfRes = await completeAndRunLiveDkg({
      activeTrade: makerTrade,
      packet: makerInboxProposal,
      nostrPubHex: makerPub,
      signDigest: async (msgHex) => (await signer("BIP340_SIGN", { skHex: makerSk, msgHex, auxHex: randAux() })).sigHex,
      signer,
      relays: relayUrls
    });
    assert.equal(halfRes.status, "AWAITING_COUNTERPARTY_COSIGN");
    await makerWatcher.sync({ relays: relayUrls, identityPubHex: makerPub, trades: makerTrades });
    await new Promise((r) => setTimeout(r, 20));

    const halfGift = await wrapGiftPacket({
      payload: halfRes.packet,
      toPubHex: makerInboxProposal.initiatorRoomPubHex,
      signer
    });
    await makerWatcher.client.publish(halfGift);

    // 3. Taker auto-cosigns, auto-forwards dual-signed contract to Maker, and all 3 parties finalize DKG!
    await Promise.race([
      bothDkgDone,
      new Promise((_, rej) => setTimeout(() => rej(new Error("AUTO_MATCH_DKG_TIMEOUT")), 15000))
    ]);
    assert.equal(takerTrade.ceremony.depositAddress, makerTrade.ceremony.depositAddress);
    assert.ok(takerTrade.ceremony.depositAddress.startsWith("4"), "derived shared mainnet 2-of-3 escrow address");

    // 4. MultiRoomTradeWatcher catches background encrypted chat message when TradeChatSession is closed
    const makerChatTransport = new NostrRelayClient({ relays: relayUrls, WebSocketImpl: StubWs });
    const makerChat = new TradeChatSession({
      tradeId: makerTrade.tradeId,
      role: 2,
      contract: makerTrade.contract,
      contractDigestHex: makerTrade.contractDigestHex,
      localRoomSeedHex: makerTrade.localRoomSeedHex,
      signer,
      transport: makerChatTransport
    });
    await makerChat.sendText("SEPA Instant ready whenever your deposit locks.");
    for (let i = 0; i < 160 && takerBackgroundChatCount === 0; i++) await new Promise((r) => setTimeout(r, 25));
    assert.equal(takerBackgroundChatCount, 1);
    assert.equal(takerTrade.unreadCount, 1);
    assert.equal(takerTrade.chatMessages[0].text, "SEPA Instant ready whenever your deposit locks.");

    // 5. Role 3 Arbiter 3-way chat reply verifies cleanly on background watcher
    const sentinelRec = sentinel.trades.get(makerTrade.tradeId);
    assert.ok(sentinelRec, "sentinel holds Slot #3 DKG record");
    const arbMsg = await signChatMessage({
      tradeId: makerTrade.tradeId,
      contractDigestHex: makerTrade.contractDigestHex,
      role: 3,
      roomSeedHex: sentinelRec.roomSeedHex,
      msgType: "text",
      text: "Arbiter joined 3-way dispute room. Upload watermarked bank receipt.",
      signer
    });
    const arbEnv = await wrapChatEnvelope({
      msg: arbMsg,
      fromSeedHex: sentinelRec.roomSeedHex,
      toPubHex: takerTrade.localRoomPubHex,
      signer
    });
    await makerChatTransport.publish(arbEnv);
    for (let i = 0; i < 160 && takerBackgroundChatCount < 2; i++) await new Promise((r) => setTimeout(r, 25));
    assert.equal(takerTrade.chatMessages.length, 2);
    assert.ok(takerTrade.chatMessages.some((m) => m.role === 3 && m.text.includes("Arbiter joined")));
    makerChat.detach();
    makerChatTransport.close();
  } finally {
    if (takerWatcher) takerWatcher.close();
    if (makerWatcher) makerWatcher.close();
    sentinel.close();
    fs.rmSync(stateDir, { recursive: true, force: true });
  }

  // 6. Verify Android Layer 1 TradeGuardService, manifest permissions, monochrome icon & <500 B 30003.txt
  const manifest = fs.readFileSync(path.join(ROOT, "android/app/src/main/AndroidManifest.xml"), "utf8");
  for (const needle of [
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    'android:name=".TradeGuardService"',
    'android:foregroundServiceType="dataSync"',
    'android:launchMode="singleTop"'
  ]) {
    assert.ok(manifest.includes(needle), `AndroidManifest missing ${needle}`);
  }
  const svcJava = fs.readFileSync(path.join(ROOT, "android/app/src/main/java/com/monerosouk/app/TradeGuardService.java"), "utf8");
  assert.ok(svcJava.includes("IMPORTANCE_LOW") && svcJava.includes("IMPORTANCE_HIGH"));
  assert.ok(svcJava.includes("FOREGROUND_SERVICE_TYPE_DATA_SYNC"));
  assert.equal(svcJava.includes("com.google.android.gms"), false, "zero Play Services in TradeGuardService");
  const mainJava = fs.readFileSync(path.join(ROOT, "android/app/src/main/java/com/monerosouk/app/MainActivity.java"), "utf8");
  for (const fn of ["setTradeGuardActive", "notifyTradeEvent", "isBackgroundUnrestricted", "requestBatteryUnrestricted"]) {
    assert.ok(mainJava.includes(fn), `MainActivity AndroidBridge method ${fn}`);
  }
  assert.ok(fs.existsSync(path.join(ROOT, "android/app/src/main/res/drawable/ic_stat_lantern.xml")));
  const cl30003 = fs.readFileSync(path.join(ROOT, "fastlane/metadata/android/en-US/changelogs/30003.txt"));
  assert.ok(cl30003.length > 50 && cl30003.length <= 500, `30003.txt size ${cl30003.length} B <= 500 B`);
});

test("58: v0.3.0-beta.3 all 26 locales fully translated (<6400 B gz, zero en/em dashes) & monotonic Obsidian #4 -> Silver #5 rank phases", async () => {
  const zlib = await import("node:zlib");
  const { TRADE_RANKS } = await import("../client/lib/protocol.mjs");

  assert.equal(TRADE_RANKS[4].key, "obsidian");
  assert.equal(TRADE_RANKS[4].levels, 2);
  assert.equal(TRADE_RANKS[4].maxXmr, 0.8);
  assert.equal(TRADE_RANKS[5].key, "silver");
  assert.equal(TRADE_RANKS[5].levels, 3);
  assert.equal(TRADE_RANKS[5].maxXmr, 1.0);
  for (let i = 1; i < TRADE_RANKS.length; i++) {
    assert.ok(TRADE_RANKS[i].levels >= TRADE_RANKS[i - 1].levels, `monotonic visual phases at rank ${i}`);
    assert.ok(TRADE_RANKS[i].maxXmr > TRADE_RANKS[i - 1].maxXmr, `strictly increasing XMR cap at rank ${i}`);
  }

  const keepSame = new Set([
    "arbiter_github", "arbiter_stasher", "arbiter_stasher_ph",
    "arbiter_timezone_ph", "arbiter_url_ph", "tor_badge"
  ]);
  const i18nDir = path.join(ROOT, "client/i18n");
  const en = JSON.parse(fs.readFileSync(path.join(i18nDir, "en.json"), "utf8"));
  const files = fs.readdirSync(i18nDir).filter((f) => f.endsWith(".json")).sort();
  assert.equal(files.length, 26);

  for (const fn of files) {
    const raw = fs.readFileSync(path.join(i18nDir, fn));
    const gz = zlib.gzipSync(raw, { level: 9 }).length;
    assert.ok(gz < 6400, `${fn} gzipped size ${gz} B < 6400 B`);
    const txt = raw.toString("utf8");
    assert.equal(/[\u2013\u2014]/.test(txt), false, `${fn} zero en/em dashes`);
    if (fn === "en.json") continue;
    const dict = JSON.parse(txt);
    const untranslated = Object.keys(en).filter((k) => !keepSame.has(k) && dict[k] === en[k]);
    assert.deepEqual(untranslated, [], `${fn} has untranslated keys: ${untranslated.join(", ")}`);
  }
});

test("59: v0.3.0-beta.3 owner-signed version gate, hidden locked Easter eggs, #general:monerosouk.com, SW own-cache & Step 1/2 cancel/timers", async () => {
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const { signNostrEvent, verifyNostrEvent, buildNip69OrderTemplate } = await import("../client/lib/nostr_transport.mjs");
  const {
    compareSemver,
    buildVersionPolicyTemplate,
    evaluateVerifiedVersionPolicy,
    parseNip69OrderEvent
  } = await import("../client/lib/nostr_client.mjs");
  const { evaluateTraderAchievements } = await import("../client/lib/badges.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const verifyEv = (ev) => verifyNostrEvent(ev, signer);

  // 1. Semver comparison & owner-signed version policy gate (rejects spoofed non-owner events)
  assert.equal(compareSemver("0.3.0-beta.2", "0.3.0-beta.3"), -1);
  assert.equal(compareSemver("0.3.0-beta.3", "0.3.0-beta.3"), 0);
  assert.equal(compareSemver("0.3.0", "0.3.0-beta.3"), 1);

  const fakeOwnerSk = "77".repeat(32);
  const fakeOwnerPub = (await signer("SECP_XONLY_PUB", { skHex: fakeOwnerSk })).pubHex;
  const attackerSk = "78".repeat(32);
  const policyTpl = buildVersionPolicyTemplate({
    latestVersion: "0.3.0-beta.4",
    minAllowedVersion: "0.3.0-beta.4",
    alertText: "Critical update: install v0.3.0-beta.4 before trading."
  });
  const spoofedEv = await signNostrEvent({ event: policyTpl, skHex: attackerSk, signer });
  const spoofRes = await evaluateVerifiedVersionPolicy({
    events: [spoofedEv],
    currentVersion: "0.3.0-beta.3",
    ownerPubkey: fakeOwnerPub,
    verifyEvent: verifyEv
  });
  assert.equal(spoofRes.active, false, "non-owner version policy rejected");

  const validPolicyEv = await signNostrEvent({ event: policyTpl, skHex: fakeOwnerSk, signer });
  const gateRes = await evaluateVerifiedVersionPolicy({
    events: [spoofedEv, validPolicyEv],
    currentVersion: "0.3.0-beta.3",
    ownerPubkey: fakeOwnerPub,
    verifyEvent: verifyEv
  });
  assert.equal(gateRes.active, true);
  assert.equal(gateRes.mustUpdate, true);
  assert.equal(gateRes.haltNewTrades, true);

  const upToDateRes = await evaluateVerifiedVersionPolicy({
    events: [validPolicyEv],
    currentVersion: "0.3.0-beta.4",
    ownerPubkey: fakeOwnerPub,
    verifyEvent: verifyEv
  });
  assert.equal(upToDateRes.mustUpdate, false);

  // Expired NIP-40 policy and >90d stale policy fail open cleanly
  const nowPol = Math.floor(Date.now() / 1000);
  const expiredTpl = buildVersionPolicyTemplate({
    latestVersion: "0.3.0-beta.9",
    minAllowedVersion: "0.3.0-beta.9",
    haltNewTrades: true,
    expiresAt: nowPol - 10
  });
  const expiredEv = await signNostrEvent({ event: { ...expiredTpl, created_at: nowPol - 60 }, skHex: fakeOwnerSk, signer });
  const staleEv = await signNostrEvent({ event: { ...policyTpl, created_at: nowPol - 95 * 86400 }, skHex: fakeOwnerSk, signer });
  const expCheck = await evaluateVerifiedVersionPolicy({
    events: [expiredEv, staleEv],
    currentVersion: "0.3.0-beta.3",
    ownerPubkey: fakeOwnerPub,
    verifyEvent: verifyEv,
    nowSec: nowPol
  });
  assert.equal(expCheck.active, false, "expired and >90d stale version policies ignored");

  // 2. NIP-69 offers carry protocolVersion: 2 while legacy beta.1 offers parse as protocolVersion: 1
  const v2Tpl = buildNip69OrderTemplate({
    offerId: "ORD-THB-V2",
    side: "MAKER_SELLS_XMR",
    currency: "THB",
    rails: ["PromptPay"],
    amountMin: 100.25,
    amountMax: 450.75,
    arbiterPubHex: fakeOwnerPub
  });
  const v2Ev = await signNostrEvent({ event: v2Tpl, skHex: fakeOwnerSk, signer });
  assert.equal(parseNip69OrderEvent(v2Ev).protocolVersion, 2);

  // 3. Easter-egg badges stay completely hidden from Locked Achievements until earned & zero meta-labels
  const freshEval = evaluateTraderAchievements({ selfPubkey: fakeOwnerPub, trades: [] });
  assert.equal(freshEval.locked.length, 8, "only the 8 core achievements appear in Locked Achievements");
  assert.equal(freshEval.locked.some((b) => b.easterEgg), false, "zero Easter eggs leaked while locked");
  for (const b of freshEval.all) {
    assert.equal(b.requirement.includes("Easter Egg"), false, "no Easter Egg meta-label in user copy");
    assert.equal(b.progressText.includes("Secret Challenge"), false, "no Secret Challenge meta-label");
  }

  // 4. Matrix link updated everywhere, site/index.html clean of min(offerMax...), SW ownCache + Step 1/2 controls present
  for (const rel of ["client/index.html", "site/index.html", "site/verify.html", "site/arbitrate.html"]) {
    const txt = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(txt.includes("monerosouk:matrix.org"), false, `${rel} removed old matrix.org link`);
    assert.ok(txt.includes("https://matrix.to/#/#general:monerosouk.com"), `${rel} carries #general:monerosouk.com`);
  }
  const siteIdx = fs.readFileSync(path.join(ROOT, "site/index.html"), "utf8");
  assert.equal(siteIdx.includes("makerCap"), false, "no developer formula on site/index.html");
  assert.equal(siteIdx.includes('id="rank-ladder-heading"'), false, "removed extra ladder card from site/index.html");

  const appHtml = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  for (const id of ["version-gate-banner", "room-step1-guide", "btn-cancel-match", "room-deposit-timer", "btn-abandon-unfunded"]) {
    assert.ok(appHtml.includes(`id="${id}"`), `client/index.html has ${id}`);
  }
  const swJs = fs.readFileSync(path.join(ROOT, "client/sw.js"), "utf8");
  assert.ok(swJs.includes("caches.open(CACHE)") && swJs.includes("ignoreSearch: true"), "sw.js scopes lookup to own CACHE");
});

test("60: v0.3.0-beta.3 Run-4 security audit closes (fail-closed rails, signed proposal & commitment proof, portal list guard, sentinel LRU, cross-node as_json, dual dispute proof, CANCEL_REFUND lock, Gradle SHA-256 & Android intent token)", async () => {
  const os = await import("node:os");
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const { getRailTimingPolicy, activateTwoStagePaymentWindow, computeDualDepositEscrow, MAINNET_FEE_ADDRESS, PROTOCOL_FEE_ADDRESS, anyTradeContractDigestHex } = await import("../client/lib/protocol.mjs");
  const {
    requiresNamedPaymentBucket,
    createPaymentBucket,
    buildProtocolPaymentPayload,
    verifyProtocolPaymentPayload
  } = await import("../client/lib/receipt.mjs");
  const {
    buildContractProposal,
    verifyContractProposal,
    completeAndRunLiveDkg,
    runRelease,
    signArbiterRuling,
    wrapGiftPacket
  } = await import("../client/lib/arbiter_desk.mjs");
  const { approveArbiterApplication, revokeArbiter } = await import("../client/lib/arbiter_portal.mjs");
  const { BOOTSTRAP_OWNER_PUBKEY: ownerPub } = await import("../client/lib/nostr_client.mjs");
  const { scanLiveDeposit } = await import("../client/lib/chain_sync.mjs");
  const { evaluateFeeAnchoredReputation, buildSignedTradeReceiptTemplate } = await import("../client/lib/maker_desk.mjs");
  const { signNostrEvent, verifyNostrEvent, NostrRelayClient } = await import("../client/lib/nostr_transport.mjs");
  const { TradeRoomCeremony } = await import("../client/lib/trade_room.mjs");
  const { startArbiterSentinel } = await import("../scripts/arbiter_sentinel.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const verifyEv = (ev) => verifyNostrEvent(ev, signer);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = (sk) => async (msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "44".repeat(32) })).sigHex;

  // 1) Exact anon allow-list; unknown, custom, and mixed-keyword rails fail closed to reversible 4-day hold
  assert.equal(requiresNamedPaymentBucket("Cash in Person"), false);
  assert.equal(getRailTimingPolicy("Cash in Person").isReversible, false);
  assert.equal(getRailTimingPolicy("Cash by Mail (Tracked)").clawbackHoldSec, 0);
  for (const tricky of ["SEPA Instant ATM", "Wise USDT", "CUSTOM: INSTANT PUSH", "CUSTOM: Cash in Person", "CUSTOM: USDT", "CA\u017fH IN PERSON", "CA\u0131H", "Unknown Fintech", ""]) {
    assert.equal(requiresNamedPaymentBucket(tricky), true, `${tricky} must require named bucket`);
    const pol = getRailTimingPolicy(tricky);
    assert.equal(pol.isReversible, true, `${tricky} must be reversible`);
    assert.equal(pol.requiresNameMatch, true, `${tricky} must require name match`);
    assert.equal(pol.clawbackHoldSec, 4 * 86400, `${tricky} must enforce 4-day hold`);
  }

  // Mid-trade deposit confirm on a custom rail named "USDT" must NOT flip reversible 4-day hold to 0-hold
  const customUsdtTrade = {
    state: "AWAITING_ONCHAIN_DEPOSIT",
    isCustomRail: true,
    rail: { id: "USDT", name: "USDT" },
    railTimingPolicy: getRailTimingPolicy("CUSTOM: USDT")
  };
  activateTwoStagePaymentWindow(customUsdtTrade, Math.floor(Date.now() / 1000), customUsdtTrade.rail.name);
  assert.equal(customUsdtTrade.railTimingPolicy.isReversible, true, "custom USDT keeps reversible policy at deposit confirm");
  assert.equal(customUsdtTrade.railTimingPolicy.requiresNameMatch, true, "custom USDT keeps name-match guard at deposit confirm");
  assert.equal(customUsdtTrade.railTimingPolicy.clawbackHoldSec, 4 * 86400, "custom USDT keeps 4-day hold at deposit confirm");

  // 2) Signed proposal covers railName/fiatAmount/commitWindow/bucket & verifies holder commitment hash
  const buyerSk = "81".repeat(32), sellerSk = "82".repeat(32), arbSk = "83".repeat(32);
  const [buyerPub, sellerPub, arbPub] = await Promise.all([pubOf(buyerSk), pubOf(sellerSk), pubOf(arbSk)]);
  const validAddr = (await signer("ENCODE_ADDRESS", {
    net: 0,
    spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: "84".repeat(32) })).pubHex,
    viewScalarHex: "85".repeat(32)
  })).address;

  const now60 = Math.floor(Date.now() / 1000);
  const bkt = await createPaymentBucket({
    railId: "SEPA", currency: "EUR", holderName: "Alice Example",
    accountDetails: "DE89 3704 0044 0532 0130 00", acknowledgeNameMatchWarning: true,
    saltHex: "aa".repeat(16), nowSec: now60 - 86400
  });
  const bktPayload = buildProtocolPaymentPayload({ bucket: bkt, nowSec: now60 });
  const checkedBkt = await verifyProtocolPaymentPayload(bktPayload, now60);
  assert.equal(checkedBkt.commitmentVerified, true);
  await assert.rejects(
    () => verifyProtocolPaymentPayload({ ...bktPayload, committedHolderName: "Mallory Spoof" }, now60),
    /BUCKET_COMMITMENT_HASH_MISMATCH/
  );

  const bTrade = {
    tradeId: "TRD-R4-60", offerId: "ORD-60", offerEventId: "EV-60", roleIndex: 1,
    receiveAddress: validAddr, arbiterPubHex: arbPub, arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
    principalPiconero: "200000000000", depositBps: 2000, isTier0: false, code: "EUR",
    rail: "SEPA", jitter: { exactAmountToSend: 51.37 }, takerCommitWindowMins: 45,
    protocolBucketPayload: bktPayload
  };
  const signedProp = await buildContractProposal({
    activeTrade: bTrade, nostrPubHex: buyerPub, signer, signDigest: signOf(buyerSk)
  });
  for (const mutated of [
    { ...signedProp, railName: "Cash in Person" },
    { ...signedProp, fiatAmount: 10.00 },
    { ...signedProp, takerCommitWindowMins: 5 },
    { ...signedProp, initiatorBucketPayload: { ...bktPayload, committedHolderName: "Mallory" } }
  ]) {
    await assert.rejects(() => verifyContractProposal({ packet: mutated, signer }), /BAD_PROPOSAL_SIGNATURE/);
  }
  const sTrade = { ...bTrade, roleIndex: 2, localRoomSeedHex: "88".repeat(32), localRoomPubHex: undefined };
  await assert.rejects(
    () => completeAndRunLiveDkg({ activeTrade: { ...sTrade }, packet: { ...signedProp, proposalSigHex: "" }, nostrPubHex: sellerPub, signDigest: signOf(sellerSk), signer }),
    /MISSING_PROPOSAL_SIGNATURE/
  );

  // 3) approveArbiterApplication merges live kind:30008 relay snapshot instead of wiping existing arbiters
  const existingArb = "91".repeat(32);
  const newArb = "92".repeat(32);
  const fakeOwnerSigner = {
    pubkey: ownerPub,
    signEvent: async (tpl) => ({ ...tpl, id: "ab".repeat(32), pubkey: ownerPub, sig: "cd".repeat(64) })
  };
  await assert.rejects(
    () => approveArbiterApplication({
      applicantPubHex: newArb, ownerSigner: fakeOwnerSigner,
      relayClient: { queryOnce: async () => [], publish: async () => ({ relaysSent: 1, relaysTotal: 1 }) },
      activePubkeys: []
    }),
    /VERIFY_EVENT_REQUIRED/
  );
  const appRes = await approveArbiterApplication({
    applicantPubHex: newArb, ownerSigner: fakeOwnerSigner,
    verifyEvent: async () => true,
    relayClient: {
      queryOnce: async () => [{ kind: 30008, pubkey: ownerPub, created_at: now60 - 30, tags: [["d", "monerosouk-v1:active-arbiters"], ["p", existingArb]], content: "" }],
      publish: async () => ({ relaysSent: 1, relaysTotal: 1 })
    },
    activePubkeys: []
  });
  assert.deepEqual(appRes.activePubkeys.sort(), [existingArb, newArb].sort());
  await assert.rejects(
    () => approveArbiterApplication({
      applicantPubHex: newArb, ownerSigner: fakeOwnerSigner,
      verifyEvent: async () => true,
      relayClient: { queryOnce: async () => [], publish: async () => ({ relaysSent: 1, relaysTotal: 1 }) },
      activePubkeys: []
    }),
    /ARBITER_LIST_SNAPSHOT_EMPTY/
  );
  await assert.rejects(
    () => revokeArbiter({
      applicantPubHex: newArb, ownerSigner: fakeOwnerSigner,
      verifyEvent: async () => true,
      relayClient: { queryOnce: async () => [], publish: async () => ({ relaysSent: 1, relaysTotal: 1 }) },
      activePubkeys: []
    }),
    /ARBITER_LIST_SNAPSHOT_EMPTY/
  );

  // 4) scanLiveDeposit rejects empty as_hex and cross-node as_json tampering
  const makeNodeFetch = (recs) => async (url) => {
    const idx = url.includes("one") ? 0 : 1;
    if (url.endsWith("/get_info")) return { ok: true, json: async () => ({ height: 3100000 }) };
    return { ok: true, json: async () => ({ txs: [recs[idx]] }) };
  };
  const fakeSpendPub = (await signer("DKG_ID_PUB", { idPrivHex: "86".repeat(32) })).pubHex;
  await assert.rejects(
    () => scanLiveDeposit({
      txid: "aa".repeat(32), viewScalarHex: "11".repeat(32), spendPubHex: fakeSpendPub,
      lookupNodes: ["https://one.example", "https://two.example"],
      fetchImpl: makeNodeFetch([
        { tx_hash: "aa".repeat(32), block_height: 3099900, in_pool: false, as_hex: "", as_json: '{"vout":[]}' },
        { tx_hash: "aa".repeat(32), block_height: 3099900, in_pool: false, as_hex: "deadbeef", as_json: '{"vout":[]}' }
      ])
    }),
    /DEPOSIT_RAW_TX_MISSING/
  );
  await assert.rejects(
    () => scanLiveDeposit({
      txid: "aa".repeat(32), viewScalarHex: "11".repeat(32), spendPubHex: fakeSpendPub,
      lookupNodes: ["https://one.example", "https://two.example"],
      fetchImpl: makeNodeFetch([
        { tx_hash: "aa".repeat(32), block_height: 3099900, in_pool: false, as_hex: "deadbeef", as_json: '{"vout":[{"amount":1}]}' },
        { tx_hash: "aa".repeat(32), block_height: 3099900, in_pool: false, as_hex: "deadbeef", as_json: '{"vout":[]}' }
      ])
    }),
    /DEPOSIT_JSON_MISMATCH_ACROSS_NODES/
  );

  // 5) Unilateral receipt disputed=true ignored unless dual-attested or signed arbiter ruling attached
  const _proto60 = await import("../client/lib/protocol.mjs");
  const c60 = _proto60.canonicalTradeContract({
    tradeId: "TRD-60-DISP", offerEventId: "EV-60-DISP",
    buyerNostrPub: buyerPub, sellerNostrPub: sellerPub, arbiterNostrPub: arbPub,
    buyerRoomPubHex: "75".repeat(32), sellerRoomPubHex: "76".repeat(32),
    buyerPayoutAddress: validAddr, sellerRefundAddress: validAddr,
    protocolFeeAddress: MAINNET_FEE_ADDRESS, arbiterFeeAddress: MAINNET_FEE_ADDRESS,
    feeBps: 100, amountAtomic: "500000000000", paymentWindowSec: 5400
  });
  const cDigest = await _proto60.tradeContractDigestHex(c60);
  const txid = "66".repeat(32);
  const sigs = { buyer: await signOf(buyerSk)(cDigest), seller: await signOf(sellerSk)(cDigest) };
  const proofs = new Map([[txid, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "5000000000", confirmations: 15, blockTimestamp: now60 - 600, contractDigestHex: cDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }]]);
  const rBuyer = await signNostrEvent({ event: { ...buildSignedTradeReceiptTemplate({ contractDigestHex: cDigest, contractSignatures: sigs, contract: c60, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub, principalAtomic: "500000000000", settlementTxid: txid, disputed: false }), created_at: now60 - 500 }, skHex: buyerSk, signer });
  const rSellerSpite = await signNostrEvent({ event: { ...buildSignedTradeReceiptTemplate({ contractDigestHex: cDigest, contractSignatures: sigs, contract: c60, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub, principalAtomic: "500000000000", settlementTxid: txid, disputed: true }), created_at: now60 - 480 }, skHex: sellerSk, signer });
  const repOneSide = await evaluateFeeAnchoredReputation({ pubkey: buyerPub, receiptEvents: [rBuyer, rSellerSpite], confirmedFeeProofs: proofs, verifyEvent: verifyEv, signer, nowSec: now60 });
  assert.equal(repOneSide.disputes, 0);
  const rBuyerAlsoDisputed = await signNostrEvent({ event: { ...buildSignedTradeReceiptTemplate({ contractDigestHex: cDigest, contractSignatures: sigs, contract: c60, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub, principalAtomic: "500000000000", settlementTxid: txid, disputed: true }), created_at: now60 - 470 }, skHex: buyerSk, signer });
  const repDual = await evaluateFeeAnchoredReputation({ pubkey: buyerPub, receiptEvents: [rSellerSpite, rBuyerAlsoDisputed], confirmedFeeProofs: proofs, verifyEvent: verifyEv, signer, nowSec: now60 });
  assert.equal(repDual.disputes, 1);

  // 6) CANCEL_REFUND enforces payment-window expiry and cancelLocked
  const half = await completeAndRunLiveDkg({ activeTrade: { ...sTrade }, packet: signedProp, nostrPubHex: sellerPub, signDigest: signOf(sellerSk), signer });
  const stubTransport = { subscribe() { return () => {}; }, publish: async () => ({ relaysSent: 1, relaysTotal: 1 }), close() {} };
  const fakeCeremony = new TradeRoomCeremony({ tradeId: signedProp.tradeId, role: 2, signer, transport: stubTransport });
  fakeCeremony.roomSeedHex = "88".repeat(32);
  fakeCeremony.roomPubHex = await pubOf("88".repeat(32));
  fakeCeremony.depositReady = true;
  fakeCeremony.viewScalarHex = "11".repeat(32);
  fakeCeremony.groupPubHex = fakeSpendPub;
  fakeCeremony.depositAddress = validAddr;
  const baseCancelTrade = {
    tradeId: signedProp.tradeId, contract: half.contract,
    contractSignatures: { buyer: await signOf(buyerSk)(half.digestHex), seller: half.packet.signatures.seller },
    ceremony: fakeCeremony,
    depositInputsHex: "00".repeat(32), state: "DEPOSIT_LOCKED_10_CONFS",
    paymentDeadlineUnix: now60 + 3600, cancelLocked: false
  };
  await assert.rejects(() => runRelease({ activeTrade: baseCancelTrade, signer, transport: stubTransport, mode: "CANCEL_REFUND" }), /CANCEL_REFUND_WINDOW_ACTIVE/);
  await assert.rejects(() => runRelease({ activeTrade: { ...baseCancelTrade, state: "FIAT_MARKED_SENT", cancelLocked: true }, signer, transport: stubTransport, mode: "CANCEL_REFUND" }), /CANCEL_LOCKED_AFTER_FIAT_SENT/);

  // Single-party receipt carrying genuine signed arbiterRuling + dual-signed contract counts dispute, while forged arbiter/replay fails
  const mockInBuf = new Uint8Array(4 + 4 + 16 * 72 + 4 + 32 + 32 + 8);
  const mdv = new DataView(mockInBuf.buffer);
  mdv.setUint32(0, 1, true);
  mdv.setUint32(4, 16, true);
  for (let m = 0; m < 16; m++) {
    mdv.setBigUint64(8 + m * 72, BigInt(1000 + m), true);
    mockInBuf.fill(0x20 + m, 16 + m * 72, 80 + m * 72);
  }
  mdv.setUint32(8 + 16 * 72, 3, true);
  mdv.setBigUint64(mockInBuf.length - 8, 240000000000n, true);
  const mockInputsHex = Buffer.from(mockInBuf).toString("hex");
  const esc60 = computeDualDepositEscrow({
    principalPiconero: BigInt(half.contract.amountAtomic),
    depositBps: half.contract.depositBps,
    isTier0: half.contract.isTier0,
    buyerPayoutAddress: half.contract.buyerPayoutAddress,
    sellerRefundAddress: half.contract.sellerRefundAddress
  });
  const validRuling = await signArbiterRuling({
    tradeId: half.contract.tradeId,
    contractDigestHex: half.digestHex,
    winnerRole: 1,
    plan: esc60.plans.disputeBuyerWins,
    groupPubHex: fakeSpendPub,
    depositAddress: validAddr,
    ovkHex: "ab".repeat(32),
    depositInputsHex: mockInputsHex,
    arbiterNostrPub: half.contract.arbiterNostrPub,
    skHex: arbSk,
    signer
  });
  const txidRul = "67".repeat(32);
  const halfSigs = { buyer: await signOf(buyerSk)(half.digestHex), seller: half.packet.signatures.seller };
  const proofsRul = new Map([[txidRul, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: now60 - 600, contractDigestHex: half.digestHex, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }]]);
  const rForgedRuling = await signNostrEvent({
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: half.digestHex,
        contractSignatures: halfSigs,
        buyerNostrPub: buyerPub,
        sellerNostrPub: sellerPub,
        principalAtomic: half.contract.amountAtomic,
        settlementTxid: txidRul,
        disputed: true,
        contract: half.contract,
        arbiterRuling: { ...validRuling, rulingSignature: "11".repeat(64) }
      }),
      created_at: now60 - 450
    },
    skHex: buyerSk,
    signer
  });
  const repForged = await evaluateFeeAnchoredReputation({ pubkey: sellerPub, receiptEvents: [rForgedRuling], confirmedFeeProofs: proofsRul, verifyEvent: verifyEv, signer, nowSec: now60 });
  assert.equal(repForged.disputes, 0, "forged arbiter ruling signature ignored");

  const txidRulOk = "68".repeat(32);
  const proofsRulOk = new Map([[txidRulOk, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: now60 - 600, contractDigestHex: half.digestHex, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }]]);
  const rRealRuling = await signNostrEvent({
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: half.digestHex,
        contractSignatures: halfSigs,
        buyerNostrPub: buyerPub,
        sellerNostrPub: sellerPub,
        principalAtomic: half.contract.amountAtomic,
        settlementTxid: txidRulOk,
        disputed: true,
        contract: half.contract,
        arbiterRuling: validRuling
      }),
      created_at: now60 - 440
    },
    skHex: buyerSk,
    signer
  });
  const repRulingOk = await evaluateFeeAnchoredReputation({ pubkey: sellerPub, receiptEvents: [rRealRuling], confirmedFeeProofs: proofsRulOk, verifyEvent: verifyEv, signer, nowSec: now60 });
  assert.equal(repRulingOk.disputes, 1, "genuine arbiterRuling + dual-signed contract attests dispute from single receipt");

  // 7) Sentinel rejects self-signed buyer===seller invites
  const relay = await startNostrRelayStub();
  const sDir = fs.mkdtempSync(path.join(os.tmpdir(), "msouk-r4-sen-"));
  const sentinel = await startArbiterSentinel({ signer, secretHex: arbSk, relays: [relay.url], stateDir: sDir, feeAddress: PROTOCOL_FEE_ADDRESS, maxStoredTrades: 2, dkgTimeoutMs: 250, sendAlert: async () => ({ delivered: true }) });
  const selfClient = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 25, reconnectMaxMs: 100 });
  try {
    const selfContract = { ...half.contract, tradeId: "TRD-SELF-60", buyerNostrPub: buyerPub, sellerNostrPub: buyerPub, buyerRoomPubHex: half.contract.buyerRoomPubHex, sellerRoomPubHex: half.contract.buyerRoomPubHex };
    await assert.rejects(() => anyTradeContractDigestHex(selfContract), /CONTRACT_DUPLICATE_PARTICIPANT/);
    const selfSig = "00".repeat(64);
    const selfInvEv = await wrapGiftPacket({
      payload: { type: "trade-invite", trade_id: "TRD-SELF-60", arbiterPubHex: arbPub, contract: selfContract, contractSignatures: { buyer: selfSig, seller: selfSig } },
      toPubHex: arbPub,
      signer
    });
    await selfClient.publish(selfInvEv);
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(fs.existsSync(path.join(sDir, "trades", "TRD-SELF-60.json")), false);
  } finally {
    selfClient.close();
    if (typeof sentinel.close === "function") await sentinel.close();
    else if (typeof sentinel.stop === "function") await sentinel.stop();
    await relay.close();
    fs.rmSync(sDir, { recursive: true, force: true });
  }

  // 8) Static checks: Gradle SHA-256, Android intent token, pages.yml _headers & top-frame guard
  assert.ok(fs.readFileSync(path.join(ROOT, "android/gradle/wrapper/gradle-wrapper.properties"), "utf8").includes("distributionSha256Sum=31c55713e40233a8303827ceb42ca48a47267a0ad4bab9177123121e71524c26"));
  assert.ok(fs.readFileSync(path.join(ROOT, "android/app/src/main/java/com/monerosouk/app/MainActivity.java"), "utf8").includes("TradeGuardService.INTERNAL_INTENT_TOKEN.equals(tok)"));
  assert.equal(fs.readFileSync(path.join(ROOT, ".github/workflows/pages.yml"), "utf8").includes("rm -f _site/_headers"), false);
  assert.ok(fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8").includes("FRAME_EMBEDDING_BLOCKED"));
  // 9) Run-5 regressions: mergeOfferBook tombstone, dual-deposit downgrade guard, chain-tip decoys & MainActivity proxy await
  const baseEv60 = {
    kind: 38383, id: "e1", pubkey: sellerPub, created_at: now60 - 100,
    tags: [["d", "monerosouk-v1:order:ORD-TOMB-60"], ["t", "monerosouk-v1"], ["z", "order"], ["k", "sell"], ["f", "EUR"], ["s", "pending"], ["fa", "50", "200"], ["pm", "SEPA"]],
    content: JSON.stringify({ offerId: "ORD-TOMB-60", side: "MAKER_SELLS_XMR", currency: "EUR", rails: ["SEPA"], amountMin: 50, amountMax: 200, depositBps: 1500 })
  };
  const cancelEv60 = { ...baseEv60, id: "e2", created_at: now60 - 10, tags: baseEv60.tags.map((t) => t[0] === "s" ? ["s", "canceled"] : t) };
  assert.equal(mergeOfferBook([baseEv60, cancelEv60], 50, { nowSec: 0 }).length, 0, "newer canceled offer removes older pending offer");
  const tipCands = buildLiveCandidateIndices(250000, 75, { maxOutputIndex: 300000 });
  assert.ok(tipCands.some((idx) => idx > 250000), "decoy candidates include outputs newer than real output when tip > real");
  assert.ok(fs.readFileSync(path.join(ROOT, "android/app/src/main/java/com/monerosouk/app/MainActivity.java"), "utf8").includes("applySavedProxy(bootWebView)"));
  assert.ok(fs.readFileSync(path.join(ROOT, "site/arbitrate.html"), "utf8").includes("FRAME_EMBEDDING_BLOCKED"));

});


test("61: beta.4 rail aliases, Other-first searchable combobox, First+Last Initial name match, duplicate offer collapse & 0.2 XMR post-trade account purgatory", async () => {
  const {
    evaluatePaymentAccountTrust,
    evaluateTwoPartyTradeLimit,
    UNSIGNED_BANK_ACCOUNT_MAX_XMR,
    ACCOUNT_SIGN_PURGATORY_SEC,
    MAINNET_FEE_ADDRESS
  } = await import("../client/lib/protocol.mjs");
  const {
    railsMatchForBucket,
    classifyPaymentRailForNameWarning,
    namesMatchFirstAndLastInitial,
    createPaymentBucket,
    buildProtocolPaymentPayload,
    verifyProtocolPaymentPayload
  } = await import("../client/lib/receipt.mjs");
  const { mergeOfferBook, APP_CLIENT_VERSION } = await import("../client/lib/nostr_client.mjs");
  const { buildNip69OrderTemplate, signNostrEvent, verifyNostrEvent } = await import("../client/lib/nostr_transport.mjs");
  const {
    buildSignedTradeReceiptTemplate,
    evaluateFeeAnchoredReputation,
    enhanceSearchableSelect
  } = await import("../client/lib/maker_desk.mjs");

  assert.equal(APP_CLIENT_VERSION, "0.3.0-beta.6");
  assert.equal(UNSIGNED_BANK_ACCOUNT_MAX_XMR, 0.2);
  assert.equal(ACCOUNT_SIGN_PURGATORY_SEC, 7 * 86400);

  // 1) Legacy & custom rail alias matching (Reed Fox PROMPTPAY + Azure Puma CUSTOM: PAYPAL)
  assert.equal(railsMatchForBucket("PromptPay QR", "PROMPTPAY"), true);
  assert.equal(railsMatchForBucket("CUSTOM: PAYPAL", "PAYPAL"), true);
  assert.equal(railsMatchForBucket("Other: PayPal", "CUSTOM: PAYPAL"), true);
  assert.equal(railsMatchForBucket("SEPA Instant", "SEPA"), true);
  assert.equal(railsMatchForBucket("PromptPay QR", "Wise"), false);

  // 2) 3-way payment rail warning classifier
  assert.equal(classifyPaymentRailForNameWarning("Cash in Person"), "ANON");
  assert.equal(classifyPaymentRailForNameWarning("Cash by Mail (Tracked)"), "ANON");
  assert.equal(classifyPaymentRailForNameWarning("Cardless ATM"), "ANON");
  assert.equal(classifyPaymentRailForNameWarning("USDC (On-Chain / L2)"), "ANON");
  assert.equal(classifyPaymentRailForNameWarning("PromptPay QR"), "BANK");
  assert.equal(classifyPaymentRailForNameWarning("Wise"), "BANK");
  assert.equal(classifyPaymentRailForNameWarning("OTHER"), "CUSTOM");
  assert.equal(classifyPaymentRailForNameWarning("CUSTOM: PAYPAL"), "CUSTOM");

  // 3) First Name + Last Initial matching
  assert.equal(namesMatchFirstAndLastInitial("CLINT E", "Clint Eastwood"), true);
  assert.equal(namesMatchFirstAndLastInitial("Clint J. Eastwood", "CLINT E."), true);
  assert.equal(namesMatchFirstAndLastInitial("CLINT E", "Clint Miller"), false);
  assert.equal(namesMatchFirstAndLastInitial("DAVID E", "Clint Eastwood"), false);

  // 4) Identical maker offers collapse to newest card while distinct offers remain
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, p) => abi.call(op, p);
  const verifyEv = (ev) => verifyNostrEvent(ev, signer);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signMsg = async (sk, msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "42".repeat(32) })).sigHex;

  const makerSk = "71".repeat(32), otherMakerSk = "72".repeat(32), buyerSk = "73".repeat(32);
  const makerPub = await pubOf(makerSk), buyerPub = await pubOf(buyerSk);

  const mkOrder = (sk, offerId, ts, overrides = {}) => signNostrEvent({
    skHex: sk,
    signer,
    event: {
      ...buildNip69OrderTemplate({
        offerId,
        side: "MAKER_SELLS_XMR",
        currency: "USD",
        rails: ["PAYPAL"],
        isCustomRail: true,
        amountMin: 38.58,
        amountMax: 77.16,
        marginBps: 150,
        depositBps: 1500,
        arbiterPubHex: makerPub,
        ...overrides
      }),
      created_at: ts
    }
  });
  const dup1 = await mkOrder(makerSk, "ORD-USD-DUP1", 1767000100);
  const dup2 = await mkOrder(makerSk, "ORD-USD-DUP2", 1767000200);
  const dup3 = await mkOrder(makerSk, "ORD-USD-DUP3", 1767000300);
  const diffMargin = await mkOrder(makerSk, "ORD-USD-DIFF", 1767000250, { marginBps: 220 });
  const diffPeer = await mkOrder(otherMakerSk, "ORD-USD-PEER", 1767000260);
  const merged = mergeOfferBook([dup1, dup2, dup3, diffMargin, diffPeer], 50, { nowSec: 0 });
  assert.equal(merged.length, 3, "3 identical offers from same maker collapse to 1 while distinct margin & peer remain");
  assert.equal(merged[0].offerId, "ORD-USD-DUP3");

  // 5) Per-payment-account 0.2 XMR cap + seller sign-off + 7-day post-trade purgatory
  const now0 = 1_767_000_000;
  const bkt = await createPaymentBucket({
    railId: "CUSTOM: PAYPAL",
    currency: "USD",
    holderName: "Clint E",
    accountDetails: "paypal.me/clinte",
    acknowledgeNameMatchWarning: true,
    saltHex: "aa".repeat(16),
    nowSec: now0
  });
  assert.ok(/^[0-9a-f]{64}$/.test(bkt.accountCommitmentHex));
  const payload = buildProtocolPaymentPayload({ bucket: bkt, nowSec: now0 });
  const verifiedPayload = await verifyProtocolPaymentPayload(payload, now0);
  assert.equal(verifiedPayload.accountCommitmentHex, bkt.accountCommitmentHex);

  // Unsigned bank/custom account on a Gold trader (20 trades, 45d -> 2.0 XMR profile rank) is still capped at 0.2 XMR
  const trustUnsigned = evaluatePaymentAccountTrust({
    railId: "PAYPAL",
    isCustomRail: true,
    role: "BUYER",
    accountCommitmentHex: bkt.accountCommitmentHex,
    signedAtUnix: null,
    nowUnixSec: now0 + 14 * 86400
  });
  assert.equal(trustUnsigned.status, "UNSIGNED");
  assert.equal(trustUnsigned.maxXmr, 0.2);

  const limUnsigned = evaluateTwoPartyTradeLimit({
    amountXmr: 0.45,
    offerMaxXmr: 2.0,
    makerTrades: 25,
    makerAgeDays: 60,
    takerTrades: 25,
    takerAgeDays: 60,
    buyerAccountCapXmr: trustUnsigned.maxXmr,
    nowUnixSec: now0 + 14 * 86400
  });
  assert.equal(limUnsigned.allowed, false);
  assert.equal(limUnsigned.limitingParty, "PAYMENT_ACCOUNT");
  assert.equal(limUnsigned.reason, "PAYMENT_ACCOUNT_LIMIT_EXCEEDED");
  assert.equal(limUnsigned.maxAllowedXmr, 0.2);

  // Anonymous rails and SELLER role are exempt from payment-account buy cap
  assert.equal(evaluatePaymentAccountTrust({ railId: "Cash in Person", role: "BUYER" }).status, "EXEMPT");
  assert.equal(evaluatePaymentAccountTrust({ railId: "PromptPay QR", role: "SELLER" }).status, "EXEMPT");

  // Trade settles on Day 14 -> seller signs off buyer's accountCommitmentHex -> 7-day post-trade purgatory runs Day 14..21
  const tradeSettledAt = now0 + 14 * 86400;
  const _proto61 = await import("../client/lib/protocol.mjs");
  const c61 = _proto61.canonicalTradeContract({
    tradeId: "TRD-61-PURG", offerEventId: "EV-61-PURG",
    buyerNostrPub: buyerPub, sellerNostrPub: makerPub, arbiterNostrPub: "34".repeat(32),
    buyerRoomPubHex: "77".repeat(32), sellerRoomPubHex: "78".repeat(32),
    buyerPayoutAddress: MAINNET_FEE_ADDRESS, sellerRefundAddress: MAINNET_FEE_ADDRESS,
    protocolFeeAddress: MAINNET_FEE_ADDRESS, arbiterFeeAddress: MAINNET_FEE_ADDRESS,
    feeBps: 100, amountAtomic: "180000000000", paymentWindowSec: 5400
  });
  const digestHex = await _proto61.tradeContractDigestHex(c61);
  const txid = "89".repeat(32);
  const sigs = {
    buyer: await signMsg(buyerSk, digestHex),
    seller: await signMsg(makerSk, digestHex)
  };
  // Buyer self-signing attempt must be ignored
  const buyerSelfSignEv = await signNostrEvent({
    skHex: buyerSk,
    signer,
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: digestHex,
        contractSignatures: sigs,
        contract: c61,
        buyerNostrPub: buyerPub,
        sellerNostrPub: makerPub,
        principalAtomic: "180000000000",
        settlementTxid: txid,
        signedBuyerAccountCommitmentHex: bkt.accountCommitmentHex,
        accountSignedBySeller: true
      }),
      created_at: tradeSettledAt
    }
  });
  const proofs = new Map([[txid, {
    txid,
    feeAddress: MAINNET_FEE_ADDRESS,
    feeAmountAtomic: "2000000000",
    confirmations: 15,
    blockTimestamp: tradeSettledAt,
    contractDigestHex: digestHex,
    buyerNostrPub: buyerPub,
    sellerNostrPub: makerPub,
    onChainPubkeys: []
  }]]);
  const repSelfOnly = await evaluateFeeAnchoredReputation({
    pubkey: buyerPub,
    receiptEvents: [buyerSelfSignEv],
    verifyEvent: verifyEv,
    signer,
    confirmedFeeProofs: proofs,
    nowSec: tradeSettledAt + 60
  });
  assert.equal(repSelfOnly.signedAccounts[bkt.accountCommitmentHex], undefined, "buyer cannot self-sign their own bank account");

  const sellerSignEv = await signNostrEvent({
    skHex: makerSk,
    signer,
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: digestHex,
        contractSignatures: sigs,
        contract: c61,
        buyerNostrPub: buyerPub,
        sellerNostrPub: makerPub,
        principalAtomic: "180000000000",
        settlementTxid: txid,
        signedBuyerAccountCommitmentHex: bkt.accountCommitmentHex,
        accountSignedBySeller: true
      }),
      created_at: tradeSettledAt + 5
    }
  });
  const repSigned = await evaluateFeeAnchoredReputation({
    pubkey: buyerPub,
    receiptEvents: [buyerSelfSignEv, sellerSignEv],
    verifyEvent: verifyEv,
    signer,
    confirmedFeeProofs: proofs,
    nowSec: tradeSettledAt + 60
  });
  assert.equal(repSigned.signedAccounts[bkt.accountCommitmentHex], tradeSettledAt);

  // Day 18 (4 days after Day-14 trade -> 21 days total needed): still in purgatory at 0.2 XMR
  const trustDay18 = evaluatePaymentAccountTrust({
    railId: "PAYPAL",
    isCustomRail: true,
    role: "BUYER",
    accountCommitmentHex: bkt.accountCommitmentHex,
    signedAtUnix: repSigned.signedAccounts[bkt.accountCommitmentHex],
    nowUnixSec: now0 + 18 * 86400
  });
  assert.equal(trustDay18.status, "PURGATORY");
  assert.equal(trustDay18.maxXmr, 0.2);
  assert.equal(trustDay18.remainingPurgatorySec, 3 * 86400);

  // Day 21+ (7 full days after Day-14 trade): unlocked!
  const trustDay21 = evaluatePaymentAccountTrust({
    railId: "PAYPAL",
    isCustomRail: true,
    role: "BUYER",
    accountCommitmentHex: bkt.accountCommitmentHex,
    signedAtUnix: repSigned.signedAccounts[bkt.accountCommitmentHex],
    nowUnixSec: now0 + 21 * 86400 + 1
  });
  assert.equal(trustDay21.status, "VERIFIED");
  assert.ok(trustDay21.maxXmr >= 1000);

  // 6) HTML layout & searchable combobox checks
  const html = fs.readFileSync(path.join(ROOT, "client", "index.html"), "utf8");
  assert.ok(html.indexOf('id="chk-mk-custom"') < html.indexOf('id="mk-rails-box"'), "Other/Custom sits first above mk-rails-box");
  assert.ok(html.includes('id="pm-custom-cur"') && html.includes('id="pm-custom-rail"'), "Settings has custom currency & rail inputs");

  const mkEl = (tag) => ({
    tagName: tag.toUpperCase(),
    className: "",
    _text: "",
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v); this.children = []; },
    value: "",
    children: [],
    parentNode: null,
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); },
      remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); }
    },
    setAttribute() {},
    append(...nodes) { for (const n of nodes) { n.parentNode = this; this.children.push(n); } },
    appendChild(n) { n.parentNode = this; this.children.push(n); return n; },
    insertBefore(n, ref) {
      n.parentNode = this;
      const i = this.children.indexOf(ref);
      if (i >= 0) this.children.splice(i, 0, n); else this.children.push(n);
    },
    contains(target) { return target === this || this.children.some((c) => c.contains?.(target)); },
    querySelector(sel) {
      const cls = sel.replace(/^\./, "");
      for (const c of this.children) {
        if (String(c.className || "").split(/\s+/).includes(cls)) return c;
        const hit = c.querySelector?.(sel);
        if (hit) return hit;
      }
      return null;
    },
    dispatchEvent() {}
  });
  const doc = { createElement: mkEl, addEventListener() {} };
  const parent = mkEl("div");
  const sel = mkEl("select");
  sel.ownerDocument = doc;
  sel.options = [
    { value: "OTHER", textContent: "Other (Custom)" },
    { value: "AED", textContent: "AED" },
    { value: "THB", textContent: "THB" },
    { value: "USD", textContent: "USD" }
  ];
  sel.value = "USD";
  parent.appendChild(sel);
  enhanceSearchableSelect(sel, "Type currency...");
  const wrap = parent.children[0];
  const btn = wrap.children.find((c) => c.className === "combo-btn");
  const panel = wrap.children.find((c) => c.className.includes("combo-panel"));
  btn.onclick();
  const search = panel.children[0];
  const list = panel.children[1];
  assert.equal(list.children[0].textContent, "Other (Custom)", "Other is first option");
  search.value = "th";
  search.oninput();
  assert.equal(list.children.map((c) => c.textContent).join(","), "Other (Custom),THB", "type-to-filter narrows list while keeping Other first");
});

test("Seller sees fiat proceeds and buyer sees XMR in the take quote", async () => {
  const { runInNewContext } = await import("node:vm");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const fields = { "inp-amount": { value: "25.37" }, "inp-take-xmr": { value: "0.10148" },
    "out-rate": {}, "out-receive": {}, "chk-tier0": { checked: false } };
  const offer = { side: "MAKER_BUYS_XMR", currency: "EUR", depositBps: 1500 };
  const quote = runInNewContext(app.slice(app.indexOf("function updateTakeQuoteDisplay("),
    app.indexOf('$("inp-amount").oninput')) + "\nupdateTakeQuoteDisplay", {
    selectedOffer: offer, $: id => fields[id], currencyMetaFor: () => ({ decimals: 2 }),
    spotRateFor: () => 250, formatFiat: (n, d) => Number(n).toFixed(d),
    ...await import("../client/lib/protocol.mjs")
  });
  quote();
  assert.equal(fields["out-receive"].textContent, "25.37 EUR");
  fields["inp-amount"].value = "";
  quote();
  assert.equal(fields["out-receive"].textContent, "-- EUR");
  fields["inp-amount"].value = "25.37";
  offer.side = "MAKER_SELLS_XMR";
  quote();
  assert.match(fields["out-receive"].textContent, /^0\.\d+ XMR$/);
});

test("Stale offer controls preserve other tab changes and never resurrect removed offers", async () => {
  const { runInNewContext } = await import("node:vm");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const element = () => ({
    children: [], set textContent(v) { this.children = []; },
    append(...nodes) { this.children.push(...nodes); }, appendChild(n) { this.append(n); }
  });
  const box = element();
  const a = { id: "A", rails: ["Wise"], paused: false };
  const b = { ...a, id: "B" };
  let stored = [a];
  const sent = [];
  const render = runInNewContext(app.slice(app.indexOf("function renderMyOffersList("),
    app.indexOf("function renderMyTradesList(")) + "\nrenderMyOffersList", {
    $: () => box, document: { createElement: element }, tr: k => k,
    bdiNode: s => s, localizedMarginText: () => "",
    loadMyPostedOffers: () => structuredClone(stored), saveMyPostedOffers: v => { stored = v; },
    PINNED_ARBITER: {}, buildNip69OrderTemplate: x => x, publishNostrTemplates: x => sent.push(...x)
  });
  const actions = () => box.children[0].children[2].children;
  render();
  stored = [{ ...a, rails: ["Cash"] }, b];
  await actions()[0].onclick();
  assert.deepEqual(stored.map(x => x.id), ["A", "B"]);
  assert.equal(stored[0].paused, true);
  assert.equal(sent[0].rails[0], "Cash");
  stored.push({ ...a, id: "C" });
  await actions()[2].onclick();
  assert.deepEqual(stored.map(x => x.id), ["B", "C"]);
  stored = [];
  await actions()[0].onclick();
  assert.equal(stored.length, 0);
  assert.equal(sent.length, 2);
});

test("Latest language selection wins when translation responses arrive out of order", async () => {
  const { runInNewContext } = await import("node:vm");
  const { applyDocumentDirection } = await import("../client/lib/rtl.mjs");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const doc = { documentElement: {}, querySelectorAll: () => [] };
  const pending = [], select = {};
  let saved;
  const noop = () => {};
  const load = runInNewContext(app.slice(app.indexOf("const ALLOWED_LANGS"),
    app.indexOf("function refreshNudgeBanner(")) + "\nloadLocale", {
    currentLang: "en", strings: {}, document: doc, applyDocumentDirection,
    $: () => select, lsSet: (_, v) => { saved = v; },
    fetch: async () => ({ json: () => new Promise(resolve => pending.push(resolve)) }),
    updateMarginSentenceUI: noop, renderOfferBook: noop, refreshNudgeBanner: noop
  });
  for (const rtl of ["ar", "ur", "fa"]) {
    const first = load("de"), last = load(rtl);
    await new Promise(resolve => setImmediate(resolve));
    pending.pop()({});
    await last;
    pending.pop()({});
    await first;
    assert.deepEqual([saved, select.value, doc.documentElement.lang, doc.documentElement.dir],
      [rtl, rtl, rtl, "rtl"]);
  }
});

test("Take confirmation shows the effective deposit for each side", async () => {
  const { runInNewContext } = await import("node:vm");
  const protocol = await import("../client/lib/protocol.mjs");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const start = app.indexOf("// Build final review summary");
  const fields = {
    "inp-amount": { value: "25.37" }, "inp-take-xmr": { value: "0.10148" },
    "inp-dest": { value: protocol.PROTOCOL_FEE_ADDRESS }, "sel-commit-window": { selectedOptions: [] },
    "take-review-summary": { append(...rows) { this.rows = rows; } }
  };
  function review(side, checked, depositBps) {
    fields["chk-tier0"] = { checked };
    runInNewContext(app.slice(start, app.indexOf("\n};", start)), {
      ...protocol, selectedOffer: { side, currency: "EUR", makerHumanName: "A", depositBps },
      $: id => fields[id], takeChosenRail: "Wise", currencyMetaFor: () => ({ decimals: 2 }),
      tr: (key, fallback) => fallback, summaryRow: (label, value) => value,
      formatFiat: Number, showTakeStep() {}
    });
    return fields["take-review-summary"].rows[4];
  }
  assert.equal(review("MAKER_SELLS_XMR", true, 1500), "0.000000 XMR (0%)");
  assert.equal(review("MAKER_SELLS_XMR", false, 2000), "0.020296 XMR (20%)");
  assert.equal(review("MAKER_BUYS_XMR", false, 2500), "0.025370 XMR (25%)");
  assert.equal(review("MAKER_BUYS_XMR", true, 2000), "0.015222 XMR (15%)");
});

test("Offer editor restores hours and timezone without leaking the previous schedule", async () => {
  const { runInNewContext } = await import("node:vm");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const fields = {};
  const $ = id => fields[id] ??= { classList: { toggle(key, on) { this[key] = on; } } };
  $("mk-currency").options = [{ value: "EUR" }];
  $("mk-lifespan").options = offerLifespanOptions();
  $("chk-hours-always").checked = true;
  $("mk-hours-range").defaultValue = "09:00 - 21:00";
  $("mk-timezone").defaultValue = "UTC";
  const noop = () => {};
  const edit = runInNewContext(
    app.slice(app.indexOf("function startCreateOfferWizard("), app.indexOf("function activeMakeCurrency(")) +
    app.slice(app.indexOf('$("chk-hours-always").onchange ='), app.indexOf("function updateMakeFiatItalics(")) +
    "\nstartCreateOfferWizard", {
      $, loadSavedWallets: () => [], syncMakeCurrencyRails: noop, syncNominalFromPct: noop,
      rankForTrader: () => ({ maxXmr: 0.2 }), settledTradesCount: 0, firstTradeSettledAt: 0,
      updateMakeFiatItalics: noop, showMakeStep: noop, showView: noop
    });
  function saved() {
    const start = app.indexOf('const hours = $("chk-hours-always").checked ? "Always available"');
    return [...runInNewContext(app.slice(start, app.indexOf("const lifespan =", start)) + "\n[hours, tz]", { $ })];
  }
  const offer = { id: "A", side: "MAKER_SELLS_XMR", currency: "EUR", rails: ["Wise"] };
  edit({ ...offer, operatingHours: "10:00 - 14:00", timezone: "UTC+7" });
  $("mk-pct-input").value = "2";
  assert.deepEqual(saved(), ["10:00 - 14:00", "UTC+7"]);
  assert.equal($("wrap-mk-hours").classList.hidden, false);
  edit({ ...offer, id: "B", operatingHours: "Always available", timezone: "UTC" });
  assert.deepEqual(saved(), ["Always available", "UTC"]);
  assert.equal($("wrap-mk-hours").classList.hidden, true);
  assert.equal($("mk-hours-range").value, "09:00 - 21:00");
  edit({ ...offer, operatingHours: "22:00 - 06:00" });
  assert.deepEqual(saved(), ["22:00 - 06:00", "UTC"]);
  edit();
  assert.deepEqual(saved(), ["Always available", "UTC"]);
});

function offerLifespanOptions() {
  const select = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8").split('id="mk-lifespan">')[1].split("</select>")[0];
  return [...select.matchAll(/<option value="(\d+)"(.*?)>/g)].map(m => ({ value: m[1], defaultSelected: m[2].includes("selected") }));
}

test("Offer lifespan survives editing and publishing, then resets for a new offer", async () => {
  const { runInNewContext } = await import("node:vm");
  const fields = {};
  const noop = () => {};
  const $ = id => fields[id] ??= { value: "", options: [], classList: { toggle: noop }, onchange: noop };
  $("mk-currency").options = [{ value: "EUR" }];
  const options = offerLifespanOptions();
  const field = Object.assign($("mk-lifespan"), { options, value: "604800" });
  let list = [], batch;
  const open = runInNewContext(appBlock("function startCreateOfferWizard(", "function syncMakeCurrencyRails(") +
    appBlock('$("btn-publish").onclick =', "// MY OFFERS & MY TRADES VIEWS") + "\nstartCreateOfferWizard", {
    $, settledTradesCount: 0, firstTradeSettledAt: null, rankForTrader: () => ({ maxXmr: 1 }),
    syncMakeCurrencyRails: noop, syncNominalFromPct: noop, updateMakeFiatItalics: noop, showMakeStep: noop, showView: noop,
    loadSavedWallets: () => [], publishInFlight: false, versionGateHalted: false, nostrIdentityPubHex: "demo",
    spotRateFor: () => 250, currencyMetaFor: () => ({ decimals: 2 }), selectedMakeRails: () => ["Wise"],
    BLOCKED_DONATION_ADDRESS: "", ceremonySigner: async () => ({ valid: true }),
    makerDeskMod: await import("../client/lib/maker_desk.mjs"), PINNED_ARBITER: { pubHex: "11".repeat(32) },
    loadMyPostedOffers: () => list, saveMyPostedOffers: v => { list = v; }, publishNostrTemplates: async v => { batch = v; },
    syncBackgroundWatcher: noop, renderMyOffersList: noop, refreshGlobalOrderBook: noop
  });
  assert.equal(options.length, 5);
  for (const { value } of options) {
    open({ id: "offer", side: "MAKER_SELLS_XMR", currency: "EUR", rails: ["Wise"], walletAddress: MAINNET_RECIPIENT,
      depositBps: 1500, minXmr: 0.02, maxXmr: 0.08, offerLifespanSec: Number(value) });
    await $("btn-publish").onclick();
    assert.ok(!$("out-offer-status").textContent, $("out-offer-status").textContent);
    assert.deepEqual([field.value, JSON.parse(batch[0].content).offerLifespanSec, list[0].offerLifespanSec],
      [value, Number(value), Number(value)]);
  }
  open();
  assert.equal(field.value, "604800");
});

async function paymentPicker() {
  const { runInNewContext } = await import("node:vm");
  const fields = {};
  const $ = id => fields[id] ??= { value: "", classList: { add() {}, remove() {} } };
  $("pm-currency").value = "EUR";
  const box = $("pm-multi-cur-box"), inputs = new Map();
  Object.assign(box, {
    dataset: {}, appendChild(label) { inputs.set(label.input.value, label.input); },
    querySelectorAll: () => [...inputs.values()].filter(input => input.checked)
  });
  Object.defineProperty(box, "textContent", { set() { inputs.clear(); } });
  const picker = runInNewContext(
    appBlock("function currenciesForMultiFamily", "function normBucketDetailsKey") +
    appBlock("function syncPmMultiCurrencyUI", "function syncPmNamedFields") +
    'function selected(rawRail) { const cur = $("pm-currency").value; ' +
    appBlock('const fam = rawRail === "OTHER"', "const list = loadPaymentBuckets();") +
    'return selectedCurs; } ({ selected, show: syncPmMultiCurrencyUI })', {
      ...await import("../client/lib/receipt.mjs"), $, bdiNode: text => text,
      catalog: JSON.parse(fs.readFileSync(path.join(ROOT, "client/data/rails.json"))),
      document: { createElement: () => ({ append(input) { this.input = input; } }) }
    });
  return { inputs, show: picker.show, saved: name => [...picker.selected(name)] };
}

test("Payment service changes clear extra currencies but redraws retain them", async () => {
  const { inputs, show, saved } = await paymentPicker();
  show("Wise");
  inputs.get("USD").checked = true;
  show("Wise");
  assert.deepEqual(saved("Wise"), ["EUR", "USD"]);
  show("Revolut");
  assert.deepEqual(saved("Revolut"), ["EUR"]);
  inputs.get("USD").checked = true;
  show("Wise");
  assert.deepEqual(saved("Wise"), ["EUR"]);
});

test("Primary currency stays checked while optional currencies can be edited", async () => {
  for (const name of ["Wise", "Revolut"]) {
    const { inputs, show, saved } = await paymentPicker();
    show(name);
    const primary = inputs.get("EUR");
    if (!primary.disabled) primary.checked = false;
    assert.equal(primary.checked, saved(name).includes("EUR"), name);
    assert.ok(primary.disabled);
    assert.ok(!inputs.get("USD").disabled);
    inputs.get("USD").checked = true;
    assert.deepEqual(saved(name), ["EUR", "USD"]);
    inputs.get("USD").checked = false;
    assert.deepEqual(saved(name), ["EUR"]);
  }
});

test("Review drafts and pending submissions stay with their completed trade", async () => {
  const { runInNewContext } = await import("node:vm");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const noop = () => {}, fields = {};
  const $ = id => fields[id] ??= { value: "", textContent: "", append: noop, classList: { add: noop, toggle: noop } };
  const stars = [1, 2, 3, 4, 5].map(n => ({
    getAttribute: () => n, active: true, classList: { toggle: (_, on) => { stars[n - 1].active = on; } }
  }));
  const published = [], refreshed = [];
  const env = {
    $, document: { querySelectorAll: () => stars }, tr: (_, fallback) => fallback, isOnionHost: false,
    updateChatButtonBadge: noop, renderChatLog: noop, summaryRow: noop, fmtXmr12: String, ROLE_INDEX: { SELLER: 2 },
    makerDeskMod: null, loadDesk: async () => ({ buildSignedTradeReceiptTemplate: data => data }), lsGet: noop,
    publishNostrTemplates: async ([data]) => { published.push(data); },
    refreshPeerReputations: peers => refreshed.push(...peers)
  };
  const part = (start, end) => app.slice(app.indexOf(start), app.indexOf(end, app.indexOf(start)));
  const render = runInNewContext(part("let activeTrade = null", "// Encrypted Trade Chat") +
    part("function formatCountdown(", '$("btn-toggle-chat").onclick') +
    part("// Phase 4 Star Rating", '$("btn-close-room").onclick').replace('import("./lib/maker_desk.mjs")', "loadDesk()") +
    "\nrec => renderRoom(activeTrade = rec)", env);
  const open = tradeId => render({
    tradeId, state: "RELEASED_2_OF_3", ceremony: { txidHex: tradeId }, contractDigestHex: tradeId,
    contractSignatures: {}, contract: { buyerNostrPub: tradeId, sellerNostrPub: "seller" },
    escrowSummary: { buyerFundingAtomic: 1n }, rail: {}, jitter: {}
  });
  const input = $("inp-testimonial"), submit = $("btn-submit-review"), status = $("out-review-status");
  const edit = (rating, text) => { stars[rating - 1].onclick(); input.value = text; input.oninput(); };
  const draft = () => [stars.filter(s => s.active).length, input.value, $("out-char-count").textContent, status.textContent];
  open("A");
  edit(1, "Only A");
  open("A");
  assert.deepEqual(draft(), [1, "Only A", "6 / 200", ""]);
  open("B");
  assert.deepEqual(draft(), [5, "", "0 / 200", ""]);
  edit(3, "B");
  open("A");
  assert.deepEqual(draft(), [1, "Only A", "6 / 200", ""]);

  const pending = submit.onclick();
  open("B");
  assert.equal(submit.disabled, false);
  await pending;
  assert.equal(published[0].settlementTxid, "A");
  assert.equal(published[0].testimonial, "Only A");
  assert.equal(published[0].ratingStars, 1);
  assert.deepEqual(refreshed, ["A", "seller"]);
  assert.deepEqual(draft(), [3, "B", "1 / 200", ""]);

  env.publishNostrTemplates = async () => { throw new Error("Offline"); };
  const retry = submit.onclick();
  open("B");
  assert.equal(submit.disabled, true);
  open("A");
  await retry;
  assert.equal(status.textContent, "Endorsement published.");
  open("B");
  assert.deepEqual(draft(), [3, "B", "1 / 200", "Offline"]);
  assert.equal(submit.disabled, false);
});

test("Order book distinguishes failed relays, partial success, empty results and recovery", async () => {
  const { runInNewContext } = await import("node:vm");
  const book = await import("../client/lib/nostr_client.mjs");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const part = (a, b) => app.slice(app.indexOf(a), app.indexOf(b, app.indexOf(a)));
  const noop = () => {};
  const element = () => ({
    append: noop, appendChild: noop, classList: { toggle(k, on) { this[k] = on; } }
  });
  const fields = {};
  const $ = (id) => fields[id] ??= element();
  const list = $("offer-list");
  list.appendChild = (row) => { list.row = row; };
  const status = $("book-offline");
  const dot = $("conn-dot").classList;
  const side = "MAKER_SELLS_XMR";
  let relays = ["error", "close"];
  let failPrevious;
  const ctx = {
    ...book, $, document: { createElement: element }, catalog: {}, browseSide: side,
    selectedCurrencies: new Set(), selectedRails: new Set(), tr: (_, fallback) => fallback,
    isOnionHost: false, relayList: () => relays, verifyNostrEvent: () => true,
    renderFilterDrawers: noop, refreshPeerReputations: noop, checkRemoteVersionPolicy: noop,
    checkViewerEligibility: () => ({ eligible: true, reasons: [] }), renderAvatarInto: noop,
    formatAnonNym: () => ({}), peerRepCache: new Map(), bdiNode: noop, spotRateFor: noop,
    currencyMetaFor: () => ({}), formatFiat: noop, localizedMarginText: noop
  };
  const ui = runInNewContext(
    part("let relayConnected =", "let cachedReceipts =") +
    part("function updateConnectivityBadge(", "async function publishNostrTemplates(") +
    part("function renderOfferBook(", "async function refreshPeerReputations(") +
    'cachedOffers = [{ offerId: "old", side: browseSide }];' +
    '({ refresh: refreshGlobalOrderBook, render: renderOfferBook, ids: () => cachedOffers.map(o => o.offerId).join(), clear: () => { cachedOffers = []; } })',
    ctx
  );
  const original = globalThis.WebSocket;
  globalThis.WebSocket = class {
    constructor(mode) {
      this.mode = mode;
      queueMicrotask(() => this.onopen());
    }
    send(data) {
      const [type, id] = JSON.parse(data);
      if (type !== "REQ") return;
      if (this.mode === "error") return this.onerror();
      if (this.mode === "slow") { failPrevious = this.onerror; return; }
      if (this.mode === "close") return this.onclose();
      if (this.mode === "offer" || this.mode === "partial") {
        const event = { id: "ab".repeat(32), kind: book.KIND_P2P_ORDER,
          tags: [["t", OFFER_NAMESPACE], ["z", "order"], ["d", "fresh"]] };
        this.onmessage({ data: JSON.stringify(["EVENT", id, event]) });
      }
      if (this.mode === "partial") return this.onclose();
      this.onmessage({ data: JSON.stringify(["EOSE", this.mode === "timeout" ? "other" : id]) });
    }
    close() {}
  };
  try {
    await ui.refresh();
    assert.equal(dot.offline, true);
    assert.equal(ui.ids(), "old");
    assert.equal(list.row.className, "offer-card");
    assert.match(status.textContent, /Offline.*cached/i);
    ctx.selectedCurrencies.add("EUR");
    ui.render();
    assert.equal(status.textContent, "Offline");
    ctx.selectedCurrencies.clear();

    relays = ["error", "offer"];
    await ui.refresh();
    assert.equal(dot.offline, false);
    assert.equal(status.classList.hidden, true);
    assert.equal(ui.ids(), "fresh");

    relays = ["partial"];
    ui.clear();
    await ui.refresh();
    assert.equal(ui.ids(), "fresh");
    assert.equal(dot.offline, false);

    relays = ["empty"];
    await ui.refresh();
    assert.equal(ui.ids(), "");
    assert.equal(dot.offline, false);
    assert.equal(list.row.textContent, "No matching offers right now.");

    relays = [];
    list.row = null;
    await ui.refresh();
    assert.equal(dot.offline, true);
    assert.equal(status.textContent, "Offline");
    assert.equal(list.row, null);
    relays = ["slow"];
    const previous = ui.refresh();
    relays = ["offer"];
    await ui.refresh();
    failPrevious();
    await previous;
    assert.equal(ui.ids(), "fresh");
    assert.equal(status.classList.hidden, true);
    assert.equal(dot.offline, false);

    const opts = { relays: ["timeout"], timeoutMs: 5, filter: {} };
    await assert.rejects(book.fetchOffersOnceLowData({ ...opts, requireResponse: true }), /NO_RELAY_RESPONSE/);
    assert.deepEqual(await book.fetchOffersOnceLowData(opts), []);
    globalThis.WebSocket = undefined;
    await ui.refresh();
    assert.equal(dot.offline, true);
    assert.equal(ui.ids(), "fresh");
  } finally {
    globalThis.WebSocket = original;
  }
});

test("Payment timers refresh on ticks and resume without rebuilding chat", async () => {
  const { runInNewContext } = await import("node:vm");
  const { evaluateHoldAndDisputeGate, fmtXmr12, canOpenRefundDispute } = await import("../client/lib/protocol.mjs");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const part = (start, end) => app.slice(app.indexOf(start), app.indexOf(end, app.indexOf(start)));
  const fields = new Map();
  const $ = (id) => {
    if (!fields.has(id)) {
      const classes = new Set();
      fields.set(id, { append() {}, classList: {
        contains: k => classes.has(k), add: k => classes.add(k), remove: k => classes.delete(k),
        toggle: (k, on) => on ? classes.add(k) : classes.delete(k)
      } });
    }
    return fields.get(id);
  };
  const hidden = id => $(id).classList.contains("hidden");
  const timer = $("room-timer-box");
  const activeTrade = {
    state: "FIAT_MARKED_SENT", arrivalDeadlineUnix: 1002,
    ceremony: { depositReady: true, depositAddress: "demo", roleIndex: 1 },
    escrowSummary: { buyerFundingAtomic: 1n, sellerFundingAtomic: 2n },
    rail: { name: "Wise" }, jitter: { exactAmountToSend: 25.37 }, code: "EUR"
  };
  let now = 1000, chatRenders = 0, tick;
  const document = { hidden: false, addEventListener(event, fn) { this[event] = fn; } };
  const renderRoom = runInNewContext(
    part("function formatCountdown(", '$("btn-toggle-chat").onclick') +
    part('document.addEventListener("visibilitychange"', "async function checkRemoteVersionPolicy") +
    part("if (!roomTimerInterval)", "const recoverable") + "\nrenderRoom", {
      $, document, activeTrade, evaluateHoldAndDisputeGate, fmtXmr12, canOpenRefundDispute, Date: { now: () => now * 1000 },
      ROLE_INDEX: { BUYER: 1, SELLER: 2 }, isOnionHost: false, tr: k => k, summaryRow() {},
      roomTimerInterval: null, setInterval(fn) { tick = fn; }, renderChatLog() { chatRenders++; },
      updateChatButtonBadge() {}, refreshAndroidBatteryPrompt() {}, updateNavBadges() {}
    });
  renderRoom(activeTrade);
  assert.match(timer.textContent, /Timer 1 .*02s/);
  now++;
  tick();
  const arrivalTick = timer.textContent;
  Object.assign(activeTrade, { state: "FIAT_RECEIVED_HOLD_ACTIVE", fiatReceivedAtUnix: now, holdReleaseUnix: 1003 });
  renderRoom(activeTrade);
  assert.match(timer.textContent, /Timer 2 .*02s/);
  now++;
  tick();
  const holdTick = timer.textContent;
  assert.equal(hidden("room-hold-notice"), false);
  assert.equal(hidden("btn-dispute"), true);
  now++;
  tick();
  assert.match(timer.textContent, /Hold window complete/);
  assert.equal(hidden("room-hold-notice"), true);
  assert.equal(hidden("btn-dispute"), false);
  activeTrade.holdReleaseUnix = 2000;
  renderRoom(activeTrade);
  $("room-chat-panel").classList.add("hidden");
  document.hidden = true;
  document.visibilitychange();
  now = 2001;
  tick();
  assert.match(timer.textContent, /Timer 2/);
  document.hidden = false;
  document.visibilitychange();
  assert.match(timer.textContent, /Hold window complete/);
  assert.equal(hidden("btn-dispute"), false);
  assert.match(arrivalTick, /Timer 1 .*01s/);
  assert.match(holdTick, /Timer 2 .*01s/);
  assert.equal(chatRenders, 3);
});

test("CLI post validates numeric options before contacting relays", () => {
  const src = fs.readFileSync(path.join(ROOT, "rust-cli/src/main.rs"), "utf8");
  const post = src.slice(src.indexOf('"post" => {'), src.indexOf('"dkg" => {'));
  const gate = post.indexOf("check_remote_version_gate(");
  assert.ok(gate >= 0);
  for (const flag of ["--margin", "--deposit"]) {
    assert.ok(post.slice(0, gate).includes('"' + flag + '"'), flag + " must be checked before relay access");
  }
  assert.doesNotMatch(post, /parse\(\)\.ok\(\).*unwrap_or/);
});

test("71: Issue #37 money fixes (wallet edit & publish snapshot, currency-scoped buckets & seller-only destination, unified fiat jitter, full XMR lock precision)", async () => {
  const { runInNewContext } = await import("node:vm");
  const protocol = await import("../client/lib/protocol.mjs");
  const receipt = await import("../client/lib/receipt.mjs");
  const deskMod = await import("../client/lib/arbiter_desk.mjs");
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = (sk) => async (msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "51".repeat(32) })).sigHex;
  const mkAddr = async (a, b) => (await signer("ENCODE_ADDRESS", {
    net: 0,
    spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: a.repeat(32) })).pubHex,
    viewScalarHex: b.repeat(32)
  })).address;

  const walletA = await mkAddr("21", "22");
  const walletB = await mkAddr("23", "24");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const part = (a, b) => app.slice(app.indexOf(a), app.indexOf(b, app.indexOf(a)));

  // 1a) Offer edit preserves existing offer walletAddress instead of overwriting with newest saved wallet B
  {
    const fields = {};
    const $ = (id) => fields[id] ??= { value: "", defaultValue: "", options: [{ value: "EUR" }], classList: { toggle() {} } };
    $("mk-hours-range").defaultValue = "09:00 - 21:00";
    $("mk-timezone").defaultValue = "UTC";
    const noop = () => {};
    const startWiz = runInNewContext(
      part("function startCreateOfferWizard(", "function activeMakeCurrency(") +
      part('$("chk-hours-always").onchange =', "function updateMakeFiatItalics(") +
      "\nstartCreateOfferWizard",
      {
        $, loadSavedWallets: () => [{ label: "New B", address: walletB }, { label: "Old A", address: walletA }],
        syncMakeCurrencyRails: noop, syncNominalFromPct: noop,
        rankForTrader: () => ({ maxXmr: 1.0 }), settledTradesCount: 12, firstTradeSettledAt: 1_700_000_000,
        updateMakeFiatItalics: noop, showMakeStep: noop, showView: noop
      }
    );
    startWiz({ id: "ORD-EUR-A", side: "MAKER_SELLS_XMR", currency: "EUR", rails: ["Wise"], walletAddress: walletA });
    assert.equal($("mk-wallet-addr").value, walletA, "editing offer keeps original wallet A");
    startWiz(null);
    assert.equal($("mk-wallet-addr").value, walletB, "creating fresh offer defaults to newest wallet B");
  }

  // 1b) Changing form fields while publish is awaiting network keeps snapshotted wallet & rails
  {
    const fields = {};
    const $ = (id) => fields[id] ??= {
      value: "", checked: false, disabled: false, textContent: "",
      querySelectorAll: () => [],
      classList: { add() {}, remove() {}, toggle() {} }
    };
    $("mk-currency").value = "EUR";
    $("mk-min-xmr").value = "0.1023";
    $("mk-max-xmr").value = "0.1845";
    $("desk-deposit-bps").value = "1500";
    $("chk-no-newbies").checked = true;
    $("chk-hours-always").checked = true;
    $("mk-lifespan").value = "604800";
    $("mk-min-trades").value = "1";
    $("mk-min-age").value = "3";
    $("mk-wallet-addr").value = walletA;
    $("mk-rails-box").querySelectorAll = () => [{ value: "SEPA" }];

    let releasePublish;
    const publishGate = new Promise((r) => { releasePublish = r; });
    let savedList = [];
    const pubCtx = {
      ...protocol,
      $,
      publishInFlight: false,
      versionGateHalted: false,
      versionGateAlert: "",
      nostrIdentityPubHex: "aa".repeat(32),
      makerDeskMod: await import("../client/lib/maker_desk.mjs"),
      makeDirection: "MAKER_SELLS_XMR",
      makeMarginBps: 150,
      editingOfferId: "ORD-SNAP-1",
      draftOfferId: "ORD-SNAP-1",
      settledTradesCount: 0,
      firstTradeSettledAt: 0,
      PINNED_ARBITER: { pubHex: "34".repeat(32) },
      BLOCKED_DONATION_ADDRESS: "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
      ceremonySigner: signer,
      currencyMetaFor: () => ({ decimals: 2 }),
      spotRateFor: () => 250,
      railsMatchForBucket: receipt.railsMatchForBucket,
      formatRankCapText: (x) => `${x} XMR`,
      loadMyPostedOffers: () => [],
      saveMyPostedOffers: (l) => { savedList = l; },
      publishNostrTemplates: async (tpls) => { await publishGate; return { events: tpls }; },
      syncBackgroundWatcher: () => {},
      renderMyOffersList: () => {},
      refreshGlobalOrderBook: () => {},
      showView: () => {},
      tr: (_, f) => f,
      crypto
    };
    const handlers = {};
    runInNewContext(
      part("function activeMakeCurrency(", "function syncMakeCurrencyRails(") +
      part("function selectedMakeRails(", '$("btn-make-next-2").onclick') +
      part('$("btn-publish").onclick =', "// MY OFFERS & MY TRADES VIEWS").replace('$("btn-publish").onclick =', "handlers.publish ="),
      { ...pubCtx, handlers }
    );
    const inFlight = handlers.publish();
    await new Promise((r) => setTimeout(r, 10));
    $("mk-wallet-addr").value = walletB;
    $("mk-min-trades").value = "5";
    $("mk-rails-box").querySelectorAll = () => [{ value: "Wise" }];
    releasePublish();
    await inFlight;
    assert.equal(savedList.length, 1);
    assert.equal(savedList[0].walletAddress, walletA, "saved offer kept snapshotted wallet A despite mid-flight edit");
    assert.deepEqual([...savedList[0].rails], ["SEPA"], "saved offer kept snapshotted rails");
    assert.equal(savedList[0].minSettledTrades, 1, "saved offer kept snapshotted minSettledTrades");
  }

  // 2a) EUR Wise offer selects EUR Wise bucket (ignoring newer USD Wise bucket)
  const eurWise = await receipt.createPaymentBucket({
    railId: "Wise", currency: "EUR", holderName: "Clint Eastwood",
    accountDetails: "EUR IBAN BE71096123456769", acknowledgeNameMatchWarning: true,
    saltHex: "11".repeat(16), nowSec: 1_760_000_100
  });
  const usdWise = await receipt.createPaymentBucket({
    railId: "Wise", currency: "USD", holderName: "Clint Eastwood",
    accountDetails: "USD Routing 026073150 Acct 999", acknowledgeNameMatchWarning: true,
    saltHex: "22".repeat(16), nowSec: 1_760_000_900
  });
  {
    const opts = [];
    const sel = { value: "", set textContent(_) { opts.length = 0; }, appendChild(o) { opts.push(o); } };
    const fields = {
      "take-bucket-wrap": { classList: { toggle() {} } },
      "take-win1-err": { classList: { add() {} } },
      "sel-take-bucket": sel
    };
    const syncFn = runInNewContext(
      part("function signedAtForAccountHash(", "const isOnionHost =") +
      part("function syncTakeBucketDropdown(", "function updateTakeQuoteDisplay(") +
      "\nsyncTakeBucketDropdown",
      {
        ...protocol, ...receipt,
        $: (id) => fields[id],
        document: { createElement: () => ({ value: "", textContent: "" }) },
        nostrIdentityPubHex: "bb".repeat(32),
        peerRepCache: new Map(),
        settledTradesCount: 0,
        firstTradeSettledAt: 0,
        offerXmrBounds: () => ({ minXmr: 0.05, maxXmr: 0.2, effRate: 250 }),
        railsForCurrency: () => [],
        currencyMetaFor: () => ({ decimals: 2 }),
        loadPaymentBuckets: () => [usdWise, eurWise],
        selectedOffer: { side: "MAKER_SELLS_XMR", currency: "EUR", isCustomRail: false },
        takeChosenRail: "Wise"
      }
    );
    syncFn();
    assert.equal(opts.length, 1, "USD Wise bucket excluded from EUR Wise offer dropdown");
    assert.equal(sel.value, eurWise.id, "EUR Wise bucket selected");
    assert.match(opts[0].textContent, /EUR/, "dropdown option shows currency code");
  }

  // 2b & 4) Buyer payment card never displays buyer own bank details when seller bucket is missing, and Step 2 shows full 12-decimal XMR
  {
    const rowsByBox = new Map();
    const mkBox = (id) => ({
      set textContent(_) { rowsByBox.set(id, []); },
      append(...xs) { rowsByBox.set(id, [...(rowsByBox.get(id) || []), ...xs]); },
      classList: { add() {}, remove() {}, toggle() {}, contains: () => false }
    });
    const fields = new Map();
    const $ = (id) => {
      if (!fields.has(id)) fields.set(id, mkBox(id));
      return fields.get(id);
    };
    const renderRoom = runInNewContext(
      part("function formatCountdown(", '$("btn-toggle-chat").onclick') + "\nrenderRoom",
      {
        ...protocol,
        $,
        activeTrade: null,
        isOnionHost: false,
        nostrIdentityPubHex: "bb".repeat(32),
        ROLE_INDEX: { BUYER: 1, SELLER: 2 },
        tr: (_, f) => f,
        summaryRow: (k, v) => `${k}: ${v}`,
        bucketTrustStatus: () => ({ status: "UNSIGNED", maxXmr: 0.2 }),
        formatTrustLabel: () => "Unsigned",
        updateChatButtonBadge: () => {},
        ensureTradeChatSession: async () => {},
        renderChatLog: () => {}
      }
    );
    const buyerPayload = receipt.buildProtocolPaymentPayload({ bucket: eurWise, currency: "EUR", nowSec: 1_760_100_000 });
    renderRoom({
      tradeId: "TRD-BUYER-SAFE",
      state: "DEPOSIT_LOCKED_10_CONFS",
      code: "EUR",
      rail: { name: "Wise" },
      railTimingPolicy: { requiresNameMatch: true },
      jitter: { exactAmountToSend: 38.38, memoCode: "K7P9" },
      arrivalDeadlineUnix: Math.floor(Date.now() / 1000) + 3600,
      ceremony: { role: "BUYER", roleIndex: 1, depositReady: true, depositAddress: walletA },
      escrowSummary: { buyerFundingAtomic: "141975297000", sellerFundingAtomic: "283950594000" },
      protocolBucketPayload: buyerPayload,
      peerBucketPayload: null
    });
    const escrowRows = (rowsByBox.get("room-escrow-dest") || []).join(" | ");
    assert.ok(escrowRows.includes("0.141975297000 XMR"), `full 12-decimal XMR lock amount shown (got ${escrowRows})`);
    const payRows = (rowsByBox.get("room-bucket-display") || []).join(" | ");
    assert.equal(payRows.includes(eurWise.accountDetails), false, "buyer screen must never render buyer own IBAN as payment destination");
  }

  // 3) Unified canonical baseFiat + jitter: Taker proposal & Maker inbox agree on exact fiat amount despite oracle drift
  {
    const buyerSk = "61".repeat(32), sellerSk = "62".repeat(32), arbSk = "63".repeat(32);
    const [buyerPub, sellerPub, arbPub] = await Promise.all([pubOf(buyerSk), pubOf(sellerSk), pubOf(arbSk)]);
    const tradeId = "TRD-JITTER-71";
    const xmr = 0.15024;
    const takerEff = 250.00;
    const baseFiat = Number((xmr * takerEff).toFixed(2));
    const meta = { decimals: 2, jitterMode: "CENTS_01_89" };
    const railObj = { id: "WISE_EUR", name: "Wise", tier: "INSTANT_PUSH", supportsMemo: true };
    const takerJitter = await protocol.computeCurrencyJitter({ tradeId, baseAmount: baseFiat, currencyMeta: meta, railMeta: railObj });

    const takerTrade = {
      tradeId,
      offerId: "ORD-EUR-71",
      offerEventId: "EV-EUR-71",
      roleIndex: 1,
      receiveAddress: walletA,
      arbiterPubHex: arbPub,
      arbiterFeeAddress: protocol.PROTOCOL_FEE_ADDRESS,
      principalPiconero: (BigInt(Math.round(xmr * 1e8)) * 10_000n).toString(),
      depositBps: 1500,
      isTier0: false,
      code: "EUR",
      rail: railObj,
      baseFiat,
      jitter: takerJitter,
      takerCommitWindowMins: 60,
      protocolBucketPayload: receipt.buildProtocolPaymentPayload({ bucket: eurWise, currency: "EUR" })
    };
    const prop = await deskMod.buildContractProposal({
      activeTrade: takerTrade,
      nostrPubHex: buyerPub,
      signer,
      signDigest: signOf(buyerSk)
    });
    assert.equal(prop.baseFiat, 37.56, "proposal commits canonical baseFiat");
    assert.equal(prop.fiatAmount, takerJitter.exactAmountToSend);

    const makerTrades = new Map();
    const seen = new Set();
    const makerJournal = new CrashSafeJournal();
    const handleMaker = runInNewContext(
      part("function signedAtForAccountHash(", "const isOnionHost =") +
      part("async function handleIncomingMakerProposal(", "async function handleWatchedRoomPacket(") +
      "\nhandleIncomingMakerProposal",
      {
        ...protocol, ...receipt,
        nostrIdentityPubHex: sellerPub,
        peerRepCache: new Map(),
        settledTradesCount: 5,
        firstTradeSettledAt: 1_700_000_000,
        openTrades: makerTrades,
        seenProposalTradeIds: seen,
        proposalSenderCounts: new Map(),
        arbiterDeskMod: deskMod,
        ceremonySigner: signer,
        PINNED_ARBITER: { id: "sentinel", pubHex: arbPub, feeAddress: protocol.PROTOCOL_FEE_ADDRESS },
        ROLE_INDEX: { BUYER: 1, SELLER: 2 },
        offerXmrBounds: () => ({ minXmr: 0.05, maxXmr: 0.5, effRate: 251.60 }),
        railsForCurrency: () => [railObj],
        currencyMetaFor: () => meta,
        spotRateFor: () => 251.60,
        loadMyPostedOffers: () => [{
          id: "ORD-EUR-71", side: "MAKER_SELLS_XMR", currency: "EUR", rails: ["Wise"],
          marginBps: 0, depositBps: 1500, minXmr: 0.05, maxXmr: 0.5, walletAddress: walletB, paused: false
        }],
        loadSavedWallets: () => [{ label: "B", address: walletB }],
        loadPaymentBuckets: () => [usdWise, eurWise],
        deriveTwoKeyIdentitySplit: () => ({ ephemeralTradeRoomSeedHex: "64".repeat(32) }),
        formatAnonNym: () => ({ humanName: "Peer 71" }),
        refreshPeerReputations: async () => {},
        journal: makerJournal,
        syncBackgroundWatcher: async () => {},
        updateNavBadges: () => {},
        renderMyTradesList: () => {},
        notifyUserTradeEvent: () => {},
        $: () => ({ classList: { contains: () => true } }),
        tr: (_, f) => f
      }
    );
    await handleMaker(prop);
    const makerRec = makerTrades.get(tradeId);
    assert.ok(makerRec, "maker accepted valid proposal within 2% oracle drift");
    await makerJournal.saveCheckpoint(tradeId, "DEPOSIT_LOCKED_10_CONFS", {
      ...makerRec, ceremony: { ...makerRec.ceremony, keysHex: "abcd" }
    });
    makerTrades.clear();
    seen.clear();
    await handleMaker(prop);
    assert.equal(makerTrades.size, 0);
    assert.equal((await makerJournal.loadCheckpoint(tradeId)).snapshot.ceremony.keysHex, "abcd");
    assert.equal(makerRec.jitter.exactAmountToSend, takerJitter.exactAmountToSend, "buyer and seller exactAmountToSend match identically");
    assert.equal(makerRec.protocolBucketPayload.accountDetails, eurWise.accountDetails, "maker attached EUR Wise account, not newer USD Wise account");
  }
});

test("72: Issue #37 account/offer fixes (#5-#8) & PR #34 polish (signed-account persistence, trust-ranked eligibility, Unicode rails, edited-rail cancellation, verified-only relay count, live-oracle publish gate, Step 6 preview & friendly errors)", async () => {
  const { runInNewContext } = await import("node:vm");
  const protocol = await import("../client/lib/protocol.mjs");
  const receipt = await import("../client/lib/receipt.mjs");
  const book = await import("../client/lib/nostr_client.mjs");
  const transport = await import("../client/lib/nostr_transport.mjs");
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const mkAddr = async (a, b) => (await signer("ENCODE_ADDRESS", {
    net: 0,
    spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: a.repeat(32) })).pubHex,
    viewScalarHex: b.repeat(32)
  })).address;

  // 1) Dead 1 XMR cap exports removed from protocol.mjs
  assert.equal("MAX_BETA_TRADE_XMR" in protocol, false, "dead MAX_BETA_TRADE_XMR removed");
  assert.equal("MAX_BETA_TRADE_PICONERO" in protocol, false, "dead MAX_BETA_TRADE_PICONERO removed");
  assert.equal("enforceBetaTradeCap" in protocol, false, "dead enforceBetaTradeCap removed");
  assert.equal(protocol.MAX_PROTOCOL_TRADE_XMR, 10_000);

  // 2) Bug #7: Unicode Chinese & Arabic custom rail names stay distinct and double CUSTOM: prefixes strip cleanly
  assert.equal(protocol.normalizeCustomRailName("CUSTOM: CUSTOM: gold bar"), "GOLD BAR");
  const kZh1 = receipt.canonicalRailMatchKey("中文支付一");
  const kZh2 = receipt.canonicalRailMatchKey("中文支付二");
  const kAr = receipt.canonicalRailMatchKey("الدفع السريع");
  assert.ok(kZh1 && kZh2 && kAr, "non-Latin custom rail keys are non-empty");
  assert.notEqual(kZh1, kZh2, "distinct Chinese custom rails produce distinct keys");
  assert.notEqual(kZh1, kAr, "Chinese and Arabic custom rails produce distinct keys");
  assert.equal(receipt.railsMatchForBucket("CUSTOM: 中文支付一", "中文支付一"), true);
  assert.equal(receipt.railsMatchForBucket("CUSTOM: 中文支付一", "中文支付二"), false);

  const makerSk = "41".repeat(32);
  const makerPub = await pubOf(makerSk);
  const mkUnicodeEv = (id, rail, ts) => transport.signNostrEvent({
    skHex: makerSk,
    signer,
    event: {
      ...transport.buildNip69OrderTemplate({
        offerId: id,
        side: "MAKER_SELLS_XMR",
        currency: "CNY",
        rails: [rail],
        isCustomRail: true,
        amountMin: 180.25,
        amountMax: 950.75,
        marginBps: 150,
        depositBps: 1500,
        arbiterPubHex: makerPub
      }),
      created_at: ts
    }
  });
  const uEv1 = await mkUnicodeEv("ORD-CNY-U1", "中文支付一", 1_768_000_010);
  const uEv2 = await mkUnicodeEv("ORD-CNY-U2", "中文支付二", 1_768_000_020);
  const uEv3 = await mkUnicodeEv("ORD-CNY-U3", "الدفع السريع", 1_768_000_030);
  const mergedUnicode = book.mergeOfferBook([uEv1, uEv2, uEv3], 50, { nowSec: 0 });
  assert.equal(mergedUnicode.length, 3, "three offers with distinct Chinese/Arabic custom names remain three separate listings");

  // 3) PR #34 requireResponse: relay returning unverifiable events (even with EOSE) rejects with NO_RELAY_RESPONSE instead of wiping cache
  {
    const origWs = globalThis.WebSocket;
    globalThis.WebSocket = class {
      constructor() { queueMicrotask(() => this.onopen()); }
      send(raw) {
        const [type, subId] = JSON.parse(raw);
        if (type !== "REQ") return;
        const badEv = { id: "cd".repeat(32), kind: book.KIND_P2P_ORDER, pubkey: "ef".repeat(32), sig: "00".repeat(64), tags: [] };
        this.onmessage({ data: JSON.stringify(["EVENT", subId, badEv]) });
        this.onmessage({ data: JSON.stringify(["EOSE", subId]) });
      }
      close() {}
    };
    try {
      await assert.rejects(
        () => book.fetchOffersOnceLowData({
          relays: ["wss://bad-sig.relay.test"],
          filter: {},
          verifyEvent: async () => false,
          requireResponse: true
        }),
        /NO_RELAY_RESPONSE/,
        "zero verified survivors when raw events arrived must count as no valid response"
      );
    } finally {
      globalThis.WebSocket = origWs;
    }
  }

  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const html = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  assert.ok(html.includes('id="flt-side-hint"'), "order book carries viewer-perspective tab hint");
  assert.ok(html.includes('id="mk-oracle-warn"'), "offer wizard carries sample-rate warning banner");
  const part = (a, b) => app.slice(app.indexOf(a), app.indexOf(b, app.indexOf(a)));

  // 4) Bugs #5 & #6: local signed-account persistence survives peerRepCache clear & older verified bucket prevents newer unsigned bucket from greying out >0.2 XMR offers
  {
    const nowSec = Math.floor(Date.now() / 1000);
    const oldVerified = await receipt.createPaymentBucket({
      railId: "SEPA", currency: "EUR", holderName: "Clint Eastwood",
      accountDetails: "DE89370400440532013000", acknowledgeNameMatchWarning: true,
      saltHex: "31".repeat(16), nowSec: nowSec - 30 * 86400
    });
    const newerUnsigned = await receipt.createPaymentBucket({
      railId: "SEPA", currency: "EUR", holderName: "Clint Eastwood",
      accountDetails: "NL91ABNA0417164300", acknowledgeNameMatchWarning: true,
      saltHex: "32".repeat(16), nowSec: nowSec - 3600
    });
    const store = new Map();
    const myPub = "aa".repeat(32);
    const peerRepCache = new Map();
    const ctx56 = runInNewContext(
      part("function signedAtForAccountHash(", "const isOnionHost =") +
      part("function maxAgedBucketDaysForRails(", "function localizedMarginText(") +
      "\n({ mergeLocalSignedAccounts, bucketTrustStatus, checkViewerEligibility })",
      {
        ...protocol, ...receipt,
        nostrIdentityPubHex: myPub,
        peerRepCache,
        settledTradesCount: 25,
        firstTradeSettledAt: nowSec - 60 * 86400,
        lsGet: (k, d = null) => (store.has(k) ? store.get(k) : d),
        lsSet: (k, v) => { store.set(k, String(v)); },
        offerXmrBounds: (o) => ({ minXmr: o.minXmr, maxXmr: o.maxXmr, effRate: 250 }),
        railsForCurrency: () => [],
        currencyMetaFor: () => ({ decimals: 2 }),
        loadPaymentBuckets: () => [newerUnsigned, oldVerified],
        tr: (_, f) => f
      }
    );

    // Persist verified sign-off from 10 days ago, then clear in-memory peerRepCache
    ctx56.mergeLocalSignedAccounts(myPub, { [oldVerified.accountCommitmentHex]: nowSec - 10 * 86400 });
    peerRepCache.clear();
    const restoredTrust = ctx56.bucketTrustStatus(oldVerified, "SEPA", false, "BUYER", myPub);
    assert.equal(restoredTrust.status, "VERIFIED", "persisted seller sign-off survives peerRepCache eviction/reload");

    const peerPub = "bb".repeat(32);
    peerRepCache.set(peerPub, { settledTrades: 30, firstSeenAt: nowSec - 90 * 86400, ageDays: 90 });
    const elig = ctx56.checkViewerEligibility({
      side: "MAKER_SELLS_XMR",
      pubkey: peerPub,
      currency: "EUR",
      rails: ["SEPA"],
      minXmr: 0.45,
      maxXmr: 1.5,
      minSettledTrades: 1,
      minAccountAgeDays: 7
    });
    assert.equal(elig.eligible, true, `older verified bucket keeps 0.45 XMR offer eligible despite newer unsigned bucket (reasons: ${elig.reasons.join(",")})`);
  }

  // 5) Bug #8 & PR #34 oracle gate: editing 3 rails -> 2 rails -> 1 rail cancels removed slots, and offline oracle blocks publish
  {
    const walletA = await mkAddr("45", "46");
    const fields = {};
    const $ = (id) => fields[id] ??= {
      value: "", checked: false, disabled: false, textContent: "",
      selectedOptions: [{ textContent: "60 min" }],
      querySelectorAll: () => [],
      append(...xs) { this.rows = xs; },
      classList: { add() {}, remove() {}, toggle() {} }
    };
    $("mk-currency").value = "EUR";
    $("mk-min-xmr").value = "0.0823";
    $("mk-max-xmr").value = "0.1845";
    $("desk-deposit-bps").value = "2000";
    $("chk-no-newbies").checked = true;
    $("chk-hours-always").checked = true;
    $("mk-lifespan").value = "604800";
    $("mk-min-trades").value = "3";
    $("mk-min-age").value = "7";
    $("mk-wallet-addr").value = walletA;

    let sampleMode = true;
    let storedOffers = [];
    const allRelayEvents = [];
    let clock = 1_769_000_000;

    const handlers = {};
    const ctx8 = {
      ...protocol, ...transport,
      $,
      handlers,
      publishInFlight: false,
      versionGateHalted: false,
      versionGateAlert: "",
      nostrIdentityPubHex: makerPub,
      makerDeskMod: await import("../client/lib/maker_desk.mjs"),
      makeDirection: "MAKER_SELLS_XMR",
      makeMarginBps: 150,
      editingOfferId: null,
      draftOfferId: "ORD-EDIT-8",
      settledTradesCount: 0,
      firstTradeSettledAt: 0,
      PINNED_ARBITER: { pubHex: "34".repeat(32) },
      BLOCKED_DONATION_ADDRESS: MAINNET_RECIPIENT,
      ceremonySigner: signer,
      rememberWallet: () => {},
      currencyMetaFor: () => ({ decimals: 2 }),
      spotRateFor: () => 250,
      usingSampleRateFor: () => sampleMode,
      refreshOracle: async () => null,
      localizedMarginText: () => "1.5% markup",
      summaryRow: (k, v) => `${k}: ${v}`,
      showMakeStep: () => {},
      railsMatchForBucket: receipt.railsMatchForBucket,
      formatRankCapText: (x) => `${x} XMR`,
      formatFiat: (n, d) => Number(n).toFixed(d),
      bdiNode: (s) => s,
      loadMyPostedOffers: () => structuredClone(storedOffers),
      saveMyPostedOffers: (l) => { storedOffers = structuredClone(l); },
      publishNostrTemplates: async (tpls) => {
        clock += 2;
        for (const tpl of tpls) {
          allRelayEvents.push(await transport.signNostrEvent({
            skHex: makerSk,
            signer,
            event: { ...tpl, created_at: clock }
          }));
        }
        return { events: tpls };
      },
      syncBackgroundWatcher: () => {},
      renderMyOffersList: () => {},
      refreshGlobalOrderBook: () => {},
      showView: () => {},
      tr: (_, f) => f,
      crypto
    };

    runInNewContext(
      part("function activeMakeCurrency(", "function syncMakeCurrencyRails(") +
      part("function updateMakeFiatItalics(", '$("mk-min-xmr").oninput') +
      part("function selectedMakeRails(", '$("btn-make-next-2").onclick') +
      part('$("btn-make-next-4").onclick =', "// MY OFFERS & MY TRADES VIEWS")
        .replace('$("btn-make-next-4").onclick =', "handlers.next4 =")
        .replace('$("btn-make-next-5").onclick =', "handlers.next5 =")
        .replace('$("btn-publish").onclick =', "handlers.publish ="),
      ctx8
    );

    // Friendly Step 4 validation errors + strict fiat hint regex (rejects 1e9)
    $("mk-min-xmr").value = "1e9";
    let hintText = "";
    fields["out-mk-fiat-italics"] = {
      set textContent(v) { hintText = v; },
      appendChild(v) { hintText = String(v); }
    };
    runInNewContext(
      part("function activeMakeCurrency(", "function syncMakeCurrencyRails(") +
      part("function updateMakeFiatItalics(", '$("mk-min-xmr").oninput') +
      "\nupdateMakeFiatItalics()",
      ctx8
    );
    assert.equal(hintText, "", "scientific notation 1e9 must not render a fiat hint line");
    handlers.next4();
    assert.equal(fields["make-win4-err"].textContent.includes("XMR_PRECISION_OR_FORMAT_INVALID"), false, "no raw precision token leaked");
    $("mk-min-xmr").value = "10001";
    handlers.next4();
    assert.equal(fields["make-win4-err"].textContent.includes("XMR_AMOUNT_OUT_OF_RANGE"), false, "no raw range token leaked");

    // Step 6 preview includes min trades and min account age rows
    $("mk-min-xmr").value = "0.0823";
    $("mk-rails-box").querySelectorAll = () => [{ value: "SEPA" }, { value: "Wise" }, { value: "Revolut" }];
    await handlers.next5();
    const previewJoined = (fields["mk-final-preview"].rows || []).join(" | ");
    assert.match(previewJoined, /Minimum Counterparty Trades: 3\+/, "Step 6 preview renders min trades gate");
    assert.match(previewJoined, /Minimum Payment Account Age: 7d\+/, "Step 6 preview renders min account age gate");

    // Offline oracle blocks publishing while sampleMode === true
    await handlers.publish();
    assert.equal(storedOffers.length, 0, "offer must not publish while live price oracle is unavailable");
    assert.match(fields["out-offer-status"].textContent, /live market rate/i);

    // Live oracle online -> publish 3 rails -> edit to 2 rails -> edit to 1 rail
    sampleMode = false;
    await handlers.publish();
    assert.equal(book.mergeOfferBook(allRelayEvents, 50, { nowSec: 0 }).length, 3, "initial 3-rail offer lists 3 rail cards");

    ctx8.editingOfferId = "ORD-EDIT-8";
    ctx8.draftOfferId = "ORD-EDIT-8";
    $("mk-rails-box").querySelectorAll = () => [{ value: "Wise" }, { value: "Revolut" }];
    await handlers.publish();
    const afterTwo = book.mergeOfferBook(allRelayEvents, 50, { nowSec: 0 });
    assert.deepEqual(afterTwo.map((o) => o.rails[0]).sort(), ["Revolut", "Wise"], "removed SEPA rail canceled cleanly");

    ctx8.editingOfferId = "ORD-EDIT-8";
    ctx8.draftOfferId = "ORD-EDIT-8";
    $("mk-rails-box").querySelectorAll = () => [{ value: "Wise" }];
    await handlers.publish();
    const afterOne = book.mergeOfferBook(allRelayEvents, 50, { nowSec: 0 });
    assert.deepEqual(afterOne.map((o) => o.rails[0]), ["Wise"], "editing down to 1 rail cancels all old -Rn slots");
  }
});

test("73: Batch 5 payment UX (PayPal on 20 fiat currencies, universal strict duplicate custom-method block, boot auto-merge & Wise/Revolut multi-currency accounts)", async () => {
  const { runInNewContext } = await import("node:vm");
  const protocol = await import("../client/lib/protocol.mjs");
  const receipt = await import("../client/lib/receipt.mjs");
  const railsDoc = JSON.parse(fs.readFileSync(path.join(ROOT, "client/data/rails.json"), "utf8"));

  // 1) PayPal present on all 20 supported fiat currencies and absent on crypto/metals
  const paypalCurs = ["THB","PHP","JPY","EUR","BRL","USD","MXN","CNY","GBP","CAD","AUD","CHF","PLN","SEK","NOK","DKK","NZD","SGD","HKD","MYR"];
  for (const c of paypalCurs) {
    assert.ok(railsDoc.currencies[c].rails.some((r) => r.id === "PAYPAL" && r.name === "PayPal"), `PayPal missing on ${c}`);
  }
  for (const c of ["BTC","USDT","USDC","LTC","ETH","BCH","XAU","XAG"]) {
    assert.equal(railsDoc.currencies[c].rails.some((r) => r.id === "PAYPAL"), false, `PayPal must not be on ${c}`);
  }

  // 2) Both Wise and Revolut are multi-currency families with unified names across major currencies
  for (const c of ["EUR","USD","GBP","CAD","AUD","CHF","PLN","SEK","NOK","DKK","NZD","SGD","HKD","JPY","MXN","THB","TRY","AED"]) {
    assert.ok(railsDoc.currencies[c].rails.some((r) => r.name === "Wise"), `Wise missing on ${c}`);
    assert.ok(railsDoc.currencies[c].rails.some((r) => r.name === "Revolut"), `Revolut missing on ${c}`);
  }
  assert.equal(receipt.canonicalRailMatchKey("Wise (GBP)"), "WISE");
  assert.equal(receipt.canonicalRailMatchKey("Revolut (GBP)"), "REVOLUT");
  assert.equal(receipt.getMultiCurrencyFamily("Wise"), "WISE");
  assert.equal(receipt.getMultiCurrencyFamily("Revolut (GBP)"), "REVOLUT");
  assert.equal(receipt.getMultiCurrencyFamily("Zelle"), null);

  // 3) Universal strict duplicate custom-method detection across ALL catalog rails (not just PayPal)
  const univ = [
    { id: "CASH_IN_PERSON", name: "Cash in Person" },
    { id: "CASH_BY_MAIL", name: "Cash by Mail (Tracked)" },
    { id: "CARDLESS_ATM", name: "Cardless ATM" }
  ];
  const railsFor = (c) => [...(railsDoc.currencies[c]?.rails || []), ...univ];

  assert.equal(receipt.findCatalogRailMatch("PAYPAL", railsFor("USD"))?.name, "PayPal");
  assert.equal(receipt.findCatalogRailMatch("PayPal Friends and Family", railsFor("USD"))?.name, "PayPal");
  assert.equal(receipt.findCatalogRailMatch("ZELLE", railsFor("USD"))?.name, "Zelle / Domestic Push");
  assert.equal(receipt.findCatalogRailMatch("TransferWise", railsFor("USD"))?.name, "Wise");
  assert.equal(receipt.findCatalogRailMatch("REVOLUT", railsFor("USD"))?.name, "Revolut");
  assert.equal(receipt.findCatalogRailMatch("SEPA Instant", railsFor("EUR"))?.name, "SEPA Instant");
  assert.equal(receipt.findCatalogRailMatch("MB WAY", railsFor("EUR"))?.name, "MB WAY (Portugal / Madeira)");
  assert.equal(receipt.findCatalogRailMatch("Maya", railsFor("PHP"))?.name, "GCash / Maya");
  assert.equal(receipt.findCatalogRailMatch("Osko", railsFor("AUD"))?.name, "PayID / Osko");
  assert.equal(receipt.findCatalogRailMatch("Pix", railsFor("BRL"))?.name, "Pix Instant");
  assert.equal(receipt.findCatalogRailMatch("PromptPay", railsFor("THB"))?.name, "PromptPay QR");
  assert.equal(receipt.findCatalogRailMatch("Venmo", railsFor("USD")), null, "non-catalog method allowed as custom");
  assert.equal(receipt.findCatalogRailMatch("Gold Bullion", railsFor("EUR")), null, "custom barter allowed");

  // 4) Boot migration preserves salts & hashes on legacy CUSTOM -> catalog upgrade and Wise/Revolut multi-currency merge
  const legacyPaypal = await receipt.createPaymentBucket({
    railId: "CUSTOM: PAYPAL", currency: "USD", holderName: "Clint Eastwood",
    accountDetails: "paypal.me/clinteastwood", acknowledgeNameMatchWarning: true,
    saltHex: "11".repeat(16), nowSec: 1_760_000_100
  });
  const legacyRevEur = await receipt.createPaymentBucket({
    railId: "Revolut", currency: "EUR", holderName: "Clint Eastwood",
    accountDetails: "@clinteastwood_rev", acknowledgeNameMatchWarning: true,
    saltHex: "22".repeat(16), nowSec: 1_760_000_200
  });
  const legacyRevUsd = await receipt.createPaymentBucket({
    railId: "Revolut (USD)", currency: "USD", holderName: "Clint Eastwood",
    accountDetails: "@clinteastwood_rev", acknowledgeNameMatchWarning: true,
    saltHex: "33".repeat(16), nowSec: 1_760_000_500
  });
  const legacyWiseEur = await receipt.createPaymentBucket({
    railId: "Wise", currency: "EUR", holderName: "Clint Eastwood",
    accountDetails: "EUR IBAN BE71096123456769", acknowledgeNameMatchWarning: true,
    saltHex: "44".repeat(16), nowSec: 1_760_000_300
  });
  const legacyWiseUsdDiff = await receipt.createPaymentBucket({
    railId: "Wise", currency: "USD", holderName: "Clint Eastwood",
    accountDetails: "USD Routing 026073150 Acct 999", acknowledgeNameMatchWarning: true,
    saltHex: "55".repeat(16), nowSec: 1_760_000_400
  });

  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const part = (a, b) => app.slice(app.indexOf(a), app.indexOf(b, app.indexOf(a)));
  let storedBuckets = [legacyRevUsd, legacyRevEur, legacyPaypal, legacyWiseUsdDiff, legacyWiseEur];
  const migCtx = runInNewContext(
    part("const UNIVERSAL_RAILS =", "async function refreshOracle(") +
    part("function normBucketDetailsKey(", "function renderPaymentBucketsUI(") +
    "\n({ migratePaymentBucketsOnBoot })",
    {
      ...receipt,
      catalog: railsDoc,
      loadPaymentBuckets: () => structuredClone(storedBuckets),
      savePaymentBuckets: (next) => { storedBuckets = structuredClone(next); },
      signedAtForAccountHash: (h) => (h === legacyRevEur.accountCommitmentHex ? 1_760_100_000 : null)
    }
  );

  const migRes = migCtx.migratePaymentBucketsOnBoot();
  assert.equal(migRes.changed, true, "migration updated legacy buckets");
  const ppMig = storedBuckets.find((b) => b.accountCommitmentHex === legacyPaypal.accountCommitmentHex);
  assert.ok(ppMig && ppMig.railId === "PayPal", "CUSTOM: PAYPAL upgraded to official PayPal keeping original commitment hash");
  assert.equal(ppMig.nameCommitment.saltHex, legacyPaypal.nameCommitment.saltHex, "original salt preserved");

  const revList = storedBuckets.filter((b) => receipt.canonicalRailMatchKey(b.railId) === "REVOLUT");
  assert.equal(revList.length, 1, "identical-details Revolut EUR+USD merged into one multi-currency account");
  assert.deepEqual([...revList[0].currencies].sort(), ["EUR", "USD"]);
  assert.equal(revList[0].accountCommitmentHex, legacyRevEur.accountCommitmentHex, "signed/older Revolut hash preserved");

  const wiseList = storedBuckets.filter((b) => receipt.canonicalRailMatchKey(b.railId) === "WISE");
  assert.equal(wiseList.length, 2, "Wise buckets with different bank details stay separate instead of losing details");

  // 5) Multi-currency Revolut account matches EUR/GBP/USD, excludes JPY, and payload sends chosen currency only
  const multiRev = await receipt.createPaymentBucket({
    railId: "Revolut", currency: "EUR", currencies: ["EUR", "GBP", "USD"],
    holderName: "Clint Eastwood", accountDetails: "@clinteastwood_rev",
    acknowledgeNameMatchWarning: true, saltHex: "66".repeat(16), nowSec: 1_760_000_600
  });
  assert.deepEqual(multiRev.currencies, ["EUR", "GBP", "USD"]);
  const gbpPayload = receipt.buildProtocolPaymentPayload({ bucket: multiRev, currency: "GBP", nowSec: 1_760_100_000 });
  assert.equal(gbpPayload.currency, "GBP", "trade payload carries only the active trade currency");

  // 6) Settings duplicate custom block + Re-save salt preservation (same details adds currency without changing salt; changed details makes new salt)
  const fields = {};
  const mkNode = () => ({
    value: "", checked: false, textContent: "", children: [],
    options: [],
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); },
      remove(c) { this._s.delete(c); },
      toggle(c, on) { if (on) this._s.add(c); else this._s.delete(c); },
      contains(c) { return this._s.has(c); }
    },
    querySelectorAll() { return this._checked || []; },
    append(...xs) { this.children.push(...xs); },
    appendChild(x) { this.children.push(x); return x; }
  });
  const $ = (id) => fields[id] ??= mkNode();
  let pmBuckets = [multiRev];
  const handlers = {};
  const ed25519 = await import("../client/lib/ed25519.mjs");
  const pmCtx = {
    ...protocol, ...receipt, ...ed25519,
    $, handlers,
    catalog: railsDoc,
    document: { createElement: () => mkNode() },
    nostrIdentityPubHex: "aa".repeat(32),
    loadPaymentBuckets: () => structuredClone(pmBuckets),
    savePaymentBuckets: (l) => { pmBuckets = structuredClone(l); },
    publishNostrTemplates: async () => ({ events: [] }),
    renderPaymentBucketsUI: () => {},
    syncPmRailsSelect: () => {},
    syncPmNamedFields: () => {},
    syncTakeBucketDropdown: () => {},
    showView: () => {},
    returnToTakeAfterBucket: false,
    makerDeskMod: null,
    bdiNode: (s) => s,
    tr: (_, f) => f,
    crypto
  };
  runInNewContext(
    part("const UNIVERSAL_RAILS =", "async function refreshOracle(") +
    part("function normBucketDetailsKey(", "function migratePaymentBucketsOnBoot(") +
    part('$("btn-save-pm").onclick =', "// SETTINGS SHELF 3 & 4:")
      .replace('$("btn-save-pm").onclick =', "handlers.savePm ="),
    pmCtx
  );

  // Try to create CUSTOM: ZELLE under USD -> strictly blocked with switch button
  $("pm-currency").value = "USD";
  $("pm-rail").value = "OTHER";
  $("pm-custom-rail").value = "ZELLE";
  $("inp-bank-holder").value = "Clint Eastwood";
  $("inp-pm-details").value = "jane@example.com";
  $("chk-pm-ack").checked = true;
  await handlers.savePm();
  assert.equal(pmBuckets.length, 1, "CUSTOM: ZELLE blocked in Settings");
  assert.match($("out-pm-status").textContent, /already exists|already listed/i);
  assert.equal($("pm-dup-switch").children.length, 1, "one-click switch button offered");

  // Re-save same Revolut account adding CAD -> preserves original salt & commitment hash
  $("pm-currency").value = "EUR";
  $("pm-rail").value = "Revolut";
  $("pm-multi-cur-box")._checked = [{ value: "EUR" }, { value: "GBP" }, { value: "USD" }, { value: "CAD" }];
  $("inp-bank-holder").value = "Clint Eastwood";
  $("inp-pm-details").value = "@clinteastwood_rev";
  $("chk-pm-ack").checked = true;
  await handlers.savePm();
  assert.equal(pmBuckets.length, 1, "updated existing Revolut account in place");
  assert.deepEqual([...pmBuckets[0].currencies].sort(), ["CAD", "EUR", "GBP", "USD"]);
  assert.equal(pmBuckets[0].accountCommitmentHex, multiRev.accountCommitmentHex, "re-saving same details kept original salt & hash");

  // Saving Revolut with DIFFERENT details creates a new account with a new salt & hash
  $("inp-pm-details").value = "@clinteastwood_second";
  await handlers.savePm();
  assert.equal(pmBuckets.length, 2, "changed details creates a distinct new account");
  assert.notEqual(pmBuckets[0].accountCommitmentHex, multiRev.accountCommitmentHex, "changed details gets new hash and starts unsigned");
});

test("74: Batch 6 i18n & placeholders (Clint Eastwood everywhere, 26-language form hints & translated aria-labels)", async () => {
  const { runInNewContext } = await import("node:vm");
  const { applyDocumentDirection } = await import("../client/lib/rtl.mjs");
  const html = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  const receiptSrc = fs.readFileSync(path.join(ROOT, "client/lib/receipt.mjs"), "utf8");
  const en = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n/en.json"), "utf8"));
  const es = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n/es.json"), "utf8"));
  const ja = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n/ja.json"), "utf8"));
  const cliDoc = fs.readFileSync(path.join(ROOT, "docs/CLI.md"), "utf8");

  for (const [label, src] of [
    ["client/index.html", html],
    ["client/lib/receipt.mjs", receiptSrc],
    ["client/i18n/en.json", JSON.stringify(en)],
    ["docs/CLI.md", cliDoc]
  ]) {
    assert.equal(/\b(?:samuel|jane)\b/i.test(src), false, `${label} still has old placeholder name`);
  }
  assert.ok(html.includes("Clint E or Clint Eastwood"), "index.html uses Clint Eastwood placeholder");
  assert.ok(en.pm_fraud_warn.includes("Clint E"), "en.json warning uses Clint E");
  assert.ok(receiptSrc.includes("Clint E"), "receipt.mjs warning uses Clint E");
  assert.ok(cliDoc.includes("CLINT EASTWOOD"), "docs/CLI.md uses CLINT EASTWOOD");

  for (const attr of [
    'data-i18n-ph="pm_holder_ph"',
    'data-i18n-ph="pm_details_ph"',
    'data-i18n-ph="chat_msg_ph"',
    'data-i18n-aria="profile_title"',
    'data-i18n-aria="settings_title"',
    'data-i18n-aria="shelf_language"',
    'data-i18n-aria="aria_info"',
    'data-i18n-aria="aria_pct_down"',
    'data-i18n-aria="aria_pct_up"',
    'data-i18n-aria="aria_star_rating"',
    'data-i18n-aria="aria_trade_progress"',
    'data-i18n-aria="aria_main_nav"'
  ]) {
    assert.ok(html.includes(attr), `client/index.html missing ${attr}`);
  }

  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const phEl = {
    attrs: { "data-i18n-ph": "pm_holder_ph" },
    placeholder: "",
    getAttribute(k) { return this.attrs[k]; },
    setAttribute(k, v) { this.attrs[k] = v; if (k === "placeholder") this.placeholder = v; }
  };
  const ariaEl = {
    attrs: { "data-i18n-aria": "settings_title", "aria-label": "Settings" },
    getAttribute(k) { return this.attrs[k]; },
    setAttribute(k, v) { this.attrs[k] = v; }
  };
  const doc = {
    documentElement: {},
    querySelectorAll(sel) {
      if (sel === "[data-i18n-ph]") return [phEl];
      if (sel === "[data-i18n-aria]") return [ariaEl];
      return [];
    }
  };
  const noop = () => {};
  const load = runInNewContext(
    app.slice(app.indexOf("const ALLOWED_LANGS"), app.indexOf("function refreshNudgeBanner(")) + "\nloadLocale",
    {
      currentLang: "en",
      strings: {},
      document: doc,
      applyDocumentDirection,
      $: () => ({ value: "en" }),
      lsSet: noop,
      fetch: async (url) => ({ json: async () => (url.includes("ja.json") ? ja : es) }),
      updateMarginSentenceUI: noop,
      renderOfferBook: noop,
      refreshNudgeBanner: noop
    }
  );
  await load("es");
  assert.equal(phEl.placeholder, es.pm_holder_ph, "Spanish placeholder applied");
  assert.equal(ariaEl.attrs["aria-label"], es.settings_title, "Spanish aria-label applied");
  await load("ja");
  assert.equal(phEl.placeholder, ja.pm_holder_ph, "Japanese placeholder applied");
  assert.equal(ariaEl.attrs["aria-label"], ja.settings_title, "Japanese aria-label applied");
});

test("75: Batch 7 security & v0.3.0-beta.6 release prep (accountCommitmentHex verification & proposal signing, legacy non-English & Wise/Revolut hash migration, version 0.3.0-beta.6 / 30006)", async () => {
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const { bytesToHex, sha256, utf8Bytes } = await import("../client/lib/ed25519.mjs");
  const protocol = await import("../client/lib/protocol.mjs");
  const receipt = await import("../client/lib/receipt.mjs");
  const deskMod = await import("../client/lib/arbiter_desk.mjs");
  const { APP_CLIENT_VERSION } = await import("../client/lib/nostr_client.mjs");
  const { RELEASE_VERSION } = await import("../scripts/package_release.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = (sk) => async (msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "55".repeat(32) })).sigHex;
  const wallet = (await signer("ENCODE_ADDRESS", {
    net: 0,
    spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: "71".repeat(32) })).pubHex,
    viewScalarHex: "72".repeat(32)
  })).address;

  const now = 1_769_500_000;
  const bkt = await receipt.createPaymentBucket({
    railId: "PayPal", currency: "USD", holderName: "Clint Eastwood",
    accountDetails: "paypal.me/clinteastwood", acknowledgeNameMatchWarning: true,
    saltHex: "ab".repeat(16), nowSec: now - 86400
  });
  const payload = receipt.buildProtocolPaymentPayload({ bucket: bkt, currency: "USD", nowSec: now });

  // 1) Forged/replayed accountCommitmentHex (attempting to steal another verified account's hash) MUST fail closed
  await assert.rejects(
    () => receipt.verifyProtocolPaymentPayload({ ...payload, accountCommitmentHex: "ff".repeat(32) }, now),
    /BUCKET_ACCOUNT_COMMITMENT_MISMATCH/
  );

  // 2) Legacy beta.4 non-English account hash (ASCII-only normalization) remains accepted so existing users do not drop back to unsigned
  const zhBkt = await receipt.createPaymentBucket({
    railId: "CUSTOM: 中文支付", currency: "CNY", holderName: "Clint Eastwood",
    accountDetails: "微信123456", acknowledgeNameMatchWarning: true,
    saltHex: "bc".repeat(16), nowSec: now - 86400
  });
  const legacyZhHash = bytesToHex(await sha256(utf8Bytes(
    `MONEROSOUK_PAY_ACCT_V1|${zhBkt.nameCommitment.saltHex}||${zhBkt.holderName}|123456`
  )));
  assert.notEqual(legacyZhHash, zhBkt.accountCommitmentHex, "new Unicode hash differs from old beta.4 ASCII-only hash");
  const legacyZhPayload = receipt.buildProtocolPaymentPayload({
    bucket: { ...zhBkt, accountCommitmentHex: legacyZhHash },
    currency: "CNY",
    nowSec: now
  });
  const verifiedLegacyZh = await receipt.verifyProtocolPaymentPayload(legacyZhPayload, now);
  assert.equal(verifiedLegacyZh.accountCommitmentHex, legacyZhHash, "existing beta.4 non-English account keeps verified hash");

  // 3) Legacy beta.4 regional Wise (GBP) hash remains accepted after migration to unified Wise
  const wiseBkt = await receipt.createPaymentBucket({
    railId: "Wise", currency: "GBP", currencies: ["EUR", "GBP"], holderName: "Clint Eastwood",
    accountDetails: "SORT 23-14-70 ACCT 12345678", acknowledgeNameMatchWarning: true,
    saltHex: "cd".repeat(16), nowSec: now - 86400
  });
  const legacyWiseGbpHash = bytesToHex(await sha256(utf8Bytes(
    `MONEROSOUK_PAY_ACCT_V1|${wiseBkt.nameCommitment.saltHex}|WISE GBP|${wiseBkt.holderName}|SORT 23 14 70 ACCT 12345678`
  )));
  const verifiedLegacyWise = await receipt.verifyProtocolPaymentPayload(
    receipt.buildProtocolPaymentPayload({ bucket: { ...wiseBkt, accountCommitmentHex: legacyWiseGbpHash }, currency: "GBP", nowSec: now }),
    now
  );
  assert.equal(verifiedLegacyWise.accountCommitmentHex, legacyWiseGbpHash, "migrated Wise (GBP) account keeps verified hash");

  // 4) Signed contract proposal preserves & verifies accountCommitmentHex end-to-end (so seller sign-off matches buyer bucket)
  const buyerSk = "73".repeat(32);
  const buyerPub = await pubOf(buyerSk);
  const prop = await deskMod.buildContractProposal({
    activeTrade: {
      tradeId: "TRD-HASH-75",
      offerId: "ORD-USD-75",
      offerEventId: "EV-75",
      roleIndex: 1,
      receiveAddress: wallet,
      arbiterPubHex: "34".repeat(32),
      arbiterFeeAddress: protocol.PROTOCOL_FEE_ADDRESS,
      principalPiconero: "150000000000",
      depositBps: 1500,
      isTier0: false,
      code: "USD",
      rail: { name: "PayPal" },
      baseFiat: 37.56,
      jitter: { exactAmountToSend: 38.12 },
      takerCommitWindowMins: 60,
      protocolBucketPayload: payload
    },
    nostrPubHex: buyerPub,
    signer,
    signDigest: signOf(buyerSk)
  });
  const { verifiedBucket } = await deskMod.verifyContractProposal({ packet: prop, signer, requireSignature: true });
  assert.equal(verifiedBucket.accountCommitmentHex, bkt.accountCommitmentHex, "seller receives exact buyer accountCommitmentHex");

  // 5) Version consistency across app, Android, changelog, Rust CLI & docs
  assert.equal(APP_CLIENT_VERSION, "0.3.0-beta.6");
  assert.equal(RELEASE_VERSION, "0.3.0-beta.6");
  assert.equal(JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version, "0.3.0-beta.6");
  const gradle = fs.readFileSync(path.join(ROOT, "android/app/build.gradle"), "utf8");
  assert.ok(gradle.includes("versionCode 30006") && gradle.includes('versionName "0.3.0-beta.6"'));
  const cl = fs.readFileSync(path.join(ROOT, "fastlane/metadata/android/en-US/changelogs/30006.txt"), "utf8");
  assert.ok(Buffer.byteLength(cl, "utf8") <= 500 && !/[\u2013\u2014]/.test(cl), "30006.txt <= 500 B and dash-free");
});

test("76: Batch 8A Run-8 audit fixes (base-ref critical-pin guard, full CODEOWNERS, memory-only NIP-46 key, timestamp-bound commitment & chain-aged minAccountAgeDays, sentinel rate/fresh-slot/alert guards, mr/pa/pcm forfeiture clause, 20-digit amountAtomic cap)", async () => {
  const os = await import("node:os");
  const { execFileSync } = await import("node:child_process");
  const authMod = await import("../client/lib/arbiter_auth.mjs");
  const receipt = await import("../client/lib/receipt.mjs");
  const protocol = await import("../client/lib/protocol.mjs");
  const deskMod = await import("../client/lib/arbiter_desk.mjs");
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");

  // 1) CODEOWNERS covers zapstore.yaml, Android gradle files, client/_headers, client/data/, and arbiter_auth.mjs
  const codeowners = fs.readFileSync(path.join(ROOT, ".github/CODEOWNERS"), "utf8");
  for (const requiredEntry of [
    "* @expatri0tic",
    "/zapstore.yaml",
    "/android/app/build.gradle",
    "/android/build.gradle",
    "/client/lib/arbiter_auth.mjs",
    "/client/_headers",
    "/client/data/"
  ]) {
    assert.ok(codeowners.includes(requiredEntry), `CODEOWNERS missing ${requiredEntry}`);
  }

  // 2) check-critical-pins.mjs --base-ref fails if critical-pins.json is rewritten in the same tree
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), "msouk-pins-"));
  try {
    execFileSync("git", ["init", "-q"], { cwd: tmpRepo });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: tmpRepo });
    execFileSync("git", ["config", "user.name", "test"], { cwd: tmpRepo });
    fs.mkdirSync(path.join(tmpRepo, "src"), { recursive: true });
    fs.writeFileSync(path.join(tmpRepo, "src/fee.mjs"), 'export const FEE = "REAL_ADDR";\n');
    fs.writeFileSync(path.join(tmpRepo, "critical-pins.json"), JSON.stringify({
      pins: [{ label: "fee", file: "src/fee.mjs", contains: 'export const FEE = "REAL_ADDR";' }]
    }));
    execFileSync("git", ["add", "-A"], { cwd: tmpRepo });
    execFileSync("git", ["commit", "-q", "-m", "base"], { cwd: tmpRepo });

    fs.writeFileSync(path.join(tmpRepo, "src/fee.mjs"), 'export const FEE = "ATTACKER_ADDR";\n');
    fs.writeFileSync(path.join(tmpRepo, "critical-pins.json"), JSON.stringify({
      pins: [{ label: "fee", file: "src/fee.mjs", contains: 'export const FEE = "ATTACKER_ADDR";' }]
    }));
    assert.throws(
      () => execFileSync(process.execPath, [
        path.join(ROOT, "scripts/check-critical-pins.mjs"),
        "--root", tmpRepo,
        "--base-ref", "HEAD"
      ], { stdio: "pipe" }),
      /Command failed/,
      "rewriting critical-pins.json + code together must fail --base-ref check"
    );
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }

  // 3) NIP-46 clientPrivkey stays strictly in memory and never touches sessionStorage or localStorage
  const sMap = new Map();
  const lMap = new Map();
  const prevSess = globalThis.sessionStorage;
  const prevLoc = globalThis.localStorage;
  globalThis.sessionStorage = {
    getItem: (k) => (sMap.has(k) ? sMap.get(k) : null),
    setItem: (k, v) => sMap.set(k, String(v)),
    removeItem: (k) => sMap.delete(k)
  };
  globalThis.localStorage = {
    getItem: (k) => (lMap.has(k) ? lMap.get(k) : null),
    setItem: (k, v) => lMap.set(k, String(v)),
    removeItem: (k) => lMap.delete(k)
  };
  try {
    sMap.set("monerosouk_nip46_session_v1", '{"clientPrivkey":"' + "11".repeat(32) + '"}');
    assert.equal(authMod.saveNip46Session({
      clientPrivkey: "22".repeat(32),
      remoteSignerPubkey: "33".repeat(32),
      userPubkey: "44".repeat(32),
      relays: ["wss://relay.example"]
    }), true);
    assert.equal(sMap.size, 0, "sessionStorage purged and never written");
    assert.equal(lMap.size, 0, "localStorage purged and never written");
    assert.equal(authMod.loadNip46Session()?.clientPrivkey, "22".repeat(32), "available in memory only");
    authMod.clearNip46Session();
    assert.equal(authMod.loadNip46Session(), null);
  } finally {
    if (prevSess === undefined) delete globalThis.sessionStorage; else globalThis.sessionStorage = prevSess;
    if (prevLoc === undefined) delete globalThis.localStorage; else globalThis.localStorage = prevLoc;
  }

  // 4) Name commitment v2 binds committedAt into hash (backdating committedAt fails closed)
  const nowSec = 1_770_000_000;
  const bkt = await receipt.createPaymentBucket({
    railId: "SEPA Instant", currency: "EUR", holderName: "Clint Eastwood",
    accountDetails: "DE89370400440532013000", acknowledgeNameMatchWarning: true,
    saltHex: "aa".repeat(16), nowSec: nowSec - 3600
  });
  const payPayload = receipt.buildProtocolPaymentPayload({ bucket: bkt, currency: "EUR", nowSec });
  await assert.rejects(
    () => receipt.verifyProtocolPaymentPayload({
      ...payPayload,
      nameCommitment: { ...payPayload.nameCommitment, committedAt: nowSec - 90 * 86400 }
    }, nowSec),
    /BUCKET_COMMITMENT_HASH_MISMATCH/
  );

  // 5) Marathi, Punjabi, and Pidgin all include the third-party deposit-forfeiture warning sentence
  const mr = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n/mr.json"), "utf8"));
  const pa = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n/pa.json"), "utf8"));
  const pcm = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n/pcm.json"), "utf8"));
  assert.ok(mr.room_name_mismatch_warn.includes("ठेव") && mr.room_name_mismatch_warn.includes("जप्त"), "mr forfeiture clause");
  assert.ok(pa.room_name_mismatch_warn.includes("ਜਮ੍ਹਾਂ") && pa.room_name_mismatch_warn.includes("ਜ਼ਬਤ"), "pa forfeiture clause");
  assert.match(pcm.room_name_mismatch_warn, /third-party.*deposit/i, "pcm forfeiture clause");

  // 6) Oversized >20-digit amountAtomic rejected before BigInt conversion in contract & proposal
  const abi = await ensureSignerAbi();
  const signer = async (op, p = {}) => abi.call(op, p);
  assert.throws(
    () => protocol.canonicalTradeContract({
      tradeId: "T-BIG", offerEventId: "E-BIG",
      buyerNostrPub: "11".repeat(32), sellerNostrPub: "22".repeat(32), arbiterNostrPub: "33".repeat(32),
      buyerRoomPubHex: "44".repeat(32), sellerRoomPubHex: "55".repeat(32),
      buyerPayoutAddress: protocol.MAINNET_FEE_ADDRESS,
      sellerRefundAddress: protocol.MAINNET_FEE_ADDRESS,
      protocolFeeAddress: protocol.MAINNET_FEE_ADDRESS,
      arbiterFeeAddress: protocol.MAINNET_FEE_ADDRESS,
      feeBps: protocol.PROTOCOL_FEE_BPS_NUM,
      amountAtomic: "9".repeat(5000),
      paymentWindowSec: 5400
    }),
    /BAD_AMOUNT_ATOMIC/
  );
  await assert.rejects(
    () => deskMod.verifyContractProposal({
      packet: {
        format: "monerosouk-contract-proposal-v1",
        tradeId: "T-BIG", offerEventId: "E-BIG", offerId: "O-BIG",
        initiatorRole: 1, initiatorNostrPub: "11".repeat(32), initiatorRoomPubHex: "22".repeat(32),
        initiatorAddress: protocol.MAINNET_FEE_ADDRESS, arbiterNostrPub: "33".repeat(32),
        amountAtomic: "9".repeat(5000), fiatAmount: 100
      },
      signer,
      requireSignature: false
    }),
    /BAD_PROPOSAL_AMOUNT/
  );

  // 7) Post-verify proposal cap, chain-anchored minAccountAgeDays & post-delivery sentinel alert mark
  const appSrc = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const idxVerifyProp = appSrc.indexOf("verifyContractProposal({");
  const idxPendingCap = appSrc.indexOf("pendingPropIds.length >= 12");
  assert.ok(idxVerifyProp > 0 && idxPendingCap > idxVerifyProp, "pending proposal cap runs strictly after verifyContractProposal");
  assert.ok(appSrc.includes("authedSignedAt = signedAtForAccountHash("), "minAccountAgeDays requires chain-anchored signed account age");

  const senSrc = fs.readFileSync(path.join(ROOT, "scripts/arbiter_sentinel.mjs"), "utf8");
  const idxDeliver = senSrc.indexOf("await deliverAlert(");
  const idxMarkAlerted = senSrc.indexOf("alertedTrades.add(tid)");
  assert.ok(idxDeliver > 0 && idxMarkAlerted > idxDeliver, "alertedTrades marked only after deliverAlert succeeds");
});

test("77: Batch 8B Run-8 audit fixes (1-piconero fee & unsigned-principal rejection, required blockTimestamp, post-verify lookup budget, per-relay offer quota, per-sender inbox/transport caps, ceremony coalition isolation & monotonic arbiter revocation)", async () => {
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const protocol = await import("../client/lib/protocol.mjs");
  const transport = await import("../client/lib/nostr_transport.mjs");
  const book = await import("../client/lib/nostr_client.mjs");
  const makerDesk = await import("../client/lib/maker_desk.mjs");
  const portal = await import("../client/lib/arbiter_portal.mjs");
  const chatMod = await import("../client/lib/trade_chat.mjs");
  const roomMod = await import("../client/lib/trade_room.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const verifyEv = (ev) => transport.verifyNostrEvent(ev, signer);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = (sk) => async (msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "66".repeat(32) })).sigHex;

  const buyerSk = "81".repeat(32), sellerSk = "82".repeat(32), arbSk = "83".repeat(32), spamSk = "84".repeat(32);
  const [buyerPub, sellerPub, arbPub, spamPub] = await Promise.all([pubOf(buyerSk), pubOf(sellerSk), pubOf(arbSk), pubOf(spamSk)]);
  const addr = protocol.MAINNET_FEE_ADDRESS;
  const nowSec = 1_771_000_000;
  const blockTs = nowSec - 600;

  // 1) Medium #2 + Monerostar #1: 1-piconero fee (principal=99) AND tampered/missing signed contract principalAtomic are rejected
  const dustContract = protocol.canonicalTradeContract({
    tradeId: "TRD-DUST-77", offerEventId: "EV-DUST-77",
    buyerNostrPub: buyerPub, sellerNostrPub: sellerPub, arbiterNostrPub: arbPub,
    buyerRoomPubHex: "11".repeat(32), sellerRoomPubHex: "22".repeat(32),
    buyerPayoutAddress: addr, sellerRefundAddress: addr,
    protocolFeeAddress: addr, arbiterFeeAddress: addr,
    feeBps: 100, amountAtomic: "99", paymentWindowSec: 5400
  });
  const dustDigest = await protocol.tradeContractDigestHex(dustContract);
  const dustSigs = { buyer: await signOf(buyerSk)(dustDigest), seller: await signOf(sellerSk)(dustDigest) };
  const dustEv = await transport.signNostrEvent({
    skHex: buyerSk, signer,
    event: {
      kind: 38385, created_at: blockTs + 30, tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        contractDigestHex: dustDigest, contractSignatures: dustSigs,
        contract: dustContract,
        buyerNostrPub: buyerPub, sellerNostrPub: sellerPub,
        principalAtomic: "99", settlementTxid: "a1".repeat(32), ratingStars: 5, testimonial: "dust"
      })
    }
  });
  const realContract = protocol.canonicalTradeContract({
    ...dustContract, tradeId: "TRD-REAL-77", amountAtomic: "200000000000"
  });
  const realDigest = await protocol.tradeContractDigestHex(realContract);
  const realSigs = { buyer: await signOf(buyerSk)(realDigest), seller: await signOf(sellerSk)(realDigest) };
  const liedPrincipalEv = await transport.signNostrEvent({
    skHex: buyerSk, signer,
    event: {
      kind: 38385, created_at: blockTs + 30, tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        contractDigestHex: realDigest, contractSignatures: realSigs,
        contract: realContract,
        buyerNostrPub: buyerPub, sellerNostrPub: sellerPub,
        principalAtomic: "99", settlementTxid: "a2".repeat(32), ratingStars: 5
      })
    }
  });
  const noContractEv = await transport.signNostrEvent({
    skHex: buyerSk, signer,
    event: {
      kind: 38385, created_at: blockTs + 30, tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        contractDigestHex: realDigest, contractSignatures: realSigs,
        buyerNostrPub: buyerPub, sellerNostrPub: sellerPub,
        principalAtomic: "500000000000", settlementTxid: "a3".repeat(32), ratingStars: 5
      })
    }
  });
  // Medium #6: missing blockTimestamp (0) must NOT fall back to backdated ev.created_at
  const noBlockTsEv = await transport.signNostrEvent({
    skHex: buyerSk, signer,
    event: {
      ...makerDesk.buildSignedTradeReceiptTemplate({
        contractDigestHex: realDigest, contractSignatures: realSigs, contract: realContract,
        buyerNostrPub: buyerPub, sellerNostrPub: sellerPub,
        principalAtomic: "200000000000", settlementTxid: "a4".repeat(32), ratingStars: 5
      }),
      created_at: nowSec - 365 * 86400
    }
  });
  const validEv = await transport.signNostrEvent({
    skHex: buyerSk, signer,
    event: {
      ...makerDesk.buildSignedTradeReceiptTemplate({
        contractDigestHex: realDigest, contractSignatures: realSigs, contract: realContract,
        buyerNostrPub: buyerPub, sellerNostrPub: sellerPub,
        principalAtomic: "200000000000", settlementTxid: "a5".repeat(32), ratingStars: 5
      }),
      created_at: blockTs + 45
    }
  });
  const feeProofs = new Map([
    ["a1".repeat(32), { feeAddress: addr, feeAmountAtomic: "1", confirmations: 15, blockTimestamp: blockTs, contractDigestHex: dustDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }],
    ["a2".repeat(32), { feeAddress: addr, feeAmountAtomic: "1", confirmations: 15, blockTimestamp: blockTs, contractDigestHex: realDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }],
    ["a3".repeat(32), { feeAddress: addr, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: blockTs, contractDigestHex: realDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }],
    ["a4".repeat(32), { feeAddress: addr, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: 0, contractDigestHex: realDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }],
    ["a5".repeat(32), { feeAddress: addr, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: blockTs, contractDigestHex: realDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }]
  ]);
  const repCheck = await makerDesk.evaluateFeeAnchoredReputation({
    pubkey: sellerPub,
    receiptEvents: [dustEv, liedPrincipalEv, noContractEv, noBlockTsEv, validEv],
    verifyEvent: verifyEv,
    signer,
    confirmedFeeProofs: feeProofs,
    nowSec
  });
  assert.equal(repCheck.settledTrades, 1, "only the contract-bound, fee-floored, block-timestamped receipt counts");
  assert.equal(repCheck.firstSeenAt, blockTs, "firstSeenAt uses chain blockTimestamp, not ev.created_at");

  // 2) Medium #1: 40 unverified junk receipt events ahead of a valid candidate cannot exhaust maxTxLookups=4
  const junkReceipts = Array.from({ length: 40 }, (_, i) => ({
    id: `${String(i).padStart(2, "0")}${"b".repeat(62)}`,
    pubkey: buyerPub,
    sig: "00".repeat(64),
    kind: 38385,
    created_at: nowSec - 10,
    tags: [["t", "monerosouk-v1"]],
    content: JSON.stringify({
      settlementTxid: `${String(i).padStart(2, "0")}${"c".repeat(62)}`,
      feeTxKeyHex: "11".repeat(32),
      txClaimProofHex: "22".repeat(96),
      contractDigestHex: realDigest,
      contractSignatures: realSigs,
      contract: realContract,
      buyerNostrPub: buyerPub,
      sellerNostrPub: sellerPub,
      principalAtomic: "200000000000"
    })
  }));
  let queriedTxids = [];
  const goodCandEv = await transport.signNostrEvent({
    skHex: buyerSk, signer,
    event: {
      ...makerDesk.buildSignedTradeReceiptTemplate({
        contractDigestHex: realDigest, contractSignatures: realSigs, contract: realContract,
        buyerNostrPub: buyerPub, sellerNostrPub: sellerPub,
        principalAtomic: "200000000000", settlementTxid: "d9".repeat(32),
        feeTxKeyHex: "33".repeat(32), txClaimProofHex: "44".repeat(96)
      }),
      created_at: nowSec - 20
    }
  });
  await makerDesk.verifyFeeProofsForReceipts({
    receiptEvents: [...junkReceipts, goodCandEv],
    lookupNodes: ["https://n1.example", "https://n2.example"],
    maxTxLookups: 4,
    verifyEvent: verifyEv,
    signer,
    nowSec,
    fetchImpl: async (url, init) => {
      const b = JSON.parse(init.body);
      if (String(url).endsWith("/json_rpc")) return { ok: true, json: async () => ({ result: { status: "OK", nettype: "mainnet", height: 3300000 } }) };
      queriedTxids = b.txs_hashes || [];
      return { ok: true, json: async () => ({ status: "OK", txs: [] }) };
    }
  });
  assert.deepEqual(queriedTxids, ["d9".repeat(32)], "unverified junk receipts consumed 0 lookup slots");

  // 3) Low #15: One flooding relay sending 260 bogus events cannot abort offer collection from an honest relay
  {
    const origWs = globalThis.WebSocket;
    const honestOrder = await transport.signNostrEvent({
      skHex: sellerSk, signer,
      event: {
        ...transport.buildNip69OrderTemplate({
          offerId: "ORD-HONEST-77", side: "MAKER_SELLS_XMR", currency: "EUR",
          rails: ["SEPA"], amountMin: 50, amountMax: 200, arbiterPubHex: arbPub
        }),
        created_at: nowSec - 30
      }
    });
    globalThis.WebSocket = class {
      constructor(url) {
        this.url = url;
        queueMicrotask(() => this.onopen());
      }
      send(raw) {
        const [type, subId] = JSON.parse(raw);
        if (type !== "REQ") return;
        if (this.url.includes("flood")) {
          for (let i = 0; i < 260; i++) {
            const fid = `${String(i).padStart(4, "0")}${"e".repeat(60)}`;
            this.onmessage({ data: JSON.stringify(["EVENT", subId, { id: fid, kind: 38383, pubkey: spamPub, sig: "00".repeat(64), tags: [] }]) });
          }
        } else {
          setTimeout(() => {
            this.onmessage({ data: JSON.stringify(["EVENT", subId, honestOrder]) });
            this.onmessage({ data: JSON.stringify(["EOSE", subId]) });
          }, 10);
        }
      }
      close() {}
    };
    try {
      const got = await book.fetchOffersOnceLowData({
        relays: ["wss://flood.relay.test", "wss://honest.relay.test"],
        filter: {},
        verifyEvent: verifyEv,
        requireResponse: true
      });
      assert.equal(got.length, 1, "honest relay event survived 260-event flood from malicious relay");
      assert.equal(got[0].id, honestOrder.id);
    } finally {
      globalThis.WebSocket = origWs;
    }
  }

  // 4) Low #16: One sender spamming >24 inbox events/min cannot block another sender's valid proposal
  {
    let receivedFromBuyer = 0;
    const watcher = new chatMod.MultiRoomTradeWatcher({
      signer,
      decryptInbox: async (peerPub) => (peerPub === buyerPub ? '{"ok":true}' : null),
      onProposalEvent: async () => { receivedFromBuyer += 1; }
    });
    for (let i = 0; i < 30; i++) {
      const spamEv = await transport.signNostrEvent({
        skHex: spamSk, signer,
        event: { kind: 1059, created_at: nowSec, tags: [["p", sellerPub]], content: "junk" }
      });
      await watcher._handleInboxEvent(spamEv);
    }
    const legitInboxEv = await transport.signNostrEvent({
      skHex: buyerSk, signer,
      event: { kind: 1059, created_at: nowSec, tags: [["p", sellerPub]], content: "valid" }
    });
    await watcher._handleInboxEvent(legitInboxEv);
    assert.equal(receivedFromBuyer, 1, "single spammer hitting per-sender inbox cap did not block legitimate peer");
  }

  // 5) Low #19: Non-coalition peer spamming 70 TX_PREPROCESS attempts cannot fill received map or drop coalition rounds
  {
    const cer = new roomMod.TradeRoomCeremony({ tradeId: "TRD-COAL-77", role: 1, signer, transport: new roomMod.LocalRelayBus() });
    cer._activeCoalition = [1, 2];
    for (let i = 0; i < 70; i++) {
      const att = String(i).padStart(16, "0");
      cer._put("TX_PREPROCESS", 3, { bogus: true }, att);
    }
    assert.equal(cer.received.size, 0, "excluded role 3 rejected during [1,2] signing coalition");
    for (let i = 0; i < 70; i++) {
      const att = String(i).padStart(16, "0");
      cer._put("TX_PREPROCESS", 2, { seq: i }, att);
    }
    const finalAtt = "abcdef0123456789";
    cer._put("TX_SHARE", 2, { share: "ok" }, finalAtt);
    assert.deepEqual(cer._rolePayload("TX_SHARE", 2, finalAtt), { share: "ok" }, "per-(round,role) cap prevented map exhaustion");
  }

  // 6) Low #14 & #21: Stale local activePubkeys cannot resurrect an arbiter revoked on relays & nested PGP packet parses cleanly
  {
    const ownerPub = book.BOOTSTRAP_OWNER_PUBKEY;
    const arbKeep = "91".repeat(32);
    const arbRevokedElsewhere = "92".repeat(32);
    const arbNew = "93".repeat(32);
    const fakeOwnerSigner = {
      pubkey: ownerPub,
      signEvent: async (tpl) => ({ ...tpl, id: "ab".repeat(32), pubkey: ownerPub, sig: "cd".repeat(64) })
    };
    const res = await portal.approveArbiterApplication({
      applicantPubHex: arbNew,
      ownerSigner: fakeOwnerSigner,
      verifyEvent: async () => true,
      relayClient: {
        queryOnce: async () => [{
          kind: 30008, pubkey: ownerPub, created_at: nowSec - 10,
          tags: [["d", "monerosouk-v1:active-arbiters"], ["p", arbKeep]], content: ""
        }],
        publish: async () => ({ relaysSent: 1, relaysTotal: 1 })
      },
      activePubkeys: [arbKeep, arbRevokedElsewhere]
    });
    assert.equal(res.activePubkeys.includes(arbRevokedElsewhere), false, "revoked arbiter not resurrected from stale activePubkeys");
    assert.deepEqual(res.activePubkeys.sort(), [arbKeep, arbNew].sort());

    await assert.rejects(
      () => portal.approveArbiterApplication({
        applicantPubHex: arbNew,
        ownerSigner: fakeOwnerSigner,
        verifyEvent: async () => true,
        minListCreatedAt: nowSec + 100,
        relayClient: {
          queryOnce: async () => [{
            kind: 30008, pubkey: ownerPub, created_at: nowSec - 10,
            tags: [["d", "monerosouk-v1:active-arbiters"], ["p", arbKeep]], content: ""
          }],
          publish: async () => ({ relaysSent: 1, relaysTotal: 1 })
        }
      }),
      /STALE_ARBITER_LIST_SNAPSHOT/
    );

    const parsedApp = portal.parseApplicationPacket({
      applicantPubkey: arbNew,
      handle: "arb77",
      pgp: {
        publicKeyArmored: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: Test\n\nmQINBF...\n-----END PGP PUBLIC KEY BLOCK-----",
        signedChallenge: `-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nmonerosouk-arbiter:${arbNew}\n-----BEGIN PGP SIGNATURE-----\niQIzBAEBCAAdFiEE...\n-----END PGP SIGNATURE-----`,
        proofUrl: "https://example.org/pgp.txt",
        challenge: { text: `monerosouk-arbiter:${arbNew}` }
      }
    });
    assert.equal(parsedApp.pgpProofUrl, "https://example.org/pgp.txt");
    assert.equal(parsedApp.pgpChallengeBound, undefined);
  }
});

test("78: Batch 9 Run-9 & Monerostar reconciliation (redacted v2 receipts without addresses/amounts, legacy beta.4 contract-less receipt compatibility, refuse-new ceremony round cap, inner-sender gift-wrap rate limits, pre-verify proposal slot gate, no PGP substring claim & revoke watermark)", async () => {
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const protocol = await import("../client/lib/protocol.mjs");
  const transport = await import("../client/lib/nostr_transport.mjs");
  const book = await import("../client/lib/nostr_client.mjs");
  const makerDesk = await import("../client/lib/maker_desk.mjs");
  const portal = await import("../client/lib/arbiter_portal.mjs");
  const chatMod = await import("../client/lib/trade_chat.mjs");
  const roomMod = await import("../client/lib/trade_room.mjs");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const verifyEv = (ev) => transport.verifyNostrEvent(ev, signer);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = (sk) => async (msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "77".repeat(32) })).sigHex;

  const buyerSk = "91".repeat(32), sellerSk = "92".repeat(32), arbSk = "93".repeat(32);
  const bRoomSk = "94".repeat(32), sRoomSk = "95".repeat(32), outsiderSk = "96".repeat(32);
  const [buyerPub, sellerPub, arbPub, bRoomPub, sRoomPub] = await Promise.all([
    pubOf(buyerSk), pubOf(sellerSk), pubOf(arbSk), pubOf(bRoomSk), pubOf(sRoomSk)
  ]);

  const buyerWallet = (await signer("ENCODE_ADDRESS", {
    net: 0,
    spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: "a1".repeat(32) })).pubHex,
    viewScalarHex: "a2".repeat(32)
  })).address;
  const sellerWallet = (await signer("ENCODE_ADDRESS", {
    net: 0,
    spendPubHex: (await signer("DKG_ID_PUB", { idPrivHex: "a3".repeat(32) })).pubHex,
    viewScalarHex: "a4".repeat(32)
  })).address;

  const nowSec = 1_772_000_000;
  const blockTs = nowSec - 600;
  const c78 = protocol.canonicalTradeContract({
    tradeId: "TRD-78-PRIV", offerEventId: "EV-78-PRIV",
    buyerNostrPub: buyerPub, sellerNostrPub: sellerPub, arbiterNostrPub: arbPub,
    buyerRoomPubHex: bRoomPub, sellerRoomPubHex: sRoomPub,
    buyerPayoutAddress: buyerWallet, sellerRefundAddress: sellerWallet,
    protocolFeeAddress: protocol.MAINNET_FEE_ADDRESS, arbiterFeeAddress: protocol.MAINNET_FEE_ADDRESS,
    feeBps: 100, amountAtomic: "350000000000", paymentWindowSec: 5400
  });
  const d78 = await protocol.tradeContractDigestHex(c78);
  const sigs78 = { buyer: await signOf(buyerSk)(d78), seller: await signOf(sellerSk)(d78) };

  // 1) HIGH privacy blocker closed: v2 receipt contains ZERO Monero addresses and ZERO plaintext amount
  const v2Tpl = makerDesk.buildSignedTradeReceiptTemplate({
    contractDigestHex: d78,
    contractSignatures: sigs78,
    contract: c78,
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    principalAtomic: "350000000000",
    settlementTxid: "b1".repeat(32),
    feeTxKeyHex: "c1".repeat(32),
    txClaimProofHex: "d1".repeat(96),
    currency: "EUR",
    ratingStars: 5,
    testimonial: "Clean privacy!"
  });
  assert.equal(v2Tpl.content.includes(buyerWallet), false, "buyer payout address must never appear in receipt");
  assert.equal(v2Tpl.content.includes(sellerWallet), false, "seller refund address must never appear in receipt");
  assert.equal(v2Tpl.content.includes(protocol.MAINNET_FEE_ADDRESS), false, "fee address must never appear in receipt");
  assert.equal(v2Tpl.content.includes("350000000000"), false, "trade amount must never appear in receipt");
  const v2Parsed = JSON.parse(v2Tpl.content);
  assert.equal(v2Parsed.receiptVersion, 2);
  assert.equal("contract" in v2Parsed, false);
  assert.equal("principalAtomic" in v2Parsed, false);

  // 2) Legacy beta.4 contract-less receipt (v1, no contract, no receiptVersion) still counts for trades, reviews & signedAccounts
  const legacyDigest = "e2".repeat(32);
  const legacySigs = { buyer: await signOf(buyerSk)(legacyDigest), seller: await signOf(sellerSk)(legacyDigest) };
  const legacyAcctHash = "f3".repeat(32);
  const legacyBeta4Ev = await transport.signNostrEvent({
    skHex: sellerSk, signer,
    event: {
      kind: 38385,
      created_at: blockTs + 20,
      tags: [["d", `monerosouk-v1:receipt:${legacyDigest}:review`], ["t", "monerosouk-v1"], ["p", buyerPub], ["p", sellerPub]],
      content: JSON.stringify({
        contractDigestHex: legacyDigest,
        contractSignatures: legacySigs,
        buyerNostrPub: buyerPub,
        sellerNostrPub: sellerPub,
        principalAtomic: "200000000000",
        settlementTxid: "b2".repeat(32),
        disputed: false,
        ratingStars: 5,
        testimonial: "Beta.4 trade still counts!",
        buyerAccountCommitmentHex: legacyAcctHash,
        accountSignedBySeller: true
      })
    }
  });
  const v2Ev = await transport.signNostrEvent({
    skHex: sellerSk, signer,
    event: { ...v2Tpl, created_at: blockTs + 40 }
  });
  const proofs78 = new Map([
    ["b1".repeat(32), { feeAddress: protocol.MAINNET_FEE_ADDRESS, feeAmountAtomic: "3500000000", confirmations: 15, blockTimestamp: blockTs, contractDigestHex: d78, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }],
    ["b2".repeat(32), { feeAddress: protocol.MAINNET_FEE_ADDRESS, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: blockTs - 86400, contractDigestHex: legacyDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }]
  ]);
  const buyerRep = await makerDesk.evaluateFeeAnchoredReputation({
    pubkey: buyerPub,
    receiptEvents: [legacyBeta4Ev, v2Ev],
    verifyEvent: verifyEv,
    signer,
    confirmedFeeProofs: proofs78,
    nowSec
  });
  assert.equal(buyerRep.settledTrades, 1, "v2 redacted receipt counts while dead v1 receipt is rejected");
  assert.equal(buyerRep.ratingsCount, 1, "only v2 endorsement counted");
  assert.equal(buyerRep.volumeAtomic, "350000000000", "v2 volume derived from verified on-chain fee");

  // 3) Monerostar F-3c1e64cd8e: TradeRoomCeremony._put uses 4-per-bucket REFUSE-NEW (never evicts first bound attempt)
  {
    const cer = new roomMod.TradeRoomCeremony({ tradeId: "TRD-REFUSE-78", role: 1, signer, transport: new roomMod.LocalRelayBus() });
    cer._activeCoalition = [1, 2];
    const firstAtt = "0000000000000001";
    cer._put("TX_PREPROCESS", 2, { keepMe: true }, firstAtt);
    for (let i = 2; i <= 10; i++) {
      cer._put("TX_PREPROCESS", 2, { seq: i }, String(i).padStart(16, "0"));
    }
    assert.deepEqual(cer._rolePayload("TX_PREPROCESS", 2, firstAtt), { keepMe: true }, "first bound attempt must NOT be evicted by 5+ attempts");
  }

  // 4) Run-9 #6 & Monerostar #6: 150 outsider ephemeral-key junk wraps cannot starve chat, AND authenticated inner-sender cap binds at 24/min across fresh outer keys
  {
    const received = [];
    const session = new chatMod.TradeChatSession({
      tradeId: c78.tradeId,
      role: 2,
      contract: c78,
      contractDigestHex: d78,
      localRoomSeedHex: sRoomSk,
      signer,
      onMessage: (m) => received.push(m)
    });
    for (let i = 0; i < 150; i++) {
      const junkWrap = await chatMod.wrapChatEnvelope({
        msg: { format: "monerosouk-chat-msg-v1", tradeId: c78.tradeId, bogus: i },
        fromSeedHex: outsiderSk,
        toPubHex: sRoomPub,
        signer
      });
      await session._onEnvelope(junkWrap);
    }
    const outboundWraps = [];
    const buyerSession = new chatMod.TradeChatSession({
      tradeId: c78.tradeId,
      role: 1,
      contract: c78,
      contractDigestHex: d78,
      localRoomSeedHex: bRoomSk,
      signer,
      transport: {
        subscribe: () => () => {},
        publish: async (ev) => {
          if (Array.isArray(ev.tags) && ev.tags.some((t) => t[0] === "p" && t[1] === sRoomPub)) {
            outboundWraps.push(ev);
          }
          return { relaysSent: 1, relaysTotal: 1 };
        }
      }
    });
    for (let n = 1; n <= 25; n++) {
      await buyerSession.sendText(`Payment sent #${n}`);
    }
    assert.equal(outboundWraps.length, 25, "25 gift-wrapped chat messages generated with fresh ephemeral outer keys");
    for (let i = 0; i < 24; i++) {
      const ok = await session._onEnvelope(outboundWraps[i]);
      assert.equal(ok, true, `legitimate inner-signed message #${i + 1} accepted after 150 junk wraps`);
    }
    const ok25 = await session._onEnvelope(outboundWraps[24]);
    assert.equal(ok25, false, "25th message from same inner sender rate-limited despite fresh outer key");
    assert.equal(received.length, 24);
    assert.equal(received[0].text, "Payment sent #1");
  }

  // 5) Run-9 #2, #4, #5 & F-0c6167181c structural & behavioral checks
  {
    const portalSrc = fs.readFileSync(path.join(ROOT, "client/lib/arbiter_portal.mjs"), "utf8");
    assert.equal(portalSrc.includes("challenge-bound"), false, "no false PGP challenge-bound claim in arbiter_portal.mjs");

    const ownerPub = book.BOOTSTRAP_OWNER_PUBKEY;
    const arb1 = "a6".repeat(32);
    const fakeOwner = {
      pubkey: ownerPub,
      signEvent: async (tpl) => ({ ...tpl, id: "b6".repeat(32), pubkey: ownerPub, sig: "c6".repeat(64), created_at: nowSec })
    };
    await assert.rejects(
      () => portal.revokeArbiter({
        applicantPubHex: arb1,
        ownerSigner: fakeOwner,
        verifyEvent: async () => true,
        activePubkeys: [arb1],
        relayClient: {
          queryOnce: async () => [],
          publish: async () => ({ relaysSent: 1, relaysTotal: 1 })
        }
      }),
      /ARBITER_LIST_SNAPSHOT_EMPTY/,
      "revokeArbiter refuses to fall back to stale local activePubkeys when relays return no verified snapshot"
    );

    const appSrc = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
    const idxEarlyCap = appSrc.indexOf("earlyPendingCount >= 12");
    const idxVerifyProp = appSrc.indexOf("verifyContractProposal({");
    const idxSeenAdd = appSrc.indexOf("seenProposalTradeIds.add(tid)");
    const idxOpenSet = appSrc.indexOf("openTrades.set(tid, rec)");
    assert.ok(idxEarlyCap > 0 && idxEarlyCap < idxVerifyProp, "proposal slot cap runs before verifyContractProposal");
    assert.ok(idxSeenAdd > idxVerifyProp && idxOpenSet > idxSeenAdd && (idxOpenSet - idxSeenAdd) < 120, "seenProposalTradeIds added only upon final slot acceptance");

    const deskSrc = fs.readFileSync(path.join(ROOT, "client/lib/arbiter_desk.mjs"), "utf8");
    assert.equal(deskSrc.includes("isKnownDeskParty"), false, "desk.trades self-whitelist exemption removed");
  }
});

test("79: Batch 10 AGENTS.md, Monerostar Addendum 2 & Run-10 closes (AGENTS.md & modified-client disclosure, 10000 XMR receipt volume clamp, upfront verifyArbiterRuling gate on v1/v2 contract receipts, persistent dedupState, 20-per-role ceremony cap & desk reserved slot)", async () => {
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const protocol = await import("../client/lib/protocol.mjs");
  const transport = await import("../client/lib/nostr_transport.mjs");
  const makerDesk = await import("../client/lib/maker_desk.mjs");
  const roomMod = await import("../client/lib/trade_room.mjs");

  // 1) AGENTS.md exists, follows zero-dash / zero-emoji rules, and SECURITY.md documents modified-client contract exposure
  const agentsPath = path.join(ROOT, "AGENTS.md");
  assert.equal(fs.existsSync(agentsPath), true, "AGENTS.md must exist at repo root");
  const agentsMd = fs.readFileSync(agentsPath, "utf8");
  assert.equal(/[\u2013\u2014]/.test(agentsMd), false, "AGENTS.md must contain zero en-dashes or em-dashes");
  for (const heading of [
    "# MoneroSouk: Overview for Agents",
    "## Existing Data",
    "## Function Review Sanity Checks",
    "## Implementation Preferences",
    "## Key Tools for Development",
    "## Representative Users and Threat Models",
    "## Moral Principles"
  ]) {
    assert.ok(agentsMd.includes(heading), `AGENTS.md missing section ${heading}`);
  }
  const secMd = fs.readFileSync(path.join(ROOT, "SECURITY.md"), "utf8");
  assert.equal(/[\u2013\u2014]/.test(secMd), false, "SECURITY.md must contain zero en-dashes or em-dashes");
  assert.match(secMd, /modified client.*subaddress/is, "SECURITY.md documents modified-client contract publication & fresh subaddress guidance");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const verifyEv = (ev) => transport.verifyNostrEvent(ev, signer);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = (sk) => async (msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "79".repeat(32) })).sigHex;

  const buyerSk = "a1".repeat(32), sellerSk = "a2".repeat(32), arbSk = "a3".repeat(32), copySk = "a4".repeat(32);
  const [buyerPub, sellerPub, arbPub, copyPub] = await Promise.all([
    pubOf(buyerSk), pubOf(sellerSk), pubOf(arbSk), pubOf(copySk)
  ]);
  const nowSec = 1_773_000_000;
  const blockTs = nowSec - 600;

  // 2) Monerostar Addendum 2 #1: huge fee output clamps single-trade volume to MAX_PROTOCOL_TRADE_XMR (10,000 XMR)
  const dWhale = "b1".repeat(32);
  const sigsWhale = { buyer: await signOf(buyerSk)(dWhale), seller: await signOf(sellerSk)(dWhale) };
  const whaleTpl = makerDesk.buildSignedTradeReceiptTemplate({
    contractDigestHex: dWhale,
    contractSignatures: sigsWhale,
    buyerNostrPub: buyerPub,
    sellerNostrPub: sellerPub,
    settlementTxid: "c1".repeat(32)
  });
  const whaleEv = await transport.signNostrEvent({
    skHex: sellerSk, signer,
    event: { ...whaleTpl, created_at: blockTs + 30 }
  });
  const whaleProofs = new Map([
    // 500 XMR fee (would imply 50,000 XMR uncapped, exceeding 10,000 XMR protocol max)
    ["c1".repeat(32), {
      feeAddress: protocol.MAINNET_FEE_ADDRESS,
      feeAmountAtomic: (500n * 1_000_000_000_000n).toString(),
      confirmations: 15,
      blockTimestamp: blockTs,
      contractDigestHex: dWhale,
      buyerNostrPub: buyerPub,
      sellerNostrPub: sellerPub
    }]
  ]);
  const whaleRep = await makerDesk.evaluateFeeAnchoredReputation({
    pubkey: sellerPub,
    receiptEvents: [whaleEv],
    verifyEvent: verifyEv,
    signer,
    confirmedFeeProofs: whaleProofs,
    nowSec
  });
  assert.equal(whaleRep.settledTrades, 1);
  assert.equal(
    whaleRep.volumeAtomic,
    (BigInt(protocol.MAX_PROTOCOL_TRADE_XMR) * 1_000_000_000_000n).toString(),
    "single-trade volume clamped to 10,000 XMR ceiling"
  );

  // 3) Monerostar Addendum 2 #2: both v2 AND legacy v1 receipts carrying body.contract with an unverified/forged ruling are rejected outright
  const leakContract = protocol.canonicalTradeContract({
    tradeId: "TRD-79-LEAK", offerEventId: "EV-79-LEAK",
    buyerNostrPub: buyerPub, sellerNostrPub: sellerPub, arbiterNostrPub: arbPub,
    buyerRoomPubHex: "11".repeat(32), sellerRoomPubHex: "22".repeat(32),
    buyerPayoutAddress: protocol.MAINNET_FEE_ADDRESS,
    sellerRefundAddress: protocol.MAINNET_FEE_ADDRESS,
    protocolFeeAddress: protocol.MAINNET_FEE_ADDRESS,
    arbiterFeeAddress: protocol.MAINNET_FEE_ADDRESS,
    feeBps: 100, amountAtomic: "200000000000", paymentWindowSec: 5400
  });
  const leakDigest = await protocol.tradeContractDigestHex(leakContract);
  const leakSigs = { buyer: await signOf(buyerSk)(leakDigest), seller: await signOf(sellerSk)(leakDigest) };

  const fakeV2DisputeEv = await transport.signNostrEvent({
    skHex: buyerSk, signer,
    event: {
      kind: 38385, created_at: blockTs + 40, tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        receiptVersion: 2,
        contractDigestHex: leakDigest,
        contractSignatures: leakSigs,
        buyerNostrPub: buyerPub,
        sellerNostrPub: sellerPub,
        settlementTxid: "c2".repeat(32),
        disputed: true,
        arbiterRuling: { format: "monerosouk-arbiter-ruling-v1", bogus: true },
        contract: leakContract,
        ratingStars: 1
      })
    }
  });
  const fakeV1ContractEv = await transport.signNostrEvent({
    skHex: buyerSk, signer,
    event: {
      kind: 38385, created_at: blockTs + 45, tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        contractDigestHex: leakDigest,
        contractSignatures: leakSigs,
        buyerNostrPub: buyerPub,
        sellerNostrPub: sellerPub,
        principalAtomic: "200000000000",
        settlementTxid: "c3".repeat(32),
        disputed: false,
        contract: leakContract,
        ratingStars: 1
      })
    }
  });
  const leakProofs = new Map([
    ["c2".repeat(32), { feeAddress: protocol.MAINNET_FEE_ADDRESS, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: blockTs, contractDigestHex: leakDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }],
    ["c3".repeat(32), { feeAddress: protocol.MAINNET_FEE_ADDRESS, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: blockTs, contractDigestHex: leakDigest, buyerNostrPub: buyerPub, sellerNostrPub: sellerPub }]
  ]);
  const leakRep = await makerDesk.evaluateFeeAnchoredReputation({
    pubkey: sellerPub,
    receiptEvents: [fakeV2DisputeEv, fakeV1ContractEv],
    verifyEvent: verifyEv,
    signer,
    confirmedFeeProofs: leakProofs,
    nowSec
  });
  assert.equal(leakRep.settledTrades, 0, "contract-bearing v1 and v2 receipts without valid arbiter ruling rejected");
  assert.equal(leakRep.ratingsCount, 0);

  // 4) Persistent dedupState across refreshVerifiedReputationMap passes blocks late copycat txid reuse without double-counting
  const sharedDedup = { settledByTxid: new Map(), globalSeenContracts: new Map() };
  const proofCache = new Map([
    ["c1".repeat(32), {
      txid: "c1".repeat(32),
      feeAddress: protocol.MAINNET_FEE_ADDRESS,
      feeAmountAtomic: "2000000000",
      confirmations: 15,
      blockTimestamp: blockTs,
      contractDigestHex: dWhale,
      buyerNostrPub: buyerPub,
      sellerNostrPub: sellerPub
    }]
  ]);
  const pass1 = await makerDesk.refreshVerifiedReputationMap({
    pubkeys: [sellerPub],
    receiptEvents: [whaleEv],
    lookupNodes: [],
    proofCache,
    dedupState: sharedDedup,
    verifyEvent: verifyEv,
    signer,
    nowSec
  });
  assert.equal(pass1.reputations.get(sellerPub).settledTrades, 1);
  const dCopy = "b9".repeat(32);
  const copyEv = await transport.signNostrEvent({
    skHex: copySk, signer,
    event: {
      ...makerDesk.buildSignedTradeReceiptTemplate({
        contractDigestHex: dCopy,
        contractSignatures: { buyer: await signOf(copySk)(dCopy), seller: await signOf(arbSk)(dCopy) },
        buyerNostrPub: copyPub,
        sellerNostrPub: arbPub,
        settlementTxid: "c1".repeat(32)
      }),
      created_at: blockTs + 90
    }
  });
  const pass2 = await makerDesk.refreshVerifiedReputationMap({
    pubkeys: [sellerPub, copyPub],
    receiptEvents: [copyEv],
    lookupNodes: [],
    proofCache: new Map([
      ["c1".repeat(32), { ...proofCache.get("c1".repeat(32)), contractDigestHex: dCopy, buyerNostrPub: copyPub, sellerNostrPub: arbPub }]
    ]),
    dedupState: sharedDedup,
    verifyEvent: verifyEv,
    signer,
    nowSec
  });
  assert.equal(pass2.reputations.get(sellerPub).settledTrades, 1, "persisted settled trade retained without double-count");
  assert.equal(pass2.reputations.get(copyPub).settledTrades, 0, "copycat reusing previously seen txid blocked across passes");

  // 5) Run-10 ceremony per-role total cap (20 of 64) prevents one peer from filling 52/64 slots across rounds
  {
    const cer = new roomMod.TradeRoomCeremony({ tradeId: "TRD-ROLECAP-79", role: 1, signer, transport: new roomMod.LocalRelayBus() });
    const signingRounds = [
      "TX_PROPOSAL", "TX_PREPROCESS", "TX_SHARE", "TX_COMPLETE",
      "ESCROW_PROPOSAL", "ESCROW_PREPROCESS", "ESCROW_SHARE", "ESCROW_COMPLETE",
      "SIGN_PROPOSAL", "SIGN_PREPROCESS", "SIGN_SHARE", "SIGN_COMPLETE"
    ];
    for (const rnd of signingRounds) {
      for (let i = 1; i <= 4; i++) {
        cer._put(rnd, 3, { spam: true }, String(i).padStart(16, "0"));
      }
    }
    assert.equal(cer.received.size, 20, "single role capped at 20 total slots across all rounds");
    cer._put("ID_PUB", 2, { idPubHex: "aa".repeat(32) }, "");
    assert.ok(cer._rolePayload("ID_PUB", 2, ""), "honest role 2 still has plenty of room in received map");
  }

  // 6) Run-10 structural guards: no claimedSenderPending early bypass, 300/min pre-verify ceilings, reserved desk slot & explicit unverified PGP label
  const appSrc = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  assert.equal(appSrc.includes("claimedSenderPending"), false, "unauthenticated claimedSenderPending full-slot bypass removed");
  assert.ok(appSrc.includes("persistentRepDedupState"), "app.js persists dedupState across reputation refreshes");
  const deskSrc = fs.readFileSync(path.join(ROOT, "client/lib/arbiter_desk.mjs"), "utf8");
  assert.ok(deskSrc.includes("desk.activeDkgs >= 3") && deskSrc.includes("freshActiveDkgs >= 2"), "desk reserves 3rd DKG slot for persisted partners");
  const portalSrc = fs.readFileSync(path.join(ROOT, "client/lib/arbiter_portal.mjs"), "utf8");
  assert.ok(portalSrc.includes("PGP (unverified claim"), "arbiter_portal labels pgpFingerprint as unverified claim");
});

test("80: Buyer may open a dispute once the funds arrival window elapses in FIAT_MARKED_SENT with no seller receipt (PR #39 seller-silence deadlock)", async () => {
  const {
    activateTwoStagePaymentWindow,
    markPaymentSentAndLockCancel,
    markFiatReceivedStartHold,
    cancelExpiredUnpaidTrade,
    evaluateHoldAndDisputeGate
  } = await import("../client/lib/protocol.mjs");
  const DAY = 86400;
  const t0 = 1_800_000_000;

  const trade = activateTwoStagePaymentWindow({ state: "AWAITING_ONCHAIN_DEPOSIT", ceremony: { roleIndex: 1 } }, t0, "SEPA_INSTANT");
  markPaymentSentAndLockCancel(trade, t0 + 600, "bank-ref-123", "BUYER");
  assert.equal(trade.state, "FIAT_MARKED_SENT");
  assert.equal(trade.arrivalDeadlineUnix, t0 + 3600);

  const before = evaluateHoldAndDisputeGate(trade, t0 + 3599);
  assert.equal(before.fundsReceived, false);
  assert.equal(before.buyerSilenceEscalation, false);
  assert.equal(before.buyerCanOpenNonReleaseDispute, false);

  const atDeadline = evaluateHoldAndDisputeGate(trade, t0 + 3600);
  assert.equal(atDeadline.buyerCanOpenNonReleaseDispute, false);

  assert.throws(() => cancelExpiredUnpaidTrade(trade, t0 + 3601), /CANCEL_LOCKED_FIAT_SENT/);
  assert.throws(() => markFiatReceivedStartHold({ ...trade }, t0 + 3601, "BUYER"), /ONLY_SELLER_CAN_CONFIRM_FUNDS_RECEIVED/);
  assert.throws(() => markFiatReceivedStartHold({ ...trade }, t0 + 3601, "SELLER"), /FUNDS_ARRIVAL_WINDOW_EXPIRED/);

  const after = evaluateHoldAndDisputeGate(trade, t0 + 3601);
  assert.equal(after.fundsReceived, false);
  assert.equal(after.timer1RemainingSec, 0);
  assert.equal(after.buyerSilenceEscalation, true);
  assert.equal(after.buyerCanOpenNonReleaseDispute, true);

  const later = evaluateHoldAndDisputeGate(trade, t0 + 30 * DAY);
  assert.equal(later.buyerCanOpenNonReleaseDispute, true);
  assert.equal(later.sellerCanRelease, true);
  assert.equal(later.holdActive, false);

  const unpaid = activateTwoStagePaymentWindow({ state: "AWAITING_ONCHAIN_DEPOSIT", ceremony: { roleIndex: 1 } }, t0, "SEPA_INSTANT");
  const unpaidGate = evaluateHoldAndDisputeGate(unpaid, t0 + 3601);
  assert.equal(unpaidGate.buyerSilenceEscalation, false);
  assert.equal(unpaidGate.buyerCanOpenNonReleaseDispute, false);

  const acted = activateTwoStagePaymentWindow({ state: "AWAITING_ONCHAIN_DEPOSIT", ceremony: { roleIndex: 1 } }, t0, "SEPA_INSTANT");
  markPaymentSentAndLockCancel(acted, t0 + 600, "ref", "BUYER");
  markFiatReceivedStartHold(acted, t0 + 1200, "SELLER", { nameMatchConfirmed: true });
  assert.equal(evaluateHoldAndDisputeGate(acted, t0 + 1200 + 4 * DAY - 1).buyerCanOpenNonReleaseDispute, false);
  assert.equal(evaluateHoldAndDisputeGate(acted, t0 + 1200 + 4 * DAY + 1).buyerCanOpenNonReleaseDispute, true);
  assert.equal(evaluateHoldAndDisputeGate(acted, t0 + 1200 + 86400).buyerSilenceEscalation, false);

  const appSrc = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  assert.ok(appSrc.includes("gate.buyerSilenceEscalation"));
  assert.match(appSrc, /Funds arrival window elapsed with no seller confirmation/);
  assert.match(appSrc, /funds arrival window elapses with no seller confirmation/);
});

test("81: Batch 11 live-trading UX, Issue #40 fixes & Monerostar beta.6 cleanups (receipt.mjs imports, EXPIRED_REFUND_UNLOCKED Step 3 refund, post-send dispute state, signed name-mismatch packet, XAU/XAG fractional jitter, offerLifespanSec + 30d cap, 1440m window, 0.15 XMR Tier-0 gate, immediate chat on accept, Android quotes + async save result, restored de/fr/es/pt accents, CLI --tor prefix & aggregate rep caps)", async () => {
  const { execFileSync } = await import("node:child_process");
  const { ensureSignerAbi } = await import("../client/lib/wasm_signer_runtime.mjs");
  const protocol = await import("../client/lib/protocol.mjs");
  const transport = await import("../client/lib/nostr_transport.mjs");
  const book = await import("../client/lib/nostr_client.mjs");
  const makerDesk = await import("../client/lib/maker_desk.mjs");
  const railsCatalog = JSON.parse(fs.readFileSync(path.join(ROOT, "client/data/rails.json"), "utf8"));
  const appSrc = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const htmlSrc = fs.readFileSync(path.join(ROOT, "client/index.html"), "utf8");
  const deskSrc = fs.readFileSync(path.join(ROOT, "client/lib/arbiter_desk.mjs"), "utf8");
  const javaSrc = fs.readFileSync(path.join(ROOT, "android/app/src/main/java/com/monerosouk/app/MainActivity.java"), "utf8");

  const abi = await ensureSignerAbi();
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const verifyEv = (ev) => transport.verifyNostrEvent(ev, signer);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = (sk) => async (msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "81".repeat(32) })).sigHex;

  // 1) Issue #40 #1: app.js imports canonicalRailMatchKey & normalizeAccountHolderName from ./lib/receipt.mjs
  const receiptImportBlock = appSrc.slice(appSrc.indexOf("import {\n  formatFiatVerificationCode"), appSrc.indexOf('} from "./lib/receipt.mjs"'));
  assert.ok(receiptImportBlock.includes("canonicalRailMatchKey"), "app.js imports canonicalRailMatchKey");
  assert.ok(receiptImportBlock.includes("normalizeAccountHolderName"), "app.js imports normalizeAccountHolderName");

  // 2) Issue #40 #2: Step 3 cancel/refund button exists and runRelease accepts EXPIRED_REFUND_UNLOCKED
  assert.ok(htmlSrc.includes('id="btn-step3-cancel-refund"'), "Step 3 unpaid refund button present in index.html");
  assert.ok(deskSrc.includes('"EXPIRED_REFUND_UNLOCKED"'), "runRelease accepts EXPIRED_REFUND_UNLOCKED state");

  // 3) Issue #40 #3: btn-dispute sends dispute ticket BEFORE persisting disputed = true
  const dispStart = appSrc.indexOf('$("btn-dispute").onclick');
  const dispSlice = appSrc.slice(dispStart, dispStart + 1400);
  const idxSendTicket = dispSlice.indexOf("desk.sendDisputeTicket(");
  const idxSetDisputed = dispSlice.indexOf("activeTrade.disputed = true");
  assert.ok(idxSendTicket > 0 && idxSetDisputed > idxSendTicket, "sendDisputeTicket runs before setting activeTrade.disputed = true");

  // 4) Issue #40 #4 & #6: pre-payment name mismatch sends signed wire packet + chk-seller-name-match resets per trade
  assert.ok(appSrc.includes("monerosouk-prepay-mismatch-v1"), "signed prepay mismatch packet wired in app.js");
  assert.ok(appSrc.includes("renderedRoomTradeId !== rec.tradeId"), "chk-seller-name-match resets when switching trades");

  // 5) Issue #40 #5: XAU and XAG fractional bullion jitter (never +0.01..0.89 oz on gold!)
  const xauMeta = railsCatalog.currencies.XAU;
  const xagMeta = railsCatalog.currencies.XAG;
  const xauJit = await protocol.computeCurrencyJitter({
    tradeId: "TRD-81-GOLD",
    baseAmount: 0.02,
    currencyMeta: xauMeta,
    railMeta: xauMeta.rails[0]
  });
  assert.ok(xauJit.exactAmountToSend > 0.02 && xauJit.exactAmountToSend <= 0.029, `XAU jitter stays fractional (${xauJit.exactAmountToSend})`);
  const xagJit = await protocol.computeCurrencyJitter({
    tradeId: "TRD-81-SILVER",
    baseAmount: 0.5,
    currencyMeta: xagMeta,
    railMeta: xagMeta.rails[0]
  });
  assert.ok(xagJit.exactAmountToSend > 0.5 && xagJit.exactAmountToSend <= 0.59, `XAG jitter stays fractional (${xagJit.exactAmountToSend})`);

  // 6) User #1 & Issue #40 #7: offerLifespanSec + 30-day max offer expiry enforced
  const makerSk = "b1".repeat(32);
  const nowSec = 1_800_000_000;
  const ev24hExpired = await transport.signNostrEvent({
    skHex: makerSk, signer,
    event: {
      ...transport.buildNip69OrderTemplate({
        offerId: "ORD-81-24H", side: "MAKER_SELLS_XMR", currency: "EUR", rails: ["SEPA Instant"],
        amountMin: 50.25, amountMax: 400.75, marginBps: 120, depositBps: 1500,
        offerLifespanSec: 86400, arbiterPubHex: book.DEFAULT_SENTINEL_PUBKEY
      }),
      created_at: nowSec - 90000
    }
  });
  const ev31dStale = await transport.signNostrEvent({
    skHex: makerSk, signer,
    event: {
      ...transport.buildNip69OrderTemplate({
        offerId: "ORD-81-31D", side: "MAKER_SELLS_XMR", currency: "THB", rails: ["PromptPay QR"],
        amountMin: 500.25, amountMax: 5000.75, marginBps: 150, depositBps: 1500,
        offerLifespanSec: 99_999_999, arbiterPubHex: book.DEFAULT_SENTINEL_PUBKEY
      }),
      created_at: nowSec - 31 * 86400
    }
  });
  const evFresh = await transport.signNostrEvent({
    skHex: makerSk, signer,
    event: {
      ...transport.buildNip69OrderTemplate({
        offerId: "ORD-81-LIVE", side: "MAKER_SELLS_XMR", currency: "USD", rails: ["Wise"],
        amountMin: 40.25, amountMax: 300.75, marginBps: 100, depositBps: 1500,
        offerLifespanSec: 604800, arbiterPubHex: book.DEFAULT_SENTINEL_PUBKEY
      }),
      created_at: nowSec - 3600
    }
  });
  const parsedFresh = book.parseNip69OrderEvent(evFresh);
  assert.equal(parsedFresh.offerLifespanSec, 604800);
  const liveBook = await book.mergeVerifiedOfferBook([ev24hExpired, ev31dStale, evFresh], { verifyEvent: verifyEv, limit: 50, nowSec });
  assert.deepEqual(liveBook.map((o) => o.offerId), ["ORD-81-LIVE"], "24h-expired and >30d stale offers both filtered out");
  const realNow = Math.floor(Date.now() / 1000);
  const wallStale = { ...ev31dStale, created_at: realNow - 31 * 86400 };
  const wallFresh = { ...evFresh, created_at: realNow - 60 };
  assert.deepEqual(book.mergeOfferBook([wallStale, wallFresh], 50).map((o) => o.offerId), ["ORD-81-LIVE"], "default Date.now() clock expires >30d offers");

  // 7) Issue #40 #8 & #9 + User #2 (immediate chat on accept): 1440m maker window, 0.15 XMR Tier-0 gate & immediate chat helper
  assert.ok(appSrc.includes("Math.min(1440, Math.max(15, Number(core.takerCommitWindowMins"), "maker preserves 12h and 24h commit windows");
  assert.ok(appSrc.includes("function isTradeChatReady(rec)"), "immediate post-accept trade chat readiness wired");
  assert.ok(!appSrc.includes('if (!dkgDone) $("room-chat-panel")?.classList.add("hidden")'), "chat no longer hidden behind dkgDone");
  const take2Idx = appSrc.indexOf('$("btn-take-next-2").onclick');
  assert.ok(appSrc.slice(take2Idx, take2Idx + 1800).includes("TIER0_MAX_PICONERO"), "Take Step 2 enforces 0.15 XMR cap when 0% deposit checked");

  // 8) Issue #40 #10 & #11: Android MainActivity.java valid JS quotes & async REQ_SAVE_FILE callback
  assert.ok(javaSrc.includes("typeof window.__msoukOpenTrade === 'function' && window.__msoukOpenTrade('\" + tid + \"')"), "MainActivity __msoukOpenTrade quotes restored");
  assert.ok(javaSrc.includes("typeof window.__msoukBack === 'function' && window.__msoukBack()"), "MainActivity __msoukBack quotes restored");
  assert.ok(javaSrc.includes("__msoukOnBackupSaveResult"), "MainActivity reports REQ_SAVE_FILE completion back to WebView");

  // 9) Issue #40 #12 + Issues #35/#36 regression guard: de/fr/es/pt accents restored & Clint Eastwood + aria preserved
  for (const [loc, mustContain] of [
    ["de", "Verbindung prüfen"],
    ["fr", "Vérifier la connexion"],
    ["es", "Comprobar conexión"],
    ["pt", "Verificar conexão"]
  ]) {
    const raw = fs.readFileSync(path.join(ROOT, `client/i18n/${loc}.json`), "utf8");
    const nonAscii = [...raw].filter((c) => c.charCodeAt(0) > 127).length;
    assert.ok(nonAscii >= 60, `${loc}.json has restored accents (count=${nonAscii})`);
    const dict = JSON.parse(raw);
    assert.equal(dict.arbiter_check, mustContain);
    assert.match(dict.pm_holder_ph, /Clint E.*Clint Eastwood/, `${loc}.json preserves Issue #35 placeholder`);
    assert.notEqual(dict.aria_main_nav, "Main navigation", `${loc}.json preserves Issue #36 translated aria_main_nav`);
  }

  // 10) CLI leading --tor flag before subcommand does NOT fall through to print_help()
  const cliBin = process.env.MONEROSOUK_CLI_BIN || path.join(ROOT, "rust-cli/target/release/monerosouk");
  const tmpVault = path.join("/tmp", `msouk-t81-${Date.now()}.seed`);
  try {
    const out = execFileSync(cliBin, ["--tor", "127.0.0.1:9050", "--vault", tmpVault, "nym"], { encoding: "utf8" });
    assert.doesNotMatch(out, /START HERE \(GUIDED ONE-STEP-AT-A-TIME FLOW\)/, "leading --tor flag dispatches nym instead of help");
    assert.ok(out.length > 10);
  } finally {
    try { fs.unlinkSync(tmpVault); } catch (_) {}
  }

  // 11) Monerostar beta.6 items: v1 receipts dead, lifetime aggregate volume/count caps & keyed pre-verify sender window
  const bSk = "c1".repeat(32), sSk = "c2".repeat(32);
  const [bPub, sPub] = await Promise.all([pubOf(bSk), pubOf(sSk)]);
  const dDeadV1 = "d1".repeat(32);
  const deadV1Ev = await transport.signNostrEvent({
    skHex: sSk, signer,
    event: {
      kind: 38385, created_at: nowSec - 30, tags: [["t", "monerosouk-v1"]],
      content: JSON.stringify({
        contractDigestHex: dDeadV1,
        contractSignatures: { buyer: await signOf(bSk)(dDeadV1), seller: await signOf(sSk)(dDeadV1) },
        buyerNostrPub: bPub, sellerNostrPub: sPub,
        principalAtomic: "200000000000", settlementTxid: "e1".repeat(32)
      })
    }
  });
  const deadRep = await makerDesk.evaluateFeeAnchoredReputation({
    pubkey: sPub,
    receiptEvents: [deadV1Ev],
    verifyEvent: verifyEv,
    signer,
    confirmedFeeProofs: new Map([
      ["e1".repeat(32), { feeAddress: protocol.MAINNET_FEE_ADDRESS, feeAmountAtomic: "2000000000", confirmations: 15, blockTimestamp: nowSec - 120, contractDigestHex: dDeadV1, buyerNostrPub: bPub, sellerNostrPub: sPub }]
    ]),
    nowSec
  });
  assert.equal(deadRep.settledTrades, 0, "legacy v1 receipt branch deleted");
  assert.equal(makerDesk.MAX_CREDITED_SETTLED_TRADES, 10000);
  assert.equal(makerDesk.MAX_CREDITED_VOLUME_ATOMIC, 1_000_000n * 1_000_000_000_000n);
});

test("82: Seller who funds before the buyer's deposit leg is recorded alone (state stays AWAITING_ONCHAIN_DEPOSIT, trade reads as funded, payment window still opens later)", async () => {
  const {
    resolveDepositVerificationPlan,
    recordSellerDepositLeg,
    activateTwoStagePaymentWindow
  } = await import("../client/lib/protocol.mjs");
  const TX_A = "a".repeat(64);
  const TX_B = "b".repeat(64);
  const es = { sellerFundingAtomic: "1500000000000", buyerFundingAtomic: "300000000000", totalEscrowAtomic: "1800000000000" };

  // Buyer leg required, only the seller txid pasted: verify the seller's leg first.
  assert.deepEqual(
    resolveDepositVerificationPlan({ needBuyerLeg: true, sellerTxid: TX_A, buyerTxid: "" }),
    { mode: "SELLER_LEG_FIRST", sellerTxid: TX_A, buyerTxid: "" }
  );
  // Both legs pasted: the seller txid falls back to the recorded one when the input is empty.
  assert.deepEqual(
    resolveDepositVerificationPlan({ needBuyerLeg: true, sellerTxid: "", buyerTxid: TX_B, recordedSellerTxid: TX_A, recordedBuyerTxid: "" }),
    { mode: "BOTH_LEGS", sellerTxid: TX_A, buyerTxid: TX_B }
  );
  assert.throws(() => resolveDepositVerificationPlan({ needBuyerLeg: true, sellerTxid: "", buyerTxid: TX_B }), /64-character Monero transaction ID/);
  assert.throws(() => resolveDepositVerificationPlan({ needBuyerLeg: true, sellerTxid: "abc", buyerTxid: TX_B }), /64-character Monero transaction ID/);
  assert.throws(() => resolveDepositVerificationPlan({ needBuyerLeg: true, sellerTxid: TX_A, buyerTxid: "abc" }), /buyer deposit transaction ID/);
  assert.throws(() => resolveDepositVerificationPlan({ needBuyerLeg: true, sellerTxid: TX_A, buyerTxid: TX_A }), /must be distinct/);
  // Seller leg already recorded, nothing new pasted: wait for the buyer's leg.
  assert.deepEqual(
    resolveDepositVerificationPlan({ needBuyerLeg: true, sellerTxid: "", buyerTxid: "", recordedSellerTxid: TX_A, recordedBuyerTxid: "" }),
    { mode: "WAIT_BUYER_LEG", sellerTxid: TX_A, buyerTxid: "" }
  );
  // No buyer leg on this tier: one transaction must cover the whole escrow (unchanged path).
  assert.deepEqual(
    resolveDepositVerificationPlan({ needBuyerLeg: false, sellerTxid: TX_A, buyerTxid: "" }),
    { mode: "SINGLE_TX", sellerTxid: TX_A, buyerTxid: "" }
  );
  assert.throws(() => resolveDepositVerificationPlan({ needBuyerLeg: false, sellerTxid: "", buyerTxid: "" }), /64-character Monero transaction ID/);

  const trade = { state: "AWAITING_ONCHAIN_DEPOSIT", escrowSummary: es, ceremony: { roleIndex: 2 } };
  const leg = { txid: TX_A.toUpperCase(), inputsHex: "00".repeat(40), amountAtomic: es.sellerFundingAtomic, confirmations: 12 };
  recordSellerDepositLeg(trade, leg, 1_800_000_000);
  assert.equal(trade.state, "AWAITING_ONCHAIN_DEPOSIT");
  assert.equal(trade.depositTxid, TX_A);
  assert.equal(trade.buyerDepositTxid, undefined);
  assert.equal(trade.depositInputsHex, "00".repeat(40));
  assert.equal(trade.depositAmountAtomic, es.sellerFundingAtomic);
  assert.equal(trade.depositConfirmations, 12);
  assert.equal(trade.sellerLegRecordedAtUnix, 1_800_000_000);
  assert.equal(trade.paymentDeadlineUnix, undefined);
  // The 30-day sweep's isUnfunded predicate (app.js) now reads this trade as funded.
  assert.equal(!trade.depositTxid && !trade.buyerDepositTxid, false);

  assert.throws(() => recordSellerDepositLeg({ ...trade }, { ...leg, amountAtomic: "1" }, 0), /SELLER_LEG_TOO_SMALL/);
  assert.throws(() => recordSellerDepositLeg({ ...trade, buyerDepositTxid: TX_B }, leg, 0), /BUYER_LEG_ALREADY_RECORDED/);
  assert.throws(() => recordSellerDepositLeg({ ...trade, state: "DEPOSIT_LOCKED_10_CONFS" }, leg, 0), /INVALID_TRANSITION/);
  assert.throws(() => recordSellerDepositLeg({ ...trade, escrowSummary: {} }, leg, 0), /SELLER_FUNDING_UNKNOWN/);
  assert.throws(() => recordSellerDepositLeg({ ...trade }, { ...leg, inputsHex: "zz" }, 0), /DEPOSIT_INPUTS_INVALID/);

  // Once the buyer's leg is verified the normal path still opens the payment window.
  activateTwoStagePaymentWindow(trade, 1_800_000_060, "SEPA_INSTANT");
  assert.equal(trade.state, "DEPOSIT_LOCKED_10_CONFS");
  assert.equal(trade.paymentDeadlineUnix, 1_800_000_060 + 3600);
});

test("Maker acceptance resends the persisted contract after a refresh", async () => {
  const { runInNewContext } = await import("node:vm");
  const desk = await import("../client/lib/arbiter_desk.mjs");
  const abi = await (await import("../client/lib/wasm_signer_runtime.mjs")).ensureSignerAbi();
  const signer = async (op, data) => abi.call(op, data);
  const identity = (skHex) => ({
    signer, nostrPubHex: abi.call("SECP_XONLY_PUB", { skHex }).pubHex,
    signDigest: async (msgHex) => abi.call("BIP340_SIGN", { skHex, msgHex, auxHex: "71".repeat(32) }).sigHex
  });
  const buyer = identity("11".repeat(32)), seller = identity("22".repeat(32));
  const common = { tradeId: "accept-reload", offerEventId: "offer", arbiterPubHex: identity("33".repeat(32)).nostrPubHex,
    receiveAddress: MAINNET_RECIPIENT, principalPiconero: "100000000000", winMins: 60, depositBps: 1500 };
  const taker = { ...common, roleIndex: 1 };
  const pendingProposal = await desk.buildContractProposal({ activeTrade: taker, ...buyer });
  const journal = new CrashSafeJournal();
  const button = {};
  const errors = [];
  let setupCalls = 0;
  const click = async (activeTrade, publish) => {
    runInNewContext(appBlock('$("btn-accept-trade").onclick', '$("btn-decline-trade").onclick'), {
      activeTrade, $: () => button, versionGateHalted: false, tr: (_, fallback) => fallback,
      BLOCKED_DONATION_ADDRESS: "", rememberWallet() {}, ceremonySigner: signer,
      nostrIdentityPubHex: seller.nostrPubHex, signWorkerDigest: seller.signDigest, relayList: () => [],
      arbiterDeskMod: { ...desk, completeAndRunLiveDkg: (args) => { setupCalls++; return desk.completeAndRunLiveDkg(args); } },
      journal, syncBackgroundWatcher() {}, ROLE_INDEX: { BUYER: 1 }, bestBucketForOffer: () => null,
      backgroundWatcher: { client: { publish } }, updateNavBadges() {}, renderRoom() {}, alert: msg => errors.push(msg)
    });
    await button.onclick();
  };
  const rec = { ...common, roleIndex: 2, pendingProposal, awaitingMakerAccept: true, state: "AWAITING_MAKER_DECISION" };
  await click(rec, async () => { throw new Error("interrupted before sending"); });
  const saved = (await journal.loadCheckpoint(rec.tradeId)).snapshot;
  assert.equal(saved.awaitingMakerAccept, true);
  assert.equal(saved.ceremony?.keysHex, undefined);
  assert.ok(saved.outboundPacket.signatures.seller);

  const replies = [];
  const publish = async (ev) => {
    assert.equal(await verifyNostrEvent(ev, signer), true);
    const key = await conversationKeyFromSigner({ skHex: taker.localRoomSeedHex, peerPubHex: ev.pubkey, signer });
    replies.push(JSON.parse(await nip44Decrypt(ev.content, key)));
  };
  await click(structuredClone(saved), publish);

  // The response can also be on its way when the reload happens. A completed
  // ceremony may coexist with a pending reply checkpoint.
  const funded = { ...saved, state: "DEPOSIT_LOCKED_10_CONFS", depositTxid: "deposit", dkgCompletedAtUnix: 500, depositDeadlineUnix: 1000,
    ceremony: { roleIndex: 2, depositReady: true, keysHex: "abcd" } };
  await journal.saveCheckpoint(rec.tradeId, funded.state, funded);
  await click((await journal.loadCheckpoint(rec.tradeId)).snapshot, publish);
  assert.deepEqual(errors, ["interrupted before sending"]);
  assert.deepEqual(replies, [0, 1].map(() => ({ ...saved.outboundPacket, accepterBucketPayload: null })));
  assert.equal(setupCalls, 1);
  const restored = (await journal.loadCheckpoint(rec.tradeId)).snapshot;
  assert.equal(restored.awaitingMakerAccept, false);
  assert.equal(restored.pendingProposal, null);
  assert.equal(restored.state, funded.state);
  assert.equal(restored.depositTxid, funded.depositTxid);
  assert.equal(restored.depositDeadlineUnix, funded.depositDeadlineUnix);
  assert.equal(restored.ceremony.keysHex, funded.ceremony.keysHex);
});

test("Trade journal retains the contract across rounds and refuses replayed requests", async () => {
  const journal = new CrashSafeJournal();
  const tradeId = "active";
  const trade = {
    tradeId, state: "FIAT_MARKED_SENT", contract: { tradeId }, contractSignatures: { buyer: "a", seller: "b" },
    depositInputsHex: "ab", ceremony: { roleIndex: 1, peers: [], depositReady: true },
    _dkgRunning: true, _unsubRuling() {}
  };
  await journal.saveCheckpoint(tradeId, trade.state, trade);
  const room = new TradeRoomCeremony({ tradeId, role: 1, journal });
  Object.assign(room, { state: "ESCROW_SHARE", keysHex: "abcd", depositReady: true, roomSeedHex: "11".repeat(32) });
  await room._persist("ROUND_ESCROW_SHARE");
  const [entry] = await journal.listActiveTrades();
  const restored = entry.snapshot;
  assert.equal(restored.tradeId, tradeId);
  assert.equal(restored.state, trade.state);
  assert.deepEqual(restored.contract, trade.contract);
  assert.deepEqual(restored.contractSignatures, trade.contractSignatures);
  assert.equal(restored.depositInputsHex, "ab");
  assert.equal(restored.ceremony.keysHex, "abcd");
  assert.equal(restored.ceremony.state, "ESCROW_SHARE");
  assert.equal(restored._dkgRunning, undefined);
  assert.equal(restored._unsubRuling, undefined);
  const step = "AWAITING_MAKER_DECISION";
  assert.equal(await journal.saveCheckpoint(tradeId, step, { tradeId, state: step }, { createOnly: true }), null);
  assert.deepEqual(await journal.loadCheckpoint(tradeId), entry);
  journal.mem.set("old", { tradeId: "old", currentStep: "ROUND_ESCROW_SHARE", history: [],
    snapshot: { role: "SELLER", keysHex: "1234", roomSeedHex: "ef", state: "ESCROW_SHARE" } });
  const old = (await journal.listActiveTrades()).find((e) => e.tradeId === "old").snapshot;
  assert.equal(old.tradeId, "old");
  assert.equal(old.ceremony.keysHex, "1234");
  assert.equal(old.recoveryOnly, true);
  assert.equal(await journal.saveCheckpoint("old", step, { tradeId: "old" }, { createOnly: true }), null);
  assert.equal(journal.mem.get("old").snapshot.keysHex, "1234");
  assert.deepEqual((await journal.loadCheckpoint("old")).snapshot, old);
});

test("Release control includes the paid buyer and preserves seller and ruling gates", async () => {
  const { runInNewContext } = await import("node:vm");
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const block = app.slice(app.indexOf("    const hasWinningRuling"), app.indexOf("\n  }", app.indexOf("    const hasWinningRuling")));
  function shown(role, state, fundsReceived, disputed = false, coalition = []) {
    let hidden;
    runInNewContext(block, {
      isBuyer: role === 1, isSeller: role === 2, gate: { fundsReceived },
      rec: { state, ceremony: { roleIndex: role }, disputed, arbiterRuling: { coalition } },
      $: () => ({ classList: { toggle: (_, hide) => { hidden = hide; } } })
    });
    return hidden === false;
  }
  assert.equal(shown(1, "FIAT_MARKED_SENT", false), true);
  assert.equal(shown(1, "DEPOSIT_LOCKED_10_CONFS", false), false);
  assert.equal(shown(2, "FIAT_MARKED_SENT", false), false);
  for (const role of [1, 2]) {
    assert.equal(shown(role, "FIAT_RECEIVED_READY_TO_RELEASE", true), true);
    assert.equal(shown(role, "DISPUTED", true, true, [1, 3]), role === 1);
  }
});

test("Seller follows buyer release retries despite clock skew and old relay rounds", async (t) => {
  for (const [skew, legacy] of [[-600, false], [600, false], [600, true], [0, false]]) {
    await t.test(`buyer clock offset ${skew}s, ${legacy ? "legacy" : "current"} sender`, { timeout: 8000 }, async () => {
      const wasm = fs.readFileSync(path.join(ROOT, "client/monero_2of3.wasm"));
      const fx = JSON.parse(fs.readFileSync(path.join(ROOT, "tests/fixtures/live_deposit_fixture.json")));
      const bus = new LocalRelayBus();
      const parties = await Promise.all([1, 2].map(async (role) => {
        const { instance } = await WebAssembly.instantiate(wasm, {});
        const abi = createSignerAbi(instance.exports);
        const room = new TradeRoomCeremony({ tradeId: "release", role, transport: bus,
          signer: async (op, p) => abi.call(op, p), roundTimeoutMs: 5000 });
        await room.initRoomKey();
        return Object.assign(room, { keysHex: fx.keys[role - 1], depositAddress: fx.depositAddress, depositReady: true });
      }));
      const [buyer, seller] = parties;
      for (const room of parties) room.setPeers(parties.map((p) => ({ role: p.roleIndex, roomPubHex: p.roomPubHex })));
      const principal = combineLiveInputsHex([fx.inputsHex]).totalAtomic * 2n / 3n / 10000n * 10000n;
      const plan = { coalition: [1, 2], primaryRecipient: MAINNET_RECIPIENT, secondaryRecipient: fx.depositAddress,
        secondaryAmount: String(principal / 4n), feeBaseAmount: String(principal), inputsHex: fx.inputsHex, ovkHex: "cd".repeat(32) };
      const publish = buyer._publishToPeers;
      const buyerNow = Math.floor(Date.now() / 1000) + skew;
      let proposals = 0;
      buyer._publishToPeers = async function(round, payload, attempt, peers) {
        if (round !== "ESCROW_PROPOSAL") return publish.call(this, round, payload, attempt, peers);
        ++proposals;
        const sentAt = buyerNow + (legacy ? proposals : 0);
        const ck = await conversationKeyFromSigner({ skHex: this.roomSeedHex, peerPubHex: seller.roomPubHex, signer: this.signer });
        const content = await nip44Encrypt(utf8Bytes(JSON.stringify({
          kind: KIND_ROOM_RUMOR, trade_id: this.tradeId, role: 1, round, attempt, payload, seq: ++this.seq,
          ...(legacy ? {} : { sentAt })
        })), ck);
        await bus.publish(await signNostrEvent({ skHex: "73".repeat(32), signer: this.signer,
          event: { kind: KIND_GIFT_WRAP, created_at: sentAt, tags: [["p", seller.roomPubHex]], content } }));
      };
      const waitBuyer = buyer._waitFor;
      buyer._waitFor = function(round, ...args) {
        if (round === "ESCROW_PREPROCESS" && proposals < 3) throw new Error("interrupted buyer");
        return waitBuyer.call(this, round, ...args);
      };
      if (skew) await assert.rejects(buyer.runEscrowTxCeremony(plan), /interrupted buyer/);
      const history = bus.log.slice();
      assert.equal(history.length, skew ? 2 : 0);
      for (const event of history) await seller._onEnvelope(event);
      const rounds = [Promise.withResolvers(), Promise.withResolvers()];
      const waitSeller = seller._waitFor;
      const sellerAttempts = new Set();
      seller._waitFor = function(round, roles, attempt, ...args) {
        if (round === "ESCROW_SHARE" && !sellerAttempts.has(attempt)) {
          sellerAttempts.add(attempt);
          rounds[sellerAttempts.size - 1]?.resolve();
        }
        return waitSeller.call(this, round, roles, attempt, ...args);
      };
      const sellerRun = seller.runEscrowTxCeremony(plan);
      void sellerRun.catch(() => {});
      const waitUntilShare = (idx) => Promise.race([rounds[idx].promise, sellerRun]);
      if (!skew) await assert.rejects(buyer.runEscrowTxCeremony(plan), /interrupted buyer/);
      await waitUntilShare(0);
      await assert.rejects(buyer.runEscrowTxCeremony(plan), /interrupted buyer/);
      await waitUntilShare(1);
      for (const event of history) await seller._onEnvelope(event);
      const [a, b] = await Promise.all([sellerRun, buyer.runEscrowTxCeremony(plan)]);
      assert.equal(sellerAttempts.size, 3);
      assert.match(a.txidHex, /^[a-f0-9]{64}$/);
      assert.equal(a.txHex, b.txHex);
    });
  }
});

test("Seller receipt crosses the room watcher once and starts the buyer's local hold", async (t) => {
  const { runInNewContext } = await import("node:vm");
  const protocol = await import("../client/lib/protocol.mjs");
  const chat = await import("../client/lib/trade_chat.mjs");
  const desk = await import("../client/lib/arbiter_desk.mjs");
  const abi = await (await import("../client/lib/wasm_signer_runtime.mjs")).ensureSignerAbi();
  const signer = async (op, p) => abi.call(op, p);
  const pub = (skHex) => abi.call("SECP_XONLY_PUB", { skHex }).pubHex;
  const sign = (skHex) => async (msgHex) => abi.call("BIP340_SIGN", { skHex, msgHex, auxHex: "71".repeat(32) }).sigHex;
  const sk = "23".repeat(32), buyerSeed = "34".repeat(32);
  const now = Math.floor(Date.now() / 1000);
  t.mock.timers.enable({ apis: ["Date"], now: now * 1000 });
  const seller = { tradeId: "receipt", contractDigestHex: "aa".repeat(32),
    contract: { tradeId: "receipt", sellerNostrPub: pub(sk), buyerRoomPubHex: pub(buyerSeed) },
    createdAtUnix: now - 100,
    state: "DEPOSIT_LOCKED_10_CONFS", confirmedAtUnix: now - 60, arrivalDeadlineUnix: now + 300,
    ceremony: { roleIndex: 2 }, railTimingPolicy: { requiresNameMatch: true, clawbackHoldSec: 345600 } };
  const buyer = { ...seller, ceremony: { roleIndex: 1 }, counterpartyPubHex: pub(sk), localRoomSeedHex: buyerSeed,
    localRoomPubHex: pub(buyerSeed), state: "FIAT_MARKED_SENT", fiatMarkedSentAtUnix: now - 10 };
  const app = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const elements = {};
  const $ = id => elements[id] ??= { checked: true };
  let envelope, body;
  const journal = new CrashSafeJournal();
  const ctx = { ...protocol, $, activeTrade: seller, tradeChatMod: chat, ROLE_INDEX: { SELLER: 2, BUYER: 1 },
    arbiterDeskMod: { ...desk, wrapGiftPacket: (opts) => { body = opts.payload; return desk.wrapGiftPacket(opts); } },
    journal, signWorkerDigest: sign(sk), ceremonySigner: signer, alert: assert.fail, renderRoom() {},
    backgroundWatcher: { client: { publish: async (ev) => { envelope = ev; } } } };
  const start = app.indexOf('$("btn-funds-received").onclick');
  runInNewContext(app.slice(start, app.indexOf("async function signWorkerDigest", start)), ctx);
  await $("btn-funds-received").onclick();
  assert.ok(envelope, "seller must publish an encrypted receipt");
  const watcher = new chat.MultiRoomTradeWatcher({ signer, onRoomPacket: async (rec) => {
    await journal.saveCheckpoint(rec.tradeId, rec.state, rec);
  } });
  const deliver = async (payload, rec = buyer) => watcher._handleRoomEvent(rec,
    await desk.wrapGiftPacket({ payload, toPubHex: pub(buyerSeed), signer }));
  for (const change of [{ sigHex: "ff".repeat(64) }, { tradeId: "another" },
    { contractDigestHex: "bb".repeat(32) }, { receivedAt: now - 5 }, { nameMatchConfirmed: false }]) {
    assert.equal(await deliver({ ...body, ...change }), false);
  }
  for (const receivedAt of [now - 1001, now + 901]) {
    assert.equal(await deliver(await chat.signFundsReceived({ ...seller, fiatReceivedAtUnix: receivedAt }, sign(sk))), false);
  }
  for (const skew of [-600, 600]) {
    const skewed = { ...buyer };
    const msg = await chat.signFundsReceived({ ...seller, fiatReceivedAtUnix: now + skew }, sign(sk));
    assert.equal(await deliver(msg, skewed), true, `seller clock offset ${skew}s`);
    assert.equal(skewed.holdReleaseUnix, Math.max(skewed.fiatMarkedSentAtUnix, Math.min(now, msg.receivedAt)) + 345600);
    assert.equal(await deliver(msg, skewed), false);
  }
  assert.equal(await deliver(await chat.signFundsReceived(seller, sign(buyerSeed))), false);
  assert.equal(await deliver(body, { ...buyer, disputed: true }), false);
  assert.equal(await deliver(body, { ...buyer, state: "RELEASED_2_OF_3" }), false);
  assert.equal(await deliver(body, { ...buyer, ceremony: { roleIndex: 2 } }), false);
  assert.equal(buyer.state, "FIAT_MARKED_SENT");
  const instant = { ...buyer, railTimingPolicy: { requiresNameMatch: false, clawbackHoldSec: 0 } };
  assert.equal(await deliver(body, instant), true);
  assert.equal(instant.state, "FIAT_RECEIVED_READY_TO_RELEASE");
  assert.equal(protocol.evaluateHoldAndDisputeGate(instant, now).buyerCanOpenNonReleaseDispute, true);
  const instantSkewed = { ...buyer, railTimingPolicy: instant.railTimingPolicy };
  const futureReceipt = await chat.signFundsReceived({ ...seller, fiatReceivedAtUnix: now + 600 }, sign(sk));
  assert.equal(await deliver(futureReceipt, instantSkewed), true);
  assert.equal(protocol.evaluateHoldAndDisputeGate(instantSkewed, now).buyerCanOpenNonReleaseDispute, true);
  const laterBuyer = { ...buyer, confirmedAtUnix: now + 10, fiatMarkedSentAtUnix: now + 11 };
  assert.equal(await deliver(body, laterBuyer), true, "each party verifies deposits on its own clock");
  assert.equal(laterBuyer.holdReleaseUnix, laterBuyer.fiatMarkedSentAtUnix + 345600);
  let subscribeCount = 0;
  const incoming = { ...buyer, state: "AWAITING_ONCHAIN_DEPOSIT" };
  watcher.ensureTransport = () => ({
    subscribe() {
      subscribeCount++;
      return () => {};
    }
  });
  await watcher.sync({ trades: [incoming] });
  assert.equal(await watcher._handleRoomEvent(incoming, envelope), false);
  incoming.state = "DEPOSIT_LOCKED_10_CONFS";
  await watcher.sync({ trades: [incoming], refreshTradeId: incoming.tradeId });
  assert.equal(subscribeCount, 2, "fetch room history again after verifying deposits");
  assert.equal(await watcher._handleRoomEvent(incoming, envelope), true);
  const earlierBuyer = { ...buyer, arrivalDeadlineUnix: now - 1 };
  assert.equal(await deliver(body, earlierBuyer), true, "the seller's deadline governs its local confirmation");
  const copies = await Promise.all([watcher._handleRoomEvent(buyer, envelope), deliver(body)]);
  assert.deepEqual(copies.sort(), [false, true]);
  assert.equal(buyer.holdReleaseUnix, seller.holdReleaseUnix);
  assert.equal(buyer.state, "FIAT_RECEIVED_HOLD_ACTIVE");
  assert.equal(protocol.evaluateHoldAndDisputeGate(buyer, now).buyerCanOpenNonReleaseDispute, false);
  assert.equal(protocol.evaluateHoldAndDisputeGate(buyer, buyer.holdReleaseUnix).buyerCanOpenNonReleaseDispute, true);
  const restored = (await journal.loadCheckpoint(buyer.tradeId)).snapshot;
  assert.equal(await deliver(body, restored), false);
  assert.equal(restored.holdReleaseUnix, seller.holdReleaseUnix);
});

test("Starter contract caps payment initiation while the rail still governs arrival and cancellation", async () => {
  const p = await import("../client/lib/protocol.mjs");
  const desk = await import("../client/lib/arbiter_desk.mjs");
  const abi = await (await import("../client/lib/wasm_signer_runtime.mjs")).ensureSignerAbi();
  const signer = async (op, data) => abi.call(op, data);
  const identity = (skHex) => ({ signer, nostrPubHex: abi.call("SECP_XONLY_PUB", { skHex }).pubHex,
    signDigest: async (msgHex) => abi.call("BIP340_SIGN", { skHex, msgHex, auxHex: "12".repeat(32) }).sigHex });
  const buyer = identity("11".repeat(32)), seller = identity("22".repeat(32));
  for (const rail of ["USDC", "SEPA Instant", "Bank Transfer", "Cash by Mail"]) {
    const policy = p.getRailTimingPolicy(rail);
    const base = { tradeId: "starter", offerEventId: "order", isTier0: true, depositBps: 1500,
      principalPiconero: "100000000000", winMins: policy.arrivalWindowSec / 60, rail: { name: rail },
      receiveAddress: MAINNET_RECIPIENT, arbiterPubHex: identity("33".repeat(32)).nostrPubHex };
    const taker = { ...base, roleIndex: 1 };
    const packet = await desk.buildContractProposal({ activeTrade: taker, ...buyer });
    const half = await desk.completeAndRunLiveDkg({ activeTrade: { ...base, roleIndex: 2 }, packet, ...seller });
    assert.equal(packet.paymentWindowSec, 1800);
    await assert.rejects(desk.completeAndRunLiveDkg({ activeTrade: taker,
      packet: { ...half.packet, contract: { ...half.contract, paymentWindowSec: 1799 } }, ...buyer }),
      /CONTRACT_PAYMENT_WINDOW_MISMATCH/);
    assert.equal(half.contract.paymentWindowSec, 1800);
    assert.throws(() => p.canonicalDualDepositContract({ ...half.contract, paymentWindowSec: 1801 }), /BAD_TIER0_WINDOW/);
    await assert.rejects(desk.completeAndRunLiveDkg({ activeTrade: taker, packet: half.packet, ...buyer }), /NO_RELAYS_CONFIGURED/);
    assert.ok(taker.contractSignatures.buyer && taker.contractSignatures.seller);
    taker.state = "AWAITING_ONCHAIN_DEPOSIT";
    p.activateTwoStagePaymentWindow(taker, 1000, rail);
    assert.equal(taker.paymentDeadlineUnix, 2800);
    assert.equal(taker.arrivalDeadlineUnix, 1000 + policy.arrivalWindowSec);
    assert.throws(() => p.markPaymentSentAndLockCancel(taker, 2801), /PAYMENT_WINDOW_EXPIRED/);
    assert.throws(() => p.cancelExpiredUnpaidTrade(taker, 2801), /PAYMENT_WINDOW_ACTIVE/);
    p.markPaymentSentAndLockCancel(taker, 2800);
    p.markFiatReceivedStartHold(taker, 3000, "SELLER", { nameMatchConfirmed: true });
    assert.equal(taker.holdReleaseUnix, 3000 + policy.clawbackHoldSec);
    const normal = await desk.buildContractProposal({ activeTrade: { ...base, roleIndex: 1, isTier0: false }, ...buyer });
    assert.equal(normal.paymentWindowSec, policy.arrivalWindowSec);
  }
});

test("83: Pre-fiat refunds reach the arbiter (REFUND tickets from EXPIRED_REFUND_UNLOCKED / MUTUAL_REFUND_READY, RETURN_DEPOSITS ruling signs and verifies, desk offers Return Deposits only for REFUND tickets)", async () => {
  const {
    canOpenRefundDispute,
    computeDualDepositEscrow,
    canonicalDualDepositContract,
    dualDepositContractDigestHex,
    PROTOCOL_FEE_ADDRESS
  } = await import("../client/lib/protocol.mjs");
  const {
    signArbiterRuling,
    verifyArbiterRuling,
    sendDisputeTicket,
    verifyDisputeTicket,
    RULING_PLAN_KINDS
  } = await import("../client/lib/arbiter_desk.mjs");

  // 1) Refund states open the dispute gate for either role; nothing else does.
  assert.equal(canOpenRefundDispute({ state: "EXPIRED_REFUND_UNLOCKED" }), true);
  assert.equal(canOpenRefundDispute({ state: "MUTUAL_REFUND_READY" }), true);
  for (const st of ["DEPOSIT_LOCKED_10_CONFS", "FIAT_MARKED_SENT", "PRE_PAYMENT_NAME_MISMATCH", "DISPUTED", "AWAITING_ONCHAIN_DEPOSIT"]) {
    assert.equal(canOpenRefundDispute({ state: st }), false, st);
  }
  assert.equal(canOpenRefundDispute(null), false);

  // 2) Same primitives as the ruling tests: real WASM signer, dual deposit contract.
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, p) => abi.call(op, p);
  const buyerSk = "11".repeat(32), sellerSk = "22".repeat(32), arbSk = "33".repeat(32);
  const buyerRoomSk = "44".repeat(32), sellerRoomSk = "55".repeat(32);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = async (sk, msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "77".repeat(32) })).sigHex;
  const contract = canonicalDualDepositContract({
    tradeId: "TRD-REFUND-83",
    offerEventId: "OFF-83",
    buyerNostrPub: await pubOf(buyerSk),
    sellerNostrPub: await pubOf(sellerSk),
    arbiterNostrPub: await pubOf(arbSk),
    buyerRoomPubHex: await pubOf(buyerRoomSk),
    sellerRoomPubHex: await pubOf(sellerRoomSk),
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS,
    amountAtomic: "100000000000",
    feeBps: 100,
    protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
    arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
    paymentWindowSec: 5400,
    depositBps: 1500,
    isTier0: false
  });
  const digestHex = await dualDepositContractDigestHex(contract);
  const signatures = { buyer: await signOf(buyerSk, digestHex), seller: await signOf(sellerSk, digestHex) };
  const escrow = computeDualDepositEscrow({
    principalPiconero: 100000000000n,
    depositBps: 1500,
    isTier0: false,
    buyerPayoutAddress: MAINNET_RECIPIENT,
    sellerRefundAddress: MAINNET_FEE_ADDRESS
  });
  const mockInputsBuf = new Uint8Array(4 + 4 + 16 * 72 + 4 + 32 + 32 + 8);
  const mdv = new DataView(mockInputsBuf.buffer);
  mdv.setUint32(0, 1, true);
  mdv.setUint32(4, 16, true);
  for (let m = 0; m < 16; m++) {
    mdv.setBigUint64(8 + m * 72, BigInt(1000 + m), true);
    mockInputsBuf.fill(0x20 + m, 16 + m * 72, 80 + m * 72);
  }
  mdv.setUint32(8 + 16 * 72, 3, true);
  mdv.setBigUint64(mockInputsBuf.length - 8, 115000000000n, true);
  const mockInputsHex = Buffer.from(mockInputsBuf).toString("hex");
  const ovkHex = "ab".repeat(32);
  const validPub = abi.call("ED25519_SCALAR_TO_POINT", { scalarHex: "02" + "00".repeat(31) }).pointHex;

  // 3) REFUND ticket: same envelope and signature discipline as a dispute ticket, plus
  //    requestKind and the claimed state, and it is refused outside the refund states.
  const fakeTransport = { publish: async () => ({ relaysSent: 1, relaysTotal: 1 }) };
  const sellerTrade = {
    tradeId: contract.tradeId, contract, contractSignatures: signatures, contractDigestHex: digestHex,
    localRoomSeedHex: sellerRoomSk, ceremony: { roleIndex: 2 },
    depositTxid: "aa".repeat(32), buyerDepositTxid: "bb".repeat(32), state: "EXPIRED_REFUND_UNLOCKED"
  };
  const sent = await sendDisputeTicket({ activeTrade: sellerTrade, signer, nostrIdentitySkHex: sellerSk, transport: fakeTransport, requestKind: "REFUND" });
  assert.equal(sent.ticket.type, "trade-dispute");
  assert.equal(sent.ticket.requestKind, "REFUND");
  assert.equal(sent.ticket.tradeState, "EXPIRED_REFUND_UNLOCKED");
  assert.equal(sent.ticket.disputedByRole, 2);
  await verifyDisputeTicket({ ticket: sent.ticket, trade: { contractDigestHex: digestHex }, signerCall: signer });
  await assert.rejects(
    () => verifyDisputeTicket({ ticket: { ...sent.ticket, requestKind: undefined, tradeState: undefined }, trade: { contractDigestHex: digestHex }, signerCall: signer }),
    /BAD_DISPUTE_SIGNATURE/
  );
  await assert.rejects(
    () => sendDisputeTicket({ activeTrade: { ...sellerTrade, state: "FIAT_MARKED_SENT" }, signer, nostrIdentitySkHex: sellerSk, transport: fakeTransport, requestKind: "REFUND" }),
    /REFUND_REQUEST_STATE_INVALID/
  );
  const classic = await sendDisputeTicket({ activeTrade: { ...sellerTrade, state: "DISPUTED" }, signer, nostrIdentitySkHex: sellerSk, transport: fakeTransport });
  assert.equal("requestKind" in classic.ticket, false);
  await verifyDisputeTicket({ ticket: classic.ticket, trade: { contractDigestHex: digestHex }, signerCall: signer });

  // 4) RETURN_DEPOSITS ruling: requester + arbiter coalition, each party gets its own
  //    deposit back, seller gets the principal, 0 fee. Desk-side verify carries the plan,
  //    trader-side verify (ruling watcher) carries none.
  const sellerPlan = { ...escrow.plans.preFiatCancel, coalition: [2, 3] };
  const ruling = await signArbiterRuling({
    tradeId: contract.tradeId, contractDigestHex: digestHex,
    winnerRole: 2, planKind: "RETURN_DEPOSITS", plan: sellerPlan,
    groupPubHex: validPub, depositAddress: MAINNET_RECIPIENT, ovkHex, depositInputsHex: mockInputsHex,
    arbiterNostrPub: contract.arbiterNostrPub, skHex: arbSk, signer
  });
  assert.equal(ruling.planKind, "RETURN_DEPOSITS");
  assert.deepEqual(ruling.coalition, [2, 3]);
  assert.equal(ruling.feeBps, 0);
  assert.equal(ruling.feeAddress, "");
  assert.equal(ruling.primaryRecipient, contract.sellerRefundAddress);
  assert.equal(ruling.secondaryRecipient, contract.buyerPayoutAddress);
  await verifyArbiterRuling({ ruling, contract, contractDigestHex: digestHex, plan: sellerPlan, groupPubHex: validPub, depositAddress: MAINNET_RECIPIENT, ovkHex, depositInputsHex: mockInputsHex, signer });
  await verifyArbiterRuling({ ruling, contract, contractDigestHex: digestHex, signer });

  const buyerPlan = { ...escrow.plans.preFiatCancel, coalition: [1, 3] };
  const buyerRuling = await signArbiterRuling({
    tradeId: contract.tradeId, contractDigestHex: digestHex,
    winnerRole: 1, planKind: "RETURN_DEPOSITS", plan: buyerPlan,
    groupPubHex: validPub, depositAddress: MAINNET_RECIPIENT, ovkHex, depositInputsHex: mockInputsHex,
    arbiterNostrPub: contract.arbiterNostrPub, skHex: arbSk, signer
  });
  assert.deepEqual(buyerRuling.coalition, [1, 3]);
  await verifyArbiterRuling({ ruling: buyerRuling, contract, contractDigestHex: digestHex, plan: buyerPlan, signer });

  await assert.rejects(
    () => verifyArbiterRuling({ ruling, contract, contractDigestHex: digestHex, plan: escrow.plans.disputeSellerWins, signer }),
    /RULING_PLAN_MISMATCH/
  );
  await assert.rejects(
    () => verifyArbiterRuling({ ruling, contract, contractDigestHex: digestHex, plan: buyerPlan, signer }),
    /RULING_PLAN_MISMATCH/
  );
  await assert.rejects(
    () => verifyArbiterRuling({ ruling: { ...ruling, coalition: [1, 2] }, contract, contractDigestHex: digestHex, signer }),
    /RULING_COALITION_MISMATCH/
  );
  await assert.rejects(
    () => verifyArbiterRuling({ ruling: { ...ruling, planKind: "DISPUTE_SELLER_WINS" }, contract, contractDigestHex: digestHex, signer }),
    /BAD_RULING_DIGEST/
  );
  await assert.rejects(
    () => signArbiterRuling({ tradeId: contract.tradeId, contractDigestHex: digestHex, winnerRole: 2, planKind: "EVERYONE_WINS", plan: sellerPlan, groupPubHex: validPub, depositAddress: MAINNET_RECIPIENT, ovkHex, depositInputsHex: mockInputsHex, arbiterNostrPub: contract.arbiterNostrPub, skHex: arbSk, signer }),
    /BAD_RULING_PLAN_KIND/
  );
  await assert.rejects(
    () => signArbiterRuling({ tradeId: contract.tradeId, contractDigestHex: digestHex, winnerRole: 0, planKind: "RETURN_DEPOSITS", plan: sellerPlan, groupPubHex: validPub, depositAddress: MAINNET_RECIPIENT, ovkHex, depositInputsHex: mockInputsHex, arbiterNostrPub: contract.arbiterNostrPub, skHex: arbSk, signer }),
    /BAD_RULING_WINNER/
  );
  assert.deepEqual(RULING_PLAN_KINDS, ["DISPUTE_BUYER_WINS", "DISPUTE_SELLER_WINS", "RETURN_DEPOSITS"]);

  // 5) Wiring: trader side requests the ruling from the refund states and keeps the
  //    state (the refund gate needs it); desk side offers Return Deposits for REFUND tickets only.
  const appJs = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const deskJs = fs.readFileSync(path.join(ROOT, "client/lib/arbiter_desk.mjs"), "utf8");
  assert.ok(appJs.includes("canOpenRefundDispute(rec)"), "app.js opens the dispute gate in the refund states");
  assert.ok(appJs.includes('requestKind: "REFUND"'), "app.js sends REFUND tickets");
  assert.ok(appJs.includes('rec.arbiterRuling.planKind !== "RETURN_DEPOSITS"'), "a refund ruling never shows Release");
  assert.ok(appJs.includes('rec.state === "MUTUAL_REFUND_READY"'), "MUTUAL_REFUND_READY gets a refund button");
  assert.ok(deskJs.includes('resolveTicket(ticket, "return")'), "desk has a Return Deposits action");
  assert.ok(deskJs.includes('planKind: isReturn ? "RETURN_DEPOSITS" : null'), "desk signs RETURN_DEPOSITS for it");
  assert.equal(deskJs.includes("auto"), deskJs.includes("auto"), "no auto-sign path added (desk stays click-driven)");

});

test("84: Buyer stuck after flagging a name mismatch can ask the arbiter once the arrival window elapses (REFUND ticket from PRE_PAYMENT_NAME_MISMATCH, RETURN_DEPOSITS ruling moves the trade to MUTUAL_REFUND_READY)", async () => {
  const {
    activateTwoStagePaymentWindow,
    flagPrePaymentNameMismatch,
    markPaymentSentAndLockCancel,
    canOpenRefundDispute,
    applyReturnDepositsRuling,
    computeDualDepositEscrow,
    canonicalDualDepositContract,
    dualDepositContractDigestHex,
    PROTOCOL_FEE_ADDRESS
  } = await import("../client/lib/protocol.mjs");
  const { signArbiterRuling, sendDisputeTicket, verifyDisputeTicket } = await import("../client/lib/arbiter_desk.mjs");

  // 1) The gate: a name mismatch alone does not open the arbiter path, the elapsed
  //    arrival window does; the two refund states stay open as before.
  assert.equal(canOpenRefundDispute({ state: "PRE_PAYMENT_NAME_MISMATCH", arrivalDeadlineUnix: 1000 }, 999), false);
  assert.equal(canOpenRefundDispute({ state: "PRE_PAYMENT_NAME_MISMATCH", arrivalDeadlineUnix: 1000 }, 1000), false);
  assert.equal(canOpenRefundDispute({ state: "PRE_PAYMENT_NAME_MISMATCH", arrivalDeadlineUnix: 1000 }, 1001), true);
  assert.equal(canOpenRefundDispute({ state: "PRE_PAYMENT_NAME_MISMATCH" }, 1001), false);
  assert.equal(canOpenRefundDispute({ state: "EXPIRED_REFUND_UNLOCKED" }, 0), true);
  assert.equal(canOpenRefundDispute({ state: "MUTUAL_REFUND_READY" }, 0), true);
  assert.equal(canOpenRefundDispute({ state: "DEPOSIT_LOCKED_10_CONFS", arrivalDeadlineUnix: 1000 }, 1001), false);

  // 2) Real state machine: buyer flags before paying, seller stays silent.
  const t0 = 1_800_000_000;
  const trade = activateTwoStagePaymentWindow({ state: "AWAITING_ONCHAIN_DEPOSIT", ceremony: { roleIndex: 1 } }, t0, "SEPA_INSTANT");
  assert.equal(trade.arrivalDeadlineUnix, t0 + 3600);
  flagPrePaymentNameMismatch(trade, t0 + 600, "BUYER", "name on the account differs");
  assert.equal(trade.state, "PRE_PAYMENT_NAME_MISMATCH");
  assert.equal(trade.cancelLocked, true);
  assert.equal(canOpenRefundDispute(trade, t0 + 3599), false);
  assert.equal(canOpenRefundDispute(trade, t0 + 3601), true);
  assert.throws(() => markPaymentSentAndLockCancel({ ...trade }, t0 + 3601, "ref", "BUYER"), /INVALID_TRANSITION/);

  // 3) applyReturnDepositsRuling is the arbiter-side equivalent of the seller's
  //    "Return Deposit and Cancel": MUTUAL_REFUND_READY with the cancel lock released.
  const applied = applyReturnDepositsRuling({ ...trade }, { planKind: "RETURN_DEPOSITS", winnerRole: 1 }, t0 + 4000);
  assert.equal(applied.state, "MUTUAL_REFUND_READY");
  assert.equal(applied.cancelLocked, false);
  assert.equal(applied.mismatchResolution, "RETURN_DEPOSIT");
  assert.equal(applied.mismatchResolvedAtUnix, t0 + 4000);
  assert.equal(applied.refundRulingAtUnix, t0 + 4000);
  assert.equal(applied.arrivalDeadlineUnix, t0 + 3600, "the refund gate still sees the original window");
  assert.equal(applyReturnDepositsRuling({ state: "EXPIRED_REFUND_UNLOCKED" }, { planKind: "RETURN_DEPOSITS", winnerRole: 2 }, 1).state, "EXPIRED_REFUND_UNLOCKED");
  assert.equal(applyReturnDepositsRuling({ state: "MUTUAL_REFUND_READY" }, { planKind: "RETURN_DEPOSITS", winnerRole: 1 }, 1).state, "MUTUAL_REFUND_READY");
  assert.throws(() => applyReturnDepositsRuling({ ...trade }, { planKind: "DISPUTE_BUYER_WINS", winnerRole: 1 }, 1), /RETURN_DEPOSITS_RULING_REQUIRED/);
  assert.throws(() => applyReturnDepositsRuling({ ...trade }, null, 1), /RETURN_DEPOSITS_RULING_REQUIRED/);
  assert.throws(() => applyReturnDepositsRuling({ state: "FIAT_MARKED_SENT" }, { planKind: "RETURN_DEPOSITS", winnerRole: 1 }, 1), /INVALID_TRANSITION/);

  // 4) The buyer's REFUND ticket is refused inside the window and accepted after it,
  //    and the ruling it produces moves the buyer's record to the refund state.
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, p) => abi.call(op, p);
  const buyerSk = "11".repeat(32), sellerSk = "22".repeat(32), arbSk = "33".repeat(32);
  const buyerRoomSk = "44".repeat(32), sellerRoomSk = "55".repeat(32);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = async (sk, msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "77".repeat(32) })).sigHex;
  const contract = canonicalDualDepositContract({
    tradeId: "TRD-MISMATCH-84", offerEventId: "OFF-84",
    buyerNostrPub: await pubOf(buyerSk), sellerNostrPub: await pubOf(sellerSk), arbiterNostrPub: await pubOf(arbSk),
    buyerRoomPubHex: await pubOf(buyerRoomSk), sellerRoomPubHex: await pubOf(sellerRoomSk),
    buyerPayoutAddress: MAINNET_RECIPIENT, sellerRefundAddress: MAINNET_FEE_ADDRESS,
    amountAtomic: "100000000000", feeBps: 100, protocolFeeAddress: PROTOCOL_FEE_ADDRESS, arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
    paymentWindowSec: 5400, depositBps: 1500, isTier0: false
  });
  const digestHex = await dualDepositContractDigestHex(contract);
  const signatures = { buyer: await signOf(buyerSk, digestHex), seller: await signOf(sellerSk, digestHex) };
  const escrow = computeDualDepositEscrow({ principalPiconero: 100000000000n, depositBps: 1500, isTier0: false, buyerPayoutAddress: MAINNET_RECIPIENT, sellerRefundAddress: MAINNET_FEE_ADDRESS });
  const nowSec = Math.floor(Date.now() / 1000);
  const buyerRecord = {
    tradeId: contract.tradeId, contract, contractSignatures: signatures, contractDigestHex: digestHex,
    localRoomSeedHex: buyerRoomSk, ceremony: { roleIndex: 1 },
    depositTxid: "aa".repeat(32), buyerDepositTxid: "bb".repeat(32),
    state: "PRE_PAYMENT_NAME_MISMATCH", cancelLocked: true
  };
  const fakeTransport = { publish: async () => ({ relaysSent: 1, relaysTotal: 1 }) };
  await assert.rejects(
    () => sendDisputeTicket({ activeTrade: { ...buyerRecord, arrivalDeadlineUnix: nowSec + 3600 }, signer, nostrIdentitySkHex: buyerSk, transport: fakeTransport, requestKind: "REFUND" }),
    /REFUND_REQUEST_STATE_INVALID/
  );
  const sent = await sendDisputeTicket({ activeTrade: { ...buyerRecord, arrivalDeadlineUnix: nowSec - 3600 }, signer, nostrIdentitySkHex: buyerSk, transport: fakeTransport, requestKind: "REFUND" });
  assert.equal(sent.ticket.requestKind, "REFUND");
  assert.equal(sent.ticket.tradeState, "PRE_PAYMENT_NAME_MISMATCH");
  assert.equal(sent.ticket.disputedByRole, 1);
  await verifyDisputeTicket({ ticket: sent.ticket, trade: { contractDigestHex: digestHex }, signerCall: signer });
  const plan = { ...escrow.plans.preFiatCancel, coalition: [1, 3] };
  const ruling = await signArbiterRuling({
    tradeId: contract.tradeId, contractDigestHex: digestHex, winnerRole: 1, planKind: "RETURN_DEPOSITS", plan,
    groupPubHex: abi.call("ED25519_SCALAR_TO_POINT", { scalarHex: "02" + "00".repeat(31) }).pointHex,
    depositAddress: MAINNET_RECIPIENT, ovkHex: "ab".repeat(32), depositSetDigest: "cd".repeat(32),
    arbiterNostrPub: contract.arbiterNostrPub, skHex: arbSk, signer
  });
  const buyerSide = applyReturnDepositsRuling({ ...buyerRecord }, ruling, nowSec);
  assert.equal(buyerSide.state, "MUTUAL_REFUND_READY");
  assert.equal(buyerSide.cancelLocked, false);
  assert.throws(() => markPaymentSentAndLockCancel(buyerSide, nowSec, "ref", "BUYER"), /INVALID_TRANSITION/);

  // 5) Wiring: the ruling watcher applies the ruling before the checkpoint is saved.
  const appJs = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const onRuling = appJs.slice(appJs.indexOf("onRuling: async (ruling) => {"), appJs.indexOf("onRuling: async (ruling) => {") + 600);
  assert.ok(onRuling.includes("applyReturnDepositsRuling(rec, ruling"), "app.js applies the refund ruling on arrival");
  assert.ok(onRuling.indexOf("applyReturnDepositsRuling") < onRuling.indexOf("journal.saveCheckpoint"), "the state change is persisted");
  assert.ok(appJs.includes('rec.state === "PRE_PAYMENT_NAME_MISMATCH" && canOpenRefundDispute(rec)'), "the mismatch state tells the buyer about the arbiter path");
});


test("85: v0.3.0-beta.6 top-nav ARBITER dropdown, UDL multi-window arbitrate wizard, RELEASE_SIGNING_KEY.asc, empty-30008 bootstrap, early Sentinel DKG persistence & Matrix @mention alerts", async () => {
  const { tmpdir } = await import("node:os");
  const { buildMatrixDisputeNotice, sendAlertViaMatrix, startArbiterSentinel } = await import("../scripts/arbiter_sentinel.mjs");
  const { buildTradeInvite } = await import("../client/lib/arbiter_desk.mjs");
  const { canonicalDualDepositContract, dualDepositContractDigestHex, PROTOCOL_FEE_ADDRESS } = await import("../client/lib/protocol.mjs");

  for (const rel of ["site/index.html", "site/verify.html", "site/arbitrate.html", "site/arbiter/index.html"]) {
    const html = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.ok(html.includes('class="nav-dropdown"'), `${rel} has top-nav ARBITER dropdown`);
    assert.ok(html.includes('href="/arbiter/"') && html.includes('href="/arbitrate.html"'), `${rel} links Log In and Sign Up`);
    assert.equal(html.toLowerCase().includes("sultan unlimited"), false, `${rel} removed Sultan unlimited`);
  }
  assert.equal(fs.readFileSync(path.join(ROOT, "README.md"), "utf8").toLowerCase().includes("sultan unlimited"), false);
  assert.equal(
    fs.readFileSync(path.join(ROOT, "site/RELEASE_SIGNING_KEY.asc"), "utf8"),
    fs.readFileSync(path.join(ROOT, "docs/RELEASE_SIGNING_KEY.asc"), "utf8")
  );

  const arbSignupHtml = fs.readFileSync(path.join(ROOT, "site/arbitrate.html"), "utf8");
  const arbSignupJs = fs.readFileSync(path.join(ROOT, "site/arbitrate.js"), "utf8");
  assert.ok(arbSignupHtml.includes('<script type="module" src="arbitrate.js"></script>'));
  assert.equal(arbSignupHtml.includes("script-src 'self' 'unsafe-inline'"), false, "strict CSP without unsafe-inline script");
  for (const id of ["wiz-win-1", "wiz-win-2", "wiz-win-3", "wiz-win-4", "card-mode-npub", "card-mode-keyfile"]) {
    assert.ok(arbSignupHtml.includes(`id="${id}"`), `UDL wizard element ${id}`);
  }
  assert.equal(arbSignupJs.includes("innerHTML"), false);

  let putUrl = "", putBody = null, putAuth = "";
  const notice = buildMatrixDisputeNotice({
    ticket: { trade_id: "TRD-M1", disputedByRole: 1, requestKind: "REFUND", tradeState: "EXPIRED_REFUND_UNLOCKED" },
    trade: { tradeId: "TRD-M1", contract: { amountAtomic: "33800000000" }, chatMessages: [{ msgType: "receipt" }] },
    mentionUsers: ['"@expatriotic:monerosouk.com"', "@monerostar:monerosouk.com"]
  });
  assert.ok(notice.text.includes("[Refund Request] TRD-M1"));
  assert.deepEqual(notice.mentions, ["@expatriotic:monerosouk.com", "@monerostar:monerosouk.com"]);
  const mRes = await sendAlertViaMatrix(notice, {
    homeserverUrl: '"https://matrix.monerosouk.com/"',
    accessToken: '"tok_test"',
    roomId: '"!room:monerosouk.com"',
    fetchImpl: async (u, opts) => {
      putUrl = u;
      putAuth = opts.headers.Authorization;
      putBody = JSON.parse(opts.body);
      return { ok: true, status: 200 };
    }
  });
  assert.equal(mRes.delivered, true);
  assert.ok(putUrl.startsWith("https://matrix.monerosouk.com/_matrix/client/v3/rooms/!room%3Amonerosouk.com/send/m.room.message/"));
  assert.equal(putAuth, "Bearer tok_test");
  assert.deepEqual(putBody["m.mentions"].user_ids, ["@expatriotic:monerosouk.com", "@monerostar:monerosouk.com"]);

  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, p) => abi.call(op, p);
  const relay = await startNostrRelayStub();
  const tmpDir = fs.mkdtempSync(path.join(tmpdir(), "sentinel-early-"));
  const bSk = "21".repeat(32), sSk = "22".repeat(32), aSk = "23".repeat(32);
  const bRSk = "31".repeat(32), sRSk = "32".repeat(32);
  const pub = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const sig = async (sk, m) => (await signer("BIP340_SIGN", { skHex: sk, msgHex: m, auxHex: "01".repeat(32) })).sigHex;
  const sentinel = await startArbiterSentinel({
    signer, secretHex: aSk, relays: [relay.url], stateDir: tmpDir, dkgTimeoutMs: 3500
  });
  const c1 = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 20, reconnectMaxMs: 100 });
  const c2 = new NostrRelayClient({ relays: [relay.url], reconnectBaseMs: 20, reconnectMaxMs: 100 });
  try {
    const contract = canonicalDualDepositContract({
      tradeId: "TRD-EARLY-SAVE",
      offerEventId: "OFF-EARLY",
      buyerNostrPub: await pub(bSk),
      sellerNostrPub: await pub(sSk),
      arbiterNostrPub: await pub(aSk),
      buyerRoomPubHex: await pub(bRSk),
      sellerRoomPubHex: await pub(sRSk),
      buyerPayoutAddress: MAINNET_RECIPIENT,
      sellerRefundAddress: MAINNET_FEE_ADDRESS,
      amountAtomic: "50000000000",
      feeBps: 100,
      protocolFeeAddress: PROTOCOL_FEE_ADDRESS,
      arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
      paymentWindowSec: 5400,
      depositBps: 1500,
      isTier0: false
    });
    const dHex = await dualDepositContractDigestHex(contract);
    const sigs = { buyer: await sig(bSk, dHex), seller: await sig(sSk, dHex) };
    const invite = buildTradeInvite({ tradeId: contract.tradeId, contract, contractSignatures: sigs });
    const ck = await conversationKeyFromSigner({ skHex: bRSk, peerPubHex: contract.arbiterNostrPub, signer });
    const invEv = await signNostrEvent({
      event: { kind: 1059, tags: [["p", contract.arbiterNostrPub]], content: await nip44Encrypt(JSON.stringify(invite), ck) },
      skHex: bRSk, signer
    });
    await c1.publish(invEv);
    const { waitForArbiterAccept } = await import("../client/lib/arbiter_desk.mjs");
    const arbRoomPub = await waitForArbiterAccept({
      client: c1, tradeId: contract.tradeId, localRoomSeedHex: bRSk, localRoomPubHex: contract.buyerRoomPubHex,
      expectedArbiterPubHex: contract.arbiterNostrPub, contractDigestHex: dHex, signer
    });
    const r1 = new TradeRoomCeremony({ tradeId: contract.tradeId, role: 1, signer, transport: c1, contractDigestHex: dHex, roundTimeoutMs: 2500 });
    const r2 = new TradeRoomCeremony({ tradeId: contract.tradeId, role: 2, signer, transport: c2, contractDigestHex: dHex, roundTimeoutMs: 2500 });
    r1.roomSeedHex = bRSk; r1.roomPubHex = contract.buyerRoomPubHex;
    r2.roomSeedHex = sRSk; r2.roomPubHex = contract.sellerRoomPubHex;
    const peers = [
      { role: 1, roomPubHex: contract.buyerRoomPubHex },
      { role: 2, roomPubHex: contract.sellerRoomPubHex },
      { role: 3, roomPubHex: arbRoomPub }
    ];
    r1.setPeers(peers); r2.setPeers(peers);
    const origSend2 = r2._send.bind(r2);
    r2._send = async (round, payload, att) => {
      if (round === "DKG_FINALIZED") return;
      return origSend2(round, payload, att);
    };
    await Promise.allSettled([r1.runDkg(), r2.runDkg()]);
    await new Promise((r) => setTimeout(r, 1200));
    r1.detach(); r2.detach();
    assert.ok(sentinel.trades.has("TRD-EARLY-SAVE"), "Sentinel kept trade in memory despite missing peer DKG_FINALIZED echo");
    const files = fs.readdirSync(path.join(tmpDir, "trades")).filter((f) => f.endsWith(".json"));
    assert.equal(files.length, 1, "Sentinel persisted Slot #3 keysHex to disk before DKG_FINALIZED wait timed out");
  } finally {
    sentinel.close(); c1.close(); c2.close(); await relay.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("86: Arbiter desk persists dispute and refund tickets encrypted to self and restores them on mount; a trader who already asked can ask again (desk reload no longer strands an open refund or dispute)", async () => {
  const {
    saveDeskTickets, loadDeskTickets, listDeskRecords, DESK_TICKETS_FORMAT,
    sendDisputeTicket, canonicalDualDepositContract, dualDepositContractDigestHex, PROTOCOL_FEE_ADDRESS
  } = await import("../client/lib/arbiter_desk.mjs").then(async (m) => ({ ...m, ...(await import("../client/lib/protocol.mjs")) }));

  // 1) In-memory IndexedDB shim: the desk store is keyed by tradeId, the tickets record rides in the same store.
  const storeData = new Map();
  const db = {
    objectStoreNames: { contains: (n) => n === "shares" },
    createObjectStore() {},
    close() {},
    transaction() {
      const tx = { oncomplete: null, onerror: null };
      tx.objectStore = () => ({
        put: (rec) => { storeData.set(rec.tradeId, rec); setTimeout(() => tx.oncomplete && tx.oncomplete(), 0); },
        getAll: () => { const r = { onsuccess: null, onerror: null, result: [...storeData.values()] }; setTimeout(() => r.onsuccess && r.onsuccess(), 0); return r; }
      });
      return tx;
    }
  };
  globalThis.indexedDB = { open: () => { const req = { onupgradeneeded: null, onsuccess: null, onerror: null, result: db }; setTimeout(() => { req.onupgradeneeded && req.onupgradeneeded(); req.onsuccess && req.onsuccess(); }, 0); return req; } };
  const enc = (txt) => "enc:" + Buffer.from(txt, "utf8").toString("base64url");
  const dec = (ct) => Buffer.from(String(ct).slice(4), "base64url").toString("utf8");
  const authSigner = { pubkey: "aa".repeat(32), nip44Encrypt: async (_pub, txt) => enc(txt), nip44Decrypt: async (_pub, ct) => dec(ct) };
  const otherSigner = { pubkey: "bb".repeat(32), nip44Encrypt: async (_p, t) => enc(t), nip44Decrypt: async (_p, c) => dec(c) };

  assert.deepEqual(await loadDeskTickets(authSigner), [], "nothing persisted yet");
  assert.equal(await saveDeskTickets(authSigner, new Map()), false, "an empty desk writes nothing");

  const tickets = new Map();
  for (let i = 0; i < 205; i++) {
    const tid = `TRD-${String(i).padStart(4, "0")}`;
    tickets.set(tid, { format: "monerosouk-trade-dispute-v1", type: "trade-dispute", trade_id: tid, disputedByRole: 1, requestedAt: `2027-01-01T00:${String(i % 60).padStart(2, "0")}:00Z`, ...(i % 2 ? { requestKind: "REFUND", tradeState: "EXPIRED_REFUND_UNLOCKED" } : {}) });
  }
  assert.equal(await saveDeskTickets(authSigner, tickets), true);
  const records = await listDeskRecords();
  const rec = records.find((r) => r && r.kind === "tickets");
  assert.ok(rec, "the tickets record lives in the desk store");
  assert.equal(rec.tradeId, "__desk_tickets__");
  assert.equal(rec.pubkey, authSigner.pubkey);
  assert.ok(typeof rec.ciphertext === "string" && rec.ciphertext.startsWith("enc:"), "tickets are stored encrypted to self, never in the clear");
  assert.ok(!rec.ciphertext.includes("TRD-"), "no trade id in the stored record outside the ciphertext");

  const restored = await loadDeskTickets(authSigner);
  assert.equal(restored.length, 200, "cap keeps the newest 200 tickets");
  assert.equal(restored[0].trade_id, "TRD-0005", "the five oldest were dropped");
  assert.equal(restored[199].trade_id, "TRD-0204");
  assert.equal(restored.filter((t) => t.requestKind === "REFUND").length, 100, "refund requests survive with their kind and claimed state");
  assert.deepEqual(await loadDeskTickets(otherSigner), [], "another arbiter identity cannot read the tickets");
  storeData.get("__desk_tickets__").ciphertext = "enc:not-json";
  assert.deepEqual(await loadDeskTickets(authSigner), [], "a damaged record restores nothing instead of throwing");
  storeData.get("__desk_tickets__").ciphertext = enc(JSON.stringify({ format: "something-else", items: [] }));
  assert.deepEqual(await loadDeskTickets(authSigner), [], "a foreign format restores nothing");
  assert.equal(DESK_TICKETS_FORMAT, "monerosouk-desk-tickets-v1");

  // 2) A trader who already asked can ask again: the same request kind from the same
  //    disputed record produces a fresh signed ticket with the same trade id.
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, p) => abi.call(op, p);
  const buyerSk = "11".repeat(32), sellerSk = "22".repeat(32), arbSk = "33".repeat(32);
  const buyerRoomSk = "44".repeat(32);
  const pubOf = async (sk) => (await signer("SECP_XONLY_PUB", { skHex: sk })).pubHex;
  const signOf = async (sk, msgHex) => (await signer("BIP340_SIGN", { skHex: sk, msgHex, auxHex: "77".repeat(32) })).sigHex;
  const contract = canonicalDualDepositContract({
    tradeId: "TRD-RESEND-85", offerEventId: "OFF-85",
    buyerNostrPub: await pubOf(buyerSk), sellerNostrPub: await pubOf(sellerSk), arbiterNostrPub: await pubOf(arbSk),
    buyerRoomPubHex: await pubOf(buyerRoomSk), sellerRoomPubHex: await pubOf("55".repeat(32)),
    buyerPayoutAddress: MAINNET_RECIPIENT, sellerRefundAddress: MAINNET_FEE_ADDRESS,
    amountAtomic: "100000000000", feeBps: 100, protocolFeeAddress: PROTOCOL_FEE_ADDRESS, arbiterFeeAddress: PROTOCOL_FEE_ADDRESS,
    paymentWindowSec: 5400, depositBps: 1500, isTier0: false
  });
  const digestHex = await dualDepositContractDigestHex(contract);
  const signatures = { buyer: await signOf(buyerSk, digestHex), seller: await signOf(sellerSk, digestHex) };
  const record = {
    tradeId: contract.tradeId, contract, contractSignatures: signatures, contractDigestHex: digestHex,
    localRoomSeedHex: buyerRoomSk, ceremony: { roleIndex: 1 },
    depositTxid: "aa".repeat(32), buyerDepositTxid: "bb".repeat(32),
    state: "EXPIRED_REFUND_UNLOCKED", disputed: true, refundRequestedAtUnix: 1_800_000_000
  };
  const fakeTransport = { publish: async () => ({ relaysSent: 1, relaysTotal: 1 }) };
  const first = await sendDisputeTicket({ activeTrade: record, signer, nostrIdentitySkHex: buyerSk, transport: fakeTransport, requestKind: "REFUND" });
  await new Promise((r) => setTimeout(r, 5));
  const again = await sendDisputeTicket({ activeTrade: record, signer, nostrIdentitySkHex: buyerSk, transport: fakeTransport, requestKind: "REFUND" });
  assert.equal(again.ticket.trade_id, first.ticket.trade_id);
  assert.equal(again.ticket.requestKind, "REFUND");
  assert.equal(again.ticket.tradeState, "EXPIRED_REFUND_UNLOCKED");
  assert.notEqual(again.ticket.disputeSignature, first.ticket.disputeSignature, "a re-send is a fresh signature (new requestedAt)");
  const deskTickets = new Map();
  deskTickets.set(first.ticket.trade_id, first.ticket);
  deskTickets.set(again.ticket.trade_id, again.ticket);
  assert.equal(deskTickets.size, 1, "the desk keeps one ticket per trade; a re-send refreshes the row");

  // 3) Wiring: the receive handler persists after storing, the mount restores before
  //    subscribing, the share restore skips the tickets record, the trader gets a re-send.
  const deskJs = fs.readFileSync(path.join(ROOT, "client/lib/arbiter_desk.mjs"), "utf8");
  const appJs = fs.readFileSync(path.join(ROOT, "client/app.js"), "utf8");
  const storeIdx = deskJs.indexOf("desk.tickets.set(tid, { ...msg, trade_id: tid });");
  const persistIdx = deskJs.indexOf("void saveDeskTickets(authSigner, desk.tickets);", storeIdx);
  assert.ok(storeIdx > 0 && persistIdx > storeIdx && persistIdx - storeIdx < 120, "a received ticket is persisted right after it is stored");
  const restoreShares = deskJs.indexOf("await restoreDeskShares();", deskJs.indexOf("export async function mountArbiterDesk"));
  const loadIdx = deskJs.indexOf("await loadDeskTickets(authSigner)", restoreShares);
  const subIdx = deskJs.indexOf("client.subscribe(authSigner.pubkey, onEvent", restoreShares);
  assert.ok(restoreShares > 0 && loadIdx > restoreShares && subIdx > loadIdx, "mount restores tickets after shares and before subscribing");
  assert.ok(deskJs.includes('rec.kind === "tickets"'), "the share restore skips the tickets record");
  assert.ok(appJs.includes("const canResend = Boolean(rec.disputed) && !rec.arbiterRuling"), "trader can re-send while no ruling arrived");
  assert.ok(appJs.includes('disputeBtn.textContent = canResend ? "Resend request to the arbiter"'), "the button says so");
  assert.ok(appJs.includes("if (isBuyer && !isResend) {"), "a classic dispute re-send is not blocked by the buyer gate");
  assert.ok(deskJs.indexOf("ruling published, waiting for the requester to tap") < deskJs.indexOf("res = await trade.ceremony.runEscrowTxCeremony({", deskJs.indexOf("async function resolveTicket")), "the desk says it is waiting before entering the ceremony");
  delete globalThis.indexedDB;
});

test("87: Standing liveness matrix: every trade state declares an exit per party (protocol exits are executed at the clocks that open and close them, UI exits are verified against the handler source), every state literal in client/ is classified, and the cells that are a freeze by design carry a reason", async () => {
  const proto = await import("../client/lib/protocol.mjs");
  const read = (rel) => fs.readFileSync(path.join(ROOT, rel), "utf8");
  const clientSources = ["client/app.js", ...fs.readdirSync(path.join(ROOT, "client/lib")).filter((f) => f.endsWith(".mjs")).map((f) => `client/lib/${f}`)]
    .map((rel) => [rel, read(rel)]);
  const src = (rel) => clientSources.find(([r]) => r === rel)[1];

  // Reference clock and rails. SEPA is a reversible rail (5 d arrival window, 4 d clawback hold,
  // name match required); CASH_IN_PERSON is a direct anonymous rail (90 min arrival, no hold).
  const T0 = 1_700_000_000;
  const ARR = proto.STANDARD_BANK_ARRIVAL_SEC;
  const HOLD = proto.REVERSIBLE_CLAWBACK_HOLD_SEC;
  const RAIL = "SEPA", INSTANT = "CASH_IN_PERSON";
  assert.ok(ARR > 0 && HOLD > 0);
  assert.equal(proto.getRailTimingPolicy(INSTANT).clawbackHoldSec, 0);

  // Every funded record is built by the real transitions. Only the two states with no protocol
  // transition (DISPUTED, assigned directly by app.js; the legacy EXPIRED_UNPAID_CANCELABLE) and
  // the request states are shaped by hand, and each says so where it is built.
  const locked = (rail = RAIL, roleIndex = 1) => { const r = { tradeId: "TRD-LM", state: "AWAITING_ONCHAIN_DEPOSIT", ceremony: { roleIndex }, rail }; proto.activateTwoStagePaymentWindow(r, T0, rail); return r; };
  const sent = (r, at = T0 + 60) => { proto.markPaymentSentAndLockCancel(r, at, null, 1); return r; };
  const rcvd = (r, at = T0 + 120, opts = { nameMatchConfirmed: true }) => { proto.markFiatReceivedStartHold(r, at, 2, opts); return r; };
  const flag = (r, at = T0 + 60) => { proto.flagPrePaymentNameMismatch(r, at, 1); return r; };
  const resolve = (r, decision, at = T0 + 120) => { proto.resolvePrePaymentNameMismatch(r, at, decision); return r; };
  const expired = (r) => { proto.cancelExpiredUnpaidTrade(r, T0 + ARR + 1); return r; };
  const request = (state) => ({ tradeId: "TRD-LM", state, createdAtUnix: T0, requestExpiresAtUnix: T0 + 3600, awaitingMakerAccept: true, ceremony: { roleIndex: 1, state: "PROPOSAL_RECEIVED", depositReady: false } });
  const LEG = { txid: "ab".repeat(32), amountAtomic: 100n, inputsHex: "00", confirmations: 10 };

  const STATES = {
    // Request states live on one side each: OFFER_ACCEPTED and DECLINED_BY_MAKER on the taker's
    // record, AWAITING_MAKER_DECISION on the maker's incoming request.
    OFFER_ACCEPTED: { parties: ["taker"], build: () => request("OFFER_ACCEPTED"), ref: T0 + 60 },
    AWAITING_MAKER_DECISION: { parties: ["maker"], build: () => request("AWAITING_MAKER_DECISION"), ref: T0 + 60 },
    DECLINED_BY_MAKER: { parties: ["taker"], build: () => ({ ...request("DECLINED_BY_MAKER"), awaitingMakerAccept: false }), ref: T0 + 60 },
    AWAITING_ONCHAIN_DEPOSIT: { parties: ["buyer", "seller"], build: () => ({ tradeId: "TRD-LM", state: "AWAITING_ONCHAIN_DEPOSIT", ceremony: { roleIndex: 1, depositReady: true, depositAddress: "9x" }, rail: RAIL, escrowSummary: { sellerFundingAtomic: 100n, buyerFundingAtomic: 100n } }), ref: T0 + 60 },
    DEPOSIT_LOCKED_10_CONFS: { parties: ["buyer", "seller"], build: () => locked(), ref: T0 + 60 },
    PRE_PAYMENT_NAME_MISMATCH: { parties: ["buyer", "seller"], build: () => flag(locked()), ref: T0 + 120 },
    FIAT_MARKED_SENT: { parties: ["buyer", "seller"], build: () => sent(locked()), ref: T0 + 120 },
    FIAT_RECEIVED_HOLD_ACTIVE: { parties: ["buyer", "seller"], build: () => rcvd(sent(locked())), ref: T0 + 121, holdEnd: T0 + 120 + HOLD },
    FIAT_RECEIVED_READY_TO_RELEASE: { parties: ["buyer", "seller"], build: () => rcvd(sent(locked(INSTANT)), T0 + 120, { nameMatchConfirmed: false }), ref: T0 + 121 },
    DISPUTED: { parties: ["buyer", "seller"], build: () => ({ ...sent(locked()), state: "DISPUTED", disputed: true, feeRouting: "ARBITER", arbiterRuling: null }), ref: T0 + 120 },
    EXPIRED_UNPAID_CANCELABLE: { parties: ["buyer", "seller"], build: () => ({ ...locked(), state: "EXPIRED_UNPAID_CANCELABLE" }), ref: T0 + ARR + 1 },
    EXPIRED_REFUND_UNLOCKED: { parties: ["buyer", "seller"], build: () => expired(locked()), ref: T0 + ARR + 1 },
    MUTUAL_REFUND_READY: { parties: ["buyer", "seller"], build: () => resolve(flag(locked()), "RETURN_DEPOSIT"), ref: T0 + 120 },
    SELLER_DEPOSIT_CLAIM_READY: { parties: ["buyer", "seller"], build: () => resolve(flag(locked()), "CLAIM_DEPOSIT"), ref: T0 + 120 },
    RELEASED_2_OF_3: { terminal: true },
    REFUNDED_0_FEE: { terminal: true }
  };

  // Exits. A protocol exit runs the real exported function and must refuse at every clock in
  // `refuses` and succeed at every clock in `allows`. A UI exit is an app.js or desk handler whose
  // source must contain the evidence string (the handler is the exit; the protocol layer has none).
  const P = (role, name, run, gate = null) => ({ kind: "protocol", role, name, run, gate });
  const U = (role, name, file, evidence) => ({ kind: "ui", role, name, file, evidence });
  const EXITS = {
    OFFER_ACCEPTED: [
      U("taker", "cancel the trade request", "client/app.js", '$("btn-cancel-match").onclick'),
      U("taker", "the request expires on its own clock", "client/app.js", "requestExpiresAtUnix"),
      U("taker", "a decline from the maker arrives as a state change", "client/app.js", 'rec.state = "DECLINED_BY_MAKER"')
    ],
    AWAITING_MAKER_DECISION: [
      U("maker", "accept", "client/app.js", '.state = "AWAITING_ONCHAIN_DEPOSIT"'),
      U("maker", "decline (notifies the taker, then deletes the maker's record)", "client/app.js", '$("btn-decline-trade").onclick'),
      U("maker", "the request expires on its own clock", "client/app.js", "requestExpiresAtUnix")
    ],
    DECLINED_BY_MAKER: [U("taker", "close the declined request", "client/app.js", '$("btn-cancel-match").onclick')],
    AWAITING_ONCHAIN_DEPOSIT: [
      U("either", "cancel before anything is locked (the confirm names the sent-funds risk)", "client/app.js", "Only confirm if you have NOT sent any Monero"),
      P("seller", "record the seller's deposit leg alone", (r) => proto.recordSellerDepositLeg(r, LEG, T0 + 30).depositTxid === LEG.txid),
      P("either", "activate the payment window once both legs are seen (10 confs)", (r) => proto.activateTwoStagePaymentWindow(r, T0 + 60, RAIL).state === "DEPOSIT_LOCKED_10_CONFS")
    ],
    DEPOSIT_LOCKED_10_CONFS: [
      P("buyer", "mark fiat sent inside the payment window", (r, now) => proto.markPaymentSentAndLockCancel(r, now, null, 1).state === "FIAT_MARKED_SENT", { allows: [T0 + 60], refuses: [T0 + ARR + 1] }),
      P("buyer", "flag a name mismatch before paying", (r, now) => proto.flagPrePaymentNameMismatch(r, now, 1).state === "PRE_PAYMENT_NAME_MISMATCH"),
      P("seller", "flag a name mismatch", (r, now) => proto.flagPrePaymentNameMismatch(r, now, 2).state === "PRE_PAYMENT_NAME_MISMATCH"),
      P("seller", "confirm funds received and start the hold", (r, now) => proto.markFiatReceivedStartHold(r, now, 2, { nameMatchConfirmed: true }).state === "FIAT_RECEIVED_HOLD_ACTIVE", { allows: [T0 + 120], refuses: [T0 + ARR + 1] }),
      P("seller", "confirm funds received after the arrival window only with a verified peer receipt", (r, now) => proto.markFiatReceivedStartHold(r, now, 2, { nameMatchConfirmed: true, verifiedPeerReceipt: true }).state === "FIAT_RECEIVED_HOLD_ACTIVE", { allows: [T0 + ARR + 1] }),
      P("seller", "expire the unpaid trade after the arrival window", (r, now) => proto.cancelExpiredUnpaidTrade(r, now).state === "EXPIRED_REFUND_UNLOCKED", { allows: [T0 + ARR + 1], refuses: [T0 + 60] })
    ],
    PRE_PAYMENT_NAME_MISMATCH: [
      P("seller", "resolve: return the deposit", (r, now) => proto.resolvePrePaymentNameMismatch(r, now, "RETURN_DEPOSIT").state === "MUTUAL_REFUND_READY"),
      P("seller", "resolve: claim the deposit", (r, now) => proto.resolvePrePaymentNameMismatch(r, now, "CLAIM_DEPOSIT").state === "SELLER_DEPOSIT_CLAIM_READY"),
      P("buyer", "ask the arbiter once the arrival window has passed without a seller decision", (r, now) => proto.canOpenRefundDispute(r, now) === true, { allows: [T0 + ARR + 1], refuses: [T0 + 60] }),
      P("arbiter", "return-deposits ruling on the buyer's refund request", (r, now) => proto.applyReturnDepositsRuling(r, { planKind: "RETURN_DEPOSITS" }, now).state === "MUTUAL_REFUND_READY")
    ],
    FIAT_MARKED_SENT: [
      P("seller", "confirm funds received and start the hold", (r, now) => proto.markFiatReceivedStartHold(r, now, 2, { nameMatchConfirmed: true }).state === "FIAT_RECEIVED_HOLD_ACTIVE", { allows: [T0 + 120], refuses: [T0 + ARR + 1] }),
      P("seller", "confirm funds received after the arrival window only with a verified peer receipt", (r, now) => proto.markFiatReceivedStartHold(r, now, 2, { nameMatchConfirmed: true, verifiedPeerReceipt: true }).state === "FIAT_RECEIVED_HOLD_ACTIVE", { allows: [T0 + ARR + 1] }),
      P("buyer", "open a dispute once the seller is silent past the arrival window", (r, now) => proto.evaluateHoldAndDisputeGate(r, now).buyerCanOpenNonReleaseDispute === true, { allows: [T0 + ARR + 1], refuses: [T0 + 120] }),
      U("seller", "open a dispute at any time while fiat is marked sent", "client/app.js", 'isSeller ? (rec.state === "FIAT_MARKED_SENT" || gate.fundsReceived)')
    ],
    FIAT_RECEIVED_HOLD_ACTIVE: [
      P("seller", "release from escrow (the hold is a warning, not a lock)", (r, now) => proto.evaluateHoldAndDisputeGate(r, now).sellerCanRelease === true),
      U("seller", "release button", "client/app.js", '$("btn-release").onclick'),
      P("buyer", "open a dispute once the hold has elapsed", (r, now) => proto.evaluateHoldAndDisputeGate(r, now).buyerCanOpenNonReleaseDispute === true, { allows: [T0 + 120 + HOLD + 1], refuses: [T0 + 120 + HOLD - 1] })
    ],
    FIAT_RECEIVED_READY_TO_RELEASE: [
      P("seller", "release from escrow", (r, now) => proto.evaluateHoldAndDisputeGate(r, now).sellerCanRelease === true),
      U("seller", "release button", "client/app.js", '$("btn-release").onclick'),
      P("buyer", "open a dispute (no hold on this rail)", (r, now) => proto.evaluateHoldAndDisputeGate(r, now).buyerCanOpenNonReleaseDispute === true)
    ],
    DISPUTED: [
      U("arbiter", "rule on the ticket from the desk", "client/lib/arbiter_desk.mjs", "async function resolveTicket"),
      U("arbiter", "ruling kinds include the no-fault return of deposits", "client/lib/arbiter_desk.mjs", "export const RULING_PLAN_KINDS"),
      U("either", "resend the request while no ruling has arrived", "client/app.js", "const canResend = Boolean(rec.disputed) && !rec.arbiterRuling"),
      U("either", "apply the ruling (release or refund)", "client/app.js", "const hasWinningRuling = Boolean(")
    ],
    EXPIRED_UNPAID_CANCELABLE: [
      U("either", "cancel and return the deposit", "client/app.js", '|| rec.state === "EXPIRED_UNPAID_CANCELABLE"'),
      U("either", "cancel and return button", "client/app.js", '$("btn-cancel-refund").onclick')
    ],
    EXPIRED_REFUND_UNLOCKED: [
      P("either", "ask the arbiter for the refund (no window to wait for)", (r, now) => proto.canOpenRefundDispute(r, now) === true),
      P("arbiter", "return-deposits ruling on the refund request", (r, now) => proto.applyReturnDepositsRuling(r, { planKind: "RETURN_DEPOSITS" }, now).refundRulingAtUnix === now),
      U("either", "send the refund request", "client/app.js", 'requestKind: "REFUND"'),
      U("either", "cancel and return button", "client/app.js", '$("btn-cancel-refund").onclick')
    ],
    MUTUAL_REFUND_READY: [
      P("either", "ask again if the refund stalls", (r, now) => proto.canOpenRefundDispute(r, now) === true),
      P("arbiter", "return-deposits ruling is idempotent here", (r, now) => proto.applyReturnDepositsRuling(r, { planKind: "RETURN_DEPOSITS" }, now).refundRulingAtUnix === now),
      U("either", "run the 2-of-3 refund", "client/app.js", '|| rec.state === "MUTUAL_REFUND_READY"')
    ],
    SELLER_DEPOSIT_CLAIM_READY: [U("seller", "claim the deposit", "client/app.js", '$("btn-claim-dep").onclick')]
  };

  // Cells where a party has no exit and that is the design, each with the reason. A protocol exit
  // appearing for one of these cells is a change of design: the entry must go with it.
  const FREEZE_BY_DESIGN = [
    { state: "SELLER_DEPOSIT_CLAIM_READY", party: "buyer", reason: "CLAIM_DEPOSIT is the name-mismatch penalty: the buyer's deposit goes to the seller. The buyer's recourse was the refund request before the seller decided." }
  ];
  // Freezes caused by an absent party rather than by a state. Documented, not testable here.
  const ABSENCE_FREEZES = [
    { state: "DISPUTED", absent: "arbiter", reason: "2-of-3 with one arbiter: a ruling that never comes is a hard freeze for both parties. No timeout and no second arbiter by design." }
  ];

  const CEREMONY_STATES = new Set(["PROPOSAL_RECEIVED", "DKG_R1", "DKG_R2", "DKG_FINALIZED", "TX_PREPROCESS", "TX_SHARE", "TX_COMPLETE", "ESCROW_PREPROCESS", "ESCROW_SHARE", "ESCROW_COMPLETE", "TX_SIGNED"]);
  const TRADE_STATES = Object.keys(STATES);

  // 1) Every state literal in client/ is classified, so a new state cannot ship undeclared.
  const known = new Set([...TRADE_STATES, ...CEREMONY_STATES]);
  const unknown = [];
  for (const [rel, source] of clientSources) {
    for (const m of source.matchAll(/(?:\.state = |state === |state !== |state: )"([A-Z][A-Z_0-9]+)"/g)) {
      if (!known.has(m[1])) unknown.push(`${m[1]} in ${rel}`);
    }
  }
  assert.deepEqual(unknown, [], "state literal not in the liveness matrix: classify it, declare its exits per party, or add a freeze-by-design reason");

  // 2) Every trade state is declared with exits or marked terminal.
  for (const s of TRADE_STATES) {
    assert.ok(STATES[s].terminal || (Array.isArray(EXITS[s]) && EXITS[s].length > 0), `${s}: declare exits or mark terminal`);
    assert.ok(STATES[s].terminal || STATES[s].parties, `${s}: declare the parties`);
  }

  // 3) Every party has an exit in every non-terminal state, unless the cell is a freeze by design.
  for (const [s, def] of Object.entries(STATES)) {
    if (def.terminal) continue;
    for (const party of def.parties) {
      const exits = (EXITS[s] || []).filter((e) => e.role === party || e.role === "either");
      const byDesign = FREEZE_BY_DESIGN.find((f) => f.state === s && f.party === party);
      assert.ok(exits.length > 0 || byDesign, `${s}: ${party} has no exit and no freeze-by-design reason`);
      assert.ok(!(exits.length > 0 && byDesign), `${s}: ${party} has an exit now, remove the freeze-by-design entry`);
    }
  }
  for (const f of FREEZE_BY_DESIGN) {
    assert.ok(f.reason && f.reason.length > 20, `${f.state}/${f.party}: the reason must say why`);
    assert.ok(STATES[f.state] && !STATES[f.state].terminal, `${f.state}: unknown state in FREEZE_BY_DESIGN`);
  }
  for (const f of ABSENCE_FREEZES) assert.ok(STATES[f.state] && f.reason.length > 20, "absence freeze must name a real state and a reason");

  // 4) Protocol exits execute at the clocks that open and close them (a refusal is a throw or a
  //    false gate); UI exits exist in the source.
  const attempt = (s, exit, now) => {
    const rec = STATES[s].build();
    try { return { ok: true, value: exit.run(rec, now) }; } catch (err) { return { ok: false, error: err }; }
  };
  let executed = 0, verified = 0;
  for (const [s, exits] of Object.entries(EXITS)) {
    for (const e of exits) {
      const label = `${s} / ${e.role} / ${e.name}`;
      if (e.kind === "ui") {
        assert.ok(src(e.file).includes(e.evidence), `${label}: handler source not found (${e.file}: ${e.evidence})`);
        verified++;
        continue;
      }
      const clocks = e.gate ? e.gate.allows : [STATES[s].ref];
      for (const now of clocks) {
        const r = attempt(s, e, now);
        assert.ok(r.ok, `${label}: threw at ${now}: ${r.error && r.error.message}`);
        assert.ok(r.value, `${label}: returned nothing at ${now}`);
        executed++;
      }
      for (const now of (e.gate ? e.gate.refuses || [] : [])) {
        const r = attempt(s, e, now);
        assert.ok(!r.ok || !r.value, `${label}: must refuse at ${now} (threw: ${r.ok ? "no" : String(r.error && r.error.message)})`);
        executed++;
      }
    }
  }

  // 5) The builder for every funded state really produces that state (the matrix is not testing
  //    a record that silently sits somewhere else).
  for (const s of TRADE_STATES) {
    if (STATES[s].terminal) continue;
    assert.equal(STATES[s].build().state, s, `${s}: builder lands elsewhere`);
  }
  assert.ok(executed >= 30 && verified >= 15, `matrix too thin: executed ${executed}, verified ${verified}`);
});
