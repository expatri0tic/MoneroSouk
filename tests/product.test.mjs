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
  MAX_BETA_TRADE_XMR,
  MAX_BETA_TRADE_PICONERO,
  enforceBetaTradeCap,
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

test("02: mandatory 1.00% taker-pays protocol fee split (0% maker, no opt-in, fixed mainnet fee address, 1 XMR beta cap) + 2-of-3 settlement", () => {
  assert.equal(PROTOCOL_FEE_BPS_NUM, 100);
  assert.equal(PROTOCOL_FEE_ADDRESS, MAINNET_FEE_ADDRESS);
  assert.equal(MAX_BETA_TRADE_XMR, 1);
  assert.equal(MAX_BETA_TRADE_PICONERO, PICONERO);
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
      principalPiconero: PICONERO + 1n,
      recipientAddr: MAINNET_RECIPIENT
    }),
    /BETA_TRADE_CAP_EXCEEDED/
  );
  assert.throws(
    () => enforceBetaTradeCap({ principalPiconero: PICONERO + 1n }),
    /BETA_TRADE_CAP_EXCEEDED/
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

  const goodKey = "a".repeat(64);
  const goodMask = "b".repeat(64);
  const fullValid = batch.map((idx) => ({ index: idx, unlocked: true, key: goodKey, mask: goodMask }));
  const unlocked = validateSingleShotGetOutsResponse({ requestedIndices: batch, realOutputIndex: 500, rpcOuts: fullValid });
  assert.ok(unlocked.length >= 16);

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
      principalPiconero: PICONERO + 1n,
      recipientAddr: recipient,
      arbiterFeeAddress: arbiterFee
    }),
    /BETA_TRADE_CAP_EXCEEDED/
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
  assert.equal(mergeOfferBook([offerEvent, newerOffer], 50).length, 1);
  assert.equal(mergeOfferBook([offerEvent, newerOffer], 50)[0].amountMax, 6000);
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
  const single = selectSpotPrice([{ source: "a", price: 100 }, { source: "b", price: null }]);
  assert.equal(single.ok, true);
  assert.equal(single.price, 100);
  assert.equal(single.method, "single");

  const fxFallback = await fetchPriceOracle({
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
    assert.deepEqual(CATALOG.currencies[code].rails.map((r) => r.name), names, `${code} rails`);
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
  assert.ok(sw.includes('const CACHE = "monerosouk-v0.3.0-beta.1";'));
  assert.ok(sw.includes("SW_UNLISTED_ASSET"));
  assert.equal(sw.includes("return fetch(e.request);"), false, "sw.js must never fail open");
  assert.ok(sw.includes("ASSET_HASHES"));
  assert.ok(sw.includes("SW_INTEGRITY_MISMATCH"));
  assert.ok(sw.includes('if (e.data === "SKIP_WAITING") self.skipWaiting();'));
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
  assert.ok(index.includes("1 XMR"));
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
    assert.ok(/v0\.3\.0-beta\.1/.test(text), `${doc} release tag`);
    assert.ok(text.includes("1 XMR"), `${doc} 1 XMR cap`);
    assert.ok(text.includes("4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC") || text.includes("4A723993EA025855E799A0C1CF39A7C1D2E1C8EC"), `${doc} fingerprint`);
  }
  assert.ok(fs.readFileSync(path.join(ROOT, "README.md"), "utf8").includes("v0.3.0-beta.1"));
  assert.ok(fs.readFileSync(path.join(ROOT, "SECURITY.md"), "utf8").includes("v0.3.0-beta.1"));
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
  assert.equal(room.received.size, 64);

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
  const merged = await mergeVerifiedOfferBook([badOffer, goodOffer], { verifyEvent: (ev) => verifyNostrEvent(ev, signer) });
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
        contractDigestHex: sb.digestHex,
        contractSignatures: dualSigs,
        buyerNostrPub: buyerPub,
        sellerNostrPub: sellerPub,
        principalAtomic: "1000000000000",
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
      [txGood, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "10000000000", confirmations: 12 }],
      [txFake, { feeAddress: MAINNET_RECIPIENT, feeAmountAtomic: "10000000000", confirmations: 12 }]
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

test("45: beta.6 Chunk 5C release staging, distribution manifests (GitHub, Obtainium, F-Droid, Zapstore, systemd) & v0.2.0-beta.6 verification docs", async () => {
  const os = await import("node:os");
  const { packageRelease, RELEASE_VERSION, SIGNING_FINGERPRINT } = await import("../scripts/package_release.mjs");
  assert.equal(RELEASE_VERSION, "0.3.0-beta.1");
  assert.equal(SIGNING_FINGERPRINT, "4A723993EA025855E799A0C1CF39A7C1D2E1C8EC");

  const zap = fs.readFileSync(path.join(ROOT, "zapstore.yaml"), "utf8");
  assert.ok(zap.includes("match: \"^monerosouk-v.*-arm64-v8a"));
  assert.ok(zap.includes("https://github.com/expatri0tic/MoneroSouk"));

  const obt = JSON.parse(fs.readFileSync(path.join(ROOT, "packaging/obtainium.json"), "utf8"));
  assert.equal(obt.id, "com.monerosouk.app");
  assert.equal(obt.url, "https://github.com/expatri0tic/MoneroSouk");

  const fdroid = fs.readFileSync(path.join(ROOT, "packaging/fdroid/com.monerosouk.app.yml"), "utf8");
  assert.ok(fdroid.includes("License: MIT"));
  assert.ok(fdroid.includes("Repo: https://github.com/expatri0tic/MoneroSouk.git"));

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
    assert.ok(doc.includes("v0.3.0-beta.1"), `${rel} v0.2.0-beta.6`);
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
  const proposal = await buildContractProposal({ activeTrade: buyerTrade, nostrPubHex: buyerPub, signer });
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

test("47: beta.7 Android APK Gradle project, Fastlane metadata, Zapstore v2 & F-Droid source-build recipe", () => {
  const gradle = fs.readFileSync(path.join(ROOT, "android/app/build.gradle"), "utf8");
  assert.ok(gradle.includes('applicationId "com.monerosouk.app"'));
  assert.ok(gradle.includes('versionCode 30001'));
  assert.ok(gradle.includes('versionName "0.3.0-beta.1"'));
  assert.ok(gradle.includes("includeInApk = false"), "F-Droid dependency metadata block stripped");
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
  assert.ok(fs.existsSync(path.join(ROOT, "fastlane/metadata/android/en-US/changelogs/30001.txt")));

  const zap = fs.readFileSync(path.join(ROOT, "zapstore.yaml"), "utf8");
  assert.ok(zap.includes("repository: https://github.com/expatri0tic/MoneroSouk"));
  assert.equal(zap.includes("\nversion:"), false, "zsp v2 rejects legacy version key");
  assert.equal(zap.includes("\nartifacts:"), false, "zsp v2 rejects legacy artifacts key");

  const fdroid = fs.readFileSync(path.join(ROOT, "packaging/fdroid/com.monerosouk.app.yml"), "utf8");
  assert.ok(fdroid.includes("versionCode: 30001"));
  assert.ok(fdroid.includes("wasm32-unknown-unknown"), "F-Droid recipe rebuilds WASM from source");
  assert.equal(fdroid.includes("sh.rustup.rs"), false, "F-Droid recipe uses apt rustup, not curl|sh");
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
  const digestAB = "12".repeat(32), digestCD = "34".repeat(32);
  const sharedTxid = "78".repeat(32);

  const honestEv = await signNostrEvent({
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: digestAB,
        contractSignatures: { buyer: await signMsg(aSk, digestAB), seller: await signMsg(bSk, digestAB) },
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

  const proofs = new Map([
    [sharedTxid, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "5000000000", confirmations: 15 }],
    ["90".repeat(32), { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "5000000000", confirmations: 15 }]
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
      holderName: "Jane M Doe",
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
    holderName: "Jane M Doe",
    accountDetails: "IBAN DE89370400440532013000",
    acknowledgeNameMatchWarning: true,
    saltHex: "aa".repeat(16),
    nowSec: 1_700_000_000
  });
  const payload = buildProtocolPaymentPayload({ bucket: bkt, nowSec: 1_700_000_000 + 10 * 86400 });
  assert.equal(payload.committedHolderName, "JANE M DOE");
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
      "--rail", "SEPA Instant", "--currency", "EUR", "--holder", "Jane M Doe",
      "--details", "IBAN DE89370400440532013000", "--ack-warning", "--json"
    ], { encoding: "utf8" }));
    assert.equal(added.holder_name, "JANE M DOE");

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
  const txid = "88".repeat(32), digHonest = "1a".repeat(32), digBack = "2b".repeat(32);
  const blockTs = 1_800_050_000;
  const backdatedCopycat = await signNostrEvent({
    event: {
      ...buildSignedTradeReceiptTemplate({
        contractDigestHex: digBack,
        contractSignatures: { buyer: await signMsg(cSk, digBack), seller: await signMsg(dSk, digBack) },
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
        buyerNostrPub: aPub, sellerNostrPub: bPub, principalAtomic: "500000000000", settlementTxid: txid
      }),
      created_at: blockTs + 60
    },
    skHex: aSk, signer
  });
  const proofs = new Map([[txid, { feeAddress: MAINNET_FEE_ADDRESS, feeAmountAtomic: "5000000000", confirmations: 15, blockTimestamp: blockTs }]]);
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

