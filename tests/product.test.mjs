import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ed25519GetPublicKey,
  ed25519Sign,
  ed25519Verify,
  bytesToHex,
  utf8Bytes
} from "../client/lib/ed25519.mjs";
import {
  PICONERO,
  computeZeroFeeSplit,
  computeProtectedRate,
  computeCurrencyJitter,
  enforceNpubStarterLimit,
  activatePaymentWindow,
  markPaymentSentAndLockCancel,
  cancelExpiredUnpaidTrade,
  signArbiterAnnouncement,
  verifyPluggableArbiter,
  Pluggable2of3Session,
  evaluateDelayedPrivacyNudges
} from "../client/lib/protocol.mjs";
import {
  buildLowDataOfferFilter,
  MakerOfferLockCoordinator,
  createZeroMetadataWakeupPing
} from "../client/lib/nostr_client.mjs";
import {
  assertDisjointNodeSets,
  buildSortedSingleShotGetOutsBatch,
  validateSingleShotGetOutsResponse,
  verifyMultiNodeRingAgreement
} from "../client/lib/rpc_guard.mjs";
import { CrashSafeJournal } from "../client/lib/storage_idb.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CATALOG = JSON.parse(fs.readFileSync(path.join(ROOT, "client/data/rails.json"), "utf8"));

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

test("02: 0.00% protocol fee default + optional voluntary tip (<=250 bps) + 2-of-3 settlement", () => {
  const zero = computeZeroFeeSplit({
    side: "MAKER_SELLS_XMR",
    principalPiconero: 100_000_000_000n,
    recipientAddr: "84BuyerAddr"
  });
  assert.equal(zero.protocolFeePiconero, 0n);
  assert.equal(zero.donationPiconero, 0n);
  assert.equal(zero.outputs.length, 1);

  const voluntary = computeZeroFeeSplit({
    side: "MAKER_SELLS_XMR",
    principalPiconero: 2n * PICONERO,
    recipientAddr: "84BuyerAddr",
    optionalDonationBps: 25,
    donationAddr: "88DevTip"
  });
  assert.equal(voluntary.protocolFeePiconero, 0n);
  assert.equal(voluntary.donationPiconero, 5_000_000_000n);
  assert.equal(voluntary.outputs.length, 2);

  const sess = new Pluggable2of3Session("TRD-23", "arb-sea-01");
  const b = sess.signShare({ role: "BUYER", nonce: sess.newNonce("BUYER"), txHash: "h1" });
  const s = sess.signShare({ role: "SELLER", nonce: sess.newNonce("SELLER"), txHash: "h1" });
  assert.equal(sess.combine([b]).valid, false);
  const res = sess.combine([b, s]);
  assert.equal(res.valid, true);
  assert.equal(res.arbiterInvolved, false);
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
  const mailTrade = { state: "AWAITING_ONCHAIN_DEPOSIT" };
  activatePaymentWindow(mailTrade, t0, CATALOG.tiers.CASH_BY_MAIL.defaultWindowMinutes);
  assert.equal(mailTrade.paymentDeadlineUnix, t0 + 14400 * 60);

  markPaymentSentAndLockCancel(mailTrade, t0 + 3600, "USPS-TRACK-123");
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
  assert.equal(e.xmr_protocol_fee_bps(), 0);
  assert.equal(e.probe_2of3_sign_path(12345n), 1);
  assert.equal(e.probe_decoy_batch(7n, 500n), 75);
});

