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
import { createSignerAbi } from "../client/lib/signer_abi.mjs";
import { sealToPeer, openFromPeer, chacha20 } from "../client/lib/room_seal.mjs";
import {
  runLocalThreePartyCeremony,
  runLocalThreePartyTxCeremony
} from "../client/lib/trade_room.mjs";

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
  assert.equal(e.xmr_abi_version(), 5);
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

  const groupPubs = [];
  const keyLens = [];
  const views = [];
  for (let i = 0; i < 3; i++) {
    const r = call([r1, pins, r2All], 4096, (p, o, cap) =>
      e.xmr_dkg_finalize(handles[i], p[0], r1.length, p[1], pins.length, p[2], r2All.length, o, cap)
    );
    assert.ok(r.n > 32, `dkg_finalize failed: ${r.n}`);
    const groupPub = r.out.subarray(0, 32);
    groupPubs.push(Buffer.from(groupPub).toString("hex"));
    keyLens.push(r.n - 32);
    const v = call([groupPub], 64, (p, o, cap) => e.xmr_view_scalar(p[0], 32, o, cap));
    assert.equal(v.n, 32);
    views.push(Buffer.from(v.out).toString("hex"));
  }
  assert.equal(groupPubs[0], groupPubs[1]);
  assert.equal(groupPubs[1], groupPubs[2]);
  assert.equal(keyLens[0], keyLens[1]);
  assert.equal(keyLens[1], keyLens[2]);
  assert.equal(views[0], views[1]);
  assert.equal(views[1], views[2]);
});



test("09: trade-room envelope seal (ed25519 ECDH + HKDF + ChaCha20 + HMAC) and RFC 8439 ChaCha20 vector", async () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i);
  const nonce = Uint8Array.from("000000000000004a00000000".match(/../g), (x) => parseInt(x, 16));
  const pt = utf8Bytes("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const ctHex = bytesToHex(chacha20(key, nonce, pt, 1));
  assert.ok(ctHex.startsWith("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"));

  const seedA = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const seedB = Uint8Array.from({ length: 32 }, (_, i) => i + 11);
  const pubA = await ed25519GetPublicKey(seedA);
  const pubB = await ed25519GetPublicKey(seedB);
  const info = utf8Bytes("xmr-counter-room:TRD-SEAL");
  const msg = utf8Bytes(JSON.stringify({ round: "DKG_R1", packetHex: "ab".repeat(230) }));

  const sealed = await sealToPeer({ plaintext: msg, mySeed32: seedA, peerPub32: pubB, info });
  const opened = await openFromPeer({ sealedB64: sealed, mySeed32: seedB, peerPub32: pubA, info });
  assert.deepEqual(Buffer.from(opened), Buffer.from(msg));

  // Any tamper fails closed.
  const raw = Uint8Array.from(atob(sealed), (c) => c.charCodeAt(0));
  raw[20] ^= 0x01;
  const tampered = btoa(String.fromCharCode(...raw));
  await assert.rejects(
    () => openFromPeer({ sealedB64: tampered, mySeed32: seedB, peerPub32: pubA, info }),
    /SEAL_MAC_FAILED/
  );

  // Wrong recipient cannot open.
  const seedC = Uint8Array.from({ length: 32 }, (_, i) => i + 77);
  const pubC = await ed25519GetPublicKey(seedC);
  await assert.rejects(
    () => openFromPeer({ sealedB64: sealed, mySeed32: seedC, peerPub32: pubA, info }),
    /SEAL_MAC_FAILED/
  );
});

test("10: 3-party trade-room ceremony runs real wasm DKG + 2-of-3 CLSAG signing over sealed relay bus", async () => {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const bytes = fs.readFileSync(path.join(root, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const journal = new CrashSafeJournal();

  const happy = await runLocalThreePartyCeremony({ signer, tradeId: "TRD-HAPPY-10", coalition: [1, 2], journal });
  assert.equal(happy.groupPubsAgree, true, "all 3 DKG parties must derive the same group key");
  assert.equal(happy.viewScalarsAgree, true, "all 3 parties must derive the same view scalar");
  assert.equal(happy.sigsAgree, true, "both coalition signers must derive the same CLSAG");
  assert.equal(happy.sigHexBytes, 16 * 32 + 32 + 32 + 32);
  assert.equal(happy.keysLen > 32, true);
  const rec = await journal.loadCheckpoint("TRD-HAPPY-10");
  assert.equal(rec.currentStep, "COMPLETED");
  assert.equal(rec.snapshot.state, "COMPLETED");
  assert.equal(rec.snapshot.keysHex.length, happy.keysLen * 2);

  // Dispute path: ARBITER + SELLER sign with no BUYER online.
  const dispute = await runLocalThreePartyCeremony({ signer, tradeId: "TRD-DISPUTE-10", coalition: [2, 3] });
  assert.equal(dispute.groupPubsAgree, true);
  assert.equal(dispute.sigsAgree, true);
  assert.equal(dispute.sigHexBytes, 16 * 32 + 32 + 32 + 32);
});

test("11: ABI v5 builds a real SignableTransaction and 2-of-3 signs it to a final tx over the sealed bus", async () => {
  const wasm = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasm, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload) => abi.call(op, payload);
  const RECIPIENT = "54kuPY9Ggm65EFpiFv9g8cSobegGcpn6n3FKtURkabksWszASD36pejRGFCw59pqXVSt5dj9dqRHk8d5g1CJAWCuTeTzuCb";
  const journal = new CrashSafeJournal();

  const happy = await runLocalThreePartyTxCeremony({
    signer, tradeId: "TRD-TX-11", coalition: [1, 2], recipient: RECIPIENT,
    inputSeed: 42, journal
  });
  assert.equal(happy.groupPubsAgree, true);
  assert.equal(happy.viewScalarsAgree, true);
  assert.equal(happy.depositAddressesAgree, true);
  assert.match(happy.depositAddress, /^5[1-9A-HJ-NP-Za-km-z]{94}$/, "stagenet legacy address");
  assert.equal(happy.txidAgree, true, "both signers must derive the same txid");
  assert.match(happy.txidHex, /^[0-9a-f]{64}$/);
  assert.equal(BigInt(happy.principal), 2395898000000n);
  assert.ok(BigInt(happy.minerFee) > 0n, "miner fee must be non-zero");
  assert.ok(BigInt(happy.minerFee) < BigInt(happy.principal) / 100n);
  assert.ok(happy.txBytes > 1000, "assembled tx must be a real RingCT blob");
  assert.equal(happy.txKeys.length, 1, "legacy recipient: one tx key");
  assert.match(happy.txKeys[0], /^[0-9a-f]{64}$/);
  const rec = await journal.loadCheckpoint("TRD-TX-11");
  assert.equal(rec.snapshot.depositAddress, happy.depositAddress);
  assert.equal(rec.snapshot.keysHex.length > 64, true);

  // Dispute coalition over the same inputs/OVK lands on the same txid.
  const ovk = "ab".repeat(32);
  const dispute = await runLocalThreePartyTxCeremony({
    signer, tradeId: "TRD-TX-11B", coalition: [2, 3], recipient: RECIPIENT,
    inputSeed: 42, ovkHex: ovk
  });
  assert.equal(dispute.txidAgree, true);
  assert.match(dispute.txidHex, /^[0-9a-f]{64}$/);

  // VOLUNTARY tip 100 bps adds an output and changes the txid.
  const tipped = await runLocalThreePartyTxCeremony({
    signer, tradeId: "TRD-TX-11C", coalition: [1, 2], recipient: RECIPIENT,
    tip: RECIPIENT, tipBps: 100, inputSeed: 42, ovkHex: ovk
  });
  assert.equal(tipped.tip, "23958980000" /* 1% of 2395898000000 */);
  assert.ok(tipped.txBytes > dispute.txBytes, "tip output grows the tx");
  assert.notEqual(tipped.txidHex, dispute.txidHex);

  // Tip cap: >250 bps is rejected by the ABI itself, fail-closed.
  const { inputsHex } = await signer("TEST_INPUT", { groupPubHex: happy.groupPubHex, seed: 42 });
  await assert.rejects(
    () => signer("BUILD_TX", {
      hf: 16, net: 1, ovkHex: ovk, inputsHex, recipient: RECIPIENT,
      tip: RECIPIENT, tipBps: 251, change: happy.depositAddress,
      feePerWeight: 20000, feeMask: 10000
    }),
    /WASM_ABI_ERROR:-1/
  );
  // Wrong network address is rejected at parse, not silently encoded.
  await assert.rejects(
    () => signer("BUILD_TX", {
      hf: 16, net: 0, ovkHex: ovk, inputsHex, recipient: RECIPIENT,
      tip: "", tipBps: 0, change: happy.depositAddress,
      feePerWeight: 20000, feeMask: 10000
    }),
    /WASM_ABI_ERROR:-2/
  );
});
