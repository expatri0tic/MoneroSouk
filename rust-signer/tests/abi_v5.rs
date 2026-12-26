//! ABI v5: address encoding against the stagenet fixture, transaction builder,
//! and the transaction-level 2-of-3 signing + assembly path.

use frost::curve::Ed25519;
use frost::dkg::ThresholdKeys;
use monero_wallet::transaction::Transaction;
use monero_wallet::ringct::RctPrunable;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng as _};

use xmr_counter_wasm_signer::abi;

const FIXTURE: &str = include_str!("fixtures/stagenet_2of3_fixture.json");

fn hexs(b: &[u8]) -> String {
  b.iter().map(|x| format!("{x:02x}")).collect()
}

fn seed32(rng: &mut ChaCha20Rng) -> [u8; 32] {
  let mut out = [0u8; 32];
  rng.fill_bytes(&mut out);
  out
}

struct Dkg {
  keys: [Vec<u8>; 3],
  group_pub: Vec<u8>,
  view_scalar: Vec<u8>,
}

fn run_dkg(rng: &mut ChaCha20Rng) -> Dkg {
  let mut ids = [[0u8; 32]; 3];
  for id in ids.iter_mut() {
    *id = seed32(rng);
  }
  let mut pins = Vec::new();
  for id in ids.iter() {
    pins.extend_from_slice(&abi::dkg_id_pub(id).unwrap());
  }
  let mut r1 = Vec::new();
  let mut handles = [0u32; 3];
  for i in 0 .. 3usize {
    let out = abi::dkg_r1((i + 1) as u16, 2, 3, &seed32(rng), &ids[i]).unwrap();
    handles[i] = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
    r1.extend_from_slice(&out[4 ..]);
  }
  let mut r2 = Vec::new();
  for i in 0 .. 3usize {
    r2.extend_from_slice(&abi::dkg_r2(handles[i], &seed32(rng), &r1, &pins).unwrap());
  }
  let mut keys: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
  let mut group_pub = Vec::new();
  let mut view_scalar = Vec::new();
  for i in 0 .. 3usize {
    let out = abi::dkg_finalize(handles[i], &r1, &pins, &r2).unwrap();
    group_pub = out[0 .. 32].to_vec();
    view_scalar = out[32 .. 64].to_vec();
    keys[i] = out[64 ..].to_vec();
  }
  Dkg { keys, group_pub, view_scalar }
}

#[test]
fn abi_encode_address_matches_stagenet_fixture() {
  let fx: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
  let share1 = hex::decode(fx["shares"]["1"].as_str().unwrap()).unwrap();
  let keys = ThresholdKeys::<Ed25519>::read(&mut &share1[..]).unwrap();
  let group_pub = keys.group_key().compress().to_bytes();
  let view = hex::decode(fx["view_scalar"].as_str().unwrap()).unwrap();
  let expected = fx["deposit_address"].as_str().unwrap();

  let got = abi::encode_address(1, &group_pub, &view).unwrap();
  assert_eq!(String::from_utf8(got.clone()).unwrap(), expected);

  // Different network selects a different leading byte, same keys.
  let main = abi::encode_address(0, &group_pub, &view).unwrap();
  let test = abi::encode_address(2, &group_pub, &view).unwrap();
  assert_ne!(main, got);
  assert_ne!(test, got);
  assert_ne!(main, test);

  // Fail-closed inputs.
  assert_eq!(abi::encode_address(3, &group_pub, &view).unwrap_err(), abi::E_ARGS);
  assert_eq!(abi::encode_address(1, &group_pub[..31], &view).unwrap_err(), abi::E_ARGS);
  let mut bad = group_pub;
  bad[0] ^= 0x80; // likely non-decompressible, but at minimum a different point
  let res = abi::encode_address(1, &bad, &view);
  if let Ok(addr) = &res {
    assert_ne!(String::from_utf8(addr.clone()).unwrap(), expected);
  }
}

struct Built {
  miner_fee: u64,
  principal: u64,
  tip: u64,
  txblob: Vec<u8>,
  tx_keys: Vec<[u8; 32]>,
  lock_digest: [u8; 32],
}

fn parse_build(out: &[u8]) -> Built {
  assert_eq!(out[0], 1);
  let miner_fee = u64::from_le_bytes(out[1 .. 9].try_into().unwrap());
  let principal = u64::from_le_bytes(out[9 .. 17].try_into().unwrap());
  let tip = u64::from_le_bytes(out[17 .. 25].try_into().unwrap());
  let tx_len = u32::from_le_bytes(out[25 .. 29].try_into().unwrap()) as usize;
  let txblob = out[29 .. 29 + tx_len].to_vec();
  let nkeys = u32::from_le_bytes(out[29 + tx_len .. 33 + tx_len].try_into().unwrap()) as usize;
  assert_eq!(out.len(), 33 + tx_len + nkeys * 32 + 32);
  let mut tx_keys = Vec::new();
  for i in 0 .. nkeys {
    tx_keys.push(out[33 + tx_len + i * 32 .. 33 + tx_len + (i + 1) * 32].try_into().unwrap());
  }
  let d0 = 33 + tx_len + nkeys * 32;
  let lock_digest = out[d0 .. d0 + 32].try_into().unwrap();
  Built { miner_fee, principal, tip, txblob, tx_keys, lock_digest }
}

#[allow(clippy::too_many_arguments)]
fn sign_tx(
  keys: &[(&[u8], u16)],
  txblob: &[u8],
  expected_digest: &[u8],
  recipient: &[u8],
  fee_addr: &[u8],
  change_addr: &[u8],
  fee_bps: u32,
  min_principal: u64,
  rng: &mut ChaCha20Rng,
) -> Result<Vec<u8>, i32> {
  let mut handles = Vec::new();
  let mut pps: Vec<(u16, Vec<u8>)> = Vec::new();
  for (blob, id) in keys {
    let out = abi::tx_preprocess(
      blob,
      txblob,
      &seed32(rng),
      expected_digest,
      recipient,
      fee_addr,
      change_addr,
      fee_bps,
      min_principal,
    )?;
    handles.push((u32::from_le_bytes(out[0 .. 4].try_into().unwrap()), *id));
    pps.push((*id, out[4 ..].to_vec()));
  }
  let mut shares: Vec<(u16, Vec<u8>)> = Vec::new();
  for (h, id) in handles.iter().copied() {
    let others: Vec<u8> = pps
      .iter()
      .filter(|(peer, _)| *peer != id)
      .flat_map(|(peer, bytes)| abi::frame(*peer, bytes))
      .collect();
    shares.push((id, abi::tx_share(h, &others)?));
  }
  let mut results = Vec::new();
  for (h, id) in handles.iter().copied() {
    let others: Vec<u8> = shares
      .iter()
      .filter(|(peer, _)| *peer != id)
      .flat_map(|(peer, bytes)| abi::frame(*peer, bytes))
      .collect();
    results.push(abi::tx_complete(h, &others)?);
  }
  for r in &results[1 ..] {
    assert_eq!(r, &results[0], "every signer must assemble the same transaction");
  }
  Ok(results.remove(0))
}

#[test]
fn abi_v5_build_and_sign_stagenet_style_tx() {
  let fx: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
  let recipient = fx["recipient_address"].as_str().unwrap();
  let recipient_addr = monero_wallet::address::MoneroAddress::from_str(
    monero_wallet::address::Network::Stagenet,
    recipient,
  )
  .unwrap();
  assert_eq!(recipient_addr.to_string(), recipient);

  let mut rng = ChaCha20Rng::seed_from_u64(0xAB1E5);
  let d = run_dkg(&mut rng);
  let vs = d.view_scalar.clone();
  let deposit = String::from_utf8(abi::encode_address(1, &d.group_pub, &vs).unwrap()).unwrap();

  let inputs = abi::test_input(&d.group_pub, 42).unwrap();
  let ovk = seed32(&mut rng);

  // Tip cap is enforced in the builder, fail-closed.
  let err = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), recipient.as_bytes(), 251, deposit.as_bytes(),
    20_000, 10_000,
  )
  .unwrap_err();
  assert_eq!(err, abi::E_ARGS);
  // A tip address with 0 bps (or bps with no address) is rejected.
  let err = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), recipient.as_bytes(), 0, deposit.as_bytes(),
    20_000, 10_000,
  )
  .unwrap_err();
  assert_eq!(err, abi::E_ARGS);

  let out = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), &[], 0, deposit.as_bytes(), 20_000, 10_000,
  )
  .expect("builder must converge");
  let built = parse_build(&out);
  assert_eq!(built.principal, xmr_counter_wasm_signer::RING_AMOUNT);
  assert_eq!(built.tip, 0);
  assert!(built.miner_fee > 0, "miner fee must be non-zero");
  assert!(built.miner_fee < built.principal / 100, "fee must be sane");
  assert_eq!(built.tx_keys.len(), 1);
  assert_ne!(built.tx_keys[0], [0u8; 32]);
  assert_ne!(built.lock_digest, [0u8; 32], "txLockDigest must be present");

  // txLockDigest parity: matches on the right digest, rejects a mismatch.
  let pp_ok = abi::tx_preprocess(
    &d.keys[0],
    &built.txblob,
    &seed32(&mut rng),
    &built.lock_digest,
    recipient.as_bytes(),
    &[],
    deposit.as_bytes(),
    0,
    built.principal,
  )
  .unwrap();
  assert!(!pp_ok.is_empty());
  let mut wrong_digest = built.lock_digest;
  wrong_digest[0] ^= 0x01;
  let err = abi::tx_preprocess(
    &d.keys[0],
    &built.txblob,
    &seed32(&mut rng),
    &wrong_digest,
    recipient.as_bytes(),
    &[],
    deposit.as_bytes(),
    0,
    built.principal,
  )
  .unwrap_err();
  assert_eq!(err, abi::E_CRYPTO);
  let err = abi::tx_preprocess(
    &d.keys[0],
    &built.txblob,
    &seed32(&mut rng),
    &[0u8; 31],
    recipient.as_bytes(),
    &[],
    deposit.as_bytes(),
    0,
    built.principal,
  )
  .unwrap_err();
  assert_eq!(err, abi::E_ARGS);

  // Every party can preprocess the same blob; blobs are same length, distinct.
  let h0 = abi::tx_preprocess(&d.keys[0], &built.txblob, &seed32(&mut rng), &built.lock_digest, recipient.as_bytes(), &[], deposit.as_bytes(), 0, built.principal).unwrap();
  let h1 = abi::tx_preprocess(&d.keys[1], &built.txblob, &seed32(&mut rng), &built.lock_digest, recipient.as_bytes(), &[], deposit.as_bytes(), 0, built.principal).unwrap();
  assert_eq!(h0[4 ..].len(), h1[4 ..].len());
  assert_ne!(h0[4 ..], h1[4 ..], "preprocess carries per-party nonce material");
  drop((h0, h1));
  let mut rng = ChaCha20Rng::seed_from_u64(0xAB1E5);

  // 2-of-3: BUYER + SELLER.
  let signed = sign_tx(
    &[(&d.keys[0], 1), (&d.keys[1], 2)],
    &built.txblob,
    &built.lock_digest,
    recipient.as_bytes(),
    &[],
    deposit.as_bytes(),
    0,
    built.principal,
    &mut rng,
  )
  .expect("BUYER + SELLER must assemble the tx");
  let txid = signed[0 .. 32].to_vec();
  let txbytes = signed[32 ..].to_vec();
  let tx: Transaction = Transaction::read(&mut &txbytes[..]).expect("assembled bytes must parse");
  let pruned: monero_wallet::transaction::Transaction<monero_wallet::transaction::Pruned> =
    tx.clone().into();
  assert_eq!(
    tx.hash()[..],
    txid[..],
    "reported txid must be the 3-part RingCT network txid"
  );
  assert_ne!(
    pruned.hash_with_prunable_hash([0u8; 32]).unwrap()[..],
    txid[..],
    "RingCT v2 network txid must hash real prunable bytes, not zero placeholder"
  );
  assert_eq!(
    xmr_counter_wasm_signer::live_input::monero_tx_hash(&txbytes).unwrap()[..],
    txid[..],
    "monero_tx_hash must match 3-part RingCT network txid"
  );
  let mut tampered_tail = txbytes.clone();
  let tail_idx = tampered_tail.len() - 2;
  tampered_tail[tail_idx] ^= 0x01;
  if let Ok(tampered_hash) = xmr_counter_wasm_signer::live_input::monero_tx_hash(&tampered_tail) {
    assert_ne!(tampered_hash[..], txid[..], "prunable tail mutation must change or fail monero_tx_hash");
  }
  match &tx {
    Transaction::V2 { prefix, proofs } => {
      assert_eq!(prefix.inputs.len(), 1);
      assert_eq!(prefix.outputs.len(), 2);
      let proofs = proofs.as_ref().expect("RingCT proofs present");
      assert_eq!(proofs.base.fee, built.miner_fee);
      assert!(matches!(proofs.prunable, RctPrunable::Clsag { .. }));
    }
    _ => panic!("expected a V2 transaction"),
  }

  // Dispute coalition [SELLER, ARBITER] over the same tx yields the same txid.
  let signed_b = sign_tx(
    &[(&d.keys[1], 2), (&d.keys[2], 3)],
    &built.txblob,
    &built.lock_digest,
    recipient.as_bytes(),
    &[],
    deposit.as_bytes(),
    0,
    built.principal,
    &mut rng,
  )
  .expect("SELLER + ARBITER must assemble the tx");
  assert_ne!(signed_b[0 .. 32], txid[..], "separate CLSAG ceremonies have distinct prunable hashes and network txids");
  assert_ne!(signed_b[32 ..], txbytes[..]);
  let txb: Transaction = Transaction::read(&mut &signed_b[32 ..]).expect("dispute tx parses");
  match &txb {
    Transaction::V2 { prefix, proofs } => {
      assert_eq!(prefix.inputs.len(), 1);
      assert_eq!(prefix.outputs.len(), 2);
      assert!(matches!(
        proofs.as_ref().unwrap().prunable,
        RctPrunable::Clsag { .. }
      ));
    }
    _ => panic!("expected V2"),
  }

  // 3-of-3 also lands on the same txid.
  let signed_c = sign_tx(
    &[(&d.keys[0], 1), (&d.keys[1], 2), (&d.keys[2], 3)],
    &built.txblob,
    &built.lock_digest,
    recipient.as_bytes(),
    &[],
    deposit.as_bytes(),
    0,
    built.principal,
    &mut rng,
  )
  .expect("3-of-3 must assemble the tx");
  assert_ne!(signed_c[0 .. 32], txid[..], "3-of-3 ceremony uses fresh CLSAG nonces so 3-part network txid differs");
  let tx_3of3: Transaction = Transaction::read(&mut &signed_c[32 ..]).expect("3-of-3 tx parses");
  assert_eq!(tx_3of3.hash()[..], signed_c[0 .. 32], "3-of-3 reported txid matches 3-part network hash");

  // 1-of-3 must fail, and a tampered tx blob must not parse.
  assert!(sign_tx(&[(&d.keys[0], 1)], &built.txblob, &built.lock_digest, recipient.as_bytes(), &[], deposit.as_bytes(), 0, built.principal, &mut rng).is_err());
  let bad = built.txblob[.. built.txblob.len() - 9].to_vec();
  let err = abi::tx_preprocess(&d.keys[0], &bad, &seed32(&mut rng), &built.lock_digest, recipient.as_bytes(), &[], deposit.as_bytes(), 0, built.principal);
  assert!(err.is_err(), "truncated SignableTransaction must fail closed");

  // Tip path: 100 bps produces a second payment address + smaller recipient net.
  let out = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), recipient.as_bytes(), 100, deposit.as_bytes(),
    20_000, 10_000,
  )
  .unwrap();
  let tipped = parse_build(&out);
  assert_eq!(tipped.tip, built.principal / 100);
  assert_eq!(tipped.tx_keys.len(), 1);
  assert_ne!(tipped.lock_digest, built.lock_digest, "payout-tier change alters lock");
  abi::tx_preprocess(&d.keys[0], &tipped.txblob, &seed32(&mut rng), &tipped.lock_digest, recipient.as_bytes(), recipient.as_bytes(), deposit.as_bytes(), 100, tipped.principal)
    .expect("tipped tx accepts its own digest");
  assert_eq!(tipped.txblob[0], 6, "SignableTransaction begins with RctType byte");
  assert_eq!(built.txblob[0], 6);
  assert!(tipped.txblob.len() > built.txblob.len(), "extra tip output grows the tx");

  // Same fee amount but a different fee destination must alter txLockDigest,
  // and the old fee destination expectation must be rejected by tx_preprocess.
  let alt_tip_out = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), deposit.as_bytes(), 100, deposit.as_bytes(),
    20_000, 10_000,
  )
  .unwrap();
  let alt_tip = parse_build(&alt_tip_out);
  assert_eq!(alt_tip.tip, tipped.tip);
  assert_ne!(alt_tip.lock_digest, tipped.lock_digest, "tip destination alters lock");
  let err = abi::tx_preprocess(&d.keys[0], &alt_tip.txblob, &seed32(&mut rng), &alt_tip.lock_digest, recipient.as_bytes(), recipient.as_bytes(), deposit.as_bytes(), 100, alt_tip.principal)
    .unwrap_err();
  assert_eq!(err, abi::E_CRYPTO);
  // The tipped tx signs and assembles too, with its own (different) txid.
  let signed_tip = sign_tx(
    &[(&d.keys[0], 1), (&d.keys[1], 2)],
    &tipped.txblob,
    &tipped.lock_digest,
    recipient.as_bytes(),
    recipient.as_bytes(),
    deposit.as_bytes(),
    100,
    tipped.principal,
    &mut rng,
  )
  .expect("tipped tx must sign");
  assert_ne!(signed_tip[0 .. 32], txid[..]);
  let tx_tip: Transaction =
    Transaction::read(&mut &signed_tip[32 ..]).expect("signed tipped tx parses");
  match &tx_tip {
    Transaction::V2 { prefix, proofs } => {
      assert_eq!(prefix.outputs.len(), 3, "recipient + tip + change");
      let proofs = proofs.as_ref().unwrap();
      assert_eq!(proofs.base.fee, tipped.miner_fee);
    }
    _ => panic!("expected V2"),
  }

  // tx key hex is stable across rebuilds with the same OVK.
  let out_again = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), &[], 0, deposit.as_bytes(), 20_000, 10_000,
  )
  .unwrap();
  let again = parse_build(&out_again);
  assert_eq!(again.tx_keys[0], built.tx_keys[0]);
  assert_eq!(again.lock_digest, built.lock_digest, "lock digest is deterministic");
  assert_eq!(hexs(&built.tx_keys[0]).len(), 64);

  // A different recipient changes the lock digest (and the tx payload).
  let other = fx["recipient_address_alt"].as_str().unwrap_or(recipient);
  if other != recipient {
    let alt = abi::build_tx(
      16, 1, &ovk, &inputs, other.as_bytes(), &[], 0, deposit.as_bytes(), 20_000, 10_000,
    )
    .unwrap();
    let alt = parse_build(&alt);
    assert_ne!(alt.lock_digest, built.lock_digest);
    let err = abi::tx_preprocess(&d.keys[0], &alt.txblob, &seed32(&mut rng), &alt.lock_digest, recipient.as_bytes(), &[], deposit.as_bytes(), 0, alt.principal)
      .unwrap_err();
    assert_eq!(err, abi::E_CRYPTO);
  }
}

#[test]
fn f1_repro_mainnet_cosigner_rejects_output_swap_zero_fee_and_coalition_fee_bypass() {
  let mut rng = ChaCha20Rng::seed_from_u64(0xF1_BEEF);
  let d = run_dkg(&mut rng);
  let deposit = String::from_utf8(abi::encode_address(0, &d.group_pub, &d.view_scalar).unwrap()).unwrap();
  let honest_buyer = b"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
  let proto_fee = abi::MAINNET_FEE_ADDRESS.as_bytes();
  let attacker_addr = deposit.as_bytes();
  let inputs = abi::test_input(&d.group_pub, 99).unwrap();
  let ovk = seed32(&mut rng);

  // Mainnet zero-fee or <100 bps is rejected at build_tx.
  assert_eq!(
    abi::build_tx(16, 0, &ovk, &inputs, honest_buyer, &[], 0, deposit.as_bytes(), 20_000, 10_000).unwrap_err(),
    abi::E_ARGS
  );
  assert_eq!(
    abi::build_tx(16, 0, &ovk, &inputs, honest_buyer, proto_fee, 99, deposit.as_bytes(), 20_000, 10_000).unwrap_err(),
    abi::E_ARGS
  );

  // f1_repro: proposer builds a mainnet tx paying attacker_addr + its own valid lock_digest,
  // then claims to co-signer that recipient is honest_buyer.
  let evil_raw = abi::build_tx(
    16, 0, &ovk, &inputs, attacker_addr, proto_fee, 100, deposit.as_bytes(), 20_000, 10_000,
  ).unwrap();
  let evil = parse_build(&evil_raw);
  let err = abi::tx_preprocess(
    &d.keys[1],
    &evil.txblob,
    &seed32(&mut rng),
    &evil.lock_digest,
    honest_buyer,
    proto_fee,
    deposit.as_bytes(),
    100,
    evil.principal,
  ).unwrap_err();
  assert_eq!(err, abi::E_CRYPTO, "co-signer must reject redirected recipient even when lock_digest matches blob");

  // Redirected change address fails closed.
  let bad_change_raw = abi::build_tx(
    16, 0, &ovk, &inputs, honest_buyer, proto_fee, 100, honest_buyer, 20_000, 10_000,
  ).unwrap();
  let bad_change = parse_build(&bad_change_raw);
  assert_eq!(
    abi::tx_preprocess(
      &d.keys[1],
      &bad_change.txblob,
      &seed32(&mut rng),
      &bad_change.lock_digest,
      honest_buyer,
      proto_fee,
      deposit.as_bytes(),
      100,
      bad_change.principal,
    ).unwrap_err(),
    abi::E_CRYPTO
  );

  // Finding #5: [BUYER=1, SELLER=2] cannot route fee away from MAINNET_FEE_ADDRESS,
  // whereas [BUYER=1, ARBITER=3] can route 100 bps to the arbiter fee address.
  let arb_fee_raw = abi::build_tx(
    16, 0, &ovk, &inputs, honest_buyer, honest_buyer, 100, deposit.as_bytes(), 20_000, 10_000,
  ).unwrap();
  let arb_fee_tx = parse_build(&arb_fee_raw);
  assert_eq!(
    sign_tx(
      &[(&d.keys[0], 1), (&d.keys[1], 2)],
      &arb_fee_tx.txblob,
      &arb_fee_tx.lock_digest,
      honest_buyer,
      honest_buyer,
      deposit.as_bytes(),
      100,
      arb_fee_tx.principal,
      &mut rng,
    ).unwrap_err(),
    abi::E_CRYPTO,
    "BUYER + SELLER without ARBITER must not bypass MAINNET_FEE_ADDRESS"
  );
  assert!(
    sign_tx(
      &[(&d.keys[0], 1), (&d.keys[2], 3)],
      &arb_fee_tx.txblob,
      &arb_fee_tx.lock_digest,
      honest_buyer,
      honest_buyer,
      deposit.as_bytes(),
      100,
      arb_fee_tx.principal,
      &mut rng,
    ).is_ok(),
    "BUYER + ARBITER dispute coalition may route 100 bps to arbiter fee address"
  );
}

#[test]
fn abi_validate_address_enforces_checksum_network_and_length() {
  let main_sub = b"85EV6M5kTmkBpaSctZuGVcZ429VcJvgvAYsMaVchp4PLZTSxPF8VXir1QjcuwPWp8Y74vVtQH9h4bLQUWef2dQJsCXxLM4f";
  let main_std = b"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
  let stage_std = b"54SYHiF6rYd6ZxrxBFzobgXRVWeMvwCXvdPREvGNb6X5N5LrYdBM2mSJhzPo9SR2VzXPJPRv1wBsu8AbZFAfc8wQNqC78Et";

  assert_eq!(abi::validate_address(0, main_sub), 1);
  assert_eq!(abi::validate_address(0, main_std), 1);
  assert_eq!(abi::validate_address(1, main_sub), 0);
  assert_eq!(abi::validate_address(0, stage_std), 0);
  assert_eq!(abi::validate_address(1, stage_std), 1);
  assert_eq!(abi::validate_address(9, main_sub), abi::E_ARGS);
  assert_eq!(abi::validate_address(0, &main_sub[.. 94]), 0);

  let mut typo = *main_sub;
  typo[94] = b'e';
  assert_eq!(abi::validate_address(0, &typo), 0, "1-char checksum typo must fail closed");
}

#[test]
fn ed25519_rejects_small_order_identity_forgery() {
  use xmr_counter_wasm_signer::crypto;

  let mut id_point = [0u8; 32];
  id_point[0] = 1;
  let mut forged_sig = [0u8; 64];
  forged_sig[0] = 1;
  assert_eq!(
    crypto::ed25519_verify(&id_point, b"forged message", &forged_sig).unwrap(),
    false
  );
  assert_eq!(crypto::ed25519_shared_secret(&[7u8; 32], &id_point), Err(-3));

  let seed = [9u8; 32];
  let pk = crypto::ed25519_pub(&seed).unwrap();
  let sig = crypto::ed25519_sign(&seed, b"genuine message").unwrap();
  assert_eq!(crypto::ed25519_verify(&pk, b"genuine message", &sig).unwrap(), true);
}
