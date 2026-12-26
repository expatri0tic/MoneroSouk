//! 2-of-3 FROSTLASS + mandatory 100 bps taker-pays protocol fee tests.
use std::collections::HashMap;
use rand_core::OsRng;
use dalek_ff_group::EdwardsPoint as DPoint;
use frost::{curve::Ed25519, dkg::{DkgError, Participant, ThresholdKeys}};
use xmr_counter_wasm_signer::{
  compute_protocol_split, converge_sweep_fee, make_ring, p, run_authenticated_dkg,
  run_authenticated_dkg_with_view, run_interactive_dkg, sign_2of3, sign_coalition,
  verify_pinned_ed25519, IdentityKey, TradeSide, ARBITER, BUYER, PARTICIPANTS_N, PROTOCOL_FEE_BPS,
  SELLER, THRESHOLD_T,
};
type Keys = HashMap<Participant, ThresholdKeys<Ed25519>>;

fn id_set() -> (HashMap<Participant, IdentityKey>, HashMap<Participant, DPoint>) {
  let ids: HashMap<Participant, IdentityKey> =
    (1..=3u16).map(|i| (p(i), IdentityKey::random(&mut OsRng))).collect();
  let pins: HashMap<Participant, DPoint> = ids.iter().map(|(k, v)| (*k, v.public())).collect();
  (ids, pins)
}
fn keys_2of3() -> Keys {
  let (ids, pins) = id_set();
  run_authenticated_dkg(&mut OsRng, THRESHOLD_T, PARTICIPANTS_N, &ids, &pins).unwrap()
}
fn sign_with(keys: &Keys, included: &[u16]) -> Result<(), String> {
  let gk = keys[&p(included[0])].group_key();
  let (ring, r, ps) = make_ring(&mut OsRng, gk);
  if included.len() == 2 {
    sign_2of3(&mut OsRng, keys, [included[0], included[1]], ring, r, ps)
  } else {
    sign_coalition(&mut OsRng, keys, included, ring, r, ps)
  }
}

#[test]
fn mandatory_protocol_fee_and_sweep() {
  assert_eq!(PROTOCOL_FEE_BPS, 100);
  let s = compute_protocol_split(TradeSide::MakerSellsXmr, 100_000_000_000, 30_000_000).unwrap();
  assert_eq!(s.protocol_fee_piconero, 1_000_000_000);
  assert_eq!(s.recipient_net_piconero, 98_970_000_000);
  assert_eq!(s.deposit_required_piconero, 100_000_000_000);

  let b = compute_protocol_split(TradeSide::MakerBuysXmr, 2_000_000_000_000, 30_000_000).unwrap();
  assert_eq!(b.protocol_fee_piconero, 20_000_000_000);
  assert_eq!(b.recipient_net_piconero, 2_000_000_000_000);
  assert_eq!(b.deposit_required_piconero, 2_020_030_000_000);

  assert!(compute_protocol_split(TradeSide::MakerSellsXmr, 100, 100).is_err());
  assert!(compute_protocol_split(TradeSide::MakerSellsXmr, 1_000, 999).is_err());

  // sweep convergence: 100000000000 balance, fee quoted on payout
  let (payout, fee) = converge_sweep_fee(100_000_000_000, |payout| if payout > 99_000_000_000 { 30_360_000 } else { 0 }).unwrap();
  assert_eq!(fee, 30_360_000);
  assert_eq!(payout, 99_969_640_000);
}

#[test]
fn gate2_single_rejected_pairs_sign() {
  let keys = keys_2of3();
  for a in [BUYER, SELLER, ARBITER] {
    let err = keys[&p(a)].view(vec![p(a)]).err();
    assert!(matches!(err, Some(DkgError::IncorrectAmountOfParticipants { t: 2, n: 3, amount: 1 })), "got {err:?}");
    assert!(sign_with(&keys, &[a]).is_err());
  }
  for (a, b) in [(BUYER, SELLER), (BUYER, ARBITER), (SELLER, ARBITER)] {
    assert!(sign_with(&keys, &[a, b]).is_ok(), "{a}+{b} must sign");
  }
  let gk = keys[&p(BUYER)].group_key();
  for i in [SELLER, ARBITER] {
    assert_eq!(keys[&p(i)].group_key(), gk);
  }
  let (ids, pins) = id_set();
  let (_, v1) = run_authenticated_dkg_with_view(&mut OsRng, THRESHOLD_T, PARTICIPANTS_N, &ids, &pins).unwrap();
  let (_, v2) = run_authenticated_dkg_with_view(&mut OsRng, THRESHOLD_T, PARTICIPANTS_N, &ids, &pins).unwrap();
  assert_ne!(v1, [0u8; 32]);
  assert_ne!(v1, v2, "secret DKG view scalar must be randomized per ceremony");
}

#[test]
fn auth_setup_pins_and_pok_dkg() {
  let (ids, pins) = id_set();
  assert!(run_authenticated_dkg(&mut OsRng, 2, 3, &ids, &pins).is_ok());
  let mut bad = pins.clone();
  bad.insert(p(SELLER), pins[&p(ARBITER)]);
  let err = run_authenticated_dkg(&mut OsRng, 2, 3, &ids, &bad).unwrap_err();
  assert!(err.contains("identity signature"), "{err}");
  let mut miss = pins.clone();
  miss.remove(&p(ARBITER));
  let err = run_authenticated_dkg(&mut OsRng, 2, 3, &ids, &miss).unwrap_err();
  assert!(err.contains("missing pinned identity"), "{err}");
  assert_eq!(run_interactive_dkg(&mut OsRng, 2, 3).unwrap().len(), 3);

  // pinned ed25519 verify with ed25519-dalek
  use ed25519_dalek::{Signer as _, SigningKey};
  let sk = SigningKey::from_bytes(&[7u8; 32]);
  let pk = sk.verifying_key().to_bytes();
  let msg = b"xmr-counter setup transcript";
  let sig = sk.sign(msg).to_bytes();
  assert!(verify_pinned_ed25519(&pk, msg, &sig).is_ok());
  let mut bad_sig = sig;
  bad_sig[0] ^= 1;
  assert!(verify_pinned_ed25519(&pk, msg, &bad_sig).is_err());
}

#[test]
fn probe_path_works() {
  assert_eq!(xmr_counter_wasm_signer::probe_2of3_sign_path(42), 1);
  assert!(xmr_counter_wasm_signer::probe_decoy_batch(9, 12345) > 0);
}

#[test]
fn tx_preprocess_refuses_zero_fee_and_wrong_recipient() {
  use rand_chacha::ChaCha20Rng;
  use rand_core::{RngCore as _, SeedableRng as _};
  use xmr_counter_wasm_signer::abi;

  let mut rng = ChaCha20Rng::seed_from_u64(0xF330);
  let mut rand32 = || { let mut b = [0u8; 32]; rng.fill_bytes(&mut b); b };

  let mut ids = Vec::new();
  let mut pins = Vec::new();
  for _ in 0..3 {
    let id = rand32();
    pins.extend_from_slice(&abi::dkg_id_pub(&id).unwrap());
    ids.push(id);
  }
  let mut handles = Vec::new();
  let mut r1_all = Vec::new();
  for i in 0..3 {
    let seed = rand32();
    let out = abi::dkg_r1((i + 1) as u16, 2, 3, &seed, &ids[i]).unwrap();
    handles.push(u32::from_le_bytes(out[0..4].try_into().unwrap()));
    r1_all.extend_from_slice(&out[4..]);
  }
  let mut r2_all = Vec::new();
  for i in 0..3 {
    let seed = rand32();
    r2_all.extend_from_slice(&abi::dkg_r2(handles[i], &seed, &r1_all, &pins).unwrap());
  }
  let fin0 = abi::dkg_finalize(handles[0], &r1_all, &pins, &r2_all).unwrap();
  let (group_pub, view_scalar, keys0) = (&fin0[0..32], &fin0[32..64], &fin0[64..]);
  let inputs = abi::test_input(group_pub, 77).unwrap();
  let ovk = rand32();
  let pub1 = abi::dkg_id_pub(&ids[1]).unwrap();
  let pub2 = abi::dkg_id_pub(&ids[2]).unwrap();

  // 1) Legacy tx_preprocess (stagenet zero-fee tx refused when 100 bps, wrong recipient, or wrong digest)
  let dep_s = String::from_utf8(abi::encode_address(1, group_pub, view_scalar).unwrap()).unwrap();
  let rec_s = String::from_utf8(abi::encode_address(1, &pub1, view_scalar).unwrap()).unwrap();
  let fee_s = String::from_utf8(abi::encode_address(1, &pub2, view_scalar).unwrap()).unwrap();
  let out_s = abi::build_tx(
    16, 1, &ovk, &inputs, rec_s.as_bytes(), &[], 0, dep_s.as_bytes(), 20_000, 10_000,
  ).unwrap();
  let tx_len_s = u32::from_le_bytes(out_s[25..29].try_into().unwrap()) as usize;
  let txblob_s = &out_s[29..29 + tx_len_s];
  let digest_s = &out_s[out_s.len() - 32..];

  let s1 = rand32();
  assert_eq!(
    abi::tx_preprocess(keys0, txblob_s, &s1, digest_s, rec_s.as_bytes(), fee_s.as_bytes(), dep_s.as_bytes(), 100, 1),
    Err(abi::E_CRYPTO),
    "tx_preprocess must refuse zero-fee tx when 100 bps expected"
  );
  let s2 = rand32();
  assert_eq!(
    abi::tx_preprocess(keys0, txblob_s, &s2, digest_s, dep_s.as_bytes(), &[], dep_s.as_bytes(), 0, 1),
    Err(abi::E_CRYPTO),
    "tx_preprocess must refuse recipient mismatch"
  );
  let mut bad_digest = digest_s.to_vec();
  bad_digest[0] ^= 0xff;
  let s3 = rand32();
  assert_eq!(
    abi::tx_preprocess(keys0, txblob_s, &s3, &bad_digest, rec_s.as_bytes(), &[], dep_s.as_bytes(), 0, 1),
    Err(abi::E_CRYPTO),
    "tx_preprocess must refuse wrong txLockDigest"
  );

  // 2) Mainnet ABI v7 build_escrow_tx / tx_preprocess_escrow zero-fee refusal
  let dep_m = String::from_utf8(abi::encode_address(0, group_pub, view_scalar).unwrap()).unwrap();
  let rec_m = String::from_utf8(abi::encode_address(0, &pub1, view_scalar).unwrap()).unwrap();
  let out_m = abi::build_escrow_tx(
    16, 0, &ovk, &inputs, rec_m.as_bytes(), &[], 0, &[], 0, 0, dep_m.as_bytes(), 20_000, 10_000,
  ).unwrap();
  let tx_len_m = u32::from_le_bytes(out_m[33..37].try_into().unwrap()) as usize;
  let txblob_m = &out_m[37..37 + tx_len_m];
  let digest_m = &out_m[out_m.len() - 32..];

  let s4 = rand32();
  assert_eq!(
    abi::tx_preprocess_escrow(
      keys0, txblob_m, &s4, digest_m,
      rec_m.as_bytes(), &[], 0,
      abi::MAINNET_FEE_ADDRESS.as_bytes(), 100, 100_000_000_000,
      dep_m.as_bytes(), 1,
    ),
    Err(abi::E_CRYPTO),
    "tx_preprocess_escrow must refuse mainnet zero-fee tx when 100 bps protocol fee expected"
  );
  let s5 = rand32();
  assert_eq!(
    abi::tx_preprocess_escrow(
      keys0, txblob_m, &s5, digest_m,
      dep_m.as_bytes(), &[], 0,
      &[], 0, 0,
      dep_m.as_bytes(), 1,
    ),
    Err(abi::E_CRYPTO),
    "tx_preprocess_escrow must refuse mainnet recipient substitution"
  );
}
