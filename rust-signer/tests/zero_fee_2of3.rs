//! 2-of-3 FROSTLASS + mandatory 50 bps taker-pays protocol fee tests.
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
  assert_eq!(PROTOCOL_FEE_BPS, 50);
  let s = compute_protocol_split(TradeSide::MakerSellsXmr, 100_000_000_000, 30_000_000).unwrap();
  assert_eq!(s.protocol_fee_piconero, 500_000_000);
  assert_eq!(s.recipient_net_piconero, 99_470_000_000);
  assert_eq!(s.deposit_required_piconero, 100_000_000_000);

  let b = compute_protocol_split(TradeSide::MakerBuysXmr, 2_000_000_000_000, 30_000_000).unwrap();
  assert_eq!(b.protocol_fee_piconero, 10_000_000_000);
  assert_eq!(b.recipient_net_piconero, 2_000_000_000_000);
  assert_eq!(b.deposit_required_piconero, 2_010_030_000_000);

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
