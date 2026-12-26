//! ABI v7: Dual-deposit 2-UTXO escrow release (3 outputs), slashed dispute (2 outputs),
//! Slot #3-gated zero-fee pre-fiat cancel refund, and fee-evasion rejection.

use monero_wallet::ringct::RctPrunable;
use monero_wallet::transaction::Transaction;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng as _};

use xmr_counter_wasm_signer::abi;

fn seed32(rng: &mut ChaCha20Rng) -> [u8; 32] {
  let mut out = [0u8; 32];
  rng.fill_bytes(&mut out);
  out
}

fn run_dkg(rng: &mut ChaCha20Rng) -> ([Vec<u8>; 3], Vec<u8>, Vec<u8>) {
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
  (keys, group_pub, view_scalar)
}

struct BuiltEscrow {
  #[allow(dead_code)]
  miner_fee: u64,
  input_total: u64,
  fee_amt: u64,
  secondary_amount: u64,
  txblob: Vec<u8>,
  lock_digest: [u8; 32],
}

fn parse_escrow(out: &[u8]) -> BuiltEscrow {
  assert_eq!(out[0], 2);
  let miner_fee = u64::from_le_bytes(out[1 .. 9].try_into().unwrap());
  let input_total = u64::from_le_bytes(out[9 .. 17].try_into().unwrap());
  let fee_amt = u64::from_le_bytes(out[17 .. 25].try_into().unwrap());
  let secondary_amount = u64::from_le_bytes(out[25 .. 33].try_into().unwrap());
  let tx_len = u32::from_le_bytes(out[33 .. 37].try_into().unwrap()) as usize;
  let txblob = out[37 .. 37 + tx_len].to_vec();
  let nkeys = u32::from_le_bytes(out[37 + tx_len .. 41 + tx_len].try_into().unwrap()) as usize;
  let d0 = 41 + tx_len + nkeys * 32;
  assert_eq!(out.len(), d0 + 32);
  let lock_digest = out[d0 .. d0 + 32].try_into().unwrap();
  assert!(miner_fee > 0 && miner_fee <= abi::MAX_MINER_FEE_PICONERO);
  BuiltEscrow { miner_fee, input_total, fee_amt, secondary_amount, txblob, lock_digest }
}

#[allow(clippy::too_many_arguments)]
fn sign_escrow(
  keys: &[(&[u8], u16)],
  built: &BuiltEscrow,
  primary: &[u8],
  secondary: &[u8],
  secondary_amount: u64,
  fee_addr: &[u8],
  fee_bps: u32,
  fee_base: u64,
  change: &[u8],
  rng: &mut ChaCha20Rng,
) -> Result<Vec<u8>, i32> {
  let mut handles = Vec::new();
  let mut pps = Vec::new();
  for (blob, id) in keys {
    let out = abi::tx_preprocess_escrow(
      blob,
      &built.txblob,
      &seed32(rng),
      &built.lock_digest,
      primary,
      secondary,
      secondary_amount,
      fee_addr,
      fee_bps,
      fee_base,
      change,
      built.input_total,
    )?;
    handles.push((u32::from_le_bytes(out[0 .. 4].try_into().unwrap()), *id));
    pps.push((*id, out[4 ..].to_vec()));
  }
  let mut shares = Vec::new();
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
    assert_eq!(r, &results[0]);
  }
  Ok(results.remove(0))
}

#[test]
fn dual_deposit_release_dispute_refund_and_fee_bounds() {
  let mut rng = ChaCha20Rng::seed_from_u64(0xB37A_0006);
  let (keys, group_pub, view_scalar) = run_dkg(&mut rng);
  let escrow = String::from_utf8(abi::encode_address(0, &group_pub, &view_scalar).unwrap()).unwrap();
  let buyer_addr = b"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
  let seller_addr = escrow.as_bytes();
  let proto_fee = abi::MAINNET_FEE_ADDRESS.as_bytes();

  // Build a 2-UTXO funding blob: total = 2 * RING_AMOUNT = 4_791_796_000_000 piconero.
  // Represents P = 3_686_000_000_000 (~3.686 XMR) + Ds = 552_898_000_000 (15%) + Db = 552_898_000_000 (15%).
  let in1 = abi::test_input(&group_pub, 101).unwrap();
  let in2 = abi::test_input(&group_pub, 202).unwrap();
  let mut two_inputs = Vec::new();
  two_inputs.extend_from_slice(&2u32.to_le_bytes());
  two_inputs.extend_from_slice(&in1[4 ..]);
  two_inputs.extend_from_slice(&in2[4 ..]);

  let p_amt: u64 = 3_686_000_000_000;
  let ds_amt: u64 = 552_898_000_000;
  let ovk = seed32(&mut rng);

  // 1) Happy-path release (2-of-2 BUYER+SELLER, 3 explicit outputs + change = 4 outputs).
  let rel_raw = abi::build_escrow_tx(
    16, 0, &ovk, &two_inputs,
    buyer_addr, seller_addr, ds_amt,
    proto_fee, 100, p_amt,
    escrow.as_bytes(), 20_000, 10_000,
  ).expect("3-output release must build");
  let rel = parse_escrow(&rel_raw);
  assert_eq!(rel.input_total, 2 * xmr_counter_wasm_signer::RING_AMOUNT);
  assert_eq!(rel.fee_amt, (p_amt * 100) / 10_000, "1.00% fee strictly on principal P, not deposits");
  assert_eq!(rel.secondary_amount, ds_amt);

  let signed_rel = sign_escrow(
    &[(&keys[0], 1), (&keys[1], 2)],
    &rel, buyer_addr, seller_addr, ds_amt, proto_fee, 100, p_amt, escrow.as_bytes(), &mut rng,
  ).expect("BUYER + SELLER must sign 2-input 3-output happy release");
  let tx_rel: Transaction = Transaction::read(&mut &signed_rel[32 ..]).unwrap();
  match tx_rel {
    Transaction::V2 { prefix, proofs } => {
      assert_eq!(prefix.inputs.len(), 2);
      assert_eq!(prefix.outputs.len(), 4, "buyer + seller deposit return + protocol fee + change");
      assert!(matches!(proofs.unwrap().prunable, RctPrunable::Clsag { .. }));
    }
    _ => panic!("expected V2"),
  }

  // 2) Slashed dispute: BUYER wins 100% of Seller's deposit, co-signed [BUYER, ARBITER].
  let disp_raw = abi::build_escrow_tx(
    16, 0, &ovk, &two_inputs,
    buyer_addr, &[], 0,
    proto_fee, 100, p_amt,
    escrow.as_bytes(), 20_000, 10_000,
  ).expect("2-output dispute must build");
  let disp = parse_escrow(&disp_raw);
  let signed_disp = sign_escrow(
    &[(&keys[0], 1), (&keys[2], 3)],
    &disp, buyer_addr, &[], 0, proto_fee, 100, p_amt, escrow.as_bytes(), &mut rng,
  ).expect("BUYER + ARBITER must sign slashed dispute payout");
  let tx_disp: Transaction = Transaction::read(&mut &signed_disp[32 ..]).unwrap();
  match tx_disp {
    Transaction::V2 { prefix, .. } => {
      assert_eq!(prefix.inputs.len(), 2);
      assert_eq!(prefix.outputs.len(), 3, "winner + protocol fee + change");
    }
    _ => panic!("expected V2"),
  }

  // 3) Zero-fee pre-fiat cancel: [BUYER, SELLER] REJECTED on Mainnet; [SELLER, ARBITER] SUCCEEDS.
  let ref_raw = abi::build_escrow_tx(
    16, 0, &ovk, &two_inputs,
    seller_addr, buyer_addr, ds_amt,
    &[], 0, 0,
    escrow.as_bytes(), 20_000, 10_000,
  ).expect("zero-fee cancel refund must build");
  let ref_tx = parse_escrow(&ref_raw);
  assert_eq!(ref_tx.fee_amt, 0);
  assert_eq!(
    sign_escrow(
      &[(&keys[0], 1), (&keys[1], 2)],
      &ref_tx, seller_addr, buyer_addr, ds_amt, &[], 0, 0, escrow.as_bytes(), &mut rng,
    ).unwrap_err(),
    abi::E_CRYPTO,
    "BUYER + SELLER must NOT bypass protocol fee via zero-fee refund without ARBITER"
  );
  assert!(
    sign_escrow(
      &[(&keys[1], 2), (&keys[2], 3)],
      &ref_tx, seller_addr, buyer_addr, ds_amt, &[], 0, 0, escrow.as_bytes(), &mut rng,
    ).is_ok(),
    "SELLER + ARBITER must complete zero-fee pre-fiat refund"
  );

  // 4) Fee-evasion guard: understating P below input_total/1.65 or overstating secondary > 31%*P fails closed.
  assert_eq!(
    abi::build_escrow_tx(
      16, 0, &ovk, &two_inputs,
      buyer_addr, seller_addr, ds_amt,
      proto_fee, 100, 1_000_000_000_000,
      escrow.as_bytes(), 20_000, 10_000,
    ).unwrap_err(),
    abi::E_CRYPTO
  );
  assert_eq!(
    abi::build_escrow_tx(
      16, 0, &ovk, &two_inputs,
      buyer_addr, seller_addr, p_amt / 2,
      proto_fee, 100, p_amt,
      escrow.as_bytes(), 20_000, 10_000,
    ).unwrap_err(),
    abi::E_CRYPTO
  );
}
