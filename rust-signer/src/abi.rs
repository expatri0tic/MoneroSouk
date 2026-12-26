//! Per-party 2-of-3 DKG and CLSAG signing over a raw C-ABI.
//!
//! Each call takes input blobs, writes its result into a caller-supplied `out`
//! buffer, and returns the number of bytes written (`>= 0`) or a negative error
//! code. Session handles are `u32` indexes into an in-wasm registry; state
//! machines never leave linear memory and nothing is persisted across reloads.
//!
//! Layouts (little-endian):
//! - R1 packet:  `u16 n | u16 t | u16 index | commits[t]*32 | pok.r 32 | pok.z 32
//!                | id_pub 32 | sig.r 32 | sig.s 32`
//! - R2 packet:  `u16 from | u16 to | share 32 | sig.r 32 | sig.s 32`
//! - pins:       `n * 32` compressed Ed25519 identity public keys, index-1 order
//! - ring:       `u32 count | count * (u64 position | key 32 | commitment 32)`
//! - keys blob:  `ThresholdKeys::serialize()` (self-describing params)
//! - sign output: `u32 handle | preprocess bytes`
//! - finalize:   `group_pub 32 | ThresholdKeys::serialize()`
//! - complete:   `Clsag::write() | pseudo_out 32`
//! - build input: `u32 n | n * (u32 ring_count | ring recs | u32 real_index
//!                | key_offset 32 | mask 32 | u64 amount)`, ring recs are the
//!                usual `u64 position | key 32 | commitment 32`
//! - build output: `u8 1 | u64 miner_fee | u64 input_total | u64 tip | u32 tx_len
//!                 | SignableTransaction::serialize() | u32 nkeys | nkeys*32`
//! - tx complete: `txid 32 | Transaction::serialize()`

use std::collections::HashMap;
use std::sync::Mutex;

use dalek_ff_group::{EdwardsPoint as DPoint, Scalar as DScalar};
use frost::curve::{Ed25519, Group as _};
use k256::schnorr::{Signature as SchnorrSignature, SigningKey, VerifyingKey};
use frost::dkg::{Interpolation, Participant, ThresholdKeys, ThresholdParams};
use frost::sign::{
  AlgorithmMachine, AlgorithmSignatureMachine, AlgorithmSignMachine, Preprocess,
  PreprocessMachine as _, SignatureMachine as _, SignMachine as _, Writable as _,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng as _;
use sha2::{Digest as _, Sha256};
use transcript::{RecommendedTranscript, Transcript as _};
use zeroize::Zeroizing;

use monero_wallet::address::{AddressType, MoneroAddress, Network};
use monero_wallet::ed25519::{Commitment, CompressedPoint, Point, Scalar};
use monero_wallet::interface::FeeRate;
use monero_wallet::ringct::clsag::{ClsagContext, ClsagMultisig, Decoys};
use monero_wallet::ringct::RctType;
use monero_wallet::send::{
  Change, SendError, SignableTransaction, TransactionMachine, TransactionSignMachine,
  TransactionSignatureMachine,
};
use monero_wallet::OutputWithDecoys;

use crate::{
  commit_poly, ctx_msg, eval_poly, make_pok, p, scalar_bytes, verify_id_sig,
  verify_pok, verify_share, IdSig, IdentityKey, Pok, ARBITER, PROTOCOL_FEE_BPS,
};
use crate::crypto;
use crate::live_input;

pub const ABI_VERSION: u32 = 7;
pub const MAINNET_FEE_ADDRESS: &str =
  "85EV6M5kTmkBpaSctZuGVcZ429VcJvgvAYsMaVchp4PLZTSxPF8VXir1QjcuwPWp8Y74vVtQH9h4bLQUWef2dQJsCXxLM4f";
pub const MAX_MINER_FEE_PICONERO: u64 = 1_000_000_000;

pub const E_ARGS: i32 = -1;
pub const E_FORMAT: i32 = -2;
pub const E_CRYPTO: i32 = -3;
pub const E_SESSION: i32 = -4;
pub const E_OUT: i32 = -5;

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

fn take<'a>(buf: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8], i32> {
  let end = off.checked_add(len).ok_or(E_FORMAT)?;
  if end > buf.len() {
    return Err(E_FORMAT);
  }
  let slot = &buf[*off .. end];
  *off = end;
  Ok(slot)
}

fn u16_at(buf: &[u8]) -> u16 {
  u16::from_le_bytes([buf[0], buf[1]])
}

fn dpoint(bytes: &[u8]) -> Result<DPoint, i32> {
  let b: [u8; 32] = bytes.try_into().map_err(|_| E_FORMAT)?;
  curve25519_dalek::edwards::CompressedEdwardsY(b)
    .decompress()
    .map(DPoint)
    .ok_or(E_FORMAT)
}

fn dscalar(bytes: &[u8]) -> Result<DScalar, i32> {
  let b: [u8; 32] = bytes.try_into().map_err(|_| E_FORMAT)?;
  Ok(DScalar::from_bytes_mod_order(b))
}

fn seed_rng(seed: &[u8]) -> Result<ChaCha20Rng, i32> {
  if seed.len() != 32 {
    return Err(E_ARGS);
  }
  let b: [u8; 32] = seed.try_into().map_err(|_| E_ARGS)?;
  Ok(ChaCha20Rng::from_seed(b))
}

// ---------------------------------------------------------------------------
// DKG state
// ---------------------------------------------------------------------------

struct DkgParty {
  index: u16,
  t: u16,
  n: u16,
  coeffs: Vec<DScalar>,
  view_share: DScalar,
  view_salt: [u8; 32],
  identity: DScalar,
}

fn view_share_commit(
  n: u16,
  t: u16,
  index: u16,
  id_pub: &[u8; 32],
  view_bytes: &[u8; 32],
  salt: &[u8; 32],
) -> [u8; 32] {
  let mut pre = Vec::with_capacity(26 + 6 + 96);
  pre.extend_from_slice(b"xmr-counter-view-commit-v2");
  pre.extend_from_slice(&n.to_le_bytes());
  pre.extend_from_slice(&t.to_le_bytes());
  pre.extend_from_slice(&index.to_le_bytes());
  pre.extend_from_slice(id_pub);
  pre.extend_from_slice(view_bytes);
  pre.extend_from_slice(salt);
  crypto::keccak256(&pre)
}

fn r1_views_digest(parsed: &[R1]) -> [u8; 32] {
  let mut ordered: Vec<&R1> = parsed.iter().collect();
  ordered.sort_by_key(|p| p.index);
  let mut pre = Vec::with_capacity(23 + ordered.len() * 66);
  pre.extend_from_slice(b"xmr-counter-r1-views-v2");
  for p in ordered {
    pre.extend_from_slice(&p.index.to_le_bytes());
    pre.extend_from_slice(&p.id_pub.compress().to_bytes());
    pre.extend_from_slice(&p.view_commit);
  }
  crypto::keccak256(&pre)
}

static DKG_STATE: Mutex<Vec<Option<DkgParty>>> = Mutex::new(Vec::new());

fn dkg_store(state: DkgParty) -> u32 {
  let mut reg = DKG_STATE.lock().unwrap();
  reg.push(Some(state));
  (reg.len() - 1) as u32
}

fn dkg_take(handle: u32) -> Option<DkgParty> {
  let mut reg = DKG_STATE.lock().unwrap();
  reg.get_mut(handle as usize).and_then(|slot| slot.take())
}

fn dkg_restore(handle: u32, state: DkgParty) {
  let mut reg = DKG_STATE.lock().unwrap();
  if let Some(slot) = reg.get_mut(handle as usize) {
    *slot = Some(state);
  }
}

struct R1 {
  n: u16,
  t: u16,
  index: u16,
  commits: Vec<DPoint>,
  pok_r: DPoint,
  pok_z: DScalar,
  view_commit: [u8; 32],
  id_pub: DPoint,
  sig_r: DPoint,
  sig_s: DScalar,
}

fn canonical_dscalar(bytes: &[u8]) -> Result<DScalar, i32> {
  let s = dscalar(bytes)?;
  if scalar_bytes(&s)[..] != bytes[..] {
    return Err(E_FORMAT);
  }
  Ok(s)
}

fn parse_r1_all(buf: &[u8], expect_n: u16, expect_t: u16) -> Result<Vec<R1>, i32> {
  let n = expect_n as usize;
  if n == 0 || n > 63 || expect_t == 0 || expect_t > expect_n {
    return Err(E_ARGS);
  }
  let mut off = 0usize;
  let mut out: Vec<R1> = Vec::with_capacity(n);
  let mut seen = [false; 64];
  for _ in 0 .. n {
    let head = take(buf, &mut off, 6)?;
    let pn = u16_at(&head[0 .. 2]);
    let pt = u16_at(&head[2 .. 4]);
    let pi = u16_at(&head[4 .. 6]);
    if pn != expect_n || pt != expect_t || pi == 0 || pi > expect_n || seen[pi as usize] {
      return Err(E_FORMAT);
    }
    seen[pi as usize] = true;

    let mut commits = Vec::with_capacity(pt as usize);
    for _ in 0 .. pt {
      commits.push(dpoint(take(buf, &mut off, 32)?)?);
    }
    let pok_r = dpoint(take(buf, &mut off, 32)?)?;
    let pok_z = canonical_dscalar(take(buf, &mut off, 32)?)?;
    let view_commit: [u8; 32] = take(buf, &mut off, 32)?.try_into().map_err(|_| E_FORMAT)?;
    let id_pub = dpoint(take(buf, &mut off, 32)?)?;
    let sig_r = dpoint(take(buf, &mut off, 32)?)?;
    let sig_s = canonical_dscalar(take(buf, &mut off, 32)?)?;
    out.push(R1 { n: pn, t: pt, index: pi, commits, pok_r, pok_z, view_commit, id_pub, sig_r, sig_s });
  }
  if off != buf.len() {
    return Err(E_FORMAT);
  }
  Ok(out)
}

fn r1_message(r1: &R1) -> Vec<u8> {
  let mut cbytes: Vec<u8> = Vec::new();
  for c in &r1.commits {
    cbytes.extend_from_slice(&c.compress().to_bytes());
  }
  ctx_msg(
    b"xmr-counter-r1",
    &[
      &r1.n.to_le_bytes(),
      &r1.t.to_le_bytes(),
      &r1.index.to_le_bytes(),
      &cbytes,
      &r1.pok_r.compress().to_bytes(),
      &scalar_bytes(&r1.pok_z),
      &r1.view_commit,
    ],
  )
}

fn check_r1(r1: &R1, pins: &[u8]) -> Result<(), i32> {
  if pins.len() != (r1.n as usize) * 32 {
    return Err(E_ARGS);
  }
  let pin_off = (r1.index as usize - 1) * 32;
  if pins[pin_off .. pin_off + 32] != r1.id_pub.compress().to_bytes()[..] {
    return Err(E_CRYPTO);
  }
  if r1.view_commit == [0u8; 32] {
    return Err(E_CRYPTO);
  }
  if !verify_pok(r1.index, &r1.commits[0], &Pok { r: r1.pok_r, z: r1.pok_z }) {
    return Err(E_CRYPTO);
  }
  let msg = r1_message(r1);
  let sig = IdSig { r: r1.sig_r, s: r1.sig_s };
  if !verify_id_sig(&r1.id_pub, &msg, &sig) {
    return Err(E_CRYPTO);
  }
  Ok(())
}

/// Identity public key for a 32-byte secret scalar.
pub fn dkg_id_pub(id_priv: &[u8]) -> Result<Vec<u8>, i32> {
  let s = dscalar(id_priv)?;
  Ok((DPoint::generator() * s).compress().to_bytes().to_vec())
}

/// Round 1: polynomial commitments, Schnorr PoK, view-share commitment, and identity signature.
/// Returns `u32 handle | packet`.
pub fn dkg_r1(index: u16, t: u16, n: u16, seed: &[u8], id_priv: &[u8]) -> Result<Vec<u8>, i32> {
  if t == 0 || t > n || n > 63 || index == 0 || index > n {
    return Err(E_ARGS);
  }
  let mut rng = seed_rng(seed)?;
  let identity = dscalar(id_priv)?;
  let coeffs: Vec<DScalar> = (0 .. t).map(|_| DScalar::random(&mut rng)).collect();
  let mut view_share = DScalar::random(&mut rng);
  while view_share == DScalar::ZERO {
    view_share = DScalar::random(&mut rng);
  }
  let id_pub = DPoint::generator() * identity;
  let id_pub_bytes = id_pub.compress().to_bytes();
  let view_salt = crypto::keccak256(&scalar_bytes(&DScalar::random(&mut rng)));
  let view_commit = view_share_commit(n, t, index, &id_pub_bytes, &scalar_bytes(&view_share), &view_salt);
  let commits = commit_poly(&coeffs);
  let pok = make_pok(&mut rng, index, coeffs[0]);

  let mut packet: Vec<u8> = Vec::with_capacity(6 + 32 * (t as usize + 6));
  packet.extend_from_slice(&n.to_le_bytes());
  packet.extend_from_slice(&t.to_le_bytes());
  packet.extend_from_slice(&index.to_le_bytes());
  for c in &commits {
    packet.extend_from_slice(&c.compress().to_bytes());
  }
  packet.extend_from_slice(&pok.r.compress().to_bytes());
  packet.extend_from_slice(&scalar_bytes(&pok.z));
  packet.extend_from_slice(&view_commit);
  packet.extend_from_slice(&id_pub_bytes);

  let msg = ctx_msg(
    b"xmr-counter-r1",
    &[
      &n.to_le_bytes(),
      &t.to_le_bytes(),
      &index.to_le_bytes(),
      &commits.iter().flat_map(|c| c.compress().to_bytes()).collect::<Vec<u8>>(),
      &pok.r.compress().to_bytes(),
      &scalar_bytes(&pok.z),
      &view_commit,
    ],
  );
  let sig = IdentityKey(identity).sign(&mut rng, &msg);
  packet.extend_from_slice(&sig.r.compress().to_bytes());
  packet.extend_from_slice(&scalar_bytes(&sig.s));

  let handle = dkg_store(DkgParty { index, t, n, coeffs, view_share, view_salt, identity });

  let mut out = Vec::with_capacity(4 + packet.len());
  out.extend_from_slice(&handle.to_le_bytes());
  out.extend_from_slice(&packet);
  Ok(out)
}

/// Round 2: verify every R1 packet against pinned identities and emit one
/// signed (spend_share, view_share, view_salt) packet (164 B) per other participant.
pub fn dkg_r2(handle: u32, seed: &[u8], r1: &[u8], pins: &[u8]) -> Result<Vec<u8>, i32> {
  let party = dkg_take(handle).ok_or(E_SESSION)?;
  let res = (|| -> Result<Vec<u8>, i32> {
    let mut rng = seed_rng(seed)?;
    let parsed = parse_r1_all(r1, party.n, party.t)?;
    for pkt in &parsed {
      check_r1(pkt, pins)?;
    }
    let id = IdentityKey(party.identity);
    let id_pub_bytes = (DPoint::generator() * party.identity).compress().to_bytes();
    let view_bytes = scalar_bytes(&party.view_share);
    let self_commit = view_share_commit(party.n, party.t, party.index, &id_pub_bytes, &view_bytes, &party.view_salt);
    if self_commit != parsed.iter().find(|p| p.index == party.index).ok_or(E_FORMAT)?.view_commit {
      return Err(E_CRYPTO);
    }
    let r1_digest = r1_views_digest(&parsed);
    let mut out = Vec::with_capacity((party.n as usize - 1) * 164);
    for j in 1 ..= party.n {
      if j == party.index {
        continue;
      }
      let x = DScalar::from(j as u64);
      let share = eval_poly(&party.coeffs, x);
      let share_bytes = scalar_bytes(&share);
      let msg = ctx_msg(
        b"xmr-counter-r2-v2",
        &[&party.index.to_le_bytes(), &j.to_le_bytes(), &share_bytes, &view_bytes, &party.view_salt, &r1_digest],
      );
      let sig = id.sign(&mut rng, &msg);
      out.extend_from_slice(&party.index.to_le_bytes());
      out.extend_from_slice(&j.to_le_bytes());
      out.extend_from_slice(&share_bytes);
      out.extend_from_slice(&view_bytes);
      out.extend_from_slice(&party.view_salt);
      out.extend_from_slice(&sig.r.compress().to_bytes());
      out.extend_from_slice(&scalar_bytes(&sig.s));
    }
    Ok(out)
  })();
  dkg_restore(handle, party);
  res
}

/// Finalize: verify every R2 spend share + R1-committed secret view share, and
/// derive `(group_pub 32 | secret_view_scalar 32 | ThresholdKeys serialized)`.
pub fn dkg_finalize(handle: u32, r1: &[u8], pins: &[u8], r2: &[u8]) -> Result<Vec<u8>, i32> {
  let party = dkg_take(handle).ok_or(E_SESSION)?;
  let n = party.n as usize;
  let parsed = parse_r1_all(r1, party.n, party.t)?;
  for pkt in &parsed {
    check_r1(pkt, pins)?;
  }
  let mut by_index: Vec<Option<&R1>> = vec![None; n + 1];
  for pkt in &parsed {
    by_index[pkt.index as usize] = Some(pkt);
  }

  let r1_digest = r1_views_digest(&parsed);
  let mut off = 0usize;
  let mut received: HashMap<u16, DScalar> = HashMap::new();
  let mut received_views: HashMap<u16, DScalar> = HashMap::new();
  while off < r2.len() {
    let head = take(r2, &mut off, 4)?;
    let from = u16_at(&head[0 .. 2]);
    let to = u16_at(&head[2 .. 4]);
    if to != party.index {
      let _ = take(r2, &mut off, 160)?;
      continue;
    }
    if from == 0 || from > party.n || from == party.index {
      return Err(E_FORMAT);
    }
    if received.contains_key(&from) {
      return Err(E_FORMAT);
    }
    let share = canonical_dscalar(take(r2, &mut off, 32)?)?;
    let peer_view = canonical_dscalar(take(r2, &mut off, 32)?)?;
    if peer_view == DScalar::ZERO {
      return Err(E_CRYPTO);
    }
    let peer_salt: [u8; 32] = take(r2, &mut off, 32)?.try_into().map_err(|_| E_FORMAT)?;
    let sig_r = dpoint(take(r2, &mut off, 32)?)?;
    let sig_s = canonical_dscalar(take(r2, &mut off, 32)?)?;

    let pin_off = (from as usize - 1) * 32;
    let sender = by_index[from as usize].ok_or(E_FORMAT)?;
    let sender_pub_bytes = sender.id_pub.compress().to_bytes();
    if pins.get(pin_off .. pin_off + 32) != Some(&sender_pub_bytes[..]) {
      return Err(E_CRYPTO);
    }
    let msg = ctx_msg(
      b"xmr-counter-r2-v2",
      &[
        &from.to_le_bytes(),
        &party.index.to_le_bytes(),
        &scalar_bytes(&share),
        &scalar_bytes(&peer_view),
        &peer_salt,
        &r1_digest,
      ],
    );
    if !verify_id_sig(&sender.id_pub, &msg, &IdSig { r: sig_r, s: sig_s }) {
      return Err(E_CRYPTO);
    }
    let expected_commit = view_share_commit(
      party.n,
      party.t,
      from,
      &sender_pub_bytes,
      &scalar_bytes(&peer_view),
      &peer_salt,
    );
    if expected_commit != sender.view_commit {
      return Err(E_CRYPTO);
    }
    let x = DScalar::from(party.index as u64);
    if !verify_share(&sender.commits, x, share) {
      return Err(E_CRYPTO);
    }
    received.insert(from, share);
    received_views.insert(from, peer_view);
  }
  if received.len() != n - 1 {
    return Err(E_FORMAT);
  }
  let self_r1 = by_index[party.index as usize].ok_or(E_FORMAT)?;
  let self_pub_bytes = (DPoint::generator() * party.identity).compress().to_bytes();
  let self_commit = view_share_commit(
    party.n,
    party.t,
    party.index,
    &self_pub_bytes,
    &scalar_bytes(&party.view_share),
    &party.view_salt,
  );
  if self_commit != self_r1.view_commit {
    return Err(E_CRYPTO);
  }

  let mut total_view = party.view_share;
  for pv in received_views.values() {
    total_view += *pv;
  }
  if total_view == DScalar::ZERO {
    return Err(E_CRYPTO);
  }

  let mut vshares: HashMap<Participant, DPoint> = HashMap::new();
  for h in 1 ..= party.n {
    let x = DScalar::from(h as u64);
    let mut acc = DPoint::identity();
    for pkt in &parsed {
      let mut vs = DPoint::identity();
      for c in pkt.commits.iter().rev() {
        vs = vs * x + *c;
      }
      acc += vs;
    }
    vshares.insert(p(h), acc);
  }

  let x_self = DScalar::from(party.index as u64);
  let mut secret = eval_poly(&party.coeffs, x_self);
  for share in received.values() {
    secret += *share;
  }
  let params =
    ThresholdParams::new(party.t, party.n, p(party.index)).map_err(|_| E_ARGS)?;
  let keys: ThresholdKeys<Ed25519> =
    ThresholdKeys::new(params, Interpolation::Lagrange, Zeroizing::new(secret), vshares)
    .map_err(|_| E_CRYPTO)?;

  let mut out = Vec::with_capacity(64 + 256);
  out.extend_from_slice(&keys.group_key().compress().to_bytes());
  out.extend_from_slice(&scalar_bytes(&total_view));
  out.extend_from_slice(&keys.serialize());
  Ok(out)
}

/// Synthetic signing inputs (see `xmr_test_ring`). Deterministic from `seed`.
pub fn test_ring(group_pub: &[u8], seed: u64) -> Result<Vec<u8>, i32> {
  use rand_core::RngCore as _;

  let g = dpoint(group_pub)?;
  let mut rng = ChaCha20Rng::seed_from_u64(seed);
  let (ring, real_mask, pseudo_mask) = crate::make_ring(&mut rng, g);
  let mut msg = [0u8; 32];
  rng.fill_bytes(&mut msg);

  let mut out = Vec::with_capacity(4 + ring.len() * 72 + 96);
  out.extend_from_slice(&(ring.len() as u32).to_le_bytes());
  for (i, pair) in ring.iter().enumerate() {
    let pos = 1_000u64 + (i as u64) * 37;
    out.extend_from_slice(&pos.to_le_bytes());
    out.extend_from_slice(&pair[0].compress().to_bytes());
    out.extend_from_slice(&pair[1].compress().to_bytes());
  }
  let mask_bytes: [u8; 32] = { let d: DScalar = real_mask.into(); d.to_bytes() };
  out.extend_from_slice(&mask_bytes);
  out.extend_from_slice(&pseudo_mask.to_bytes());
  out.extend_from_slice(&msg);
  Ok(out)
}



// ---------------------------------------------------------------------------
// Address encoding + transaction building
// ---------------------------------------------------------------------------

fn network_of(net: u32) -> Result<Network, i32> {
  match net {
    0 => Ok(Network::Mainnet),
    1 => Ok(Network::Stagenet),
    2 => Ok(Network::Testnet),
    _ => Err(E_ARGS),
  }
}

fn parse_address(bytes: &[u8], network: Network) -> Result<MoneroAddress, i32> {
  let s = std::str::from_utf8(bytes).map_err(|_| E_FORMAT)?;
  MoneroAddress::from_str(network, s).map_err(|_| E_FORMAT)
}

/// Validate a 95-char standard or subaddress Monero address (Base58 Keccak-256
/// checksum, network byte, and Ed25519 spend/view point decompression).
/// Returns 1 when valid, 0 when invalid, negative on bad network selector.
pub fn validate_address(net: u32, addr_bytes: &[u8]) -> i32 {
  let network = match network_of(net) {
    Ok(n) => n,
    Err(e) => return e,
  };
  if addr_bytes.len() != 95 {
    return 0;
  }
  if net == 0 && addr_bytes[0] != b'4' && addr_bytes[0] != b'8' {
    return 0;
  }
  let s = match std::str::from_utf8(addr_bytes) {
    Ok(v) => v,
    Err(_) => return 0,
  };
  if MoneroAddress::from_str(network, s).is_ok() {
    1
  } else {
    0
  }
}

/// Legacy address for `(network, spend public key, view secret scalar)`.
///
/// `net`: 0 = mainnet, 1 = stagenet, 2 = testnet. The view scalar is what the
/// DKG yields (`xmr_view_scalar`); the view public key is derived inside.
pub fn encode_address(net: u32, spend_pub: &[u8], view_scalar_b: &[u8]) -> Result<Vec<u8>, i32> {
  if spend_pub.len() != 32 || view_scalar_b.len() != 32 {
    return Err(E_ARGS);
  }
  let network = network_of(net)?;
  let spend_b: [u8; 32] = spend_pub.try_into().map_err(|_| E_ARGS)?;
  let spend = CompressedPoint::from(spend_b).decompress().ok_or(E_FORMAT)?;
  let vs = dscalar(view_scalar_b)?;
  let view_b = (DPoint::generator() * vs).compress().to_bytes();
  let view = CompressedPoint::from(view_b).decompress().ok_or(E_CRYPTO)?;
  let addr =
    MoneroAddress::new(network, AddressType::Legacy, spend, view).map_err(|_| E_CRYPTO)?;
  Ok(addr.to_string().into_bytes())
}

/// secp256k1 x-only public key (BIP-340 even-Y normalization).
pub fn secp_xonly_pub(sk: &[u8]) -> Result<Vec<u8>, i32> {
  if sk.len() != 32 {
    return Err(E_ARGS);
  }
  let sk = SigningKey::from_bytes(sk).map_err(|_| E_FORMAT)?;
  Ok(sk.verifying_key().to_bytes().to_vec())
}

/// BIP-340 Schnorr signature over a 32-byte message with 32-byte aux rand.
pub fn bip340_sign(sk: &[u8], msg: &[u8], aux_rand: &[u8]) -> Result<Vec<u8>, i32> {
  if sk.len() != 32 || msg.len() != 32 || aux_rand.len() != 32 {
    return Err(E_ARGS);
  }
  let sk = SigningKey::from_bytes(sk).map_err(|_| E_FORMAT)?;
  let aux: [u8; 32] = aux_rand.try_into().map_err(|_| E_ARGS)?;
  let sig = sk.sign_raw(msg, &aux).map_err(|_| E_CRYPTO)?;
  Ok(sig.to_bytes().to_vec())
}

/// BIP-340 verify: 1 valid, 0 invalid, negative = format/arg error.
pub fn bip340_verify(pub_xonly: &[u8], msg: &[u8], sig: &[u8]) -> i32 {
  if pub_xonly.len() != 32 || msg.len() != 32 || sig.len() != 64 {
    return E_ARGS;
  }
  let vk = match VerifyingKey::from_bytes(pub_xonly) {
    Ok(v) => v,
    Err(_) => return E_FORMAT,
  };
  let sig = match SchnorrSignature::try_from(sig) {
    Ok(s) => s,
    Err(_) => return E_FORMAT,
  };
  if vk.verify_raw(msg, &sig).is_ok() {
    1
  } else {
    0
  }
}

/// secp256k1 ECDH raw shared x-coordinate (unhashed, for NIP-44 v2).
pub fn secp_ecdh(sk: &[u8], peer_pub_xonly: &[u8]) -> Result<Vec<u8>, i32> {
  if sk.len() != 32 || peer_pub_xonly.len() != 32 {
    return Err(E_ARGS);
  }
  let secret = k256::SecretKey::from_slice(sk).map_err(|_| E_FORMAT)?;
  let peer = VerifyingKey::from_bytes(peer_pub_xonly).map_err(|_| E_FORMAT)?;
  let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
  Ok(shared.raw_secret_bytes().to_vec())
}

/// Parse `u32 n | n * (u32 ring_count | ring recs | u32 real_index
/// | key_offset 32 | mask 32 | u64 amount)` into `OutputWithDecoys`.
fn parse_build_inputs(buf: &[u8]) -> Result<Vec<OutputWithDecoys>, i32> {
  let mut off = 0usize;
  let n = u32::from_le_bytes(take(buf, &mut off, 4)?.try_into().unwrap()) as usize;
  if n == 0 || n > 8 {
    return Err(E_ARGS);
  }
  let mut out = Vec::with_capacity(n);
  for _ in 0 .. n {
    let count = u32::from_le_bytes(take(buf, &mut off, 4)?.try_into().unwrap()) as usize;
    if count == 0 || count > 20 {
      return Err(E_FORMAT);
    }
    let mut positions: Vec<u64> = Vec::with_capacity(count);
    let mut ring: Vec<[Point; 2]> = Vec::with_capacity(count);
    for i in 0 .. count {
      let rec = take(buf, &mut off, 72)?;
      let pos = u64::from_le_bytes(rec[0 .. 8].try_into().unwrap());
      if i > 0 && pos <= *positions.last().unwrap() {
        return Err(E_FORMAT);
      }
      positions.push(pos);
      let key = CompressedPoint::from(<[u8; 32]>::try_from(&rec[8 .. 40]).unwrap())
        .decompress()
        .ok_or(E_FORMAT)?;
      let com = CompressedPoint::from(<[u8; 32]>::try_from(&rec[40 .. 72]).unwrap())
        .decompress()
        .ok_or(E_FORMAT)?;
      ring.push([key, com]);
    }
    let real_index = u32::from_le_bytes(take(buf, &mut off, 4)?.try_into().unwrap());
    if real_index as usize >= count {
      return Err(E_ARGS);
    }
    let ko = take(buf, &mut off, 32)?;
    let ko_ds = dscalar(ko)?;
    if ko_ds.to_bytes()[..] != ko[..] {
      return Err(E_FORMAT);
    }
    let mask_b = take(buf, &mut off, 32)?;
    let mask_ds = dscalar(mask_b)?;
    let amount = u64::from_le_bytes(take(buf, &mut off, 8)?.try_into().unwrap());

    let mut offsets: Vec<u64> = Vec::with_capacity(count);
    offsets.push(positions[0]);
    for i in 1 .. count {
      offsets.push(positions[i] - positions[i - 1]);
    }
    let decoys = Decoys::new(offsets, real_index as u8, ring.clone()).ok_or(E_ARGS)?;

    // Synthesize the `OutputWithDecoys::write` byte stream and read it back:
    // OutputData::write | Decoys::write. OutputData fields are crate-private,
    // so its published serialization is the only way to build one here.
    let mut stream = Vec::with_capacity(160 + count * 65);
    stream.extend_from_slice(&ring[real_index as usize][0].compress().to_bytes());
    stream.extend_from_slice(ko);
    Commitment::new(Scalar::from(mask_ds), amount)
      .write(&mut stream)
      .map_err(|_| E_FORMAT)?;
    decoys.write(&mut stream).map_err(|_| E_FORMAT)?;
    let mut cur = &stream[..];
    let input = OutputWithDecoys::read(&mut cur).map_err(|_| E_FORMAT)?;
    if !cur.is_empty() {
      return Err(E_FORMAT);
    }
    out.push(input);
  }
  if off != buf.len() {
    return Err(E_FORMAT);
  }
  Ok(out)
}

// ---------------------------------------------------------------------------
// txLockDigest (withheld-tx retry lock parity; lock authority lives in JS/IDB)
// ---------------------------------------------------------------------------

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
  let mut h = Sha256::new();
  h.update(data);
  h.finalize().into()
}

/// Hash funding inputs only: key, key_offset, commitment and amount per input;
/// decoys are deliberately excluded so a retry with fresh decoys keeps the
/// same lock while swapped funding inputs change it.
fn input_set_hash(inputs: &[OutputWithDecoys]) -> [u8; 32] {
  let mut records: Vec<[u8; 32]> = Vec::with_capacity(inputs.len());
  for input in inputs {
    let mut rec = Vec::with_capacity(32 + 32 + 32 + 8);
    rec.extend_from_slice(&input.key().compress().to_bytes());
    let ko: DScalar = input.key_offset().into();
    rec.extend_from_slice(&ko.to_bytes());
    rec.extend_from_slice(&input.commitment().commit().compress().to_bytes());
    rec.extend_from_slice(&input.commitment().amount.to_le_bytes());
    records.push(sha256_bytes(&rec));
  }
  records.sort();
  let mut h = Sha256::new();
  h.update(b"xmr-input-set-v1");
  h.update((records.len() as u32).to_le_bytes());
  for r in records {
    h.update(r);
  }
  h.finalize().into()
}

fn push_lp(h: &mut Sha256, bytes: &[u8]) {
  h.update((bytes.len() as u32).to_le_bytes());
  h.update(bytes);
}

#[allow(clippy::too_many_arguments)]
fn tx_lock_digest_from_parts(
  input_hash: &[u8; 32],
  recipient: &str,
  tip_address: &str,
  principal: u64,
  tip: u64,
  tip_bps: u32,
  miner_fee: u64,
  change: &str,
  ovk: &[u8; 32],
  hf: u32,
  net: u32,
) -> [u8; 32] {
  let ovk_hash = sha256_bytes(ovk);
  let mut h = Sha256::new();
  h.update(b"xmr-tx-lock-v2");
  h.update(input_hash);
  push_lp(&mut h, recipient.as_bytes());
  push_lp(&mut h, tip_address.as_bytes());
  h.update(principal.to_le_bytes());
  h.update(tip.to_le_bytes());
  h.update(tip_bps.to_le_bytes());
  h.update(miner_fee.to_le_bytes());
  push_lp(&mut h, change.as_bytes());
  h.update(ovk_hash);
  h.update(hf.to_le_bytes());
  h.update(net.to_le_bytes());
  h.update(2u32.to_le_bytes()); // lock schema version
  h.finalize().into()
}

fn effective_tip_bps(principal: u64, tip: u64) -> u32 {
  if tip == 0 || principal == 0 {
    0
  } else {
    ((u128::from(tip) * 10_000) / u128::from(principal)) as u32
  }
}

fn net_id(network: Network) -> u32 {
  match network {
    Network::Mainnet => 0,
    Network::Stagenet => 1,
    Network::Testnet => 2,
  }
}

/// Inspect a serialized `SignableTransaction`, verify every output, change address,
/// miner fee ceiling, and mainnet fee policy against the co-signer's expected terms,
/// and return `(txLockDigest, fee_is_protocol)`.
#[allow(clippy::too_many_arguments)]
fn verify_txblob_against_expectations(
  txblob: &[u8],
  ev: &SignableTransaction,
  expected_recipient: &[u8],
  expected_fee_addr: &[u8],
  expected_change_addr: &[u8],
  expected_fee_bps: u32,
  min_principal: u64,
) -> Result<([u8; 32], bool), i32> {
  use monero_wallet::io::{read_byte, read_bytes, read_u64, read_vec, VarInt};
  let mut cur = txblob;
  let rct = read_byte(&mut cur).map_err(|_| E_FORMAT)?;
  let hf = match rct {
    5 => 14u32,
    6 => 16u32,
    _ => return Err(E_FORMAT),
  };
  let ovk: [u8; 32] = read_bytes(&mut cur).map_err(|_| E_FORMAT)?;
  let n_in: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if n_in == 0 || n_in > 8 {
    return Err(E_FORMAT);
  }
  let mut inputs = Vec::with_capacity(n_in as usize);
  for _ in 0 .. n_in {
    inputs.push(OutputWithDecoys::read(&mut cur).map_err(|_| E_FORMAT)?);
  }
  let n_pay: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if !(2 ..= 3).contains(&n_pay) {
    return Err(E_CRYPTO);
  }
  let mut pays: Vec<(MoneroAddress, u64)> = Vec::new();
  let mut change_addr: Option<MoneroAddress> = None;
  for _ in 0 .. n_pay {
    let kind = read_byte(&mut cur).map_err(|_| E_FORMAT)?;
    if kind > 1 {
      return Err(E_CRYPTO);
    }
    let addr_bytes = read_vec(|r| read_byte(r), Some(256), &mut cur).map_err(|_| E_FORMAT)?;
    let s = std::str::from_utf8(&addr_bytes).map_err(|_| E_FORMAT)?;
    let addr = MoneroAddress::from_str_with_unchecked_network(s).map_err(|_| E_FORMAT)?;
    if kind == 0 {
      let amt = read_u64(&mut cur).map_err(|_| E_FORMAT)?;
      pays.push((addr, amt));
    } else {
      if change_addr.is_some() {
        return Err(E_FORMAT);
      }
      change_addr = Some(addr);
    }
  }
  let n_data: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if n_data != 0 {
    return Err(E_CRYPTO);
  }
  if cur.len() != 16 {
    return Err(E_FORMAT);
  }
  let change_parsed = change_addr.ok_or(E_CRYPTO)?;
  let net = change_parsed.network();
  #[cfg(target_arch = "wasm32")]
  if net != Network::Mainnet {
    return Err(E_CRYPTO);
  }
  if net == Network::Mainnet && rct != 6 {
    return Err(E_CRYPTO);
  }
  for (addr, _) in &pays {
    if addr.network() != net {
      return Err(E_CRYPTO);
    }
  }
  let miner_fee = ev.necessary_fee();
  if miner_fee == 0 || miner_fee > MAX_MINER_FEE_PICONERO {
    return Err(E_CRYPTO);
  }
  let principal: u64 = inputs
    .iter()
    .map(|i| i.commitment().amount)
    .try_fold(0u64, |a, b| a.checked_add(b))
    .ok_or(E_FORMAT)?;
  if principal == 0 || principal < min_principal {
    return Err(E_CRYPTO);
  }
  if expected_recipient.is_empty() || expected_change_addr.is_empty() {
    return Err(E_ARGS);
  }
  if expected_fee_bps > 250 {
    return Err(E_ARGS);
  }
  if net == Network::Mainnet && expected_fee_bps < PROTOCOL_FEE_BPS as u32 {
    return Err(E_CRYPTO);
  }
  let want_recipient = parse_address(expected_recipient, net).map_err(|_| E_CRYPTO)?;
  let want_change = parse_address(expected_change_addr, net).map_err(|_| E_CRYPTO)?;
  if change_parsed != want_change {
    return Err(E_CRYPTO);
  }
  let (tip_addr_str, tip_amt, fee_is_protocol) = if expected_fee_bps == 0 {
    if !expected_fee_addr.is_empty() || pays.len() != 1 {
      return Err(E_CRYPTO);
    }
    let want_rec_amt = principal.checked_sub(miner_fee).ok_or(E_CRYPTO)?;
    if want_rec_amt == 0 || pays[0] != (want_recipient, want_rec_amt) {
      return Err(E_CRYPTO);
    }
    (String::new(), 0u64, true)
  } else {
    if expected_fee_addr.is_empty() || pays.len() != 2 {
      return Err(E_CRYPTO);
    }
    let want_fee = parse_address(expected_fee_addr, net).map_err(|_| E_CRYPTO)?;
    let want_fee_amt = u64::try_from(
      (u128::from(principal) * u128::from(expected_fee_bps)) / 10_000,
    )
    .map_err(|_| E_CRYPTO)?;
    if want_fee_amt == 0 {
      return Err(E_CRYPTO);
    }
    let want_rec_amt = principal
      .checked_sub(want_fee_amt)
      .and_then(|v| v.checked_sub(miner_fee))
      .ok_or(E_CRYPTO)?;
    if want_rec_amt == 0 {
      return Err(E_CRYPTO);
    }
    let p_rec = (want_recipient, want_rec_amt);
    let p_fee = (want_fee, want_fee_amt);
    if !((pays[0] == p_rec && pays[1] == p_fee) || (pays[1] == p_rec && pays[0] == p_fee)) {
      return Err(E_CRYPTO);
    }
    let fee_str = want_fee.to_string();
    let is_proto = (net != Network::Mainnet) || (fee_str == MAINNET_FEE_ADDRESS);
    (fee_str, want_fee_amt, is_proto)
  };

  let input_hash = input_set_hash(&inputs);
  let digest = tx_lock_digest_from_parts(
    &input_hash,
    &want_recipient.to_string(),
    &tip_addr_str,
    principal,
    tip_amt,
    effective_tip_bps(principal, tip_amt),
    miner_fee,
    &want_change.to_string(),
    &ovk,
    hf,
    net_id(net),
  );
  Ok((digest, fee_is_protocol))
}

/// Build a sweep transaction paying `recipient` the escrow balance minus the
/// Builds a transaction with a protocol fee output (100 bps in MoneroSouk; the
/// ABI enforces a 250 bps hard cap fail-closed).
///
/// `change` is the escrow deposit address; the builder needs a second output
/// and any remainder (normally zero) goes back there.
///
/// Returns `u8 1 | u64 miner_fee | u64 input_total | u64 tip | u32 tx_len
/// | SignableTransaction::serialize() | u32 nkeys | nkeys*32 | txLockDigest 32`
/// where the keys are the pre-sign `transaction_keys()` (primary first).
#[allow(clippy::too_many_arguments)]
pub fn build_tx(
  hf: u32,
  net: u32,
  ovk: &[u8],
  inputs_blob: &[u8],
  recipient: &[u8],
  tip: &[u8],
  tip_bps: u32,
  change: &[u8],
  fee_per_weight: u64,
  fee_mask: u64,
) -> Result<Vec<u8>, i32> {
  if tip_bps > 250 || ovk.len() != 32 || change.is_empty() {
    return Err(E_ARGS);
  }
  #[cfg(target_arch = "wasm32")]
  if net != 0 {
    return Err(E_ARGS);
  }
  if net == 0 && (tip_bps < PROTOCOL_FEE_BPS as u32 || tip.is_empty() || (hf != 15 && hf != 16)) {
    return Err(E_ARGS);
  }
  let network = network_of(net)?;
  let rct = match hf {
    14 => RctType::ClsagBulletproof,
    15 | 16 => RctType::ClsagBulletproofPlus,
    _ => return Err(E_ARGS),
  };
  let fee_rate = FeeRate::new(fee_per_weight, fee_mask).ok_or(E_ARGS)?;
  let inputs = parse_build_inputs(inputs_blob)?;
  let recipient_addr = parse_address(recipient, network)?;
  let tip_addr = if tip.is_empty() {
    None
  } else {
    Some(parse_address(tip, network)?)
  };
  if (tip_addr.is_some()) != (tip_bps > 0) {
    return Err(E_ARGS);
  }
  let change_addr = Some(parse_address(change, network)?);
  let principal: u64 = inputs
    .iter()
    .map(|i| i.commitment().amount)
    .try_fold(0u64, |a, b| a.checked_add(b))
    .ok_or(E_ARGS)?;
  let tip_amt: u64 = u64::try_from(
    (u128::from(principal) * u128::from(tip_bps)) / 10_000,
  )
  .map_err(|_| E_ARGS)?;
  if tip_bps > 0 && tip_amt == 0 {
    return Err(E_CRYPTO);
  }
  let ovk_arr: [u8; 32] = ovk.try_into().map_err(|_| E_ARGS)?;
  let tip_addr_str = tip_addr.as_ref().map(|a| a.to_string()).unwrap_or_default();

  let build = |miner: u64| -> Result<SignableTransaction, SendError> {
    let recipient_amt = principal
      .checked_sub(tip_amt)
      .and_then(|v| v.checked_sub(miner))
      .ok_or(SendError::NotEnoughFunds {
        inputs: principal,
        outputs: principal,
        necessary_fee: None,
      })?;
    let mut payments = vec![(recipient_addr, recipient_amt)];
    if let Some(a) = tip_addr {
      payments.push((a, tip_amt));
    }
    SignableTransaction::new(
      rct,
      Zeroizing::new(ovk_arr),
      inputs.clone(),
      payments,
      Change::fingerprintable(change_addr),
      Vec::new(),
      fee_rate,
    )
  };

  let mut miner: u64 = 0;
  let mut built: Option<SignableTransaction> = None;
  for _ in 0 .. 8 {
    match build(miner) {
      Ok(t) => {
        let nf = t.necessary_fee();
        if nf == miner {
          built = Some(t);
          break;
        }
        miner = nf;
      }
      Err(SendError::NotEnoughFunds { necessary_fee: Some(f), .. }) => {
        if f == miner {
          return Err(E_CRYPTO);
        }
        miner = f;
      }
      Err(_) => return Err(E_CRYPTO),
    }
  }
  let tx = built.ok_or(E_CRYPTO)?;
  if miner == 0 || miner > MAX_MINER_FEE_PICONERO {
    return Err(E_CRYPTO);
  }
  let (tx_key, extra_keys) = tx.transaction_keys();
  let blob = tx.serialize();

  let input_hash = input_set_hash(&inputs);
  let canonical_hf = if hf == 14 { 14 } else { 16 };
  let change_str = change_addr.map(|a| a.to_string()).unwrap_or_default();
  let lock_digest = tx_lock_digest_from_parts(
    &input_hash,
    &recipient_addr.to_string(),
    &tip_addr_str,
    principal,
    tip_amt,
    effective_tip_bps(principal, tip_amt),
    miner,
    &change_str,
    &ovk_arr,
    canonical_hf,
    net,
  );

  let mut out = Vec::with_capacity(37 + blob.len() + 4 + 32 * (1 + extra_keys.len()));
  out.push(1u8);
  out.extend_from_slice(&miner.to_le_bytes());
  out.extend_from_slice(&principal.to_le_bytes());
  out.extend_from_slice(&tip_amt.to_le_bytes());
  out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
  out.extend_from_slice(&blob);
  let primary: [u8; 32] = <[u8; 32]>::from((*tx_key).clone());
  out.extend_from_slice(&(1 + extra_keys.len() as u32).to_le_bytes());
  out.extend_from_slice(&primary);
  for k in extra_keys {
    let kb: [u8; 32] = <[u8; 32]>::from((*k).clone());
    out.extend_from_slice(&kb);
  }
  out.extend_from_slice(&lock_digest);
  Ok(out)
}

// ---------------------------------------------------------------------------
// ABI v7: Dual-deposit multi-output escrow (Release 3-out, Dispute 2-out,
// Slot #3-gated zero-fee pre-fiat / timeout refund 1-2 out)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn tx_lock_digest_escrow_v3(
  input_hash: &[u8; 32],
  primary: &str,
  secondary: &str,
  secondary_amount: u64,
  fee_addr: &str,
  input_total: u64,
  fee_base: u64,
  fee_amt: u64,
  fee_bps: u32,
  miner_fee: u64,
  change: &str,
  ovk: &[u8; 32],
  hf: u32,
  net: u32,
) -> [u8; 32] {
  let ovk_hash = sha256_bytes(ovk);
  let mut h = Sha256::new();
  h.update(b"xmr-tx-lock-escrow-v3");
  h.update(input_hash);
  push_lp(&mut h, primary.as_bytes());
  push_lp(&mut h, secondary.as_bytes());
  h.update(secondary_amount.to_le_bytes());
  push_lp(&mut h, fee_addr.as_bytes());
  h.update(input_total.to_le_bytes());
  h.update(fee_base.to_le_bytes());
  h.update(fee_amt.to_le_bytes());
  h.update(fee_bps.to_le_bytes());
  h.update(miner_fee.to_le_bytes());
  push_lp(&mut h, change.as_bytes());
  h.update(ovk_hash);
  h.update(hf.to_le_bytes());
  h.update(net.to_le_bytes());
  h.update(3u32.to_le_bytes());
  h.finalize().into()
}

fn validate_escrow_fee_policy(
  net: Network,
  input_total: u64,
  secondary_amount: u64,
  fee_addr_bytes: &[u8],
  fee_bps: u32,
  fee_base_amount: u64,
) -> Result<(Option<MoneroAddress>, u64, bool), i32> {
  if fee_bps > 250 {
    return Err(E_ARGS);
  }
  if (fee_addr_bytes.is_empty()) != (fee_bps == 0) {
    return Err(E_ARGS);
  }
  if fee_bps == 0 {
    if fee_base_amount != 0 {
      return Err(E_ARGS);
    }
    // Zero-fee refunds on Mainnet are marked non-protocol so `tx_share`
    // requires Slot #3 (ARBITER) in the 2-of-3 signing coalition.
    let fee_is_protocol = net != Network::Mainnet;
    return Ok((None, 0, fee_is_protocol));
  }
  if net == Network::Mainnet && fee_bps < PROTOCOL_FEE_BPS as u32 {
    return Err(E_CRYPTO);
  }
  if fee_base_amount == 0 || fee_base_amount > input_total {
    return Err(E_ARGS);
  }
  // Dual deposits are capped at 30% each (max 160% total; 165% tolerance for rounding).
  if u128::from(input_total) * 10_000 > u128::from(fee_base_amount) * 16_500 {
    return Err(E_CRYPTO);
  }
  // Secondary deposit-return output on a fee-bearing release cannot exceed 30% (+1% tolerance).
  if u128::from(secondary_amount) * 10_000 > u128::from(fee_base_amount) * 3_100 {
    return Err(E_CRYPTO);
  }
  let fee_addr = parse_address(fee_addr_bytes, net).map_err(|_| E_CRYPTO)?;
  let fee_amt = u64::try_from(
    (u128::from(fee_base_amount) * u128::from(fee_bps)) / 10_000,
  )
  .map_err(|_| E_CRYPTO)?;
  if fee_amt == 0 {
    return Err(E_CRYPTO);
  }
  let fee_is_protocol = (net != Network::Mainnet) || (fee_addr.to_string() == MAINNET_FEE_ADDRESS);
  Ok((Some(fee_addr), fee_amt, fee_is_protocol))
}

#[allow(clippy::too_many_arguments)]
fn verify_escrow_txblob_against_expectations(
  txblob: &[u8],
  ev: &SignableTransaction,
  expected_primary: &[u8],
  expected_secondary: &[u8],
  expected_secondary_amount: u64,
  expected_fee_addr: &[u8],
  expected_fee_bps: u32,
  expected_fee_base: u64,
  expected_change_addr: &[u8],
  min_input_total: u64,
) -> Result<([u8; 32], bool), i32> {
  use monero_wallet::io::{read_byte, read_bytes, read_u64, read_vec, VarInt};
  let mut cur = txblob;
  let rct = read_byte(&mut cur).map_err(|_| E_FORMAT)?;
  let hf = match rct {
    5 => 14u32,
    6 => 16u32,
    _ => return Err(E_FORMAT),
  };
  let ovk: [u8; 32] = read_bytes(&mut cur).map_err(|_| E_FORMAT)?;
  let n_in: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if n_in == 0 || n_in > 8 {
    return Err(E_FORMAT);
  }
  let mut inputs = Vec::with_capacity(n_in as usize);
  for _ in 0 .. n_in {
    inputs.push(OutputWithDecoys::read(&mut cur).map_err(|_| E_FORMAT)?);
  }
  let n_pay: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if !(2 ..= 4).contains(&n_pay) {
    return Err(E_CRYPTO);
  }
  let mut pays: Vec<(MoneroAddress, u64)> = Vec::new();
  let mut change_addr: Option<MoneroAddress> = None;
  for _ in 0 .. n_pay {
    let kind = read_byte(&mut cur).map_err(|_| E_FORMAT)?;
    if kind > 1 {
      return Err(E_CRYPTO);
    }
    let addr_bytes = read_vec(|r| read_byte(r), Some(256), &mut cur).map_err(|_| E_FORMAT)?;
    let s = std::str::from_utf8(&addr_bytes).map_err(|_| E_FORMAT)?;
    let addr = MoneroAddress::from_str_with_unchecked_network(s).map_err(|_| E_FORMAT)?;
    if kind == 0 {
      let amt = read_u64(&mut cur).map_err(|_| E_FORMAT)?;
      pays.push((addr, amt));
    } else {
      if change_addr.is_some() {
        return Err(E_FORMAT);
      }
      change_addr = Some(addr);
    }
  }
  let n_data: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if n_data != 0 {
    return Err(E_CRYPTO);
  }
  if cur.len() != 16 {
    return Err(E_FORMAT);
  }
  let change_parsed = change_addr.ok_or(E_CRYPTO)?;
  let net = change_parsed.network();
  #[cfg(target_arch = "wasm32")]
  if net != Network::Mainnet {
    return Err(E_CRYPTO);
  }
  if net == Network::Mainnet && rct != 6 {
    return Err(E_CRYPTO);
  }
  for (addr, _) in &pays {
    if addr.network() != net {
      return Err(E_CRYPTO);
    }
  }
  let miner_fee = ev.necessary_fee();
  if miner_fee == 0 || miner_fee > MAX_MINER_FEE_PICONERO {
    return Err(E_CRYPTO);
  }
  let input_total: u64 = inputs
    .iter()
    .map(|i| i.commitment().amount)
    .try_fold(0u64, |a, b| a.checked_add(b))
    .ok_or(E_FORMAT)?;
  if input_total == 0 || input_total < min_input_total {
    return Err(E_CRYPTO);
  }
  if expected_primary.is_empty() || expected_change_addr.is_empty() {
    return Err(E_ARGS);
  }
  if (expected_secondary.is_empty()) != (expected_secondary_amount == 0) {
    return Err(E_ARGS);
  }
  let want_primary = parse_address(expected_primary, net).map_err(|_| E_CRYPTO)?;
  let want_change = parse_address(expected_change_addr, net).map_err(|_| E_CRYPTO)?;
  if change_parsed != want_change {
    return Err(E_CRYPTO);
  }
  let want_secondary = if expected_secondary.is_empty() {
    None
  } else {
    Some(parse_address(expected_secondary, net).map_err(|_| E_CRYPTO)?)
  };
  let (want_fee, fee_amt, fee_is_protocol) = validate_escrow_fee_policy(
    net,
    input_total,
    expected_secondary_amount,
    expected_fee_addr,
    expected_fee_bps,
    expected_fee_base,
  )?;
  let want_primary_amt = input_total
    .checked_sub(expected_secondary_amount)
    .and_then(|v| v.checked_sub(fee_amt))
    .and_then(|v| v.checked_sub(miner_fee))
    .ok_or(E_CRYPTO)?;
  if want_primary_amt == 0 {
    return Err(E_CRYPTO);
  }

  let mut expected_pays: Vec<(MoneroAddress, u64)> = vec![(want_primary, want_primary_amt)];
  if let Some(sec) = want_secondary {
    expected_pays.push((sec, expected_secondary_amount));
  }
  if let Some(fee) = want_fee {
    expected_pays.push((fee, fee_amt));
  }
  if pays.len() != expected_pays.len() {
    return Err(E_CRYPTO);
  }
  let mut remaining = pays;
  for exp in &expected_pays {
    let Some(pos) = remaining.iter().position(|item| item == exp) else {
      return Err(E_CRYPTO);
    };
    remaining.swap_remove(pos);
  }

  let input_hash = input_set_hash(&inputs);
  let sec_str = want_secondary.as_ref().map(|a| a.to_string()).unwrap_or_default();
  let fee_str = want_fee.as_ref().map(|a| a.to_string()).unwrap_or_default();
  let digest = tx_lock_digest_escrow_v3(
    &input_hash,
    &want_primary.to_string(),
    &sec_str,
    expected_secondary_amount,
    &fee_str,
    input_total,
    expected_fee_base,
    fee_amt,
    expected_fee_bps,
    miner_fee,
    &want_change.to_string(),
    &ovk,
    hf,
    net_id(net),
  );
  Ok((digest, fee_is_protocol))
}

/// Build a dual-deposit escrow transaction:
/// - Happy-path release (3 outputs + change): primary=Buyer, secondary=Seller(Ds), fee=1.00%*P
/// - Slashed dispute (2 outputs + change): primary=Winner, secondary=empty, fee=1.00%*P
/// - Pre-fiat cancel / timeout refund (1-2 outputs + change): fee_bps=0 (requires Slot #3 to sign)
///
/// Returns `u8 2 | u64 miner_fee | u64 input_total | u64 fee_amt | u64 secondary_amount
/// | u32 tx_len | SignableTransaction::serialize() | u32 nkeys | nkeys*32 | txLockDigest 32`.
#[allow(clippy::too_many_arguments)]
pub fn build_escrow_tx(
  hf: u32,
  net: u32,
  ovk: &[u8],
  inputs_blob: &[u8],
  primary: &[u8],
  secondary: &[u8],
  secondary_amount: u64,
  fee_addr: &[u8],
  fee_bps: u32,
  fee_base_amount: u64,
  change: &[u8],
  fee_per_weight: u64,
  fee_mask: u64,
) -> Result<Vec<u8>, i32> {
  if ovk.len() != 32 || primary.is_empty() || change.is_empty() {
    return Err(E_ARGS);
  }
  if (secondary.is_empty()) != (secondary_amount == 0) {
    return Err(E_ARGS);
  }
  #[cfg(target_arch = "wasm32")]
  if net != 0 {
    return Err(E_ARGS);
  }
  if net == 0 && hf != 15 && hf != 16 {
    return Err(E_ARGS);
  }
  let network = network_of(net)?;
  let rct = match hf {
    14 => RctType::ClsagBulletproof,
    15 | 16 => RctType::ClsagBulletproofPlus,
    _ => return Err(E_ARGS),
  };
  let fee_rate = FeeRate::new(fee_per_weight, fee_mask).ok_or(E_ARGS)?;
  let inputs = parse_build_inputs(inputs_blob)?;
  let primary_addr = parse_address(primary, network)?;
  let secondary_addr = if secondary.is_empty() {
    None
  } else {
    Some(parse_address(secondary, network)?)
  };
  let change_addr = parse_address(change, network)?;
  let input_total: u64 = inputs
    .iter()
    .map(|i| i.commitment().amount)
    .try_fold(0u64, |a, b| a.checked_add(b))
    .ok_or(E_ARGS)?;
  let (fee_parsed, fee_amt, _) = validate_escrow_fee_policy(
    network,
    input_total,
    secondary_amount,
    fee_addr,
    fee_bps,
    fee_base_amount,
  )?;
  let ovk_arr: [u8; 32] = ovk.try_into().map_err(|_| E_ARGS)?;

  let build = |miner: u64| -> Result<SignableTransaction, SendError> {
    let primary_amt = input_total
      .checked_sub(secondary_amount)
      .and_then(|v| v.checked_sub(fee_amt))
      .and_then(|v| v.checked_sub(miner))
      .ok_or(SendError::NotEnoughFunds {
        inputs: input_total,
        outputs: input_total,
        necessary_fee: None,
      })?;
    if primary_amt == 0 {
      return Err(SendError::NotEnoughFunds {
        inputs: input_total,
        outputs: input_total,
        necessary_fee: None,
      });
    }
    let mut payments = vec![(primary_addr, primary_amt)];
    if let Some(sec) = secondary_addr {
      payments.push((sec, secondary_amount));
    }
    if let Some(fa) = fee_parsed {
      payments.push((fa, fee_amt));
    }
    SignableTransaction::new(
      rct,
      Zeroizing::new(ovk_arr),
      inputs.clone(),
      payments,
      Change::fingerprintable(Some(change_addr)),
      Vec::new(),
      fee_rate,
    )
  };

  let mut miner: u64 = 0;
  let mut built: Option<SignableTransaction> = None;
  for _ in 0 .. 8 {
    match build(miner) {
      Ok(t) => {
        let nf = t.necessary_fee();
        if nf == miner {
          built = Some(t);
          break;
        }
        miner = nf;
      }
      Err(SendError::NotEnoughFunds { necessary_fee: Some(f), .. }) => {
        if f == miner {
          return Err(E_CRYPTO);
        }
        miner = f;
      }
      Err(_) => return Err(E_CRYPTO),
    }
  }
  let tx = built.ok_or(E_CRYPTO)?;
  if miner == 0 || miner > MAX_MINER_FEE_PICONERO {
    return Err(E_CRYPTO);
  }
  let (tx_key, extra_keys) = tx.transaction_keys();
  let blob = tx.serialize();
  let input_hash = input_set_hash(&inputs);
  let canonical_hf = if hf == 14 { 14 } else { 16 };
  let sec_str = secondary_addr.as_ref().map(|a| a.to_string()).unwrap_or_default();
  let fee_str = fee_parsed.as_ref().map(|a| a.to_string()).unwrap_or_default();
  let lock_digest = tx_lock_digest_escrow_v3(
    &input_hash,
    &primary_addr.to_string(),
    &sec_str,
    secondary_amount,
    &fee_str,
    input_total,
    fee_base_amount,
    fee_amt,
    fee_bps,
    miner,
    &change_addr.to_string(),
    &ovk_arr,
    canonical_hf,
    net,
  );

  let mut out = Vec::with_capacity(45 + blob.len() + 4 + 32 * (1 + extra_keys.len()) + 32);
  out.push(2u8);
  out.extend_from_slice(&miner.to_le_bytes());
  out.extend_from_slice(&input_total.to_le_bytes());
  out.extend_from_slice(&fee_amt.to_le_bytes());
  out.extend_from_slice(&secondary_amount.to_le_bytes());
  out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
  out.extend_from_slice(&blob);
  let primary_k: [u8; 32] = <[u8; 32]>::from((*tx_key).clone());
  out.extend_from_slice(&(1 + extra_keys.len() as u32).to_le_bytes());
  out.extend_from_slice(&primary_k);
  for k in extra_keys {
    let kb: [u8; 32] = <[u8; 32]>::from((*k).clone());
    out.extend_from_slice(&kb);
  }
  out.extend_from_slice(&lock_digest);
  Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn tx_preprocess_escrow(
  keys_blob: &[u8],
  txblob: &[u8],
  seed: &[u8],
  expected_digest: &[u8],
  expected_primary: &[u8],
  expected_secondary: &[u8],
  expected_secondary_amount: u64,
  expected_fee_addr: &[u8],
  expected_fee_bps: u32,
  expected_fee_base: u64,
  expected_change_addr: &[u8],
  min_input_total: u64,
) -> Result<Vec<u8>, i32> {
  let mut rng = seed_rng(seed)?;
  let mut keys_rd = &keys_blob[..];
  let keys = ThresholdKeys::<Ed25519>::read(&mut keys_rd).map_err(|_| E_FORMAT)?;
  if !keys_rd.is_empty() {
    return Err(E_FORMAT);
  }
  let mut tx_rd = &txblob[..];
  let tx = SignableTransaction::read(&mut tx_rd).map_err(|_| E_FORMAT)?;
  if !tx_rd.is_empty() {
    return Err(E_FORMAT);
  }
  let (got_digest, fee_is_protocol) = verify_escrow_txblob_against_expectations(
    txblob,
    &tx,
    expected_primary,
    expected_secondary,
    expected_secondary_amount,
    expected_fee_addr,
    expected_fee_bps,
    expected_fee_base,
    expected_change_addr,
    min_input_total,
  )?;
  if expected_digest.len() != 32 {
    return Err(E_ARGS);
  }
  if got_digest.as_slice() != expected_digest {
    return Err(E_CRYPTO);
  }
  let is_arbiter = keys.params().i() == p(ARBITER);
  let machine: TransactionMachine = tx.multisig(keys).map_err(|_| E_CRYPTO)?;
  let (sign_machine, preprocess) = machine.preprocess(&mut rng);
  let bytes = preprocess.serialize();
  let handle = tx_store(TxParty::Preprocessed {
    machine: Box::new(sign_machine),
    is_arbiter,
    fee_is_protocol,
  });
  let mut out = Vec::with_capacity(4 + bytes.len());
  out.extend_from_slice(&handle.to_le_bytes());
  out.extend_from_slice(&bytes);
  Ok(out)
}

/// Deterministic single-input funding fixture for the builder tests and the
/// local demo: a 16-ring around `group_pub` (with a non-zero key offset), the
/// real index 3, and the matching mask/amount. Output is one `build_tx` input
/// record stream (`u32 1 | ...`).
///
/// Test/demo only. Live spends take ring members and key offsets from chain
/// `get_outs` plus a local scan.
pub fn test_input(group_pub: &[u8], seed: u64) -> Result<Vec<u8>, i32> {
  let g = dpoint(group_pub)?;
  let mut rng = ChaCha20Rng::seed_from_u64(seed);
  let offset_ds = DScalar::random(&mut rng);
  let real_key = g + DPoint::generator() * offset_ds;
  let mask = Scalar::random(&mut rng);
  let mask_ds: DScalar = mask.clone().into();
  let count = crate::RING_LEN as usize;

  let mut out = Vec::with_capacity(16 + 4 + count * 72 + 4 + 32 + 32 + 8);
  out.extend_from_slice(&1u32.to_le_bytes());
  out.extend_from_slice(&(count as u32).to_le_bytes());
  for i in 0 .. count {
    let pos = 1_000u64 + (i as u64) * 37;
    out.extend_from_slice(&pos.to_le_bytes());
    if i == crate::RING_INDEX as usize {
      out.extend_from_slice(&real_key.compress().to_bytes());
    } else {
      out.extend_from_slice(&(DPoint::generator() * DScalar::random(&mut rng)).compress().to_bytes());
    }
    let m = if i == crate::RING_INDEX as usize {
      mask.clone()
    } else {
      Scalar::random(&mut rng)
    };
    out.extend_from_slice(&Commitment::new(m, crate::RING_AMOUNT).commit().compress().to_bytes());
  }
  out.extend_from_slice(&(crate::RING_INDEX as u32).to_le_bytes());
  out.extend_from_slice(&offset_ds.to_bytes());
  out.extend_from_slice(&mask_ds.to_bytes());
  out.extend_from_slice(&crate::RING_AMOUNT.to_le_bytes());
  Ok(out)
}

// ---------------------------------------------------------------------------
// Signing state
// ---------------------------------------------------------------------------

enum SignParty {
  Preprocessed(Box<AlgorithmSignMachine<Ed25519, ClsagMultisig>>),
  Signing(Box<AlgorithmSignatureMachine<Ed25519, ClsagMultisig>>),
}

static SIGN_STATE: Mutex<Vec<Option<SignParty>>> = Mutex::new(Vec::new());

fn sign_store(state: SignParty) -> u32 {
  let mut reg = SIGN_STATE.lock().unwrap();
  reg.push(Some(state));
  (reg.len() - 1) as u32
}

fn sign_take(handle: u32) -> Option<SignParty> {
  let mut reg = SIGN_STATE.lock().unwrap();
  reg.get_mut(handle as usize).and_then(|slot| slot.take())
}

fn sign_restore(handle: u32, state: SignParty) {
  let mut reg = SIGN_STATE.lock().unwrap();
  if let Some(slot) = reg.get_mut(handle as usize) {
    *slot = Some(state);
  }
}

fn parse_ring(buf: &[u8], real_index: u32) -> Result<Decoys, i32> {
  if buf.len() < 4 {
    return Err(E_FORMAT);
  }
  let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
  if count == 0 || count > 20 || buf.len() != 4 + count * 72 {
    return Err(E_FORMAT);
  }
  let mut positions: Vec<u64> = Vec::with_capacity(count);
  let mut ring: Vec<[Point; 2]> = Vec::with_capacity(count);
  let mut off = 4usize;
  for i in 0 .. count {
    let rec = &buf[off .. off + 72];
    off += 72;
    let pos = u64::from_le_bytes(rec[0 .. 8].try_into().unwrap());
    if i > 0 && pos <= *positions.last().unwrap() {
      return Err(E_FORMAT);
    }
    positions.push(pos);
    let key = CompressedPoint::from(<[u8; 32]>::try_from(&rec[8 .. 40]).unwrap())
      .decompress()
      .ok_or(E_FORMAT)?;
    let commitment = CompressedPoint::from(<[u8; 32]>::try_from(&rec[40 .. 72]).unwrap())
      .decompress()
      .ok_or(E_FORMAT)?;
    ring.push([key, commitment]);
  }
  if real_index as usize >= count {
    return Err(E_ARGS);
  }
  let mut offsets: Vec<u64> = Vec::with_capacity(count);
  offsets.push(positions[0]);
  for i in 1 .. count {
    offsets.push(positions[i] - positions[i - 1]);
  }
  Decoys::new(offsets, real_index as u8, ring).ok_or(E_ARGS)
}

/// Preprocess: build the CLSAG context from chain data, produce our preprocess
/// message. Returns `u32 handle | preprocess bytes`.
///
/// - `ring`: `u32 count | count * (u64 position | key 32 | commitment 32)`
/// - `input_mask`: 32-byte Pedersen mask opening the real input commitment
/// - `amount`: the real input's amount in piconero
/// - `pseudo_mask`: the pseudo-out rerandomization mask
/// - `msg`: 32-byte transaction prefix hash
pub fn sign_preprocess(
  keys_blob: &[u8],
  ring_buf: &[u8],
  real_index: u32,
  input_mask: &[u8],
  amount: u64,
  pseudo_mask: &[u8],
  msg: &[u8],
  seed: &[u8],
) -> Result<Vec<u8>, i32> {
  if msg.len() != 32 || input_mask.len() != 32 || pseudo_mask.len() != 32 {
    return Err(E_ARGS);
  }
  let mut rng = seed_rng(seed)?;
  let mut keys_rd = &keys_blob[..];
  let keys = ThresholdKeys::<Ed25519>::read(&mut keys_rd).map_err(|_| E_FORMAT)?;
  if !keys_rd.is_empty() {
    return Err(E_FORMAT);
  }
  let decoys = parse_ring(ring_buf, real_index)?;
  let real_mask_scalar = Scalar::from(dscalar(input_mask)?);
  let ctx = ClsagContext::new(decoys, Commitment::new(real_mask_scalar, amount))
    .map_err(|_| E_CRYPTO)?;
  let (machine, mask_send) =
    ClsagMultisig::new(RecommendedTranscript::new(b"xmr-counter clsag"), ctx);
  mask_send.send(dscalar(pseudo_mask)?);

  let (sign_machine, preprocess) =
    AlgorithmMachine::new(machine, keys).preprocess(&mut rng);
  let handle = sign_store(SignParty::Preprocessed(Box::new(sign_machine)));
  let bytes = preprocess.serialize();

  let mut out = Vec::with_capacity(4 + bytes.len());
  out.extend_from_slice(&handle.to_le_bytes());
  out.extend_from_slice(&bytes);
  Ok(out)
}

fn parse_frames<'a>(buf: &'a [u8]) -> Result<Vec<(u16, &'a [u8])>, i32> {
  let mut off = 0usize;
  let mut out = Vec::new();
  while off < buf.len() {
    let head = take(buf, &mut off, 2)?;
    let id = u16_at(head);
    let len_bytes = take(buf, &mut off, 4)?;
    let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    if len == 0 || len > 4096 {
      return Err(E_FORMAT);
    }
    let body = take(buf, &mut off, len)?;
    out.push((id, body));
  }
  Ok(out)
}

/// Frame one participant payload as `u16 id | u32 len | bytes`.
pub fn frame(participant: u16, body: &[u8]) -> Vec<u8> {
  let mut v = Vec::with_capacity(6 + body.len());
  v.extend_from_slice(&participant.to_le_bytes());
  v.extend_from_slice(&(body.len() as u32).to_le_bytes());
  v.extend_from_slice(body);
  v
}

/// Sign round: consume the other signers' preprocess messages and emit our
/// signature share. Returns the 32-byte share.
pub fn sign_share(handle: u32, others: &[u8], msg: &[u8]) -> Result<Vec<u8>, i32> {
  if msg.len() != 32 {
    return Err(E_ARGS);
  }
  let party = sign_take(handle).ok_or(E_SESSION)?;
  let machine = match party {
    SignParty::Preprocessed(m) => m,
    other => {
      sign_restore(handle, other);
      return Err(E_SESSION);
    }
  };
  let mut frames = parse_frames(others)?;
  let mut map: HashMap<Participant, Preprocess<Ed25519, _>> = HashMap::new();
  for (id, body) in frames.drain(..) {
    let pp = machine.read_preprocess(&mut &body[..]).map_err(|_| E_FORMAT)?;
    if map.insert(p(id), pp).is_some() {
      return Err(E_FORMAT);
    }
  }
  let (sig_machine, share) = machine.sign(map, msg).map_err(|_| E_CRYPTO)?;
  sign_restore(handle, SignParty::Signing(Box::new(sig_machine)));
  Ok(share.serialize())
}

/// Complete: consume the other signers' shares and return
/// `Clsag::write() | pseudo_out 32`.
pub fn sign_complete(handle: u32, shares: &[u8]) -> Result<Vec<u8>, i32> {
  let party = sign_take(handle).ok_or(E_SESSION)?;
  let machine = match party {
    SignParty::Signing(m) => m,
    other => {
      sign_restore(handle, other);
      return Err(E_SESSION);
    }
  };
  let mut frames = parse_frames(shares)?;
  let mut map = HashMap::new();
  for (id, body) in frames.drain(..) {
    let share = machine.read_share(&mut &body[..]).map_err(|_| E_FORMAT)?;
    if map.insert(p(id), share).is_some() {
      return Err(E_FORMAT);
    }
  }
  let (clsag, pseudo_out) = machine.complete(map).map_err(|_| E_CRYPTO)?;
  let mut out = Vec::new();
  clsag.write(&mut out).map_err(|_| E_FORMAT)?;
  out.extend_from_slice(&pseudo_out.compress().to_bytes());
  Ok(out)
}

// ---------------------------------------------------------------------------
// Transaction-level multisig state (SignableTransaction + TransactionMachine)
// ---------------------------------------------------------------------------

enum TxParty {
  Preprocessed {
    machine: Box<TransactionSignMachine>,
    is_arbiter: bool,
    fee_is_protocol: bool,
  },
  Signing(Box<TransactionSignatureMachine>),
}

static TX_STATE: Mutex<Vec<Option<TxParty>>> = Mutex::new(Vec::new());

fn tx_store(state: TxParty) -> u32 {
  let mut reg = TX_STATE.lock().unwrap();
  reg.push(Some(state));
  (reg.len() - 1) as u32
}

fn tx_take(handle: u32) -> Option<TxParty> {
  let mut reg = TX_STATE.lock().unwrap();
  reg.get_mut(handle as usize).and_then(|slot| slot.take())
}

fn tx_restore(handle: u32, state: TxParty) {
  let mut reg = TX_STATE.lock().unwrap();
  if let Some(slot) = reg.get_mut(handle as usize) {
    *slot = Some(state);
  }
}

/// Preprocess from a serialized `SignableTransaction` and this party's `ThresholdKeys`,
/// verifying all outputs, change address, miner fee ceiling, and fee BPS against the
/// co-signer's locally expected contract parameters before generating any FROST nonces.
#[allow(clippy::too_many_arguments)]
pub fn tx_preprocess(
  keys_blob: &[u8],
  txblob: &[u8],
  seed: &[u8],
  expected_digest: &[u8],
  expected_recipient: &[u8],
  expected_fee_addr: &[u8],
  expected_change_addr: &[u8],
  expected_fee_bps: u32,
  min_principal: u64,
) -> Result<Vec<u8>, i32> {
  let mut rng = seed_rng(seed)?;
  let mut keys_rd = &keys_blob[..];
  let keys = ThresholdKeys::<Ed25519>::read(&mut keys_rd).map_err(|_| E_FORMAT)?;
  if !keys_rd.is_empty() {
    return Err(E_FORMAT);
  }
  let mut tx_rd = &txblob[..];
  let tx = SignableTransaction::read(&mut tx_rd).map_err(|_| E_FORMAT)?;
  if !tx_rd.is_empty() {
    return Err(E_FORMAT);
  }
  let (got_digest, fee_is_protocol) = verify_txblob_against_expectations(
    txblob,
    &tx,
    expected_recipient,
    expected_fee_addr,
    expected_change_addr,
    expected_fee_bps,
    min_principal,
  )?;
  if !expected_digest.is_empty() {
    if expected_digest.len() != 32 {
      return Err(E_ARGS);
    }
    if got_digest.as_slice() != expected_digest {
      return Err(E_CRYPTO);
    }
  }
  let is_arbiter = keys.params().i() == p(ARBITER);
  let machine: TransactionMachine = tx.multisig(keys).map_err(|_| E_CRYPTO)?;
  let (sign_machine, preprocess) = machine.preprocess(&mut rng);
  let bytes = preprocess.serialize();
  let handle = tx_store(TxParty::Preprocessed {
    machine: Box::new(sign_machine),
    is_arbiter,
    fee_is_protocol,
  });
  let mut out = Vec::with_capacity(4 + bytes.len());
  out.extend_from_slice(&handle.to_le_bytes());
  out.extend_from_slice(&bytes);
  Ok(out)
}

/// Sign round for a whole transaction. `others` holds the other signers'
/// preprocess frames (`u16 id | u32 len | body`). Enforces that a non-protocol
/// fee destination requires Slot #3 (ARBITER) in the signing coalition.
pub fn tx_share(handle: u32, others: &[u8]) -> Result<Vec<u8>, i32> {
  let party = tx_take(handle).ok_or(E_SESSION)?;
  let (machine, is_arbiter, fee_is_protocol) = match party {
    TxParty::Preprocessed { machine, is_arbiter, fee_is_protocol } => {
      (machine, is_arbiter, fee_is_protocol)
    }
    other => {
      tx_restore(handle, other);
      return Err(E_SESSION);
    }
  };
  let mut frames = parse_frames(others)?;
  let has_arbiter = is_arbiter || frames.iter().any(|(id, _)| *id == ARBITER);
  if !fee_is_protocol && !has_arbiter {
    return Err(E_CRYPTO);
  }
  let mut map = HashMap::new();
  for (id, body) in frames.drain(..) {
    if id == 0 || id > crate::PARTICIPANTS_N {
      return Err(E_FORMAT);
    }
    let pp = machine.read_preprocess(&mut &body[..]).map_err(|_| E_FORMAT)?;
    if map.insert(p(id), pp).is_some() {
      return Err(E_FORMAT);
    }
  }
  let (sig_machine, share) = machine.sign(map, &[]).map_err(|_| E_CRYPTO)?;
  tx_restore(handle, TxParty::Signing(Box::new(sig_machine)));
  Ok(share.serialize())
}

/// Complete a threshold transaction: returns `txid 32 | Transaction bytes`.
pub fn tx_complete(handle: u32, shares: &[u8]) -> Result<Vec<u8>, i32> {
  let party = tx_take(handle).ok_or(E_SESSION)?;
  let machine = match party {
    TxParty::Signing(m) => m,
    other => {
      tx_restore(handle, other);
      return Err(E_SESSION);
    }
  };
  let mut frames = parse_frames(shares)?;
  let mut map = HashMap::new();
  for (id, body) in frames.drain(..) {
    let share = machine.read_share(&mut &body[..]).map_err(|_| E_FORMAT)?;
    if map.insert(p(id), share).is_some() {
      return Err(E_FORMAT);
    }
  }
  let tx = machine.complete(map).map_err(|_| E_CRYPTO)?;
  let blob = tx.serialize();
  // Monero network txid for RingCT v2 is keccak(H(prefix) || H(rct_base) || keccak(prunable)),
  // using a zero prunable hash only for RctType::Null (`Transaction::hash()`).
  let txid = tx.hash();
  let mut out = Vec::with_capacity(32 + blob.len());
  out.extend_from_slice(&txid);
  out.extend_from_slice(&blob);
  Ok(out)
}

// ---------------------------------------------------------------------------
// C-ABI plumbing
// ---------------------------------------------------------------------------

fn slice<'a>(ptr: u32, len: u32) -> &'a [u8] {
  if len == 0 {
    return &[];
  }
  unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) }
}

fn emit(data: Result<Vec<u8>, i32>, out_ptr: u32, out_len: u32) -> i32 {
  match data {
    Ok(bytes) => {
      if bytes.len() > out_len as usize {
        return E_OUT;
      }
      if bytes.len() > 0 {
        unsafe {
          std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr as *mut u8, bytes.len());
        }
      }
      bytes.len() as i32
    }
    Err(code) => code,
  }
}

#[no_mangle]
pub extern "C" fn xmr_abi_version() -> u32 {
  ABI_VERSION
}

/// Allocate a caller buffer in linear memory. `xfree(ptr, len)` with the same
/// length releases it.
#[no_mangle]
pub extern "C" fn xalloc(len: u32) -> u32 {
  if len == 0 {
    return 0;
  }
  let layout = match std::alloc::Layout::from_size_align(len as usize, 8) {
    Ok(l) => l,
    Err(_) => return 0,
  };
  unsafe { std::alloc::alloc(layout) as u32 }
}

#[no_mangle]
pub extern "C" fn xfree(ptr: u32, len: u32) {
  if ptr == 0 || len == 0 {
    return;
  }
  if let Ok(layout) = std::alloc::Layout::from_size_align(len as usize, 8) {
    unsafe { std::alloc::dealloc(ptr as *mut u8, layout) }
  }
}

#[no_mangle]
pub extern "C" fn xmr_dkg_id_pub(id_ptr: u32, id_len: u32, out_ptr: u32, out_len: u32) -> i32 {
  emit(dkg_id_pub(slice(id_ptr, id_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_dkg_r1(
  index: u32,
  t: u32,
  n: u32,
  seed_ptr: u32,
  seed_len: u32,
  id_ptr: u32,
  id_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    dkg_r1(index as u16, t as u16, n as u16, slice(seed_ptr, seed_len), slice(id_ptr, id_len)),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_dkg_r2(
  handle: u32,
  seed_ptr: u32,
  seed_len: u32,
  r1_ptr: u32,
  r1_len: u32,
  pins_ptr: u32,
  pins_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    dkg_r2(handle, slice(seed_ptr, seed_len), slice(r1_ptr, r1_len), slice(pins_ptr, pins_len)),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_dkg_finalize(
  handle: u32,
  r1_ptr: u32,
  r1_len: u32,
  pins_ptr: u32,
  pins_len: u32,
  r2_ptr: u32,
  r2_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    dkg_finalize(
      handle,
      slice(r1_ptr, r1_len),
      slice(pins_ptr, pins_len),
      slice(r2_ptr, r2_len),
    ),
    out_ptr,
    out_len,
  )
}



#[no_mangle]
pub extern "C" fn xmr_encode_address(
  net: u32,
  spend_ptr: u32,
  spend_len: u32,
  view_ptr: u32,
  view_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    encode_address(net, slice(spend_ptr, spend_len), slice(view_ptr, view_len)),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_validate_address(net: u32, addr_ptr: u32, addr_len: u32) -> i32 {
  validate_address(net, slice(addr_ptr, addr_len))
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn xmr_build_tx(
  hf: u32,
  net: u32,
  ovk_ptr: u32,
  ovk_len: u32,
  inputs_ptr: u32,
  inputs_len: u32,
  recipient_ptr: u32,
  recipient_len: u32,
  tip_ptr: u32,
  tip_len: u32,
  tip_bps: u32,
  change_ptr: u32,
  change_len: u32,
  fee_per_weight: u64,
  fee_mask: u64,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    build_tx(
      hf,
      net,
      slice(ovk_ptr, ovk_len),
      slice(inputs_ptr, inputs_len),
      slice(recipient_ptr, recipient_len),
      slice(tip_ptr, tip_len),
      tip_bps,
      slice(change_ptr, change_len),
      fee_per_weight,
      fee_mask,
    ),
    out_ptr,
    out_len,
  )
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn xmr_tx_preprocess(
  keys_ptr: u32,
  keys_len: u32,
  tx_ptr: u32,
  tx_len: u32,
  seed_ptr: u32,
  seed_len: u32,
  expected_ptr: u32,
  expected_len: u32,
  recipient_ptr: u32,
  recipient_len: u32,
  fee_ptr: u32,
  fee_len: u32,
  change_ptr: u32,
  change_len: u32,
  fee_bps: u32,
  min_principal: u64,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  if expected_len != 32 || recipient_len == 0 || fee_len == 0 || change_len == 0 {
    return E_ARGS;
  }
  emit(
    tx_preprocess(
      slice(keys_ptr, keys_len),
      slice(tx_ptr, tx_len),
      slice(seed_ptr, seed_len),
      slice(expected_ptr, expected_len),
      slice(recipient_ptr, recipient_len),
      slice(fee_ptr, fee_len),
      slice(change_ptr, change_len),
      fee_bps,
      min_principal,
    ),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_tx_share(
  handle: u32,
  others_ptr: u32,
  others_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(tx_share(handle, slice(others_ptr, others_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_tx_complete(
  handle: u32,
  shares_ptr: u32,
  shares_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(tx_complete(handle, slice(shares_ptr, shares_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_secp_xonly_pub(
  sk_ptr: u32,
  sk_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(secp_xonly_pub(slice(sk_ptr, sk_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_bip340_sign(
  sk_ptr: u32,
  sk_len: u32,
  msg_ptr: u32,
  msg_len: u32,
  aux_ptr: u32,
  aux_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    bip340_sign(slice(sk_ptr, sk_len), slice(msg_ptr, msg_len), slice(aux_ptr, aux_len)),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_bip340_verify(
  pub_ptr: u32,
  pub_len: u32,
  msg_ptr: u32,
  msg_len: u32,
  sig_ptr: u32,
  sig_len: u32,
) -> i32 {
  bip340_verify(slice(pub_ptr, pub_len), slice(msg_ptr, msg_len), slice(sig_ptr, sig_len))
}

#[no_mangle]
pub extern "C" fn xmr_secp_ecdh(
  sk_ptr: u32,
  sk_len: u32,
  peer_ptr: u32,
  peer_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    secp_ecdh(slice(sk_ptr, sk_len), slice(peer_ptr, peer_len)),
    out_ptr,
    out_len,
  )
}

// ---------------------------------------------------------------------------
// Rust crypto bridge + live deposit input
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn xmr_ed25519_pub(seed_ptr: u32, seed_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::ed25519_pub(slice(seed_ptr, seed_len)).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_ed25519_sign(seed_ptr: u32, seed_len: u32, msg_ptr: u32, msg_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::ed25519_sign(slice(seed_ptr, seed_len), slice(msg_ptr, msg_len)).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_ed25519_verify(pub_ptr: u32, pub_len: u32, msg_ptr: u32, msg_len: u32, sig_ptr: u32, sig_len: u32) -> i32 {
  match crypto::ed25519_verify(slice(pub_ptr, pub_len), slice(msg_ptr, msg_len), slice(sig_ptr, sig_len)) {
    Ok(true) => 1,
    Ok(false) => 0,
    Err(e) => e,
  }
}
#[no_mangle]
pub extern "C" fn xmr_ed25519_scalar_to_point(s_ptr: u32, s_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::ed25519_scalar_to_point(slice(s_ptr, s_len)).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_ed25519_scalar_reduce(s_ptr: u32, s_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::ed25519_scalar_reduce(slice(s_ptr, s_len)).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_ed25519_point_scalar_mul(p_ptr: u32, p_len: u32, s_ptr: u32, s_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::ed25519_point_scalar_mul(slice(p_ptr, p_len), slice(s_ptr, s_len)).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_ed25519_point_add(a_ptr: u32, a_len: u32, b_ptr: u32, b_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::ed25519_point_add(slice(a_ptr, a_len), slice(b_ptr, b_len)).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_keccak256(in_ptr: u32, in_len: u32, out: u32, cap: u32) -> i32 {
  emit(Ok(crypto::keccak256(slice(in_ptr, in_len)).to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_nip44_conversation_key(shared_ptr: u32, shared_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::nip44_conversation_key(slice(shared_ptr, shared_len)).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_nip44_message_keys(ck_ptr: u32, ck_len: u32, nonce_ptr: u32, nonce_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::nip44_message_keys(slice(ck_ptr, ck_len), slice(nonce_ptr, nonce_len)), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_nip44_encrypt(pt_ptr: u32, pt_len: u32, ck_ptr: u32, ck_len: u32, nonce_ptr: u32, nonce_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::nip44_encrypt(slice(pt_ptr, pt_len), slice(ck_ptr, ck_len), slice(nonce_ptr, nonce_len)), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_nip44_decrypt(payload_ptr: u32, payload_len: u32, ck_ptr: u32, ck_len: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::nip44_decrypt(slice(payload_ptr, payload_len), slice(ck_ptr, ck_len)), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_monero_derive_output_key(tx_pub_ptr: u32, tx_pub_len: u32, view_ptr: u32, view_len: u32, spend_ptr: u32, spend_len: u32, output_index: u32, out: u32, cap: u32) -> i32 {
  emit(crypto::derive_output_key(slice(tx_pub_ptr, tx_pub_len), slice(view_ptr, view_len), slice(spend_ptr, spend_len), output_index).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_monero_tx_hash(tx_ptr: u32, tx_len: u32, out: u32, cap: u32) -> i32 {
  emit(live_input::monero_tx_hash(slice(tx_ptr, tx_len)).map(|v| v.to_vec()), out, cap)
}
#[no_mangle]
pub extern "C" fn xmr_build_live_input(tx_ptr: u32, tx_len: u32, view_ptr: u32, view_len: u32, spend_ptr: u32, spend_len: u32, ring_ptr: u32, ring_len: u32, out: u32, cap: u32) -> i32 {
  emit(live_input::build_live_input(slice(tx_ptr, tx_len), slice(view_ptr, view_len), slice(spend_ptr, spend_len), slice(ring_ptr, ring_len)), out, cap)
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn xmr_build_escrow_tx(
  hf: u32,
  net: u32,
  ovk_ptr: u32,
  ovk_len: u32,
  inputs_ptr: u32,
  inputs_len: u32,
  primary_ptr: u32,
  primary_len: u32,
  secondary_ptr: u32,
  secondary_len: u32,
  secondary_amount: u64,
  fee_ptr: u32,
  fee_len: u32,
  fee_bps: u32,
  fee_base_amount: u64,
  change_ptr: u32,
  change_len: u32,
  fee_per_weight: u64,
  fee_mask: u64,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    build_escrow_tx(
      hf,
      net,
      slice(ovk_ptr, ovk_len),
      slice(inputs_ptr, inputs_len),
      slice(primary_ptr, primary_len),
      slice(secondary_ptr, secondary_len),
      secondary_amount,
      slice(fee_ptr, fee_len),
      fee_bps,
      fee_base_amount,
      slice(change_ptr, change_len),
      fee_per_weight,
      fee_mask,
    ),
    out_ptr,
    out_len,
  )
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn xmr_tx_preprocess_escrow(
  keys_ptr: u32,
  keys_len: u32,
  tx_ptr: u32,
  tx_len: u32,
  seed_ptr: u32,
  seed_len: u32,
  expected_ptr: u32,
  expected_len: u32,
  primary_ptr: u32,
  primary_len: u32,
  secondary_ptr: u32,
  secondary_len: u32,
  secondary_amount: u64,
  fee_ptr: u32,
  fee_len: u32,
  fee_bps: u32,
  fee_base_amount: u64,
  change_ptr: u32,
  change_len: u32,
  min_input_total: u64,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  if expected_len != 32 || primary_len == 0 || change_len == 0 {
    return E_ARGS;
  }
  emit(
    tx_preprocess_escrow(
      slice(keys_ptr, keys_len),
      slice(tx_ptr, tx_len),
      slice(seed_ptr, seed_len),
      slice(expected_ptr, expected_len),
      slice(primary_ptr, primary_len),
      slice(secondary_ptr, secondary_len),
      secondary_amount,
      slice(fee_ptr, fee_len),
      fee_bps,
      fee_base_amount,
      slice(change_ptr, change_len),
      min_input_total,
    ),
    out_ptr,
    out_len,
  )
}


