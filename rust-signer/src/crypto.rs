//! Rust-side cryptography used by the browser client: Ed25519, NIP-44 v2,
//! Keccak-256, Monero output-key derivation.
use curve25519_dalek::traits::Identity as _;
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar as DalekScalar;
use hmac::{Hmac, Mac};
use hkdf::Hkdf;
use sha2::{Digest as Sha2Digest, Sha256, Sha512};
use sha3::Keccak256 as Keccak256Hasher;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::{ChaCha20, Key, Nonce};

const MAX_PLAINTEXT: usize = u32::MAX as usize;

pub fn keccak256(data: &[u8]) -> [u8; 32] {
  let d = Keccak256Hasher::digest(data);
  let mut out = [0u8; 32];
  out.copy_from_slice(&d);
  out
}

fn ed_clamp(seed: &[u8]) -> Result<(DalekScalar, [u8; 32]), i32> {
  let s: [u8; 32] = seed.try_into().map_err(|_| -1)?;
  let h = Sha512::digest(s);
  let mut a = [0u8; 32];
  a.copy_from_slice(&h[.. 32]);
  a[0] &= 248;
  a[31] &= 127;
  a[31] |= 64;
  let mut prefix = [0u8; 32];
  prefix.copy_from_slice(&h[32 ..]);
  Ok((DalekScalar::from_bytes_mod_order(a), prefix))
}

fn ed_point_bytes(p: &curve25519_dalek::edwards::EdwardsPoint) -> [u8; 32] { p.compress().to_bytes() }

fn is_small_order_point(p: &curve25519_dalek::edwards::EdwardsPoint) -> bool {
  p.mul_by_cofactor() == curve25519_dalek::edwards::EdwardsPoint::identity()
}

pub fn ed25519_pub(seed: &[u8]) -> Result<[u8; 32], i32> {
  let (a, _) = ed_clamp(seed)?;
  Ok(ed_point_bytes(&(ED25519_BASEPOINT_POINT * a)))
}

pub fn ed25519_sign(seed: &[u8], msg: &[u8]) -> Result<[u8; 64], i32> {
  let (a, prefix) = ed_clamp(seed)?;
  let a_pub = ed_point_bytes(&(ED25519_BASEPOINT_POINT * a));
  let mut rh = Sha512::new();
  rh.update(prefix);
  rh.update(msg);
  let rh_out = rh.finalize();
  let rh_arr: [u8; 64] = rh_out[..].try_into().unwrap();
  let r = DalekScalar::from_bytes_mod_order_wide(&rh_arr);
  let r_pub = ed_point_bytes(&(ED25519_BASEPOINT_POINT * r));
  let mut kh = Sha512::new();
  kh.update(r_pub);
  kh.update(a_pub);
  kh.update(msg);
  let kh_out = kh.finalize();
  let kh_arr: [u8; 64] = kh_out[..].try_into().unwrap();
  let k = DalekScalar::from_bytes_mod_order_wide(&kh_arr);
  let s = r + k * a;
  let mut out = [0u8; 64];
  out[.. 32].copy_from_slice(&r_pub);
  out[32 ..].copy_from_slice(&s.to_bytes());
  Ok(out)
}

pub fn ed25519_verify(pub32: &[u8], msg: &[u8], sig64: &[u8]) -> Result<bool, i32> {
  let p: [u8; 32] = pub32.try_into().map_err(|_| -1)?;
  let sig: [u8; 64] = sig64.try_into().map_err(|_| -1)?;
  let a = CompressedEdwardsY(p).decompress().ok_or(-2)?;
  let r = CompressedEdwardsY(sig[.. 32].try_into().unwrap()).decompress().ok_or(-2)?;
  if is_small_order_point(&a) || is_small_order_point(&r) {
    return Ok(false);
  }
  let s = match Option::<DalekScalar>::from(DalekScalar::from_canonical_bytes(sig[32 ..].try_into().unwrap())) {
    Some(v) => v,
    None => return Ok(false),
  };
  let mut kh = Sha512::new();
  kh.update(&sig[.. 32]);
  kh.update(p);
  kh.update(msg);
  let kh_out = kh.finalize();
  let kh_arr: [u8; 64] = kh_out[..].try_into().unwrap();
  let k = DalekScalar::from_bytes_mod_order_wide(&kh_arr);
  let lhs = ED25519_BASEPOINT_POINT * s;
  let rhs = r + a * k;
  Ok(lhs.compress() == rhs.compress())
}

fn point(bytes: &[u8]) -> Result<curve25519_dalek::edwards::EdwardsPoint, i32> {
  let b: [u8; 32] = bytes.try_into().map_err(|_| -1)?;
  CompressedEdwardsY(b).decompress().ok_or(-2)
}

fn scalar(bytes: &[u8]) -> Result<DalekScalar, i32> {
  let b: [u8; 32] = bytes.try_into().map_err(|_| -1)?;
  Ok(DalekScalar::from_bytes_mod_order(b))
}

pub fn ed25519_scalar_to_point(s: &[u8]) -> Result<[u8; 32], i32> {
  Ok((ED25519_BASEPOINT_POINT * scalar(s)?).compress().to_bytes())
}

pub fn ed25519_scalar_reduce(bytes: &[u8]) -> Result<[u8; 32], i32> {
  let b: [u8; 32] = bytes.try_into().map_err(|_| -1)?;
  Ok(DalekScalar::from_bytes_mod_order(b).to_bytes())
}

pub fn ed25519_point_scalar_mul(p: &[u8], s: &[u8]) -> Result<[u8; 32], i32> {
  Ok((point(p)? * scalar(s)?).compress().to_bytes())
}

pub fn ed25519_point_add(a: &[u8], b: &[u8]) -> Result<[u8; 32], i32> {
  Ok((point(a)? + point(b)?).compress().to_bytes())
}

pub fn ed25519_shared_secret(seed: &[u8], peer_pub: &[u8]) -> Result<[u8; 32], i32> {
  let s: [u8; 32] = seed.try_into().map_err(|_| -1)?;
  let h = Sha512::digest(s);
  let mut a = [0u8; 32];
  a.copy_from_slice(&h[.. 32]);
  a[0] &= 248;
  a[31] &= 127;
  a[31] |= 64;
  let peer = point(peer_pub)?;
  if is_small_order_point(&peer) {
    return Err(-3);
  }
  let secret = DalekScalar::from_bytes_mod_order(a);
  let shared = peer * secret;
  if is_small_order_point(&shared) {
    return Err(-3);
  }
  Ok(shared.compress().to_bytes())
}

pub fn derive_output_key(tx_pub: &[u8], view_scalar: &[u8], spend_pub: &[u8], output_index: u32) -> Result<[u8; 32], i32> {
  let v = scalar(view_scalar)?;
  let r = point(tx_pub)?;
  let spend = point(spend_pub)?;
  if is_small_order_point(&r) || is_small_order_point(&spend) {
    return Err(-2);
  }
  let d0 = r * v;
  let deriv = d0.mul_by_cofactor().compress().to_bytes();
  let mut hs_in = Vec::with_capacity(32 + 5);
  hs_in.extend_from_slice(&deriv);
  encode_varint(output_index as u64, &mut hs_in);
  let hs = DalekScalar::from_bytes_mod_order(keccak256(&hs_in));
  let out = (ED25519_BASEPOINT_POINT * hs) + spend;
  Ok(out.compress().to_bytes())
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
  while v >= 0x80 {
    out.push(((v & 0x7f) as u8) | 0x80);
    v >>= 7;
  }
  out.push(v as u8);
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
  let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac key");
  mac.update(data);
  let out = mac.finalize().into_bytes();
  let mut r = [0u8; 32];
  r.copy_from_slice(&out);
  r
}

pub fn nip44_conversation_key(shared_x: &[u8]) -> Result<[u8; 32], i32> {
  if shared_x.len() != 32 {
    return Err(-1);
  }
  Ok(hmac_sha256(b"nip44-v2", shared_x))
}

pub fn nip44_message_keys(ck: &[u8], nonce: &[u8]) -> Result<Vec<u8>, i32> {
  if ck.len() != 32 || nonce.len() != 32 {
    return Err(-1);
  }
  let hk = Hkdf::<Sha256>::from_prk(ck).map_err(|_| -1)?;
  let mut out = vec![0u8; 76];
  hk.expand(nonce, &mut out).map_err(|_| -1)?;
  Ok(out)
}

fn calc_padded_len(n: usize) -> Result<usize, i32> {
  if n < 1 || n > MAX_PLAINTEXT {
    return Err(-1);
  }
  if n <= 32 {
    return Ok(32);
  }
  let next_power = 1usize << ((usize::BITS - (n - 1).leading_zeros()) as usize);
  let chunk = if next_power <= 256 { 32 } else { next_power / 8 };
  Ok(chunk * ((n - 1) / chunk + 1))
}

fn nip44_pad(plain: &[u8]) -> Result<Vec<u8>, i32> {
  let n = plain.len();
  if n < 1 || n > MAX_PLAINTEXT {
    return Err(-1);
  }
  let padded_len = calc_padded_len(n)?;
  let prefix_len = if n >= 65536 { 6 } else { 2 };
  let mut out = vec![0u8; prefix_len + padded_len];
  if prefix_len == 6 {
    out[2 .. 6].copy_from_slice(&(n as u32).to_be_bytes());
  } else {
    out[0 .. 2].copy_from_slice(&(n as u16).to_be_bytes());
  }
  out[prefix_len .. prefix_len + n].copy_from_slice(plain);
  Ok(out)
}

fn nip44_unpad(padded: &[u8]) -> Result<Vec<u8>, i32> {
  if padded.len() < 34 {
    return Err(-2);
  }
  let first_two = u16::from_be_bytes([padded[0], padded[1]]) as usize;
  let (prefix_len, n) = if first_two == 0 {
    if padded.len() < 6 {
      return Err(-2);
    }
    (6usize, u32::from_be_bytes([padded[2], padded[3], padded[4], padded[5]]) as usize)
  } else {
    (2usize, first_two)
  };
  if n == 0 || (prefix_len == 6 && n < 65536) {
    return Err(-2);
  }
  let padded_len = calc_padded_len(n)?;
  if padded.len() != prefix_len + padded_len {
    return Err(-2);
  }
  for &b in &padded[prefix_len + n ..] {
    if b != 0 {
      return Err(-2);
    }
  }
  Ok(padded[prefix_len .. prefix_len + n].to_vec())
}

pub fn nip44_encrypt(plain: &[u8], ck: &[u8], nonce: &[u8]) -> Result<Vec<u8>, i32> {
  if ck.len() != 32 || nonce.len() != 32 || plain.is_empty() || plain.len() > MAX_PLAINTEXT {
    return Err(-1);
  }
  let keys = nip44_message_keys(ck, nonce)?;
  let chacha_key = &keys[0 .. 32];
  let chacha_nonce = &keys[32 .. 44];
  let hmac_key = &keys[44 .. 76];
  let padded = nip44_pad(plain)?;
  let mut ciphertext = padded;
  let c_key = Key::try_from(chacha_key).map_err(|_| -1)?;
  let c_nonce = Nonce::try_from(chacha_nonce).map_err(|_| -1)?;
  let mut cipher = ChaCha20::new(&c_key, &c_nonce);
  cipher.apply_keystream(&mut ciphertext);
  let mut aad = Vec::with_capacity(32 + ciphertext.len());
  aad.extend_from_slice(nonce);
  aad.extend_from_slice(&ciphertext);
  let mac = hmac_sha256(hmac_key, &aad);
  let mut out = Vec::with_capacity(1 + 32 + ciphertext.len() + 32);
  out.push(2u8);
  out.extend_from_slice(nonce);
  out.extend_from_slice(&ciphertext);
  out.extend_from_slice(&mac);
  Ok(out)
}

pub fn nip44_decrypt(payload: &[u8], ck: &[u8]) -> Result<Vec<u8>, i32> {
  if ck.len() != 32 || payload.len() < 99 || payload[0] != 2 {
    return Err(-2);
  }
  let nonce = &payload[1 .. 33];
  let ciphertext = &payload[33 .. payload.len() - 32];
  if ciphertext.len() < 34 {
    return Err(-2);
  }
  let mac = &payload[payload.len() - 32 ..];
  let keys = nip44_message_keys(ck, nonce)?;
  let chacha_key = &keys[0 .. 32];
  let chacha_nonce = &keys[32 .. 44];
  let hmac_key = &keys[44 .. 76];
  let mut aad = Vec::with_capacity(32 + ciphertext.len());
  aad.extend_from_slice(nonce);
  aad.extend_from_slice(ciphertext);
  let expected = hmac_sha256(hmac_key, &aad);
  let mut diff = 0u8;
  for i in 0 .. 32 {
    diff |= mac[i] ^ expected[i];
  }
  if diff != 0 {
    return Err(-3);
  }
  let mut padded = ciphertext.to_vec();
  let c_key = Key::try_from(chacha_key).map_err(|_| -2)?;
  let c_nonce = Nonce::try_from(chacha_nonce).map_err(|_| -2)?;
  let mut cipher = ChaCha20::new(&c_key, &c_nonce);
  cipher.apply_keystream(&mut padded);
  nip44_unpad(&padded)
}
