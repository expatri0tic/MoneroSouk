//! BUILD_LIVE_INPUT: verify a real RingCT deposit output and construct the
//! `build_tx` input stream from chain-supplied get_outs ring members.
use monero_wallet::ed25519::{Commitment, CompressedPoint, Scalar as MScalar};
use monero_wallet::ringct::EncryptedAmount;
use monero_wallet::transaction::{Pruned, Transaction};

use crate::crypto::keccak256;

fn take<'a>(buf: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8], i32> {
  let end = off.checked_add(n).ok_or(-2)?;
  if end > buf.len() {
    return Err(-2);
  }
  let s = &buf[*off .. end];
  *off = end;
  Ok(s)
}

fn varint(n: u64, out: &mut Vec<u8>) {
  let mut v = n;
  while v >= 0x80 {
    out.push(((v & 0x7f) as u8) | 0x80);
    v >>= 7;
  }
  out.push(v as u8);
}

fn u32le(b: &[u8]) -> u32 {
  u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn u64le(b: &[u8]) -> u64 {
  u64::from_le_bytes(b[.. 8].try_into().unwrap())
}

fn hash_scalar(data: &[u8]) -> MScalar {
  MScalar::hash(data)
}

fn ms_bytes(s: MScalar) -> [u8; 32] {
  let mut v = Vec::new();
  s.write(&mut v).expect("scalar write");
  let mut out = [0u8; 32];
  out.copy_from_slice(&v);
  out
}

fn extract_tx_keys(extra: &[u8]) -> Result<(Vec<[u8; 32]>, Vec<[u8; 32]>), i32> {
  let mut i = 0usize;
  let mut primary: Option<[u8; 32]> = None;
  let mut extra_keys: Vec<[u8; 32]> = Vec::new();
  while i < extra.len() {
    let tag = extra[i];
    i += 1;
    match tag {
      0 => continue,
      1 => {
        let b: [u8; 32] = extra.get(i .. i + 32).ok_or(-2)?.try_into().unwrap();
        i += 32;
        if primary.is_none() {
          primary = Some(b);
        }
      }
      2 | 3 => {
        // Both tx_extra_nonce (0x02) and merge-mining (0x03) carry varint lengths.
        let mut val = 0u64;
        let mut shift = 0;
        loop {
          if i >= extra.len() || shift > 63 {
            return Err(-2);
          }
          let b = extra[i];
          i += 1;
          val |= ((b & 0x7f) as u64) << shift;
          if b & 0x80 == 0 {
            break;
          }
          shift += 7;
        }
        let len = usize::try_from(val).map_err(|_| -2)?;
        if tag == 2 && len > 255 {
          return Err(-2);
        }
        let next = i.checked_add(len).ok_or(-2)?;
        if next > extra.len() {
          return Err(-2);
        }
        i = next;
      }
      4 => {
        let mut count = 0u64;
        let mut shift = 0;
        loop {
          if i >= extra.len() || shift > 63 {
            return Err(-2);
          }
          let b = extra[i];
          i += 1;
          count |= ((b & 0x7f) as u64) << shift;
          if b & 0x80 == 0 {
            break;
          }
          shift += 7;
        }
        if count > 256 {
          return Err(-2);
        }
        for _ in 0 .. count {
          let end = i.checked_add(32).ok_or(-2)?;
          let b: [u8; 32] = extra.get(i .. end).ok_or(-2)?.try_into().unwrap();
          i = end;
          extra_keys.push(b);
        }
      }
      0xDE => {
        let mut count = 0u64;
        let mut shift = 0;
        loop {
          if i >= extra.len() || shift > 63 {
            return Err(-2);
          }
          let b = extra[i];
          i += 1;
          count |= ((b & 0x7f) as u64) << shift;
          if b & 0x80 == 0 {
            break;
          }
          shift += 7;
        }
        let len = usize::try_from(count).map_err(|_| -2)?;
        i = i.checked_add(len).ok_or(-2)?;
      }
      _ => return Err(-2),
    }
    if i > extra.len() {
      return Err(-2);
    }
  }
  let primary = primary.ok_or(-2)?;
  Ok((vec![primary], extra_keys))
}

fn eight_ecdh(tx_key: &[u8; 32], view: &curve25519_dalek::scalar::Scalar) -> Result<[u8; 32], i32> {
  use curve25519_dalek::traits::Identity as _;
  let pt = curve25519_dalek::edwards::CompressedEdwardsY(*tx_key)
    .decompress()
    .ok_or(-2)?;
  if pt.mul_by_cofactor() == curve25519_dalek::edwards::EdwardsPoint::identity() {
    return Err(-2);
  }
  let d = pt * view;
  Ok(d.mul_by_cofactor().compress().to_bytes())
}

pub fn monero_tx_hash(tx_blob: &[u8]) -> Result<[u8; 32], i32> {
  if tx_blob.is_empty() {
    return Err(-1);
  }
  let mut rd = &tx_blob[..];
  let tx: Transaction = Transaction::read(&mut rd).map_err(|_| -2)?;
  if !rd.is_empty() {
    return Err(-2);
  }
  Ok(tx.hash())
}

fn decrypt_commitment(shared: MScalar, enc: &EncryptedAmount) -> Result<(MScalar, u64), i32> {
  let shared_bytes = ms_bytes(shared);
  match enc {
    EncryptedAmount::Compact { amount } => {
      let mut mask_in = b"commitment_mask".to_vec();
      mask_in.extend_from_slice(&shared_bytes);
      let mask = hash_scalar(&mask_in);
      let mut amount_in = b"amount".to_vec();
      amount_in.extend_from_slice(&shared_bytes);
      let amount_mask = keccak256(&amount_in);
      let amount_u64 = u64::from_le_bytes((*amount).into()) ^ u64::from_le_bytes(amount_mask[.. 8].try_into().unwrap());
      Ok((mask, amount_u64))
    }
    EncryptedAmount::Original { mask, amount } => {
      let mask_shared = hash_scalar(&shared_bytes);
      let mask_shared_b = ms_bytes(mask_shared);
      let amount_shared = hash_scalar(&mask_shared_b);
      let amount_shared_b = ms_bytes(amount_shared);
      let m = curve25519_dalek::Scalar::from_bytes_mod_order(*mask)
        - curve25519_dalek::Scalar::from_bytes_mod_order(mask_shared_b);
      let a = curve25519_dalek::Scalar::from_bytes_mod_order(*amount)
        - curve25519_dalek::Scalar::from_bytes_mod_order(amount_shared_b);
      let ab = a.to_bytes();
      let amount_u64 = u64::from_le_bytes(ab[.. 8].try_into().unwrap());
      Ok((MScalar::from(curve25519_dalek::Scalar::from_bytes_mod_order(m.to_bytes())), amount_u64))
    }
  }
}

fn parse_ring(buf: &[u8]) -> Result<(Vec<(u64, [u8; 32], [u8; 32])>, u32), i32> {
  if buf.len() < 4 {
    return Err(-2);
  }
  let count = u32le(&buf[.. 4]) as usize;
  if count != 16 || buf.len() != 4 + count * 72 + 4 {
    return Err(-2);
  }
  let mut off = 4usize;
  let mut out: Vec<(u64, [u8; 32], [u8; 32])> = Vec::with_capacity(count);
  for i in 0 .. count {
    let pos = u64le(take(buf, &mut off, 8)?);
    if i > 0 && pos <= out.last().unwrap().0 {
      return Err(-2);
    }
    let key: [u8; 32] = take(buf, &mut off, 32)?.try_into().unwrap();
    let com: [u8; 32] = take(buf, &mut off, 32)?.try_into().unwrap();
    out.push((pos, key, com));
  }
  let real_index = u32le(take(buf, &mut off, 4)?);
  if real_index as usize >= count {
    return Err(-1);
  }
  Ok((out, real_index))
}

pub fn build_live_input(
  tx_blob: &[u8],
  view_scalar: &[u8],
  spend_pub: &[u8],
  ring_buf: &[u8],
) -> Result<Vec<u8>, i32> {
  if view_scalar.len() != 32 || spend_pub.len() != 32 {
    return Err(-1);
  }
  let (ring, real_index) = parse_ring(ring_buf)?;
  let tx = Transaction::<Pruned>::read(&mut &tx_blob[..]).map_err(|_| -2)?;
  let (prefix, proofs) = match &tx {
    Transaction::V2 { prefix, proofs: Some(p) } => (prefix, p),
    _ => return Err(-2),
  };
  let proofs_base = &proofs.base;
  let (keys, extra_keys) = extract_tx_keys(&prefix.extra)?;
  let view_dalek = curve25519_dalek::Scalar::from_bytes_mod_order(view_scalar.try_into().unwrap());
  let real = ring[real_index as usize];
  let real_key = CompressedPoint::from(real.1);
  let real_com = CompressedPoint::from(real.2);

  if proofs_base.encrypted_amounts.len() != prefix.outputs.len() || proofs_base.commitments.len() != prefix.outputs.len() {
    return Err(-2);
  }
  for (o, output) in prefix.outputs.iter().enumerate() {
    if output.key != real_key {
      continue;
    }
    if CompressedPoint::from(proofs_base.commitments[o]) != real_com {
      continue;
    }
    let additional = if extra_keys.is_empty() {
      None
    } else {
      extra_keys.get(o).copied()
    };
    let mut tx_key_list = keys.clone();
    if let Some(k) = additional {
      tx_key_list.push(k);
    }
    for tx_key in &tx_key_list {
      let der = eight_ecdh(tx_key, &view_dalek)?;
      if let Some(vt) = output.view_tag {
        let mut vt_in = b"view_tag".to_vec();
        vt_in.extend_from_slice(&der);
        varint(o as u64, &mut vt_in);
        if keccak256(&vt_in)[0] != vt {
          continue;
        }
      }
      let mut si = Vec::with_capacity(32 + 8);
      si.extend_from_slice(&der);
      varint(o as u64, &mut si);
      let shared = MScalar::hash(&si);
      let (mask, amount) = decrypt_commitment(shared, &proofs_base.encrypted_amounts[o])?;
      if amount == 0 {
        continue;
      }
      let com = Commitment::new(mask, amount);
      if com.commit().compress() != real_com {
        continue;
      }
      // Verify the output key is spend_key + shared * G.
      let spend = curve25519_dalek::edwards::CompressedEdwardsY(spend_pub.try_into().unwrap())
        .decompress()
        .ok_or(-2)?;
      let shared_b = ms_bytes(shared);
      let shared_d = curve25519_dalek::Scalar::from_bytes_mod_order(shared_b);
      let derived = (curve25519_dalek::constants::ED25519_BASEPOINT_POINT * shared_d) + spend;
      if CompressedPoint::from(derived.compress().to_bytes()) != real_key {
        continue;
      }
      let mask_b = ms_bytes(mask);
      let mut out = Vec::with_capacity(4 + 4 + ring.len() * 72 + 4 + 32 + 32 + 8);
      out.extend_from_slice(&1u32.to_le_bytes());
      out.extend_from_slice(&(ring.len() as u32).to_le_bytes());
      for (pos, k, c) in &ring {
        out.extend_from_slice(&pos.to_le_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(c);
      }
      out.extend_from_slice(&real_index.to_le_bytes());
      out.extend_from_slice(&shared_b);
      out.extend_from_slice(&mask_b);
      out.extend_from_slice(&amount.to_le_bytes());
      return Ok(out);
    }
  }
  Err(-3)
}

#[cfg(test)]
mod tests {
  use super::extract_tx_keys;

  #[test]
  fn extract_tx_keys_handles_merge_mining_before_tx_pubkey() {
    let mut extra = vec![0x03, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let pk = [0x42u8; 32];
    extra.extend_from_slice(&pk);
    let (primary, additional) = extract_tx_keys(&extra).expect("tag 0x03 must advance past varint + body");
    assert_eq!(primary, vec![pk]);
    assert!(additional.is_empty());
  }

  #[test]
  fn extract_tx_keys_handles_long_varint_nonce_before_tx_pubkey() {
    // 130-byte tx_extra_nonce encoded as varint [0x82, 0x01] followed by tx pubkey tag 0x01.
    let mut extra = vec![0x02, 0x82, 0x01];
    extra.extend_from_slice(&[0xaa; 130]);
    extra.push(0x01);
    let pk = [0x55u8; 32];
    extra.extend_from_slice(&pk);
    let (primary, additional) = extract_tx_keys(&extra).expect("varint nonce >= 128 bytes must parse");
    assert_eq!(primary, vec![pk]);
    assert!(additional.is_empty());
  }
}
