use xmr_counter_wasm_signer::{abi, live_input};

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn hx(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap()).collect() }

fn main() {
  let id_priv: Vec<Vec<u8>> = (1..=3u8).map(|i| vec![i; 32]).collect();
  let id_pub: Vec<Vec<u8>> = id_priv.iter().map(|p| abi::dkg_id_pub(p).unwrap()).collect();
  let pins: Vec<u8> = id_pub.concat();
  let mut r1_packets = Vec::new();
  let mut handles = Vec::new();
  for i in 0..3usize {
    let seed = vec![(i as u8) + 11; 32];
    let out = abi::dkg_r1((i + 1) as u16, 2, 3, &seed, &id_priv[i]).unwrap();
    let h = u32::from_le_bytes(out[0..4].try_into().unwrap());
    handles.push(h);
    r1_packets.push(out[4..].to_vec());
  }
  let r1_all: Vec<u8> = r1_packets.concat();
  let mut r2_packets = Vec::new();
  for i in 0..3usize {
    let seed = vec![(i as u8) + 31; 32];
    let r2 = abi::dkg_r2(handles[i], &seed, &r1_all, &pins).unwrap();
    r2_packets.push(r2);
  }
  let r2_all: Vec<u8> = r2_packets.concat();
  let mut keys_all = Vec::new();
  let mut view = Vec::new();
  for i in 0..3usize {
    let out = abi::dkg_finalize(handles[i], &r1_all, &pins, &r2_all).unwrap();
    let group = out[0..32].to_vec();
    let vs = out[32..64].to_vec();
    let keys = out[64..].to_vec();
    if i == 0 {
      assert_eq!(group.len(), 32);
      view = vs;
    }
    keys_all.push((group, keys));
  }
  let group_pub = keys_all[0].0.clone();
  let address = abi::encode_address(0, &group_pub, &view).unwrap();
  let address_str = String::from_utf8(address.clone()).unwrap();
  let inputs_blob = abi::test_input(&group_pub, 42).unwrap();
  let ovk = vec![0xabu8; 32];
  let fee_addr = abi::MAINNET_FEE_ADDRESS.as_bytes();
  let built = abi::build_tx(16, 0, &ovk, &inputs_blob, &address, fee_addr, 100, &address, 20000, 10000).unwrap();
  if built[0] != 1 { panic!("build version"); }
  let tx_len = u32::from_le_bytes(built[25..29].try_into().unwrap()) as usize;
  let mut off = 29usize;
  let tx_blob = built[off..off+tx_len].to_vec();
  off += tx_len;
  let _nkeys = u32::from_le_bytes(built[off..off+4].try_into().unwrap());
  let lock_digest = &built[built.len() - 32 ..];
  let pre1 = abi::tx_preprocess(&keys_all[0].1, &tx_blob, &vec![0x41u8; 32], lock_digest, &address, fee_addr, &address, 100, 0).unwrap();
  let pre2 = abi::tx_preprocess(&keys_all[1].1, &tx_blob, &vec![0x42u8; 32], lock_digest, &address, fee_addr, &address, 100, 0).unwrap();
  let h1 = u32::from_le_bytes(pre1[0..4].try_into().unwrap());
  let h2 = u32::from_le_bytes(pre2[0..4].try_into().unwrap());
  let p1 = pre1[4..].to_vec();
  let p2 = pre2[4..].to_vec();
  let _sh1 = abi::tx_share(h1, &abi::frame(2, &p2)).unwrap();
  let sh2 = abi::tx_share(h2, &abi::frame(1, &p1)).unwrap();
  let done = abi::tx_complete(h1, &abi::frame(2, &sh2)).unwrap();
  let txid = done[0..32].to_vec();
  let final_tx = done[32..].to_vec();
  let _ = txid;
  // Parse final transaction outputs.
  let parsed = monero_wallet::transaction::Transaction::<monero_wallet::transaction::NotPruned>::read(&mut &final_tx[..]).unwrap();
  let (prefix, proofs) = match &parsed {
    monero_wallet::transaction::Transaction::V2 { prefix, proofs: Some(p) } => (prefix, p),
    _ => panic!("not v2"),
  };
  let out_key = prefix.outputs[0].key.to_bytes();
  let out_com = proofs.base.commitments[0].to_bytes();
  // ring from test_ring, replace real record 3 with deposit output.
  let tr = abi::test_ring(&group_pub, 7).unwrap();
  let count = u32::from_le_bytes(tr[0..4].try_into().unwrap()) as usize;
  let mut recs: Vec<u8> = Vec::new();
  for i in 0..count {
    let rec = &tr[4 + i*72 .. 4 + (i+1)*72];
    if i == 3 {
      recs.extend_from_slice(&rec[0..8]);
      recs.extend_from_slice(&out_key);
      recs.extend_from_slice(&out_com);
    } else {
      recs.extend_from_slice(rec);
    }
  }
  let mut ring_buf = Vec::new();
  ring_buf.extend_from_slice(&(count as u32).to_le_bytes());
  ring_buf.extend_from_slice(&recs);
  ring_buf.extend_from_slice(&3u32.to_le_bytes());
  let live = live_input::build_live_input(&final_tx, &view, &group_pub, &ring_buf).unwrap();
  let _ = hx("00");
  let json = format!(
    "{{\n  \"groupPubHex\": \"{}\",\n  \"viewScalarHex\": \"{}\",\n  \"depositAddress\": \"{}\",\n  \"keys\": [\"{}\", \"{}\", \"{}\"],\n  \"txHex\": \"{}\",\n  \"ringHex\": \"{}\",\n  \"inputsHex\": \"{}\",\n  \"amountAtomic\": \"{}\",\n  \"realIndex\": 3\n}}\n",
    hex(&group_pub), hex(&view), address_str,
    hex(&keys_all[0].1), hex(&keys_all[1].1), hex(&keys_all[2].1),
    hex(&final_tx), hex(&ring_buf), hex(&live), 2395898000000u64
  );
  std::fs::write("tests/fixtures/live_deposit_fixture.json", &json).unwrap();
  println!("wrote fixture, tx {} bytes, ring {} bytes, inputs {} bytes", final_tx.len(), ring_buf.len(), live.len());
}
