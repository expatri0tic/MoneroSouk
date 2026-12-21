#[test]
fn ed_sign() {
  let seed: Vec<u8> = (0..32u8).collect();
  let msg = b"xmr-counter-v2-test";
  let p = xmr_counter_wasm_signer::crypto::ed25519_pub(&seed).unwrap();
  println!("pub {}", p.iter().map(|b| format!("{:02x}", b)).collect::<String>());
  let sig = xmr_counter_wasm_signer::crypto::ed25519_sign(&seed, msg).unwrap();
  println!("sig {}", sig.iter().map(|b| format!("{:02x}", b)).collect::<String>());
  assert!(xmr_counter_wasm_signer::crypto::ed25519_verify(&p, msg, &sig).unwrap());
}
