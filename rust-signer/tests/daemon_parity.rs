//! Daemon parity: external mainnet ground truth for the network txid.
//!
//! tests/fixtures/mainnet_ringct_txids.json holds six real mainnet RingCT v2
//! transactions (full unpruned blobs) pulled from an unpruned community node,
//! each paired with the txid that daemon reported. The existing abi_v5 tests
//! prove the 3-part formula agrees internally and reject a zero prunable
//! placeholder; these vectors pin that formula to what monerod actually
//! reports on the network, so a refactor of monero_tx_hash or the signer
//! assembly path that drifts from daemon consensus fails CI.
//!
//! Offline and deterministic: no network, no temp files, no RNG, no prints
//! on the happy path.

use std::fs;
use std::path::Path;

use xmr_counter_wasm_signer::live_input::monero_tx_hash;

fn fixture() -> serde_json::Value {
  let path =
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mainnet_ringct_txids.json");
  let raw = fs::read_to_string(&path).expect("daemon-parity fixture must be present and readable");
  // Untyped Value on purpose: a future vector addition or extra provenance
  // field must not break deserialization.
  serde_json::from_str(&raw).expect("daemon-parity fixture must be valid JSON")
}

#[test]
fn daemon_txids_match_monero_tx_hash() {
  let fx = fixture();
  let txs = fx["transactions"]
    .as_array()
    .expect("fixture must have a transactions array");
  assert!(!txs.is_empty(), "fixture must carry at least one vector");
  for (i, tx) in txs.iter().enumerate() {
    let blob = hex::decode(tx["tx_hex"].as_str().expect("each entry needs a tx_hex string"))
      .expect("tx_hex must be valid hex");
    let expected = tx["txid"]
      .as_str()
      .expect("each entry needs a txid string")
      .to_lowercase();
    // A hard failure, not a skip: every blob here is a valid full
    // transaction, so Err means the signer path regressed, not the vector.
    let got = monero_tx_hash(&blob).expect("fixture blob must parse and hash");
    assert_eq!(
      hex::encode(got),
      expected,
      "vector {i}: monero_tx_hash must equal the daemon-reported txid"
    );
  }
}

#[test]
fn prunable_tail_byte_is_bound_by_hash() {
  let fx = fixture();
  let first = fx["transactions"]
    .get(0)
    .expect("fixture needs at least one vector");
  let mut blob = hex::decode(first["tx_hex"].as_str().expect("tx_hex string"))
    .expect("tx_hex must be valid hex");
  let expected = first["txid"].as_str().expect("txid string").to_lowercase();
  assert_eq!(
    hex::encode(monero_tx_hash(&blob).expect("unmodified vector must parse and hash")),
    expected,
    "baseline: vector 0 hashes to its daemon txid before any mutation"
  );
  // Flip the final byte of the blob, i.e. the tail of the prunable RingCT
  // proofs that feeds the third keccak leg of the txid.
  *blob.last_mut().expect("non-empty blob") ^= 0x01;
  match monero_tx_hash(&blob) {
    Ok(h) => assert_ne!(
      hex::encode(h),
      expected,
      "mutating the prunable tail byte must change the txid"
    ),
    // Parse rejection also passes: the daemon-computed txid provably binds
    // this byte, since a blob the signer rejects cannot have produced the
    // network txid reported for the unmodified transaction.
    Err(_) => {}
  }
}
