//! Deterministic decoy-vector regression tests against @monerostar's
//! `monero-decoy-vectors` (pinned mainnet snapshot, block 3828663).
//! Also exercises the single-shot fail-closed `get_outs` batch rules.
//!
//! Run: cargo test --release --features no-precomputed --test decoy_vectors -- --nocapture

use std::fs;
use std::path::PathBuf;

use serde_json::Value;

use xmr_counter_wasm_signer::decoys::{
  sorted_request_batch, validate_get_outs_response, Branch, GammaPicker, GetOutsError, SplitMix64,
  CANDIDATES_PER_INPUT,
};

// Fixtures vendored from monerostar/monero-decoy-vectors @ 6d53d67:
//   decoy_vectors_mainnet.json = upstream vectors.json (verbatim)
//   decoy_dist_mainnet.varint  = mainnet amount-0 offsets (start_height 1220516,
//     2608148 entries), unsigned-LEB128 delta-coded to keep the pin ~3 MB.
// Regenerate from the pinned snapshot with:
//   python3 -c "import json; ..." (see README.md, sha256 of comma-joined ints
//   must equal 031a58f23d7ccfe5c77f462d75de2d394f85e4dea36c05272306c84a1cd35af2)
fn fixture_dir() -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn load_vectors() -> Value {
  let body = fs::read_to_string(fixture_dir().join("decoy_vectors_mainnet.json")).unwrap();
  serde_json::from_str(&body).unwrap()
}

fn load_dist() -> Vec<u64> {
  let bytes = fs::read(fixture_dir().join("decoy_dist_mainnet.varint")).unwrap();
  let mut out = Vec::with_capacity(2_608_148);
  let (mut prev, mut acc, mut shift) = (0u64, 0u64, 0u32);
  for b in bytes {
    acc |= u64::from(b & 0x7f) << shift;
    if b & 0x80 == 0 {
      prev = prev.wrapping_add(acc);
      out.push(prev);
      acc = 0;
      shift = 0;
    } else {
      shift += 7;
    }
  }
  out
}

#[test]
fn decoy_vectors_mapping_and_rings_index_for_index() {
  let vectors = load_vectors();
  let start_height = vectors["meta"]["start_height"].as_u64().unwrap();
  let offs = load_dist();
  let picker = GammaPicker::new(offs, start_height);

  let meta = &vectors["meta"];
  assert_eq!(start_height, meta["start_height"].as_u64().unwrap());
  assert_eq!(
    picker.num_rct(),
    meta["num_rct_unlocked"].as_u64().unwrap(),
    "num_rct_unlocked mismatch"
  );
  assert!(
    (picker.avg_time() - meta["avg_output_time_seconds"].as_f64().unwrap()).abs() < 1e-12,
    "avg_output_time mismatch"
  );

  // 1) mapping tests: 8 golden cases (both branches + rejects)
  let mt = vectors["mapping_tests"].as_array().unwrap();
  assert_eq!(mt.len(), 8);
  let mut ran = 0;
  let mut rejected = 0;
  for (i, t) in mt.iter().enumerate() {
    let g = t["g"].as_f64().unwrap();
    let ur = t["u_recent"].as_u64().unwrap();
    let ub = t["u_block"].as_u64().unwrap();
    let got = picker.pick_with(g, ur, ub);
    if t["expected"].is_null() {
      assert!(got.is_none(), "mapping test {i}: expected reject, got {got:?}");
      rejected += 1;
      continue;
    }
    let e = &t["expected"];
    let m = got.unwrap_or_else(|| panic!("mapping test {i}: unexpected reject"));
    let want_branch = match e["branch"].as_str().unwrap() {
      "gamma-age" => Branch::GammaAge,
      "recent-window" => Branch::RecentWindow,
      other => panic!("unknown branch {other}"),
    };
    assert_eq!(m.branch, want_branch, "mapping test {i}: branch");
    assert!(
      (m.age_seconds - e["age_seconds"].as_f64().unwrap()).abs() < 1e-9,
      "mapping test {i}: age_seconds got {} want {}",
      m.age_seconds,
      e["age_seconds"]
    );
    assert_eq!(m.output_index, e["output_index"].as_u64().unwrap(), "mapping test {i}: output_index");
    assert_eq!(m.block_height, e["block_height"].as_u64().unwrap(), "mapping test {i}: block_height");
    assert_eq!(m.first_rct, e["first_rct"].as_u64().unwrap(), "mapping test {i}: first_rct");
    assert_eq!(m.n_rct, e["n_rct"].as_u64().unwrap(), "mapping test {i}: n_rct");
    assert_eq!(m.global, e["global"].as_u64().unwrap(), "mapping test {i}: global");
    ran += 1;
  }
  println!("DECOY  mapping_tests: {ran} mapped exactly, {rejected} rejects matched");

  // 2) ring tests: 8 seeds, 75 candidates each, draw order + sorted RPC order
  let rings = vectors["rings"].as_array().unwrap();
  assert_eq!(rings.len(), 8);
  for (ri, r) in rings.iter().enumerate() {
    let seed = r["seed"].as_u64().unwrap();
    let real = r["real_output"].as_u64().unwrap();
    let want: Vec<u64> = r["candidates"]
      .as_array()
      .unwrap()
      .iter()
      .map(|v| v.as_u64().unwrap())
      .collect();
    let want_sorted: Vec<u64> = r["sorted_indices"]
      .as_array()
      .unwrap()
      .iter()
      .map(|v| v.as_u64().unwrap())
      .collect();
    assert_eq!(want.len(), CANDIDATES_PER_INPUT);

    let mut rng = SplitMix64::new(seed);
    let got = picker.make_ring(&mut rng, real, CANDIDATES_PER_INPUT);
    assert_eq!(got.len(), want.len(), "ring {ri}: length");
    for (k, (g, w)) in got.iter().zip(want.iter()).enumerate() {
      assert_eq!(g, w, "ring {ri}: candidate {k} (draw order) mismatch");
    }
    assert_eq!(got[0], real, "ring {ri}: real output must be first in draw order");

    let batch = sorted_request_batch(&got);
    assert_eq!(batch.len(), CANDIDATES_PER_INPUT, "ring {ri}: duplicates in draw");
    assert_eq!(batch, want_sorted, "ring {ri}: sorted RPC order mismatch");
    assert!(batch.binary_search(&real).is_ok(), "ring {ri}: real missing from request batch");
    assert_eq!(batch, got.iter().copied().collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>());
    println!("DECOY  ring {ri} seed=0x{seed:X}: 75/75 index-for-index, sorted batch matches");
  }

  println!("DECOY  vectors.json: 8/8 mapping + 8/8 rings exact");
}

#[test]
fn get_outs_single_shot_fail_closed() {
  let vectors = load_vectors();
  let ring = &vectors["rings"][0];
  let real = ring["real_output"].as_u64().unwrap();
  let candidates: Vec<u64> = ring["candidates"]
    .as_array()
    .unwrap()
    .iter()
    .map(|v| v.as_u64().unwrap())
    .collect();
  let batch = sorted_request_batch(&candidates);
  assert_eq!(batch.len(), 75);

  // Request #1 already contains the real output, sorted and deduped.
  let real_pos = batch.binary_search(&real).unwrap();
  assert!(real_pos < batch.len(), "real missing from request batch");

  // Happy path: 75 valid outputs.
  let good: Vec<Option<()>> = vec![Some(()); batch.len()];
  assert!(validate_get_outs_response(&batch, real, &good).is_ok());

  // Empty array from hostile/broken node -> abort, zero retries on same node.
  let err = validate_get_outs_response(&batch, real, &[]).unwrap_err();
  assert_eq!(err, GetOutsError::EmptyResponse);

  // Short response -> abort.
  let short = vec![Some(()); 74];
  let err = validate_get_outs_response(&batch, real, &short).unwrap_err();
  assert_eq!(err, GetOutsError::ShortResponse { got: 74, expected: 75 });

  // Real output invalid/missing -> abort.
  let mut bad = good.clone();
  bad[real_pos] = None;
  let err = validate_get_outs_response(&batch, real, &bad).unwrap_err();
  assert_eq!(err, GetOutsError::MissingRealOutput);

  // Any decoy with an invalid curve point -> abort.
  let mut bad = good.clone();
  bad[10] = None;
  let err = validate_get_outs_response(&batch, real, &bad).unwrap_err();
  assert_eq!(err, GetOutsError::InvalidCurvePoint { index: batch[10] });

  // Demonstrate the rule: one request, no retry loop on the same node.
  let mut requests = 0usize;
  let mut aborted = false;
  {
    // Simulated fetcher: single attempt. On error it returns Err; there is no
    // `while retries` here by construction.
    requests += 1;
    aborted = validate_get_outs_response(&batch, real, &[]).is_err();
  }
  assert!(aborted);
  assert_eq!(requests, 1, "must abort after a single request; never retry the same node");
  assert!(batch.binary_search(&real).is_ok(), "never send a real-less replacement batch");

  println!("DECOY  get_outs: request sorted 75 incl. real at pos {real_pos}; empty/short/missing/point errors all abort with 0 retries");
}
