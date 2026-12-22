#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/rust-signer/target}"
cargo build --manifest-path "$ROOT/rust-signer/Cargo.toml" \
  --release --target wasm32-unknown-unknown --features no-precomputed
RAW_WASM="$TARGET_DIR/wasm32-unknown-unknown/release/xmr_counter_wasm_signer.wasm"
OUT_WASM="$ROOT/client/monero_2of3.wasm"
if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt --all-features -Oz --strip-debug --strip-producers "$RAW_WASM" -o "$OUT_WASM"
else
  cp "$RAW_WASM" "$OUT_WASM"
fi
echo "Built $OUT_WASM ($(wc -c < "$OUT_WASM") B raw, $(gzip -9 -c "$OUT_WASM" | wc -c) B gz)"
node "$ROOT/scripts/build_manifest.mjs"
