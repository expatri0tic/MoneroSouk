#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

REPO_ROOT="$(cd .. && pwd)"
SYSROOT="$(rustc --print sysroot)"
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
export RUSTFLAGS="--remap-path-prefix=${HOME}=/src --remap-path-prefix=${SYSROOT}=/rustlib --remap-path-prefix=${CARGO_DIR}=/cargo --remap-path-prefix=${REPO_ROOT}=/workspace"

cargo build --locked --release --target wasm32-unknown-unknown

WASM_OUT="target/wasm32-unknown-unknown/release/xmr_counter_wasm_signer.wasm"

if [ "${MONEROSOUK_WASM_OPT:-0}" = "1" ] && command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt --all-features -Oz --strip-debug --strip-producers "$WASM_OUT" -o "$WASM_OUT.opt"
  mv "$WASM_OUT.opt" "$WASM_OUT"
fi

if strings "$WASM_OUT" | grep -iE "home/|users/|hermes|ct102|runner|/src/(Documents|Projects|work|\.cargo|\.rustup)" >/dev/null; then
  echo "ERROR: Local path leak detected in compiled WASM binary!" >&2
  exit 1
fi

cp "$WASM_OUT" ../client/monero_2of3.wasm
echo "Clean WASM copied to ../client/monero_2of3.wasm ($(wc -c < ../client/monero_2of3.wasm) bytes raw)"

if command -v node >/dev/null 2>&1; then
  node ../scripts/build_manifest.mjs
fi
