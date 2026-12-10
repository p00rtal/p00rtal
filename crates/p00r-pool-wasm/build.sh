#!/usr/bin/env bash
# Builds the pool module's WASM binding (roadmap C2). Stage: local testing.
#
#   crates/p00r-pool-wasm/build.sh OUT_DIR
#
# Writes OUT_DIR/web (wasm-bindgen --target web: an ES module, the .wasm and the .d.ts), loaded by
# the web app's pool worker only (web/app/pool-worker.js), never by the bridge page. Needs the
# wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.129. No C code, so no wasm32 clang.
# Host paths are remapped so none ends up in the .wasm. Env: CARGO_JOBS (4); POOL_PARAMS (unset:
# today's parameters, the deployed PoolStarkVerifier's; p2: configuration P2 of
# ROADMAP-post-quantum-v0.3 §4, p00r-pool-stark's `params-p2` feature, for PoolStarkVerifierP2 only, built in
# target/p2 so the default build's artefacts are never touched).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?usage: build.sh OUT_DIR}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

want=0.2.129
have=$(wasm-bindgen --version | awk '{print $2}')
[ "$have" = "$want" ] || { echo "wasm-bindgen-cli $have; the crate pins $want" >&2; exit 1; }

export RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rustc --remap-path-prefix=$(cd "$HERE/../.." && pwd)=/p00rtal"
TARGET=$HERE/target
feat=()
case "${POOL_PARAMS:-}" in
  "") ;;
  p2) TARGET=$HERE/target/p2 feat=(--features p00r-pool-stark/params-p2) ;;
  *) echo "POOL_PARAMS is unset or p2" >&2; exit 2 ;;
esac
(cd "$HERE" && cargo build -q --locked -j "${CARGO_JOBS:-4}" --release --lib --target wasm32-unknown-unknown --target-dir "$TARGET" "${feat[@]}")
WASM=$TARGET/wasm32-unknown-unknown/release/p00r_pool_wasm.wasm
wasm-bindgen --target web --out-dir "$OUT/web" "$WASM"
if grep -q -a -e "$HOME" "$OUT/web/p00r_pool_wasm_bg.wasm"; then
  echo "a host path is in the .wasm" >&2
  exit 1
fi
for f in "$OUT/web/p00r_pool_wasm_bg.wasm" "$OUT/web/p00r_pool_wasm.js"; do
  printf '%s: %s bytes, %s gzip -9\n' "${f##*/}" "$(wc -c <"$f")" "$(gzip -9c "$f" | wc -c)"
done
