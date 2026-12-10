#!/usr/bin/env bash
# Builds the SDK's WASM binding (roadmap C4). Stage: local testing.
#
#   crates/p00r-sdk-wasm/build.sh OUT_DIR
#
# Writes OUT_DIR/web (wasm-bindgen --target web: an ES module, the .wasm and the .d.ts) and
# OUT_DIR/node (--target nodejs, for test-node.cjs). Needs the wasm32-unknown-unknown target and
# wasm-bindgen-cli 0.2.129 (the version the crate pins). No C code, so no wasm32 clang. Host
# paths are remapped so none ends up in the .wasm. Env: CARGO_JOBS (4).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?usage: build.sh OUT_DIR}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

want=0.2.129
have=$(wasm-bindgen --version | awk '{print $2}')
[ "$have" = "$want" ] || { echo "wasm-bindgen-cli $have; the crate pins $want" >&2; exit 1; }

# The last matching prefix wins: the home directory first, the more specific ones after it.
export RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rustc --remap-path-prefix=$(cd "$HERE/../.." && pwd)=/p00rtal"
(cd "$HERE" && cargo build -q --locked -j "${CARGO_JOBS:-4}" --release --target wasm32-unknown-unknown)
WASM=$HERE/target/wasm32-unknown-unknown/release/p00r_sdk_wasm.wasm
wasm-bindgen --target web --out-dir "$OUT/web" "$WASM"
wasm-bindgen --target nodejs --out-dir "$OUT/node" "$WASM"
if grep -q -a -e "$HOME" "$OUT/web/p00r_sdk_wasm_bg.wasm"; then
  echo "a host path is in the .wasm" >&2
  exit 1
fi
for f in "$OUT/web/p00r_sdk_wasm_bg.wasm" "$OUT/web/p00r_sdk_wasm.js"; do
  printf '%s: %s bytes, %s gzip -9\n' "${f##*/}" "$(wc -c <"$f")" "$(gzip -9c "$f" | wc -c)"
done
