#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Local testing only. PQ13's prover compiled to wasm32 and run in Node (V8, single thread), under
# the same cgroup profiles as bench/profiles.sh. Needs the wasm32-unknown-unknown target,
# wasm-bindgen-cli 0.2.129 and node.
#
#   bench/wasm-profiles.sh [OUT=bench/stark-wasm-local.jsonl] [REPS=3] [PKG=$(mktemp -d)]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-bench/stark-wasm-local.jsonl}
REPS=${2:-3}
PKG=${3:-$(mktemp -d)}
cargo build --release --locked -j4 --lib --target wasm32-unknown-unknown
wasm-bindgen --target nodejs --out-dir "$PKG" target/wasm32-unknown-unknown/release/p00r_pool_stark.wasm
printf '{"mode":"wasm-size","wasm_bytes":%s,"wasm_gzip9_bytes":%s}\n' \
  "$(wc -c <"$PKG/p00r_pool_stark_bg.wasm")" "$(gzip -9c "$PKG/p00r_pool_stark_bg.wasm" | wc -c)" | tee -a "$OUT"
NODE=$(command -v node)

scope() { # cpus(0 = none) mem_mib(0 = none) -- argv
  local cpus=$1 mem=$2
  shift 2
  local p=(systemd-run --user --scope -q --slice=p00r-emu.slice)
  if [ "$cpus" != 0 ]; then
    p+=(-p "CPUQuota=$(python3 -c "print(max(1, round($cpus * 100)))")%" -p CPUQuotaPeriodSec=10ms)
  fi
  if [ "$mem" != 0 ]; then p+=(-p "MemoryMax=${mem}M" -p MemorySwapMax=0); fi
  "${p[@]}" -- "$@"
}

for rep in $(seq 1 "$REPS"); do
  for prof in "pc-1t 0 0" "lowend-1cpu 1.0 1024" "phone-class 0.5 512"; do
    set -- $prof
    load=$(cut -d' ' -f1 /proc/loadavg)
    scope "$2" "$3" "$NODE" bench/wasm-node.cjs "$PKG" 11 |
      sed "s/^{/{\"rep\":$rep,\"bench_profile\":\"$1\",\"limit_cpus\":$2,\"limit_mem_mib\":$3,\"load1_start\":$load,/" |
      tee -a "$OUT"
  done
done
