#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Local testing only. PQ13's prove/verify bench on this PC under the cgroup profiles of
# crates/p00r-pool-notes/bench/scan-profiles.sh (sim/devices):
#   pc-1t        no quota, one thread
#   lowend-1cpu  1 CPU, 1 GiB, no swap
#   phone-class  0.5 CPU (10 ms period), 512 MiB, no swap
# Each run is a transient user scope in p00r-emu.slice (systemd-run --user --scope); the three
# profiles are interleaved REPS times. Proofs are written to a scratch directory and verified in
# a fresh process, so the verifier's peak RSS is its own.
#
#   [FEATURES=params-pq2] bench/profiles.sh [OUT=bench/stark-local.jsonl] [REPS=3] [SCRATCH=$(mktemp -d)]
#
# FEATURES builds another configuration (src/config.rs) into its own target directory. Each
# prove repetition proves another transcript, so the 16-bit grinding's luck averages out.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-bench/stark-local.jsonl}
REPS=${2:-3}
SCRATCH=${3:-$(mktemp -d)}
TD=target/${FEATURES:-default}
cargo build --release --locked -j4 --bin starkbench --target-dir "$TD" ${FEATURES:+--features "$FEATURES"}
B=$(pwd)/$TD/release/starkbench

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

run() { # rep profile cpus mem -- starkbench args
  local rep=$1 profile=$2 cpus=$3 mem=$4
  shift 4
  scope "$cpus" "$mem" "$B" "$@" |
    sed "s/^{/{\"rep\":$rep,\"bench_profile\":\"$profile\",\"limit_cpus\":$cpus,\"limit_mem_mib\":$mem,/" |
    tee -a "$OUT"
}

for rep in $(seq 1 "$REPS"); do
  for prof in "pc-1t 0 0" "lowend-1cpu 1.0 1024" "phone-class 0.5 512"; do
    set -- $prof
    run "$rep" "$1" "$2" "$3" prove transact "$SCRATCH/t-$1.bin" 11
    run "$rep" "$1" "$2" "$3" verify transact "$SCRATCH/t-$1.bin" 11
    run "$rep" "$1" "$2" "$3" prove deposit "$SCRATCH/d-$1.bin" 11
    run "$rep" "$1" "$2" "$3" verify deposit "$SCRATCH/d-$1.bin" 11
  done
done
# The keccak-in-the-AIR comparison: once per profile (seconds each).
for prof in "pc-1t 0 0" "phone-class 0.5 512"; do
  set -- $prof
  run 1 "$1" "$2" "$3" keccak-path 64 1
done
