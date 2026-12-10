#!/usr/bin/env bash
# Local testing only (INSECURE DEV SETUP: seeded Groth16 keys). Proving-time runs for
# an internal record. Run on a quiet machine: each line records the load
# average at its start so a noisy run can be spotted and redone.
#
#   bench/prove-timings.sh [OUT=bench/prove-local.jsonl]
#
# Profiles: all threads at D = 16, 20, 24, 32; one thread at D = 24; the phone-class
# profile of sim/devices (0.5 CPU, 512 MiB, no swap) at D = 24; and the hash micro-bench.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-bench/prove-local.jsonl}
cargo build --release --locked --bin bench
B=target/release/bench
ALL=$(nproc)

run() {
  local profile=$1
  shift
  local load
  load=$(cut -d' ' -f1 /proc/loadavg)
  "$@" | sed "s/^{/{\"profile\":\"$profile\",\"load1\":$load,/" | tee -a "$OUT"
}

for d in 16 20 24 32; do
  run "pc-${ALL}t" env RAYON_NUM_THREADS="$ALL" "$B" --depth "$d" --iters 7
done
run "pc-1t" env RAYON_NUM_THREADS=1 "$B" --depth 24 --iters 5
run "phone-class-0.5cpu-512m" systemd-run --user --scope --quiet \
  -p CPUQuota=50% -p MemoryMax=512M -p MemorySwapMax=0 -- \
  env RAYON_NUM_THREADS=1 "$B" --depth 24 --iters 3
run "pc-1t" "$B" --hashes
