#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Local testing only. The scan-cost bench (an internal record §3) on this PC under the
# cgroup profiles of crates/p00r-pool-circuit/bench/phone-profiles.sh:
#   pc-1t        no quota, one thread
#   phone-class  sim/devices/profiles.json "unmeasured-default": 0.5 CPU (10 ms period), 512 MiB, no swap
#   lowend-1cpu  ad hoc: 1 CPU, 1 GiB, no swap
# Each run is a transient systemd scope in p00r-emu.slice; each line gets the profile, its limits,
# the repetition and the 1-minute load average at its start (the bench prints load1 and on-CPU time
# per measurement too: on a loaded host the wall time includes run-queue waits). The three profiles
# are interleaved REPS times so that load changes hit all of them alike.
#
#   bench/scan-profiles.sh [OUT=bench/scan-local.jsonl] [REPS=3]
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-bench/scan-local.jsonl}
REPS=${2:-3}
cargo build --release --locked --features compare-curves --bin scanbench
B=$(pwd)/target/release/scanbench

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

run() { # rep profile cpus mem -- scanbench args
  local rep=$1 profile=$2 cpus=$3 mem=$4
  shift 4
  local load
  load=$(cut -d' ' -f1 /proc/loadavg)
  scope "$cpus" "$mem" "$B" --profile "$profile" "$@" |
    sed "s/^{/{\"rep\":$rep,\"bench_profile\":\"$profile\",\"limit_cpus\":$cpus,\"limit_mem_mib\":$mem,\"load1_start\":$load,/" |
    tee -a "$OUT"
}

for rep in $(seq 1 "$REPS"); do
  run "$rep" pc-1t 0 0 --n 3000 --rounds 7
  run "$rep" lowend-1cpu 1.0 1024 --n 3000 --rounds 7
  run "$rep" phone-class 0.5 512 --n 2000 --rounds 7
done
