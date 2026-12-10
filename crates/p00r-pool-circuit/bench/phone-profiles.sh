#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Local testing only (INSECURE DEV SETUP: seeded Groth16 keys). The phone bench on this PC under
# cgroup profiles, for an internal record (Study 1). Real phones: sim/pool-phones.sh.
#
#   bench/phone-profiles.sh [OUT=bench/phone-local.jsonl]   # QUICK=1: a smoke run; RATIO=1: P1 vs transact, A B A B;
#                                                           # RLN=1: RLN- and member-shaped vs transact (bench/rln-local.jsonl)
#
# Every run is a transient systemd scope in p00r-emu.slice (the slice sim/devices/emulate.py uses),
# so on a shared, loaded PC the bench competes as one sibling of everything else instead of
# inside the terminal's slice. Profiles:
#   pc-all       no quota, all threads (on a loaded host: up to its fair share)
#   pc-1t        no quota, one thread
#   phone-class  sim/devices/profiles.json "unmeasured-default": 0.5 CPU (10 ms period), 512 MiB, no swap, 1 thread
#   lowend-1cpu  ad hoc (not in profiles.json): 1 CPU, 1 GiB, no swap, 1 thread
#   mid-4cpu     ad hoc (not in profiles.json): 4 CPU, 2 GiB, no swap, 4 threads
#   shapes       constraints and domains per depth (no proving)
# Each line gets the profile, its limits and the 1-minute load average at its start.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-bench/phone-local.jsonl}
QUICK=${QUICK:-0}
cargo build --release --locked --bin phonebench
B=$(pwd)/target/release/phonebench
ALL=$(nproc)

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

run() { # profile cpus mem threads -- phonebench args
  local profile=$1 cpus=$2 mem=$3 th=$4
  shift 4
  local load
  load=$(cut -d' ' -f1 /proc/loadavg)
  scope "$cpus" "$mem" env RAYON_NUM_THREADS="$th" "$B" --profile "$profile" "$@" |
    sed "s/^{/{\"bench_profile\":\"$profile\",\"limit_cpus\":$cpus,\"limit_mem_mib\":$mem,\"load1\":$load,/" |
    tee -a "$OUT"
}

if [ "${RATIO:-0}" = 1 ]; then # P1-shaped vs transact only, A B A B, for the ratio on a noisy host
  for _ in 1 2; do
    run pc-all 0 0 "$ALL" --series 20 --circuit transact
    run pc-all 0 0 "$ALL" --series 20 --circuit p1
    run phone-class 0.5 512 1 --series 20 --circuit transact
    run phone-class 0.5 512 1 --series 20 --circuit p1
  done
  exit 0
fi

if [ "${RLN:-0}" = 1 ]; then # RLN-shaped and member-shaped (depth 20) vs transact (depth 24), A B C A B C,
  # for an internal record §13 (OUT defaults to bench/rln-local.jsonl)
  [ $# -ge 1 ] || OUT=bench/rln-local.jsonl
  for _ in 1 2; do
    for prof in "pc-all 0 0 $ALL" "pc-1t 0 0 1" "phone-class 0.5 512 1"; do
      # shellcheck disable=SC2086
      set -- $prof
      run "$1" "$2" "$3" "$4" --series 20 --circuit transact
      run "$1" "$2" "$3" "$4" --series 20 --depth 20 --circuit rln
      run "$1" "$2" "$3" "$4" --series 20 --depth 20 --circuit member
    done
  done
  exit 0
fi

if [ "$QUICK" = 1 ]; then
  run phone-class 0.5 512 1 --series 3 --circuit transact
  run phone-class 0.5 512 1 --tree --tree-max-log2 14
  exit 0
fi

run shapes 0 0 1 --shapes
run pc-all 0 0 "$ALL" --series 20 --circuit transact
run pc-all 0 0 "$ALL" --series 10 --circuit p1
run pc-1t 0 0 1 --series 10 --circuit transact
run pc-1t 0 0 1 --series 5 --circuit p1
run phone-class 0.5 512 1 --series 100 --circuit transact
run phone-class 0.5 512 1 --series 20 --circuit p1
run lowend-1cpu 1.0 1024 1 --series 20 --circuit transact
run lowend-1cpu 1.0 1024 1 --series 10 --circuit p1
run mid-4cpu 4.0 2048 4 --series 20 --circuit transact
run mid-4cpu 4.0 2048 4 --series 10 --circuit p1
run pc-1t 0 0 1 --tree --tree-max-log2 18
run phone-class 0.5 512 1 --tree --tree-max-log2 18
