#!/usr/bin/env bash
# Local testing only (INSECURE DEV SETUP: fixed-seed SRS). Reproducible timing runs.
#
#   ./bench.sh desktop [THREADS=12]   # D in {16,20,24,32}, k=16, 5 proofs each
#   ./bench.sh phone   [THREADS=1]    # D=24 under CPUQuota=50%, MemoryMax=512M, no swap
#
# JSON lines go to target/h2kzg-results.jsonl; /usr/bin/time -v output to target/h2kzg-time-*.txt.
set -euo pipefail
cd "$(dirname "$0")"
MODE=${1:-desktop}
THREADS=${2:-}
cargo build --release --locked --bin bench
B=target/release/bench
OUT=target/h2kzg-results.jsonl
# Warm the SRS cache outside the measured runs (SRS generation is not part of keygen).
$B --depth 24 --k 16 --reps 1 --no-evm >/dev/null 2>&1 || true

case "$MODE" in
  desktop)
    export RAYON_NUM_THREADS=${THREADS:-12}
    /usr/bin/time -v -o "target/h2kzg-time-desktop-t$RAYON_NUM_THREADS.txt" \
      $B --depth 16,20,24,32 --k 16 --reps 5 | tee -a "$OUT"
    ;;
  phone)
    export RAYON_NUM_THREADS=${THREADS:-1}
    systemd-run --user --scope -p CPUQuota=50% -p MemoryMax=512M -p MemorySwapMax=0 -- \
      /usr/bin/time -v -o "target/h2kzg-time-phone-t$RAYON_NUM_THREADS.txt" \
      $B --depth 24 --k 16 --reps 5 | tee -a "$OUT"
    ;;
  *) echo "usage: $0 desktop|phone [threads]" >&2; exit 2 ;;
esac
grep -E "Maximum resident|Elapsed" target/h2kzg-time-*.txt >&2 || true
