#!/bin/bash
# audit-fable, area FRONT: rebuilds the private copy the tests in audit_fable_front.rs run against
# (the worker is a binary crate, so its src/fronters.rs is copied, verbatim, without its test module).
# Usage: rebuild.sh <repo root> <empty work dir>; then, in the work dir (cargo rule: -j2, a free slot):
#   cargo test --offline -j2 --test audit_fable_front -- --nocapture --test-threads=1
set -euo pipefail
repo=$1; work=$2; here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$work/src" "$work/tests"
cp "$here/Cargo.toml.txt" "$work/Cargo.toml"
cp "$repo/crates/p00r-worker/Cargo.lock" "$work/Cargo.lock"
cp "$here/lib.rs" "$work/src/lib.rs"
n=$(grep -n '^#\[cfg(test)\]' "$repo/crates/p00r-worker/src/fronters.rs" | head -1 | cut -d: -f1)
head -n $((n - 1)) "$repo/crates/p00r-worker/src/fronters.rs" > "$work/src/fronters.rs"
cp "$here/audit_fable_front.rs" "$work/tests/audit_fable_front.rs"
echo "ready: $work"
