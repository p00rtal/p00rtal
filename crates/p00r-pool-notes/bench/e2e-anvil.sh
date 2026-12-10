#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# LOCAL TESTING ONLY. The restore test end to end: starts our own anvil (port $PORT, default 8761),
# deploys the lazy-root pool with the INSECURE dev-setup verifier, replays PoolNoteFixtures (real
# note ciphertexts to TEST 24-word wallets, real depth-24 proofs) from anvil's unlocked default
# accounts, then, for each wallet, restores it from its words alone, fetches the pool's logs over
# JSON-RPC and compares the wallet's summary line with bench/e2e-expected.txt. Writes the receipts'
# gas to bench/gas-anvil-notes.json. Stops only the anvil it started.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CRATE="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$CRATE/../.." && pwd)"
PORT="${PORT:-8761}"
HARDFORK="${HARDFORK:-prague}"
RPC="http://127.0.0.1:$PORT"
DEPLOYER=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
POOL=$(grep -o 'POOL = address(uint160(0x[0-9a-fA-F]*))' "$ROOT/contracts/test/private/PoolNoteFixtures.sol" | grep -o '0x[0-9a-fA-F]*')

if cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; then
  echo "port $PORT is already in use; set PORT=..." >&2
  exit 1
fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/p00r-notes-e2e.XXXXXX")"
ANVIL_LOG="$WORK/anvil.log"
anvil --port "$PORT" --chain-id 31337 --hardfork "$HARDFORK" --prune-history 4000 --silent >"$ANVIL_LOG" 2>&1 </dev/null &
ANVIL_PID=$!
trap 'kill "$ANVIL_PID" 2>/dev/null || true; rm -rf "$WORK"' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
ANVIL_VERSION="$(anvil --version | head -1), hardfork $HARDFORK"

cd "$CRATE"
cargo build --locked --release --bin poolscan --bin notegen
cd "$ROOT/contracts"
forge script script/private/PoolNoteE2E.s.sol:PoolNoteE2E \
  --rpc-url "$RPC" --broadcast --unlocked --sender "$DEPLOYER" --slow -q
python3 -I "$HERE/notes_gas.py" \
  "$ROOT/contracts/broadcast/PoolNoteE2E.s.sol/31337/run-latest.json" "$HERE/gas-anvil-notes.json" "$ANVIL_VERSION"

# The restore: nothing but each wallet's words (written to a private temp file, not argv) and the
# chain. Birthday 0: a full scan from the pool's deployment.
python3 -I "$HERE/fetch_logs.py" "$RPC" "$POOL" 0 >"$WORK/logs.txt"
: >"$WORK/got.txt"
for name in alice bob carol; do
  (umask 077 && "$CRATE/target/release/notegen" --test-words "$name" >"$WORK/$name.words")
  "$CRATE/target/release/poolscan" --words-file "$WORK/$name.words" --name "$name" <"$WORK/logs.txt" >>"$WORK/got.txt"
  rm -f "$WORK/$name.words"
done
cat "$WORK/got.txt"
if diff <(grep -v '^#' "$HERE/e2e-expected.txt") "$WORK/got.txt"; then
  echo "e2e restore: PASS (3 wallets restored from their words alone match the expected notes and balances)"
else
  echo "e2e restore: FAIL" >&2
  exit 1
fi
