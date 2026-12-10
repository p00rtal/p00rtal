#!/usr/bin/env bash
# LOCAL TESTING ONLY. Starts our own anvil (port $PORT, default 8746), deploys the private pool
# with the INSECURE dev-setup verifier, replays the fixtures' scenario with real proofs from
# anvil's unlocked default accounts (no keys in the repo), and writes gas-anvil.json next to
# this script. Stops only the anvil it started.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
PORT="${PORT:-8746}"
# Prague: the EVM rules of Base and Arbitrum today; L1's Osaka changes nothing these ops use.
HARDFORK="${HARDFORK:-prague}"
RPC="http://127.0.0.1:$PORT"
DEPLOYER=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266

if cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; then
  echo "port $PORT is already in use; set PORT=..." >&2
  exit 1
fi
# anvil's output goes to a log file so it never holds the caller's pipe open.
ANVIL_LOG="${TMPDIR:-/tmp}/p00r-pool-anvil-$PORT.log"
anvil --port "$PORT" --chain-id 31337 --hardfork "$HARDFORK" --prune-history 4000 --silent >"$ANVIL_LOG" 2>&1 </dev/null &
ANVIL_PID=$!
trap 'kill "$ANVIL_PID" 2>/dev/null || true' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
ANVIL_VERSION="$(anvil --version | head -1), hardfork $HARDFORK"

# SCRIPT=PoolGasBenchLazy runs the lazy-root pool (BENCH-private-pool-v0.2, Study 3); OUT sets the result file.
SCRIPT="${SCRIPT:-PoolGasBench}"
OUT="${OUT:-$HERE/gas-anvil.json}"
cd "$ROOT/contracts"
forge script "script/private/$SCRIPT.s.sol:$SCRIPT" \
  --rpc-url "$RPC" --broadcast --unlocked --sender "$DEPLOYER" --slow -q
python3 -I "$HERE/gas_report.py" \
  "$ROOT/contracts/broadcast/$SCRIPT.s.sol/31337/run-latest.json" "$OUT" "$ANVIL_VERSION"
