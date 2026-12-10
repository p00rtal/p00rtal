#!/usr/bin/env bash
# The SDK's live gate (roadmap C1a). Stage: local testing.
#
# Starts anvil on 127.0.0.1, deploys the contracts with the repo's own scripts (LocalFast's stand-in
# Safes and sim verifier, then Deploy.s.sol with the local-fast windows and the demo's profile:
# NO_TOKENOMICS=1, the closed test token, the Base role), deploys a TesterRegistry, and runs
# `p00r-sdk-cli gate` against it: all six escrow digests, the permit and the registration accepted
# by the deployed contracts, and a visitor's exit and entry built on the SDK. Stops what it started.
#
#   crates/p00r-sdk/tests/live/gate.sh            # run it
#   crates/p00r-sdk/tests/live/gate.sh --record   # and rewrite tests/vectors/live-escrow-v1.json
#
# Env: GATE_PORT (18547), FORGE_LOCK (a lock file to run forge under flock; unset: no lock),
# FORGE_JOBS (2), CARGO_JOBS (4). Needs anvil, forge, cast, cargo, python3, and contracts/lib
# populated (forge-std, openzeppelin-contracts). Nothing leaves 127.0.0.1; no Zcash chain runs:
# the ZEC payments are stand-ins (see src/bin/p00r-sdk-cli/main.rs).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
CRATE=$(cd "$HERE/../.." && pwd)
ROOT=$(cd "$CRATE/../.." && pwd)
C=$ROOT/contracts
PORT=${GATE_PORT:-18547}
RPC=http://127.0.0.1:$PORT
FORGE_JOBS=${FORGE_JOBS:-2}
WORK=$(mktemp -d)
RECORD=0
[ "${1:-}" = "--record" ] && RECORD=1

forge_() {
  if [ -n "${FORGE_LOCK:-}" ]; then flock "$FORGE_LOCK" forge "$@"; else forge "$@"; fi
}

if (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; then
  echo "port $PORT is in use: set GATE_PORT" >&2
  exit 1
fi
# 42 dev accounts: LocalFast uses account 37. Base fee 0.01 gwei, about the Base test network's.
anvil --host 127.0.0.1 --port "$PORT" --chain-id 31337 --accounts 42 --base-fee 10000000 --prune-history 4000 --silent >"$WORK/anvil.log" 2>&1 &
ANVIL=$!
cleanup() {
  kill "$ANVIL" 2>/dev/null || true
  wait "$ANVIL" 2>/dev/null || true
  rm -f "$C/out/deploy/sdk-gate-setup.json" "$C/out/deploy/sdk-gate-state.json"
  rm -rf "$WORK"
}
trap cleanup EXIT
for _ in $(seq 1 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
[ "$(cast chain-id --rpc-url "$RPC")" = 31337 ] || { echo "anvil did not start" >&2; exit 1; }

DEV0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil's public test account 0 (the deployer)
DEV9=0xa0Ee7A142d267C1f36714E4a8F75612F20a79720 # account 9 (deploys the registry)
mkdir -p "$C/out/deploy"
(cd "$C" && forge_ script script/LocalFast.s.sol:LocalFast --sig "setup(string)" out/deploy/sdk-gate-setup.json \
  --rpc-url "$RPC" --broadcast -j "$FORGE_JOBS" -q >"$WORK/setup.log" 2>&1) || { cat "$WORK/setup.log" >&2; exit 1; }
S=$C/out/deploy/sdk-gate-setup.json
get() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

(
  cd "$C"
  set -a
  # shellcheck disable=SC1091
  . "$ROOT/infra/evm-private/params/local-fast.env"
  set +a
  export NO_TOKENOMICS=1 TZZEC_SUPPLY=210000000000 POW_ROLE=base \
    TREASURY="$(get "$S" treasury)" VERIFIER="$(get "$S" verifier)" GOVERNANCE="$(get "$S" governance)" \
    GRANTS="$(get "$S" grants)" WORK_ROOT_PUBLISHER="$(get "$S" grants)" \
    GENESIS_HEIGHT=1000 GENESIS_CHAINWORK=1000000 \
    GENESIS_HASH=0x1111111111111111111111111111111111111111111111111111111111111111 \
    GENESIS_ROOT=0x2222222222222222222222222222222222222222222222222222222222222222 \
    TESTNET_ROOT=0x3333333333333333333333333333333333333333333333333333333333333333 \
    OUT=out/deploy/sdk-gate-state.json
  forge_ script script/Deploy.s.sol:Deploy --rpc-url "$RPC" --broadcast --slow --unlocked --sender "$DEV0" \
    -j "$FORGE_JOBS" -q >"$WORK/deploy.log" 2>&1
) || { tail -40 "$WORK/deploy.log" >&2; exit 1; }
cp "$C/out/deploy/sdk-gate-state.json" "$WORK/state.json"

REGISTRY=$(cast compute-address "$DEV9" --nonce "$(cast nonce "$DEV9" --rpc-url "$RPC")" | awk '{print $NF}')
(cd "$C" && FREEZE_AT=$(($(date +%s) + 30 * 86400)) forge_ script script/DeployRegistry.s.sol:DeployRegistry \
  --rpc-url "$RPC" --broadcast --unlocked --sender "$DEV9" -j "$FORGE_JOBS" -q >"$WORK/registry.log" 2>&1) ||
  { cat "$WORK/registry.log" >&2; exit 1; }
[ "$(cast code "$REGISTRY" --rpc-url "$RPC")" != 0x ] || { echo "no registry at $REGISTRY" >&2; exit 1; }

(cd "$CRATE" && cargo build -q -j "${CARGO_JOBS:-4}" --features cli --bin p00r-sdk-cli)
"$CRATE/target/debug/p00r-sdk-cli" gate --rpc "$RPC" --deployment "$WORK/state.json" --registry "$REGISTRY" --report "$WORK/report.json"

if [ "$RECORD" = 1 ]; then
  python3 -I "$HERE/record.py" "$WORK/report.json" "$C/out" "$CRATE/tests/vectors/live-escrow-v1.json"
fi
