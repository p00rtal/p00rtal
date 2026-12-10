#!/usr/bin/env bash
# Local testing only (INSECURE DEV SETUP artifacts). Cross-checks the revm gas number on anvil:
# deploys the generated verifier, sends the verify call, prints the receipt gasUsed, and checks
# that a tampered calldata reverts. Uses anvil's unlocked dev account (no keys handled here).
#
#   ./anvil-gas.sh [TAG=d24_k16_lb15] [HARDFORK=prague] [DIR=target/h2kzg-out]
#
# Artifacts come from `target/release/bench` (initcode_/calldata_/calldata_bad_<TAG>.hex).
set -euo pipefail
TAG=${1:-d24_k16_lb15}
HF=${2:-prague}
DIR=${3:-target/h2kzg-out}
PORT=8761
RPC=http://127.0.0.1:$PORT

anvil --port "$PORT" --hardfork "$HF" --prune-history 4000 --silent &
APID=$!
trap 'kill "$APID" 2>/dev/null || true' EXIT
for _ in $(seq 100); do
  cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
  sleep 0.1
done

FROM=$(cast rpc --rpc-url "$RPC" eth_accounts | jq -r '.[0]')
DEPLOY=$(cast send --rpc-url "$RPC" --unlocked --from "$FROM" --json --create "0x$(cat "$DIR/initcode_$TAG.hex")")
ADDR=$(jq -r .contractAddress <<<"$DEPLOY")
CODE_BYTES=$(( ($(cast code --rpc-url "$RPC" "$ADDR" | wc -c) - 3) / 2 ))
CALL=$(cast send --rpc-url "$RPC" --unlocked --from "$FROM" --json --gas-limit 5000000 "$ADDR" "0x$(cat "$DIR/calldata_$TAG.hex")")
STATUS=$(jq -r .status <<<"$CALL")
GAS=$(cast to-dec "$(jq -r .gasUsed <<<"$CALL")")
if cast estimate --rpc-url "$RPC" --from "$FROM" "$ADDR" "0x$(cat "$DIR/calldata_bad_$TAG.hex")" >/dev/null 2>&1; then
  BAD=accepted
else
  BAD=reverted
fi
printf '{"tag":"%s","hardfork":"%s","anvil":"%s","deployed_code_bytes":%s,"deploy_gas":%s,"verify_status":"%s","verify_gas_used":%s,"tampered":"%s"}\n' \
  "$TAG" "$HF" "$(anvil --version | head -1)" "$CODE_BYTES" "$(cast to-dec "$(jq -r .gasUsed <<<"$DEPLOY")")" "$STATUS" "$GAS" "$BAD"
