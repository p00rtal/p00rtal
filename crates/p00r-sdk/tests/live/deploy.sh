# shellcheck shell=bash
# The C1a gate's chain setup as functions, sourced by web/sdk-test/run.sh (roadmap C4). The same
# steps as tests/live/gate.sh, which still has them inline (folding it onto this file is left for
# a later change). Stage: local testing.
#
#   start_anvil PORT WORK       anvil on 127.0.0.1:PORT (chain 31337, 42 dev accounts; a block every
#                               ANVIL_BLOCK_TIME seconds if set; ANVIL_BASE_FEE in wei, default
#                               10,000,000: about the Base test network's); sets ANVIL, RPC.
#                               ANVIL_DISK_FLAGS (default --prune-history 4000): anvil keeps
#                               its last 4,000 states in memory and writes none to
#                               ~/.foundry/anvil/tmp, which it never cleans (an internal record)
#   deploy_escrow WORK [TAG]    LocalFast's stand-in Safes and sim verifier, then Deploy.s.sol with
#                               the local-fast windows and the demo's profile (NO_TOKENOMICS=1, the
#                               closed test token, the Base role); writes WORK/state.json. The light
#                               client's genesis is a placeholder unless DEPLOY_GENESIS_HEIGHT,
#                               _HASH, _ROOT and _CHAINWORK name a real Zcash block (web/app/run-entry.sh)
#   deploy_registry WORK        a TesterRegistry from dev account 9; sets REGISTRY
#
# Needs ROOT (the repo), RPC, and contracts/lib populated (forge-std, openzeppelin-contracts).
# FORGE_LOCK: a lock file to run forge under flock (unset: no lock); FORGE_JOBS (2).
# Nothing leaves 127.0.0.1.

forge_() {
  if [ -n "${FORGE_LOCK:-}" ]; then flock "$FORGE_LOCK" forge "$@"; else forge "$@"; fi
}

start_anvil() {
  local port=$1 work=$2
  RPC=http://127.0.0.1:$port
  if (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then
    echo "port $port is in use" >&2
    return 1
  fi
  # 42 dev accounts: LocalFast uses account 37. Base fee 0.01 gwei, about the Base test network's.
  # ANVIL_BLOCK_TIME: a block every N seconds, so the escrow's time windows pass on their own.
  # ANVIL_DISK_FLAGS: no historical states on disk (anvil leaves them behind: ~780 MB per 4,500
  # blocks); reads more than 4,000 blocks back fail. Set it empty to get anvil's default.
  # Old orphaned state folders from runs before the flag, or anvils started by hand: removed when
  # idle 6 h and no running anvil can own them (about 0.3 s; never fails the gate).
  [ -z "${ROOT:-}" ] || "$ROOT/scripts/dev/anvil-tmp-sweep.sh" --quiet || true
  # shellcheck disable=SC2086
  anvil --host 127.0.0.1 --port "$port" --chain-id 31337 --accounts 42 --base-fee "${ANVIL_BASE_FEE:-10000000}" \
    ${ANVIL_BLOCK_TIME:+--block-time "$ANVIL_BLOCK_TIME"} ${ANVIL_DISK_FLAGS---prune-history 4000} --silent >"$work/anvil.log" 2>&1 &
  ANVIL=$!
  for _ in $(seq 1 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
  [ "$(cast chain-id --rpc-url "$RPC")" = 31337 ] || { echo "anvil did not start" >&2; return 1; }
}

_deploy_get() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

deploy_escrow() {
  local work=$1 tag=${2:-sdk-gate}
  local c=$ROOT/contracts dev0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil's public test account 0 (the deployer)
  local setup=out/deploy/$tag-setup.json state=out/deploy/$tag-state.json
  mkdir -p "$c/out/deploy"
  (cd "$c" && forge_ script script/LocalFast.s.sol:LocalFast --sig "setup(string)" "$setup" \
    --rpc-url "$RPC" --broadcast -j "${FORGE_JOBS:-2}" -q >"$work/setup.log" 2>&1) || { cat "$work/setup.log" >&2; return 1; }
  local s=$c/$setup
  (
    cd "$c"
    set -a
    # The private chain's local-fast parameters: the one params/local-fast.env under infra/.
    local params
    params=$(ls "$ROOT"/infra/*/params/local-fast.env)
    [ "$(printf '%s\n' "$params" | wc -l)" = 1 ] || { echo "expected one local-fast.env under infra/" >&2; exit 1; }
    # shellcheck disable=SC1090
    . "$params"
    # DEPLOY_PARAMS_MORE: an env file read after it, for a run at another block time
    # (web/app/run-speedrun.sh: our chain's 25 s blocks lengthen the backstop, never a window).
    # shellcheck disable=SC1090
    if [ -n "${DEPLOY_PARAMS_MORE:-}" ]; then . "$DEPLOY_PARAMS_MORE"; fi
    set +a
    export NO_TOKENOMICS=1 TZZEC_SUPPLY=210000000000 POW_ROLE=base \
      TREASURY="$(_deploy_get "$s" treasury)" VERIFIER="$(_deploy_get "$s" verifier)" GOVERNANCE="$(_deploy_get "$s" governance)" \
      GRANTS="$(_deploy_get "$s" grants)" WORK_ROOT_PUBLISHER="$(_deploy_get "$s" grants)" \
      GENESIS_HEIGHT="${DEPLOY_GENESIS_HEIGHT:-1000}" GENESIS_CHAINWORK="${DEPLOY_GENESIS_CHAINWORK:-1000000}" \
      GENESIS_HASH="${DEPLOY_GENESIS_HASH:-0x1111111111111111111111111111111111111111111111111111111111111111}" \
      GENESIS_ROOT="${DEPLOY_GENESIS_ROOT:-0x2222222222222222222222222222222222222222222222222222222222222222}" \
      TESTNET_ROOT=0x3333333333333333333333333333333333333333333333333333333333333333 \
      OUT=$state
    forge_ script script/Deploy.s.sol:Deploy --rpc-url "$RPC" --broadcast --slow --unlocked --sender "$dev0" \
      -j "${FORGE_JOBS:-2}" -q >"$work/deploy.log" 2>&1
  ) || { tail -40 "$work/deploy.log" >&2; rm -f "$s" "$c/$state"; return 1; }
  cp "$c/$state" "$work/state.json"
  rm -f "$s" "$c/$state"
}

deploy_registry() {
  local work=$1 c=$ROOT/contracts dev9=0xa0Ee7A142d267C1f36714E4a8F75612F20a79720 # account 9 (deploys the registry)
  REGISTRY=$(cast compute-address "$dev9" --nonce "$(cast nonce "$dev9" --rpc-url "$RPC")" | awk '{print $NF}')
  (cd "$c" && FREEZE_AT=$(($(date +%s) + 30 * 86400)) forge_ script script/DeployRegistry.s.sol:DeployRegistry \
    --rpc-url "$RPC" --broadcast --unlocked --sender "$dev9" -j "${FORGE_JOBS:-2}" -q >"$work/registry.log" 2>&1) ||
    { cat "$work/registry.log" >&2; return 1; }
  [ "$(cast code "$REGISTRY" --rpc-url "$RPC")" != 0x ] || { echo "no registry at $REGISTRY" >&2; return 1; }
}
