#!/usr/bin/env bash
# The bridges' waits, before and after the instant-bridging changes (DECISIONS 2026-12-09;
# an internal record). Stage: local testing.
#
#   web/app/run-waits.sh before|after     N (5) bridge outs and N bridge backs from the CLI
#
# One local stack, as run-entry.sh's: our Zcash chain's consensus with disable_pow, mined by a
# clock with exponential gaps of ZC_BLOCK_SECS (25, NU7's target spacing) on average, as proof of
# work spaces them (seed ZC_SEED); anvil with a block every EVM_BLOCK_SECS (2 s, Base's); the escrow
# and light client from Deploy.s.sol with the chain's real genesis and the local-fast windows. The
# house's real worker roles: poster, executor (the intent endpoint, with the house fronter's
# consent), user (the LP's Lane P entry order), lp (pays exit orders' Lane P receivers from its
# t-address, funded by deshielding the mining key's coinbase notes, as run.sh fund-lps does) and
# fronter. Two CLI wallets: one bridges out (0.005), one bridges back (0.008), at the same time.
#
#   before   main's behaviour before 2026-12-09: the early front after 3 confirmations, the
#            fronter and the LP look only at their rounds (FRONT_WATCH_MS=0, LP_WATCH_MS=0), and
#            LP_PERIOD (300 s, box C's) paces every exit order
#   after    the early front at 0 confirmations (our house-mined chain only), the fronter's watch
#            of its offers and their payments (1 s), the LP's watch of new exit orders (2 s), and
#            LP_PERIOD for the house's own lockers only (LP_PACED_LOCKERS)
#
# Waits, per run (from the CLI's own lines, stamped as they print):
#   bridge back: from "paid" (the payment accepted by our chain) to "test zZEC received"
#   bridge out:  from the command's start (signing) to "shielded ZEC arrived" (mined and
#                scanned), with the parts: the order mined, the fill reserved, the LP's payment
#                sent (its own log line), arrived; "seen" = the LP's payment sent + one look
#                (ZC_POLL), what a mempool display would show
# Results: RESULTS (default sim/out/waits/<mode>-<stamp>.json) and a table. Nothing leaves
# 127.0.0.1. Local, so no Tor round trips: the box adds them (the model's 6-12 s an EVM step).
#
# Env: N (5), ZC_BLOCK_SECS (25), ZC_SEED (29), EVM_BLOCK_SECS (2), ZC_POLL (2), LP_PERIOD (300),
# WORKER (crates/p00r-worker/target-box/release/p00r-worker), P00R (crates/p00r-cli/target/release/p00r),
# ZTOOLS (the repo whose infra/zcash-private has the built zcbridge, zminer and the zweb house:
# default this one), CONTRACTS_ROOT (a root whose contracts/ deploys: see FORGE_* below), ports
# WEB_PORT (18804), ANVIL_PORT (18601), INTENT_PORT (18606), BRIDGE_PORT (28968), ZC_RPC (28962),
# ZC_GRPC (28967), ZC_LWD (28997), ZFAST_NAME (waits), ZC_KEEP=1 (leave the chain up), ZCBRIDGE
# (the bridge binary, default ZTOOLS's; it needs /zc/v1/mempool for the bridge out's "seen").
# Forge runs only through FORGE_WRAP (a command prefix, e.g. ops/forge-slot.sh timeout 1800) and
# with FOUNDRY_SRC/TEST/SCRIPT set to an empty directory, so only Deploy.s.sol's and
# LocalFast.s.sol's own imports are compiled (never a STARK verifier).
set -euo pipefail

MODE=${1:?usage: run-waits.sh before|after}
case "$MODE" in before | after) ;; *) echo "usage: run-waits.sh before|after" >&2; exit 2 ;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
ROOT=${CONTRACTS_ROOT:-$REPO}
ZT=${ZTOOLS:-$REPO}
ZP=$ZT/infra/zcash-private
N=${N:-5}
BLOCK_SECS=${ZC_BLOCK_SECS:-25}
EVM_BLOCK=${EVM_BLOCK_SECS:-2}
POLL=${ZC_POLL:-2}
LP_PERIOD=${LP_PERIOD:-300}
W=${WORKER:-$REPO/crates/p00r-worker/target-box/release/p00r-worker}
P=${P00R:-$REPO/crates/p00r-cli/target/release/p00r}
WEB_PORT=${WEB_PORT:-18804}
INTENT_PORT=${INTENT_PORT:-18606}
BRIDGE_PORT=${BRIDGE_PORT:-28968}
export ZFAST_NAME=${ZFAST_NAME:-waits} ZC_RPC=${ZC_RPC:-28962} ZC_GRPC=${ZC_GRPC:-28967} ZC_LWD=${ZC_LWD:-28997}
ZRPC=http://127.0.0.1:$ZC_RPC
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
RESULTS=${RESULTS:-$REPO/sim/out/waits/$MODE-$STAMP.json}
[ -x "$W" ] || { echo "no worker at $W (infra/private-testnet/build-worker-box.sh builds it)" >&2; exit 1; }
[ -x "$P" ] || { echo "no p00r CLI at $P (cargo build --release in crates/p00r-cli)" >&2; exit 1; }
[ -z "$(pgrep -x anvil || true)" ] || { echo "an anvil is running: one at a time" >&2; exit 1; }
WORK=$(mktemp -d)
chmod 700 "$WORK"
HOUSE_KEY=$ZP/state/$ZFAST_NAME/keys/house.mnemonic
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$REPO/crates/p00r-sdk/tests/live/deploy.sh"
ROOT=${CONTRACTS_ROOT:-$REPO} # deploy.sh reads ROOT/contracts and ROOT/infra

ANVIL= SERVE= BRIDGE= CLOCK= STARTED= WORKERS=() JOBS=()
cleanup() {
  for p in "${JOBS[@]}" $SERVE $CLOCK "${WORKERS[@]}" $BRIDGE $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  mkdir -p "$(dirname "$RESULTS")"
  cp -r "$WORK/logs" "$(dirname "$RESULTS")/logs-$MODE-$STAMP" 2>/dev/null || true
  if [ -n "$STARTED" ] && [ "${ZC_KEEP:-0}" != 1 ]; then "$ZP/bench/fast.sh" down; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
mkdir -p "$WORK/logs" "$WORK/keys" "$WORK/receivers" "$WORK/visitor-receivers" "$WORK/site/app"
chmod 700 "$WORK/keys"
field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[k]
print(d)' "$1"; }
zr() { curl -sf -m 60 -H 'content-type: application/json' --data-binary "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "$ZRPC" | field result; }
say() { echo "$(date -u +%H:%M:%S) $*"; }
printf '{"activation_heights": {"canopy": 1, "nu5": 2, "nu6": 2, "nu6_1": 2, "nu6_2": 2, "nu6_3": 2, "nu7": 2}}\n' >"$WORK/heights.json"
ZENV=(ZEBRA_RPC="$ZRPC" ZCASH_POW=skip ZCASH_NETWORK=p00rpriv ZCASH_HEIGHTS_FILE="$WORK/heights.json" PRIVACY=off ALLOW_CLEARNET=1)

say "== Zcash: the fast local chain, the mining key a zseed key the worker can deshield from"
if ! podman pod exists "p00r-z$ZFAST_NAME-seed" 2>/dev/null; then
  # The mining key: a worker key file whose 24 words are the miner's mnemonic (the same ZIP 32
  # account 0), so `zsweep` can move its coinbase notes to the LP's t-address.
  mkdir -p "$ZP/state/$ZFAST_NAME/keys" && chmod 700 "$ZP/state" "$ZP/state/$ZFAST_NAME" "$ZP/state/$ZFAST_NAME/keys"
  if [ ! -f "$ZP/state/$ZFAST_NAME/keys/mine.zseed" ]; then
    env "${ZENV[@]}" "$W" zkeygen "$ZP/state/$ZFAST_NAME/keys/mine.zseed" >/dev/null
    env "${ZENV[@]}" "$W" zwords "$ZP/state/$ZFAST_NAME/keys/mine.zseed" --confirm 2>/dev/null |
      python3 -I -c 'import sys,re
words=[l for l in sys.stdin.read().split("\n") if re.fullmatch(r"(?:\s*\d+[.:)]?\s*)?[a-z]+(?:\s+(?:\d+[.:)]?\s*)?[a-z]+){23}\s*",l)]
assert words, "no 24-word line from zwords"
print(" ".join(w for w in words[0].split() if w.isalpha()))' >"$HOUSE_KEY"
    chmod 600 "$HOUSE_KEY"
  fi
  LIGHTD=both "$ZP/bench/fast.sh" up
  STARTED=1
fi
"$ZP/bench/fast.sh" mine 3
"${ZCBRIDGE:-$ZP/zcbridge/target/release/p00r-zcbridge}" --listen "127.0.0.1:$BRIDGE_PORT" --upstream "http://127.0.0.1:$ZC_GRPC" --second "http://127.0.0.1:$ZC_LWD" 2>"$WORK/logs/bridge.log" &
BRIDGE=$!
B=http://127.0.0.1:$BRIDGE_PORT
HOUSE=$ZT/crates/p00r-zweb/target/release/examples/house
[ -x "$HOUSE" ] || { echo "no zweb house at $HOUSE" >&2; exit 1; }
# Coinbase notes mature after 100 blocks: 130 now, so the LP's sweep and the visitor's ZEC have notes.
"$ZP/bench/fast.sh" mine 130
H0=$(zr getblockcount)
GH_HASH=0x$(zr getblockhash "[$H0]")
GH_ROOT=0x$(zr z_gettreestate "[\"$H0\"]" | python3 -I -c 'import ast,sys; print(ast.literal_eval(sys.stdin.read())["ironwood"]["commitments"]["finalRoot"])')
GH_WORK=$(env "${ZENV[@]}" "$W" chainwork "$H0" | tail -1)
say "genesis for the light client: height $H0"

say "== contracts: anvil (a block every $EVM_BLOCK s) and the escrow"
ANVIL_BLOCK_TIME=$EVM_BLOCK ANVIL_BASE_FEE=7 start_anvil "${ANVIL_PORT:-18601}" "$WORK" || exit 1
mkdir -p "$WORK/forge-shim" "$ROOT/contracts/none" # none: an empty src, test and script set
REAL_FORGE=$(command -v forge)
printf '#!/usr/bin/env bash\nexec %s %q "$@"\n' "${FORGE_WRAP:?FORGE_WRAP: a command prefix for forge (ops/forge-slot.sh timeout 1800)}" "$REAL_FORGE" >"$WORK/forge-shim/forge"
chmod +x "$WORK/forge-shim/forge"
PATH="$WORK/forge-shim:$PATH" FOUNDRY_SRC=none FOUNDRY_TEST=none FOUNDRY_SCRIPT=none \
  DEPLOY_GENESIS_HEIGHT=$H0 DEPLOY_GENESIS_HASH=$GH_HASH DEPLOY_GENESIS_ROOT=$GH_ROOT DEPLOY_GENESIS_CHAINWORK=$GH_WORK \
  deploy_escrow "$WORK" waits
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
acct() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[int(sys.argv[2])])' "$WORK/accounts.json" "$1"; }
ZZEC=$(field zzec <"$WORK/state.json")
DEPLOYER=$(field deployer <"$WORK/state.json")
# The house's roles (anvil dev accounts): entry LP 3, executor 4, poster 5, fronter 6, exit LP 8.
for i in 3 4 5 6 8; do
  cast send --unlocked --from "$DEPLOYER" --rpc-url "$RPC" "$ZZEC" "transfer(address,uint256)" "$(acct $i)" 10000000000 >/dev/null
done

say "== the two visitors' keys; the back visitor's shielded test ZEC (before the sweep takes the mining key's notes)"
export P00R_LOCAL=1 XDG_DATA_HOME=$WORK/xdg
SITE=http://127.0.0.1:$WEB_PORT
cli() { "$P" --base "$SITE" "$@"; }
for v in out back; do
  cli --json words new --show >"$WORK/keys/$v.json" 2>/dev/null
  chmod 600 "$WORK/keys/$v.json"
  field words <"$WORK/keys/$v.json" >"$WORK/keys/$v.words"
  chmod 600 "$WORK/keys/$v.words"
done
EVM_OUT=$(field evm <"$WORK/keys/out.json")
UA_BACK=$(field zec <"$WORK/keys/back.json")
for _ in 1 2 3; do "$HOUSE" pay "$HOUSE_KEY" "$B" "$UA_BACK" 5000000 >"$WORK/logs/house-pay.json" 2>>"$WORK/logs/house-pay.err" && break; sleep 30; done
"$ZP/bench/fast.sh" mine 1
say "visitor back: 0.05 shielded test ZEC at ${UA_BACK:0:20}... (one note; each payment's change is mined before the next)"

say "== the exit LP's test ZEC: the mining key's coinbase notes deshielded to its t-address"
# zkeygen prints the new key's t-address (its last line).
LP_TADDR=$(env "${ZENV[@]}" "$W" zkeygen "$WORK/keys/exitlp.zseed" | tail -1)
[[ "$LP_TADDR" == tm* ]] || { echo "no t-address for the exit LP" >&2; exit 1; }
for i in $(seq 1 10); do
  env "${ZENV[@]}" ZCASH_KEY_FILE="$ZP/state/$ZFAST_NAME/keys/mine.zseed" ZSYNC_DIR="$WORK/zsync" \
    ZCASH_LIGHT_SERVERS="http://127.0.0.1:$ZC_GRPC,http://127.0.0.1:$ZC_LWD" \
    "$W" zsweep --to "$LP_TADDR" --spendable >"$WORK/logs/zsweep.log" 2>&1 && break
  [ "$i" = 10 ] && { tail -5 "$WORK/logs/zsweep.log" >&2; exit 1; }
  sleep 5
done
"$ZP/bench/fast.sh" mine 2
say "the exit LP holds $(zr getaddressbalance "[{\"addresses\":[\"$LP_TADDR\"]}]" | python3 -I -c 'import ast,sys; print(ast.literal_eval(sys.stdin.read())["balance"])') zat"

say "== the house's workers ($MODE)"
env "${ZENV[@]}" "$W" zkeygen "$WORK/keys/lp.zseed" >/dev/null
worker() { # worker <role> <name> <account> [VAR=value …]
  local role=$1 name=$2 acct=$3
  shift 3
  env -i PATH="$PATH" HOME="$HOME" "${ZENV[@]}" "EVM_RPC=$RPC" STATE="$WORK/state.json" NAME="$name" ACCOUNT="$acct" \
    RECEIVERS="$WORK/receivers" LP_DATA="$WORK/lpdata/$name" DISPUTES="$WORK/disputes" INTERVAL=5 TX_TIMEOUT=20 \
    INTENTS="$WORK/intents" FRONT_OFFERS="$WORK/fronts" KITS="$WORK/kits" ZCASH_BLOCK_SECS="$BLOCK_SECS" \
    RESPOND_COMMIT_SECS=6 CHALLENGE_COMMIT_SECS=4 "$@" "$W" "$role" >"$WORK/logs/$name.log" 2>&1 &
  WORKERS+=($!)
}
SEAL_PUB=$(INTENT_SEAL_KEY="$WORK/keys/intent-seal.key" "$W" seal-key intent | tail -1 | field public)
pw=$WORK/keys/executor.pw
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$pw"
chmod 600 "$pw"
cast wallet import executor --keystore-dir "$WORK/keys" --unsafe-password "$(cat "$pw")" \
  --private-key "$(cast wallet private-key "test test test test test test test test test test test junk" 4)" >/dev/null
env "${ZENV[@]}" KEYSTORE_PASSWORD_FILE="$pw" "$W" keystore-upgrade "$WORK/keys/executor" >/dev/null
if [ "$MODE" = before ]; then
  mode_front=(FRONT_EARLY_CONFS=3 FRONT_WATCH_MS=0)
  mode_lp=(LP_WATCH_MS=0)
  EARLY=3
else
  mode_front=(FRONT_EARLY_CONFS=0 FRONT_WATCH_MS=1000)
  # The house's own lockers (here: none of the run's; account 9 stands for the house user).
  mode_lp=(LP_WATCH_MS=2000 LP_PACED_LOCKERS="$(acct 9)")
  EARLY=0
fi
worker poster poster 5 MIN_STEP=1
worker executor executor 4 INTENT_LISTEN="127.0.0.1:$INTENT_PORT" MAX_FEE_GWEI=0.000000014 INTENT_SEAL_KEY="$WORK/keys/intent-seal.key" \
  INTENT_FRONTER="$(acct 6)" KEYSTORE="$WORK/keys/executor" KEYSTORE_PASSWORD_FILE="$pw" RECEIVERS="$WORK/visitor-receivers"
worker user lp 3 DIRECTION=1 ORDER_LANES=P ORDER_ZAT=10000000 ORDER_MIN_FILL=500000 ORDER_PERIOD=3600 ORDER_TTL=3600 \
  FAUCET=0 POOL_FUND_ZAT=0 RECEIVER_KEY_FILE="$WORK/keys/lp.zseed"
worker lp exitlp 8 ZCASH_KEY_FILE="$WORK/keys/exitlp.zseed" ZCASH_MIN_CONF=1 RECEIVERS="$WORK/exitlp-receivers" RECEIVERS_ALSO="$WORK/visitor-receivers" \
  LP_MIN_FILL=25000 LP_MAX_FILL=1000000 LP_PERIOD="$LP_PERIOD" FAUCET=0 "${mode_lp[@]}"
worker fronter fronter 6 "${mode_front[@]}"

python3 -I - "$ZP/bench/fast.sh" "$BLOCK_SECS" "${ZC_SEED:-29}" >"$WORK/logs/clock.log" 2>&1 <<'EOF' &
import random, subprocess, sys, time
fast, secs, seed = sys.argv[1], float(sys.argv[2]), int(sys.argv[3])
rng = random.Random(seed)
t = time.time()
while True:
    t += rng.expovariate(1 / secs)
    time.sleep(max(0.0, t - time.time()))
    subprocess.run([fast, "mine", "1"], check=False, stdout=subprocess.DEVNULL)
    print(f"{time.time():.1f} block", flush=True)
EOF
CLOCK=$!
for i in $(seq 1 300); do
  if [ -n "$(ls "$WORK/receivers" 2>/dev/null)" ] && grep -q "open offer" "$WORK/logs/lp.log" && grep -qi "final" "$WORK/logs/poster.log"; then break; fi
  [ "$i" = 300 ] && { echo "the house did not start (logs: $WORK/logs)" >&2; tail -n 5 "$WORK"/logs/*.log >&2; exit 1; }
  sleep 2
done
say "the house is up: the entry order open, a checkpoint final"

say "== the site and the two visitors"
python3 -I - "$WORK/state.json" "$WORK/accounts.json" "$WORK/site/app/config.json" "$SEAL_PUB" "$EARLY" "$POLL" <<'EOF'
import json, sys
st, accts = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
cfg = {"chainId": st["chainId"], "network": "a local anvil chain", "stage": "local testing", "transport": "http", "sealKey": sys.argv[4],
       "escrow": st["escrow"], "zzec": st["zzec"], "lightClient": st["lightClient"], "fromBlock": 0,
       "tokenName": "Test zZEC (unbacked testnet)",
       "house": {"faucet": st["deployer"], "lp": accts[3], "executor": accts[4], "poster": accts[5], "fronter": accts[6]},
       "zc": True, "zcPoll": int(sys.argv[6]), "receivers": True, "earlyConfs": int(sys.argv[5])}
json.dump(cfg, open(sys.argv[3], "w"), indent=1)
EOF
# serve.py reads the page's policy from index.html; the CLI needs only config.json and the routes.
cp "$HERE/index.html" "$WORK/site/app/index.html"
python3 -I "$HERE/serve.py" "$WORK/site" "$WEB_PORT" "${RPC##*:}" --intent "$INTENT_PORT" --zc "$BRIDGE_PORT" --receivers "$WORK/receivers" >"$WORK/logs/serve.log" 2>&1 &
SERVE=$!
for i in $(seq 1 30); do curl -sf -m 2 "http://127.0.0.1:$WEB_PORT/app/config.json" >/dev/null && break
  [ "$i" = 30 ] && { echo "the site did not start" >&2; tail -5 "$WORK/logs/serve.log" >&2; exit 1; }; sleep 1; done
cast send --unlocked --from "$DEPLOYER" --rpc-url "$RPC" "$ZZEC" "transfer(address,uint256)" "$EVM_OUT" 10000000 >/dev/null
say "visitor out: 0.1 test zZEC at $EVM_OUT"

# Each CLI line stamped with the wall clock as it prints.
stamped() { python3 -I -u -c 'import sys,time
for l in sys.stdin:
    sys.stdout.write(f"{time.time():.2f} {l}"); sys.stdout.flush()'; }
outs() {
  for i in $(seq 1 "$N"); do
    echo "$(date +%s.%N) START out $i" >>"$WORK/logs/out.log"
    cli --words-file "$WORK/keys/out.words" --yes --max-wait 1800 bridge out 0.005 2>&1 | stamped >>"$WORK/logs/out.log" || true
    echo "$(date +%s.%N) END out $i" >>"$WORK/logs/out.log"
  done
}
backs() {
  for i in $(seq 1 "$N"); do
    # The change of the last payment is spendable only once mined and scanned: a block, then a look.
    echo "$(date +%s.%N) START back $i" >>"$WORK/logs/back.log"
    cli --words-file "$WORK/keys/back.words" --yes bridge back 0.008 2>&1 | stamped >>"$WORK/logs/back.log" || true
    echo "$(date +%s.%N) END back $i" >>"$WORK/logs/back.log"
    sleep 30
  done
}
sleep 60 # the visitor's coins mined and the LP's float confirmed
outs &
JOBS+=($!)
backs &
JOBS+=($!)
for j in "${JOBS[@]}"; do wait "$j" || true; done
JOBS=()

say "== results ($MODE)"
mkdir -p "$(dirname "$RESULTS")"
python3 -I "$HERE/waits-results.py" "$WORK/logs" "$MODE" "$POLL" "$BLOCK_SECS" "$RESULTS"
