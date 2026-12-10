#!/usr/bin/env bash
# The L-29 gate (roadmap W7): a speedrun of the whole proof of concept in one browser tab, at our
# Zcash chain's real block time. Stage: local testing.
#
#   web/app/run-speedrun.sh        build, start everything once, then RUNS (3) fresh tabs, each
#                                  timed step by step; a table per run and the medians
#
# One fresh Firefox tab (headless, Marionette; ?auto=speedrun) clicks through the tour as a fast
# visitor would. Each step is timed in the tab from its first click to its result shown there:
#
#   keys           make the 24 words, choose the tab key, write the words down (a fixed allowance
#                  of WORDS_SECS, 45 s: a human copying 24 words), the save check (two words)
#   faucet         test zZEC to the tab's EVM address (the gate pays when the tab asks: the
#                  stand-in for redeeming a faucet code, B3; the page has no code box yet)
#   bridge out     lock test zZEC in an exit order (Permit + OpenIntent through the house executor),
#                  then receive shielded test ZEC (the gate's house pays the tab's address once the
#                  order is open: the stand-in for the exit's LP, since the page's exit receiver is
#                  a Lane T stand-in here, app.js laneP); done when the tab's wallet holds a spendable note
#   bridge back    the joined entry (W5): reserve, pay the LP from the tab, mined, then (W7b, the
#                  proof of concept's early fronting) the house fronter's test zZEC in the tab after
#                  EARLY_CONFS (3) confirmations of the payment on its node, before any proof; the
#                  tab proves Lane P later and hands the kit, or the house proves. EARLY_CONFS=0:
#                  a final checkpoint deep enough, the Lane P proof in the tab, the sponsor's
#                  claim, then the front (W7). The pool steps and the swap run while it waits;
#                  the total is the tour's wall clock (the steps' sum is printed too)
#   pool deposit   open the pools view, deposit test zZEC (the house pool relayer sends it), the
#                  note spendable in the tab once read (the hash-based pool's roots are eager)
#   pool transfer  a private transfer (a STARK proven in the tab) to a second pool wallet
#   pool withdrawal  a withdrawal (a STARK proven in the tab) to the tab's EVM address
#   swap           a quote from the house swap desk, test zZEC to the house by a private transfer,
#                  test USD back by the house's private transfer, folded
#
# The set-up is the five web gates' in one: run-entry.sh's Zcash side and escrow (the fast local
# chain: p00rpriv's consensus with disable_pow, mined by a clock at ZC_BLOCK_SECS = 25, our
# chain's NU7 target spacing, infra/zcash-private README; the light-server bridge with its
# cross-check; the escrow and light client with the chain's real genesis and the local-fast
# windows and depths, unchanged), run-pool.sh's and run-swap.sh's pool, test feeds and swap desk
# on the same anvil, whose blocks come every EVM_BLOCK_SECS = 2 s (Base's). The pool's tzZEC is
# the escrow's test zZEC, so what the tab bridges back it can deposit. The house's real worker
# roles: poster, executor, user (the LP's Lane P entry order), fronter; pool-relayer (no fold keeper:
# the pool's roots are eager), swap-desk. The gate passes only if every run's total is at most 300 s.
#
# Env: RUNS (3), WORDS_SECS (45), ZC_BLOCK_SECS (25), ZC_BLOCK_DIST (fixed | exp: proof-of-work's
# exponential spacing with that mean, seeded by ZC_SEED), EVM_BLOCK_SECS (2), FOLD_POLL_SECS (15),
# FOLD_EVERY_SECS (180), FOLD_BURST (12), ZC_POLL (unset: the page's default, as on the demo),
# FOLD_POLL_SECS is 3 since W7b (the keeper's default, not the 15 above), POSTER_MIN_STEP (1 at the local-fast windows; with SPEED_PARAMS the poster's default, 3), HOUSE_INTERVAL (5: seconds between the house roles' rounds, the house default since W7b), EARLY_CONFS (3; 0 = no early fronting), RPC_COUNT (1: the house's chain reads counted per role through a counting proxy, printed at the end), SPEED_PARAMS (an env file of other escrow windows), READY_SECS (600: the house's start), TAB_SECS (2400: one tour), WEB_PORT (18794), MARIONETTE_PORT (18795),
# ZFAST_NAME (speed: the Zcash chain's pods and state; another name runs beside another gate), ANVIL_PORT (18591), INTENT_PORT (18596), RELAY_PORT (18597), DESK_PORT (18598), BRIDGE_PORT
# (28958), ZC_RPC (28952), ZC_GRPC (28957), ZC_LWD (28987), ZC_KEEP=1 (leave the chain up),
# WASI_SDK, CARGO_JOBS (4), FORGE_LOCK, FORGE_JOBS (2), RESULTS (a file the runs' JSON lines are
# copied to). Nothing leaves 127.0.0.1.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SDKW=$ROOT/crates/p00r-sdk-wasm
ZWEB=$ROOT/crates/p00r-zweb
POOLW=$ROOT/crates/p00r-pool-wasm
ZP=$ROOT/infra/zcash-private
WK=$ROOT/crates/p00r-worker
C=$ROOT/contracts
RUNS=${RUNS:-3}
WORDS_SECS=${WORDS_SECS:-45}
BLOCK_SECS=${ZC_BLOCK_SECS:-25}
BLOCK_DIST=${ZC_BLOCK_DIST:-fixed}
EVM_BLOCK=${EVM_BLOCK_SECS:-2}
FOLD_POLL=${FOLD_POLL_SECS:-3}
EARLY=${EARLY_CONFS:-3}
FOLD_EVERY=${FOLD_EVERY_SECS:-180}
FOLD_BURST=${FOLD_BURST:-12}
unset FOLD_EVERY_SECS # the keeper's alone: the relayer refuses to start with it set
WEB_PORT=${WEB_PORT:-18794}
MN_PORT=${MARIONETTE_PORT:-18795}
INTENT_PORT=${INTENT_PORT:-18596}
RELAY_PORT=${RELAY_PORT:-18597}
DESK_PORT=${DESK_PORT:-18598}
BRIDGE_PORT=${BRIDGE_PORT:-28958}
export ZFAST_NAME=${ZFAST_NAME:-speed} ZC_RPC=${ZC_RPC:-28952} ZC_GRPC=${ZC_GRPC:-28957} ZC_LWD=${ZC_LWD:-28987}
ZRPC=http://127.0.0.1:$ZC_RPC
PAY=100000000          # the exit's LP stand-in pays the amount the tab locked; this only if the tab names none
FAUCET_ZAT=100000000   # the faucet code's stand-in pays 1 test zZEC
WASI=${WASI_SDK:-$HOME/.local/opt/wasi-sdk-34.0-x86_64-linux}
J=${CARGO_JOBS:-4}
WORK=$(mktemp -d)
chmod 700 "$WORK"
HOUSE_KEY=$ZP/state/$ZFAST_NAME/keys/house.mnemonic
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL= FF= SERVE= BRIDGE= MN= CLOCK= STARTED= COUNTER= WORKERS=()
cleanup() {
  for p in $MN $FF $SERVE $CLOCK "${WORKERS[@]}" $COUNTER $BRIDGE $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ -n "${RESULTS:-}" ]; then cat "$WORK"/run-*.jsonl >"$RESULTS" 2>/dev/null || true; fi
  if [ -n "$STARTED" ] && [ "${ZC_KEEP:-0}" != 1 ]; then "$ZP/bench/fast.sh" down; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
T0=$(date +%s)
stamp() { echo "[$(($(date +%s) - T0)) s] $*"; }
field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[k]
print(d)' "$1"; }
zr() { curl -sf -m 60 -H 'content-type: application/json' --data-binary "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "$ZRPC" | field result; }
# A shared machine: let other builds finish before each of ours (by PID, never by pattern).
wait_builds() { for p in $(pgrep -x forge) $(pgrep -x cargo) $(pgrep -x rustc); do tail --pid="$p" -f /dev/null; done; }

stamp "== build"
[ -x "$WASI/bin/clang" ] || { echo "no wasm32 clang at $WASI (set WASI_SDK)" >&2; exit 1; }
wait_builds
"$SDKW/build.sh" "$WORK/pkg" >/dev/null
wait_builds
"$POOLW/build.sh" "$WORK/pool" >/dev/null
wait_builds
(
  cd "$ZWEB"
  export RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rustc --remap-path-prefix=$ROOT=/p00rtal"
  CC_wasm32_unknown_unknown=$WASI/bin/clang AR_wasm32_unknown_unknown=$WASI/bin/llvm-ar \
    cargo build -q --locked -j "$J" --release --target wasm32-unknown-unknown
)
wasm-bindgen --target web --out-dir "$WORK/zweb" "$ZWEB/target/wasm32-unknown-unknown/release/p00r_zweb.wasm"
if grep -q -a -e "$HOME" "$WORK/zweb/p00r_zweb_bg.wasm"; then echo "a host path is in p00r_zweb_bg.wasm" >&2; exit 1; fi
wait_builds
(cd "$ZWEB" && cargo build -q --locked -j "$J" --release --example house)
HOUSE=$ZWEB/target/release/examples/house
wait_builds
(cd "$ZP/zcbridge" && cargo build -q --locked -j "$J" --release)
wait_builds
(cd "$ZP/zminer" && cargo build -q --locked -j "$J" --release)
wait_builds
(cd "$WK" && cargo build -q --locked -j "$J" --release --features simwallet)
W=$WK/target/release/p00r-worker
wait_builds
(cd "$POOLW" && cargo build -q --release --locked -j "$J" --bin pool-house)
HELPER=$POOLW/target/release/pool-house

stamp "== Zcash: the fast local chain (p00rpriv's consensus, disable_pow), its own pods"
if ! podman pod exists "p00r-z$ZFAST_NAME-seed" 2>/dev/null; then
  LIGHTD=both "$ZP/bench/fast.sh" up
  STARTED=1
fi
"$ZP/bench/fast.sh" mine 33 # past NU7 (height 2), and the house's coinbase notes spendable
"$ZP/zcbridge/target/release/p00r-zcbridge" --listen "127.0.0.1:$BRIDGE_PORT" --upstream "http://127.0.0.1:$ZC_GRPC" --second "http://127.0.0.1:$ZC_LWD" 2>"$WORK/bridge.log" &
BRIDGE=$!
B=http://127.0.0.1:$BRIDGE_PORT
H0=$(zr getblockcount)
GH_HASH=0x$(zr getblockhash "[$H0]")
GH_ROOT=0x$(zr z_gettreestate "[\"$H0\"]" | python3 -I -c 'import ast,sys; print(ast.literal_eval(sys.stdin.read())["ironwood"]["commitments"]["finalRoot"])')
printf '{"activation_heights": {"canopy": 1, "nu5": 2, "nu6": 2, "nu6_1": 2, "nu6_2": 2, "nu6_3": 2, "nu7": 2}}\n' >"$WORK/heights.json"
ZENV=(ZEBRA_RPC="$ZRPC" ZCASH_POW=skip ZCASH_NETWORK=p00rpriv ZCASH_HEIGHTS_FILE="$WORK/heights.json" PRIVACY=off ALLOW_CLEARNET=1)
GH_WORK=$(env "${ZENV[@]}" "$W" chainwork "$H0" | tail -1)

stamp "== contracts: anvil (automine for the set-up, then a block every $EVM_BLOCK s), the escrow, the pool, the feeds"
ANVIL_BASE_FEE=7 start_anvil "${ANVIL_PORT:-18591}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
# The local-fast windows and depths as they are; only the block time the escrow reckons with is
# our chain's, and the fill backstop is lengthened (never shortened) to a day: local-fast's 360 s
# is below Deploy.s.sol's timing minimum at 25 s blocks, and would close a fill's claims before
# a 25 s chain can anchor it.
printf 'ZCASH_BLOCK_SECONDS=%s\nFILL_BACKSTOP_DELAY=86400\n' "$BLOCK_SECS" >"$WORK/params-more.env"
# SPEED_PARAMS: an env file of other windows (the proof of concept's, for a measurement of its
# real entry), read last.
if [ -n "${SPEED_PARAMS:-}" ]; then cat "$SPEED_PARAMS" >>"$WORK/params-more.env"; fi
DEPLOY_PARAMS_MORE=$WORK/params-more.env \
DEPLOY_GENESIS_HEIGHT=$H0 DEPLOY_GENESIS_HASH=$GH_HASH DEPLOY_GENESIS_ROOT=$GH_ROOT DEPLOY_GENESIS_CHAINWORK=$GH_WORK \
  deploy_escrow "$WORK" app-w7
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
acct() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[int(sys.argv[2])])' "$WORK/accounts.json" "$1"; }
ZZEC=$(field zzec <"$WORK/state.json")
DEV0=$(field deployer <"$WORK/state.json")
for i in 3 4 5 6; do
  cast send --unlocked --from "$DEV0" --rpc-url "$RPC" "$ZZEC" "transfer(address,uint256)" "$(acct $i)" 10000000000 >/dev/null
done
create() { # create <contract> <args...>: deploys from DEV0, prints the address
  (cd "$C" && forge_ create "$1" --rpc-url "$RPC" --unlocked --from "$DEV0" --broadcast -j "${FORGE_JOBS:-2}" --constructor-args "${@:2}" 2>>"$WORK/create.log") |
    awk '/Deployed to:/ {print $3}'
}
PUSD=$(create src/TestAsset.sol:TestAsset "p00rtal test USD (no value)" pUSD 6 "$DEV0" 1000000000000)
PBTC=$(create src/TestAsset.sol:TestAsset "p00rtal test BTC (no value)" pBTC 8 "$DEV0" 1000000000)
PETH=$(create src/TestAsset.sol:TestAsset "p00rtal test ETH (no value)" pETH 18 "$DEV0" 600000000000000000000)
FETH=$(create test/mocks/TestPriceFeed.sol:TestPriceFeed 8 "ETH / USD")
FBTC=$(create test/mocks/TestPriceFeed.sol:TestPriceFeed 8 "BTC / USD")
FZEC=$(create test/mocks/TestPriceFeed.sol:TestPriceFeed 8 "ZEC / USD (configured test price)")
for t in "$PUSD" "$PBTC" "$PETH" "$FETH" "$FBTC" "$FZEC"; do [ -n "$t" ] || { cat "$WORK/create.log" >&2; exit 1; }; done
for t in "$PUSD" "$PBTC" "$PETH"; do
  cap=$(cast call "$t" "mintCap()(uint256)" --rpc-url "$RPC" | awk '{print $1}')
  cast send "$t" "mint(address,uint256)" "$DEV0" "$cap" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
done
push() { cast send "$1" "pushNow(int256)" "$2" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null; }
feeds() { push "$FETH" 165666000000; push "$FBTC" 5937999000000; push "$FZEC" 82834000000; } # run-swap.sh's test prices
feeds
OUT=out/deploy/pool-w7-$$.json
mkdir -p "$C/out/deploy"
# The hash-based pool (PQ13): the 84532 deploy's script with a DepositRelay, no Groth16 pool.
lock=()
[ -n "${FORGE_LOCK:-}" ] && lock=(flock "$FORGE_LOCK")
(
  cd "$C"
  POOLV2_TOKENS="$ZZEC,$PUSD,$PBTC,$PETH" POOLV2_DEPOSIT_CAPS=10000000000,1000000000000,1000000000,600000000000000000000 \
    POOLV2_CAPS=210000000000,20000000000000,10000000000,5000000000000000000000 POOLV2_DEPOSIT_RELAY=1 POOLV2_OUT=$OUT \
    timeout 600 "${lock[@]}" forge script script/private/DeployPoolV2.s.sol:DeployPoolV2 --rpc-url "$RPC" --broadcast --slow --unlocked \
    --sender "$DEV0" -j "${FORGE_JOBS:-2}" >"$WORK/pool-deploy.log" 2>&1
) || { tail -30 "$WORK/pool-deploy.log" >&2; exit 1; }
mv "$C/$OUT" "$WORK/pool.json"
RELAYER=$(acct 10)
PRICES="$ZZEC=10000000000,$PUSD=1666666667,$PBTC=1666667,$PETH=1000000000000000000"
python3 -I - "$WORK/pool.json" "$C/broadcast/DeployPoolV2.s.sol/31337/run-latest.json" "$RELAYER" "$DEV0" \
  "$ZZEC" "$PUSD" "$PBTC" "$PETH" >"$WORK/poolcfg.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
receipts = json.load(open(sys.argv[2]))["receipts"]
born = [r["blockNumber"] for r in receipts if (r.get("contractAddress") or "").lower() == d["pool"].lower()]
if len(born) != 1:
    sys.exit(f"the pool's deploy receipt is not in {sys.argv[2]}")
frm = int(born[0], 16) if isinstance(born[0], str) else int(born[0])
relayer, funder, *tokens = sys.argv[3:]
# The tour deposits 0.3 test zZEC, sends 30% of it, withdraws 20%, and swaps 0.05 for test USD.
meta = [("Test zZEC (unbacked testnet)", "tzZEC", 8, 30000000), ("p00rtal test USD (no value)", "pUSD", 6, 100000000),
        ("p00rtal test BTC (no value)", "pBTC", 8, 1000000), ("p00rtal test ETH (no value)", "pETH", 18, 500000000000000000)]
assets = [{"id": i + 1, "name": n, "symbol": s, "decimals": dec, "token": t, "try": str(tr)} for i, ((n, s, dec, tr), t) in enumerate(zip(meta, tokens))]
print(json.dumps({"address": d["pool"], "depositRelay": d["depositRelay"], "verifier": d["verifier"], "relayer": relayer,
       "funder": funder, "fromBlock": frm, "logChunk": 10000, "roots": "eager", "proofs": "stark",
       "transport": "http", "relay": {"pricePerEth": {"tzZEC": "10000000000", "pUSD": "1666666667", "pBTC": "1666667", "pETH": "1000000000000000000"},
                                       "marginBps": 2000, "tipWei": "1", "headroomBps": 2500, "gas": {"deposit": 1050000, "transfer": 12200000, "withdrawal": 12250000}},
       "assets": assets, "swap": {"plan": [["tzZEC", "pUSD", "5000000"]]}}))
EOF
POOL=$(field address <"$WORK/poolcfg.json")
POOL_FROM=$(field fromBlock <"$WORK/poolcfg.json")
DRELAY=$(field depositRelay <"$WORK/poolcfg.json")

stamp "== the house's pool wallet: a fresh seed, two notes of each asset"
python3 -I -c 'import os; print("0x" + os.urandom(64).hex())' >"$WORK/house.seed"
chmod 600 "$WORK/house.seed"
python3 -I - "$HELPER" "$WORK/house.seed" "$POOL" "$POOL_FROM" >"$WORK/house-notes.txt" <<'EOF'
import json, os, subprocess, sys
helper, seed_file, pool, birthday = sys.argv[1:]
p = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(m):
    p.stdin.write(json.dumps(m) + "\n"); p.stdin.flush()
    r = json.loads(p.stdout.readline())
    if not r.get("ok"):
        sys.exit(f"pool-house: {r.get('error')}")
    return r
ask({"cmd": "open", "seed": open(seed_file).read().strip(), "account": 0, "chainId": 31337, "pool": pool, "birthday": int(birthday)})
for asset, amount in [(1, 1000000000), (2, 10000000000), (3, 100000000), (4, 20000000000000000000)] * 2:
    r = ask({"cmd": "depositNote", "asset": asset, "amount": str(amount), "rseed": "0x" + os.urandom(32).hex()})
    print(asset, amount, r["p"], r["ciphertext"])
p.stdin.close(); p.wait()
EOF
TOKENS=(x "$ZZEC" "$PUSD" "$PBTC" "$PETH")
while read -r asset amount p ct; do
  cast send "${TOKENS[$asset]}" "approve(address,uint256)" "$POOL" "$amount" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
  cast send "$POOL" "deposit(uint32,uint96,uint256,bytes)" "$asset" "$amount" "$p" "$ct" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
done <"$WORK/house-notes.txt"

# From here on, Base's block time.
cast rpc evm_setAutomine false --rpc-url "$RPC" >/dev/null
cast rpc evm_setIntervalMining "$EVM_BLOCK" --rpc-url "$RPC" >/dev/null

stamp "== the house's workers"
mkdir -p "$WORK/receivers" "$WORK/keys" "$WORK/logs" "$WORK/house"
chmod 700 "$WORK/keys"
env "${ZENV[@]}" "$W" zkeygen "$WORK/keys/lp.zseed" >/dev/null
# RPC_COUNT=1: every house role reaches anvil through a counting proxy, under its own path.
COUNTER=
hrpc() { if [ "${RPC_COUNT:-0}" = 1 ]; then echo "http://127.0.0.1:${COUNT_PORT:-18599}/$1"; else echo "$RPC"; fi; }
if [ "${RPC_COUNT:-0}" = 1 ]; then
  python3 -I - "${COUNT_PORT:-18599}" "$RPC" "$WORK/rpc-count.json" >"$WORK/logs-counter.log" 2>&1 <<'EOF' &
import http.server, json, sys, threading, time, urllib.request
port, up, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
counts, lock, t0 = {}, threading.Lock(), time.time()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        try:
            j = json.loads(body); reqs = j if isinstance(j, list) else [j]
            with lock:
                c = counts.setdefault(self.path.strip("/"), {})
                for r in reqs:
                    m = r.get("method", "?"); c[m] = c.get(m, 0) + 1
        except Exception:
            pass
        rq = urllib.request.Request(up, data=body, headers={"content-type": "application/json"})
        try:
            data = urllib.request.urlopen(rq, timeout=60).read(); code = 200
        except Exception as e:
            data = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": str(e)}}).encode(); code = 200
        self.send_response(code); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
def dump():
    while True:
        time.sleep(10)
        with lock:
            json.dump({"secs": time.time() - t0, "counts": counts}, open(out + ".tmp", "w"))
        import os; os.replace(out + ".tmp", out)
threading.Thread(target=dump, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
EOF
  COUNTER=$!
  sleep 1
fi
worker() { # worker <role> <name> <account> [VAR=value …]
  local role=$1 name=$2 acct=$3
  shift 3
  # Each role's own path through the counting proxy (RPC_COUNT), or the node itself.
  local url
  url=$(hrpc "$name")
  local RPC=$url
  env -i PATH="$PATH" HOME="$HOME" "${ZENV[@]}" "EVM_RPC=$RPC" STATE="$WORK/state.json" NAME="$name" ACCOUNT="$acct" \
    RECEIVERS="$WORK/receivers" LP_DATA="$WORK/lpdata/$name" DISPUTES="$WORK/disputes" INTERVAL="${HOUSE_INTERVAL:-5}" TX_TIMEOUT=20 \
    INTENTS="$WORK/intents" FRONT_OFFERS="$WORK/fronts" KITS="$WORK/kits" ZCASH_BLOCK_SECS="$BLOCK_SECS" \
    RESPOND_COMMIT_SECS=6 CHALLENGE_COMMIT_SECS=4 "$@" "$W" "$role" >"$WORK/logs/$name.log" 2>&1 &
  WORKERS+=($!)
}
poster_env=()
# The poster's MIN_STEP 1 is the local-fast profile's (W7b): 161-163 s from a block to a final
# checkpoint instead of 167-193 s; at the proof of concept's windows (SPEED_PARAMS) its default.
if [ -n "${POSTER_MIN_STEP:-}" ]; then poster_env=(MIN_STEP="$POSTER_MIN_STEP")
elif [ -z "${SPEED_PARAMS:-}" ]; then poster_env=(MIN_STEP=1); fi
worker poster poster 5 "${poster_env[@]}"
# W7b: the executor signs its consent to an early front (a raw EIP-712 digest), which a dev
# account of the node cannot; it gets a keystore for the same test account, from anvil's public
# test words (test coins only, local chain only).
exe_env=()
if [ "$EARLY" -gt 0 ]; then
  pw=$WORK/keys/executor.pw
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$pw"
  chmod 600 "$pw"
  cast wallet import executor --keystore-dir "$WORK/keys" --unsafe-password "$(cat "$pw")" \
    --private-key "$(cast wallet private-key "test test test test test test test test test test test junk" 4)" >/dev/null
  # cast's keystore has no store secret, and since PQ5 the worker refuses it until this adds one.
  KEYSTORE_PASSWORD_FILE="$pw" "$W" keystore-upgrade "$WORK/keys/executor" >/dev/null
  exe_env=(KEYSTORE="$WORK/keys/executor" KEYSTORE_PASSWORD_FILE="$pw")
fi
# PQ4: the intent endpoint's hybrid seal key (X25519 + ML-KEM-768), published in config.json; the
# tab seals every item to it, the early front offer with the payment's opening among them.
SEAL_PUB=$(INTENT_SEAL_KEY="$WORK/keys/intent-seal.key" "$W" seal-key intent | tail -1 | field public)
worker executor executor 4 INTENT_LISTEN="127.0.0.1:$INTENT_PORT" MAX_FEE_GWEI=0.000000014 INTENT_FRONTER="$(acct 6)" INTENT_SEAL_KEY="$WORK/keys/intent-seal.key" "${exe_env[@]}"
worker user lp 3 DIRECTION=1 ORDER_LANES=P ORDER_ZAT=10000000 ORDER_MIN_FILL=1000000 ORDER_PERIOD=3600 ORDER_TTL=3600 \
  FAUCET=0 POOL_FUND_ZAT=0 RECEIVER_KEY_FILE="$WORK/keys/lp.zseed"
if [ "$EARLY" -gt 0 ]; then worker fronter fronter 6 FRONT_EARLY_CONFS="$EARLY"; else worker fronter fronter 6 FRONT_EARLY=0; fi
house_env=(EVM_RPC="$RPC" POOLRELAY_POOLS="$POOL" MAX_TIP_WEI=1 STATE="$WORK/house/state.json")
house_env[0]="${house_env[0]%%=*}=$(hrpc relayer)"
env "${house_env[@]}" NAME=pool-relayer ACCOUNT=10 LP_DATA="$WORK/house/relayer" POOLRELAY_LISTEN="127.0.0.1:$RELAY_PORT" \
  POOLRELAY_DEPOSIT_RELAY="$DRELAY" POOLRELAY_PRICES="$PRICES" "$W" pool-relayer >"$WORK/logs/relayer.log" 2>&1 &
WORKERS+=($!)
# No fold keeper: the hash-based pool pushes a root with every action (PQ13).
RPC_ALL=$RPC
RPC=$(hrpc desk)
env EVM_RPC="$RPC" MAX_TIP_WEI=1 STATE="$WORK/house/state.json" NAME=swap-desk ACCOUNT=12 LP_DATA="$WORK/house/desk" \
  SWAPDESK_LISTEN="127.0.0.1:$DESK_PORT" SWAPDESK_POOL="$POOL" SWAPDESK_POOL_FROM="$POOL_FROM" SWAPDESK_HELPER="$HELPER" SWAPDESK_SEED_FILE="$WORK/house.seed" \
  SWAPDESK_ASSETS="tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18" SWAPDESK_PRICES="tzZEC=feed:$FZEC:1500,pUSD=usd:1,pBTC=feed:$FBTC:1500,pETH=feed:$FETH:1500" \
  "$W" swap-desk >"$WORK/logs/desk.log" 2>&1 &
WORKERS+=($!)
RPC=$RPC_ALL

# The chain's clock: a block every BLOCK_SECS seconds on average from here on (fixed: on the
# second; exp: exponential gaps, as proof of work spaces them), on an absolute schedule so the
# time `generate` takes does not stretch the spacing.
python3 -I - "$ZP/bench/fast.sh" "$BLOCK_SECS" "$BLOCK_DIST" "${ZC_SEED:-29}" >"$WORK/logs/clock.log" 2>&1 <<'EOF' &
import random, subprocess, sys, time
fast, secs, dist, seed = sys.argv[1], float(sys.argv[2]), sys.argv[3], int(sys.argv[4])
rng = random.Random(seed)
t = time.time()
while True:
    t += rng.expovariate(1 / secs) if dist == "exp" else secs
    time.sleep(max(0.0, t - time.time()))
    subprocess.run([fast, "mine", "1"], check=False)
    print(f"{time.time():.1f} block", flush=True)
EOF
CLOCK=$!

# The house is ready once a checkpoint is final: at the proof of concept's windows (SPEED_PARAMS)
# that is the 20-minute window and more, so it gets an hour there.
READY=$((${READY_SECS:-$([ -n "${SPEED_PARAMS:-}" ] && echo 3600 || echo 600)} / 2))
for i in $(seq 1 "$READY"); do
  if [ -n "$(ls "$WORK/receivers" 2>/dev/null)" ] && grep -q "open offer" "$WORK/logs/lp.log" && grep -qi "final" "$WORK/logs/poster.log" &&
    grep -q "pool relayer on chain" "$WORK/logs/relayer.log" && grep -q "swap desk on chain" "$WORK/logs/desk.log"; then break; fi
  [ "$i" = "$READY" ] && { echo "the house did not start (logs: $WORK/logs)" >&2; tail -n 5 "$WORK"/logs/*.log >&2; exit 1; }
  sleep 2
done
stamp "the house is up: the LP's order open, checkpoints final, the pool relayer and the swap desk (the pool's roots are eager: no fold keeper)"

stamp "== the app"
SITE=$WORK/site
python3 -I "$HERE/build.py" --out "$SITE" --sdk "$WORK/pkg/web" --zweb "$WORK/zweb" --pool "$WORK/pool/web" >"$WORK/sizes.txt"
python3 -I - "$WORK/state.json" "$WORK/accounts.json" "$WORK/poolcfg.json" "$SITE/app/config.json" "$FAUCET_ZAT" "${ZC_POLL:-}" "$EARLY" "$SEAL_PUB" <<'EOF'
import json, sys
st, accts, pool = (json.load(open(p)) for p in sys.argv[1:4])
cfg = {"chainId": st["chainId"], "network": "a local anvil chain", "stage": "local testing", "transport": "http",
       "escrow": st["escrow"], "zzec": st["zzec"], "lightClient": st["lightClient"], "fromBlock": 0,
       "tokenName": "Test zZEC (unbacked testnet)",
       "house": {"faucet": st["deployer"], "lp": accts[3], "executor": accts[4], "poster": accts[5], "fronter": accts[6]},
       "testWallet": accts[7], "zc": True, "receivers": True, "pool": pool, "speedrun": {"faucetZat": sys.argv[5]}}
if sys.argv[6]:
    cfg["zcPoll"] = float(sys.argv[6])
if int(sys.argv[7]) > 0:
    cfg["earlyConfs"] = int(sys.argv[7])  # W7b: the house fronter fronts after this many (not under "house": those are all addresses)
cfg["sealKey"] = sys.argv[8]  # PQ4
json.dump(cfg, open(sys.argv[4], "w"), indent=1)
EOF

APP=http://127.0.0.1:$WEB_PORT/app/index.html
fail=0
for run in $(seq 1 "$RUNS"); do
  # PRE_RUN: a command run before each tour (a wait for a quiet machine, say).
  if [ -n "${PRE_RUN:-}" ]; then bash -c "$PRE_RUN"; fi
  feeds # fresh test prices for the desk
  load=$(cut -d" " -f1-3 /proc/loadavg)
  stamp "== run $run of $RUNS: a fresh tab (load $load)"
  R=$WORK/run-$run.jsonl
  : >"$R"
  python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --intent "$INTENT_PORT" --zc "$BRIDGE_PORT" --receivers "$WORK/receivers" \
    --poolrelay "$RELAY_PORT" --swapdesk "$DESK_PORT" --results "$R" >/dev/null &
  SERVE=$!
  prof=$WORK/profile-$run
  mkdir -p "$prof"
  printf 'user_pref("marionette.port", %s);\nuser_pref("browser.shell.checkDefaultBrowser", false);\n' "$MN_PORT" >"$prof/user.js"
  firefox --headless --marionette --no-remote --profile "$prof" about:blank >"$WORK/firefox-$run.log" 2>&1 &
  FF=$!
  python3 -I "$HERE/marionette.py" "$MN_PORT" '[["size",1280,1000],["go","'"$APP"'?auto=speedrun&report=1&words='"$WORDS_SECS"'"],["wait","'"$R"'",'"${TAB_SECS:-2400}"']]' >"$WORK/marionette-$run.log" 2>&1 &
  MN=$!
  faucet= zec=
  fed=$(date +%s)
  while kill -0 "$MN" 2>/dev/null; do
    # Fresh test prices every 10 minutes: a tour at the proof of concept's windows outlasts the
    # feeds' 1,500 s maximum age, and the desk refuses a stale price.
    if [ $(($(date +%s) - fed)) -ge 600 ]; then feeds; fed=$(date +%s); fi
    if [ -z "$faucet" ] && grep -q '"faucetWanted"' "$R"; then
      a=$(python3 -I -c 'import json,sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if r.get("faucetWanted"): print(r["address"])' "$R")
      cast send --async --unlocked --from "$DEV0" --rpc-url "$RPC" "$ZZEC" "transfer(address,uint256)" "$a" "$FAUCET_ZAT" >/dev/null
      faucet=1
    fi
    if [ -z "$zec" ] && grep -q '"zecWanted"' "$R"; then
      ua=$(python3 -I -c 'import json,sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if r.get("zecWanted"): print(r["address"], r.get("zat", ""))' "$R")
      # The exit's LP pays the order's amount: the stand-in pays exactly what the tab locked.
      zat=${ua#* }
      ua=${ua%% *}
      [ -n "$zat" ] || zat=$PAY
      t=$(date +%s.%N)
      for _ in $(seq 1 30); do "$HOUSE" pay "$HOUSE_KEY" "$B" "$ua" "$zat" >"$WORK/house-pay-$run.json" 2>"$WORK/house-pay-$run.err" && break; sleep 1; done
      echo "  the exit's LP stand-in paid $zat zat (the amount locked) in $(python3 -I -c 'import sys,time; print(round(time.time()-float(sys.argv[1]),1))' "$t") s (build and send)"
      zec=1
    fi
    sleep 0.2
  done
  wait "$MN" || fail=1
  stamp "run $run ended (load $(cut -d" " -f1-3 /proc/loadavg))"
  MN=
  kill "$FF" 2>/dev/null || true; wait "$FF" 2>/dev/null || true; FF=
  kill "$SERVE" 2>/dev/null || true; wait "$SERVE" 2>/dev/null || true; SERVE=
  python3 -I - "$run" "$R" "$load" <<'EOF' || fail=1
import json, sys
run, path, load = sys.argv[1], sys.argv[2], sys.argv[3]
rows = [json.loads(l) for l in open(path) if l.strip()]
ok = True
for r in rows:
    if "error" in r:
        print(f"FAIL | run {run} | stopped | {r['error']} | {r.get('where', '')}"); ok = False
    elif "check" in r and not r["ok"]:
        print(f"FAIL | run {run} | {r['section']} | {r['check']} | {r['how']}"); ok = False
tab = next((r for r in rows if "table" in r), None)
if tab:
    print(f"step | seconds | detail   (run {run}, load {load})")
    for s in tab["table"]:
        extra = ", ".join(f"{k} {v:.1f}" if isinstance(v, float) else f"{k} {v}" for k, v in s.items() if k not in ("step", "s"))
        print(f"{s['step']} | {s['s']:.1f} | {extra}")
    t = tab["total_s"]
    print(f"total | {t:.1f} | wall clock; the steps' sum {tab.get('sum_s', t):.1f} s | {'PASS' if t <= 300 else 'FAIL'} (at most 300 s)")
    ok &= t <= 300
else:
    ok = False
ok &= any("done" in r for r in rows)
sys.exit(0 if ok else 1)
EOF
done
# POST_RUNS: a command run once the timed tours are over (before the untimed checks).
if [ -n "${POST_RUNS:-}" ]; then bash -c "$POST_RUNS"; fi

python3 -I - "$WORK"/run-*.jsonl <<'EOF' || true
import json, statistics, sys
runs = []
for p in sys.argv[1:]:
    tab = next((json.loads(l) for l in open(p) if '"table"' in l), None)
    if tab: runs.append(tab)
if runs:
    names = [s["step"] for s in runs[0]["table"]]
    print(f"== medians of {len(runs)} run(s)")
    print("step | median s | runs")
    for i, n in enumerate(names):
        v = [r["table"][i]["s"] for r in runs]
        print(f"{n} | {statistics.median(v):.1f} | {' / '.join(f'{x:.1f}' for x in v)}")
    tot = [r["total_s"] for r in runs]
    print(f"total | {statistics.median(tot):.1f} | {' / '.join(f'{x:.1f}' for x in tot)}")
EOF
if [ -n "$COUNTER" ] && [ -s "$WORK/rpc-count.json" ]; then
  python3 -I - "$WORK/rpc-count.json" "${HOUSE_INTERVAL:-5}" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1])); secs = d["secs"]
print(f"== the house's chain reads over {secs:.0f} s (INTERVAL {sys.argv[2]} s; sends excluded): per role, a day at this rate")
tot = 0
for role, c in sorted(d["counts"].items()):
    reads = sum(v for m, v in c.items() if m not in ("eth_sendRawTransaction", "eth_sendTransaction"))
    tot += reads
    print(f"{role} | {reads} | {reads / secs * 86400:,.0f} a day")
print(f"all | {tot} | {tot / secs * 86400:,.0f} a day")
EOF
fi
# W7b, untimed: every early front ends in a claim, the proof from the tab (while it was open) or
# from the house (the payer's opening, once a final checkpoint covers the payment and the tab's
# 60 s are up). At the proof of concept's windows that is about 35 minutes after the payment.
if [ "$EARLY" -gt 0 ]; then
  fronted=$(cat "$WORK"/run-*.jsonl | grep -c 'test zZEC received early' || true)
  wait_s=${CLAIM_WAIT:-$([ -n "${SPEED_PARAMS:-}" ] && echo 3600 || echo 600)}
  t=$(date +%s)
  while [ "$(grep -c 'ok   claim fronted fill' "$WORK/logs/fronter.log" || true)" -lt "$fronted" ] && [ $(($(date +%s) - t)) -lt "$wait_s" ]; do sleep 5; done
  claimed=$(grep -c 'ok   claim fronted fill' "$WORK/logs/fronter.log" || true)
  echo "early fronts: $fronted fronted, $claimed claimed after the tours ($(($(date +%s) - t)) s more); proofs from the tab $(grep -c "claiming with the tab's proof" "$WORK/logs/fronter.log" || true), from the house $(grep -c 'the house proved Lane P itself' "$WORK/logs/fronter.log" || true)"
  grep 'the house proved Lane P itself\|booked as the house.s loss\|fail claim fronted' "$WORK/logs/fronter.log" | tail -3 | sed 's/^/  fronter: /'
  [ "$claimed" -ge "$fronted" ] || { echo "FAIL | early fronts not all claimed within ${wait_s} s"; fail=1; }
fi
echo "house: executor, fronter, poster, lp, relayer, desk (last lines)"
for n in executor fronter poster lp relayer desk; do grep -v '^\s*$' "$WORK/logs/$n.log" | tail -2 | sed "s/^/  $n: /"; done
echo "bridge: cross-check refusals $(grep -c 'disagree' "$WORK/bridge.log" || true)"
[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
