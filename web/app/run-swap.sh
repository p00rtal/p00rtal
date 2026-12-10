#!/usr/bin/env bash
# The L-22 gate: the S0 swap desk (roadmaps B5b and B5c) on a local chain. Stage: local testing.
#
#   web/app/run-swap.sh        # build, deploy the demo pool and test feeds on anvil, swap each pair
#
# - Build: the SDK's WASM, the pool module's WASM (the tab's wallet), the worker (release) and
#   the pool module's native `pool-house` helper (the house's pool wallet: the same Rust wallet
#   the tab runs, which the desk drives over stdin and stdout), and the web app with --pool.
# - Chain: anvil on 127.0.0.1 ("a local fork": nothing is forked or read from a public network).
#   The four demo assets and the hash-based pool (PrivatePoolV2, PQ13) as web/app/run-pool.sh
#   deploys them (DeployPoolV2 with a DepositRelay; no Groth16 pool), and three
#   TestPriceFeed contracts (contracts/test/mocks/TestPriceFeed.sol, described "TEST FEED (no
#   value)"), with Chainlink's aggregator read side: ETH/USD 1,656.66 and BTC/USD 59,379.99 (the
#   Base test network's feeds as read on 2026-11-30, DESIGN-house-quotes-v0.1.md §1) and ZEC/USD
#   828.34, a mock feed here (CoinGecko's read in the design, §2). On chain 84532 the desk reads
#   ZEC/USD from Chainlink on Base mainnet, read-only (B5g, config/swapdesk/basetest.env); those
#   addresses stay configuration for that network, and none is used or invented here.
# - The house: `p00r-worker pool-relayer` (account 4) and `swap-desk` (account 6, its own key;
#   SWAPDESK_*), the desk's pool wallet (`pool-house`, the tab's STARK wallet built natively) from
#   a fresh random seed in the work dir, seeded by account 0 with two notes of each asset. No fold
#   keeper: the pool pushes a root with every action, so a note is spendable once it is read.
# - Desk checks over HTTP first: its description; a quote refused on a stale ETH/USD feed
#   (updatedAt 1,600 s back, past its 1,500 s limit) and given again once the feed is fresh.
# - Firefox (headless, Marionette), ?auto=swap: the tab deposits what it swaps, is refused over
#   the 1,000 USD limit and on a stale price (the gate ages the ETH/USD feed when the tab asks),
#   then swaps each of the six pairs of the four assets: a quote, A to the house by a private
#   transfer through the pool relayer, B back from the house by a private transfer; the tab finds
#   exactly the quoted B. The explorer lists every swap as a demo swap.
# - Every relayer fee is in test zZEC, the one fee asset (POOLRELAY_FEE_ASSET=1), so a swap's
#   legs name no asset but test zZEC; the leak check (leak-check.py) scans every pool action's
#   calldata and logs for asset ids after the run (DECISIONS 2026-12-05).
# - Reported: each pair's spread, value, relayer fee and time, and what the visitor pays at
#   fees only.
#
#
# POOL_PARAMS=p2 (unset by default: everything above, unchanged) runs the same gate on the P2
# split p00l (PrivatePoolV2Split, DECISIONS 2026-12-07), as web/app/run-pool.sh POOL_PARAMS=p2
# and crates/p00r-worker/tests/live/swap-split.sh do: the tab's pool module and the desk's
# `pool-house` built with p00r-pool-stark's `params-p2` (build.sh POOL_PARAMS=p2; the helper in
# crates/p00r-pool-wasm/target/p2), script/DeployPoolStarkVerifierP2.s.sol first, then
# DeployPoolV2 with POOLV2_VERIFIER and POOLV2_SPLIT=1, the page told "params": "p2" and
# "split": true and the relay's gas bounds over P2's. The desk finds the split pool by itself
# (SWAPDESK_SPLIT unset); the visitor's payment and the house's payout each land in two parts.
#
# POOL_VIEW=guided (unset by default: the advanced p00ls view, as above) drives only the guided
# page's p00ls card (?auto=swap&view=guided, app.js autoSwapGuided): keys made in the connect
# panel, test zZEC deposited at the deposit's max, the swap tab greyed with its reason while the
# desk does not answer (simulated in the tab), a swap over the desk's limit refused in the card,
# tzZEC -> pUSD (the default pair), tzZEC -> pBTC at the swap's max, pUSD -> tzZEC (the pair
# flipped), pUSD withdrawn at its max, and the card at 360 px. The desk pays three swaps.
#
# Env: ANVIL_PORT (19881), WEB_PORT (19882), MARIONETTE_PORT (19883), RELAY_PORT (19884),
# DESK_PORT (19885), POOL_PARAMS (unset | p2), POOL_VIEW (unset | guided), WORKER (a built
# p00r-worker; unset: built here), HELPER (a built pool-house of the same params; unset: built
# here), FORGE_LOCK, FORGE_JOBS (2), CARGO_JOBS (4), SHOTS. Nothing leaves 127.0.0.1.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SDKW=$ROOT/crates/p00r-sdk-wasm
POOLW=$ROOT/crates/p00r-pool-wasm
C=$ROOT/contracts
WEB_PORT=${WEB_PORT:-19882}
MN_PORT=${MARIONETTE_PORT:-19883}
RELAY_PORT=${RELAY_PORT:-19884}
DESK_PORT=${DESK_PORT:-19885}
unset FOLD_EVERY_SECS
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
POOL_PARAMS=${POOL_PARAMS:-}
p2_build=()
case "$POOL_PARAMS" in
  "") ;;
  p2) p2_build=(--features p00r-pool-stark/params-p2 --target-dir target/p2) ;;
  *) echo "POOL_PARAMS is unset or p2" >&2; exit 2 ;;
esac
export POOL_PARAMS # crates/p00r-pool-wasm/build.sh reads it
POOL_VIEW=${POOL_VIEW:-}
case "$POOL_VIEW" in "" | guided) ;; *) echo "POOL_VIEW is unset or guided" >&2; exit 2 ;; esac
WORK=$(mktemp -d)
chmod 700 "$WORK"
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL= FF= SERVE= MN= RELAYD= DESKD=
cleanup() {
  for p in $MN $FF $SERVE $DESKD $RELAYD $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ -n "${KEEP_WORK:-}" ]; then echo "work dir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT
T0=$(date +%s)
stamp() { echo "[$(($(date +%s) - T0)) s] $*"; }

stamp "== build"
"$SDKW/build.sh" "$WORK/pkg" >/dev/null
"$POOLW/build.sh" "$WORK/pool" >/dev/null
if [ -z "${WORKER:-}" ]; then
  (cd "$ROOT/crates/p00r-worker" && cargo build -q --release --locked -j "${CARGO_JOBS:-4}") || { echo "FAIL | build | p00r-worker" >&2; exit 1; }
  WORKER=$ROOT/crates/p00r-worker/target/release/p00r-worker
fi
if [ -z "${HELPER:-}" ]; then
  (cd "$POOLW" && cargo build -q --release --locked -j "${CARGO_JOBS:-4}" --bin pool-house "${p2_build[@]}") || { echo "FAIL | build | pool-house${POOL_PARAMS:+ ($POOL_PARAMS)}" >&2; exit 1; }
  HELPER=$POOLW/target/${POOL_PARAMS:+p2/}release/pool-house
fi

stamp "== chain"
start_anvil "${ANVIL_PORT:-19881}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
DEV0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil's public test account 0: deployer, minter, the house's float
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
acct() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[int(sys.argv[2])])' "$WORK/accounts.json" "$1"; }
RELAYER=$(acct 4)
create() { # create <contract> <args...>: deploys from DEV0, prints the address
  (cd "$C" && forge_ create "$1" --rpc-url "$RPC" --unlocked --from "$DEV0" --broadcast -j "${FORGE_JOBS:-2}" --constructor-args "${@:2}" 2>>"$WORK/create.log") |
    awk '/Deployed to:/ {print $3}'
}
ZZEC=$(create src/TestZZEC.sol:TestZZECClosed "$DEV0" 210000000000)
PUSD=$(create src/TestAsset.sol:TestAsset "p00rtal test USD (no value)" pUSD 6 "$DEV0" 1000000000000)
PBTC=$(create src/TestAsset.sol:TestAsset "p00rtal test BTC (no value)" pBTC 8 "$DEV0" 1000000000)
PETH=$(create src/TestAsset.sol:TestAsset "p00rtal test ETH (no value)" pETH 18 "$DEV0" 600000000000000000000)
FETH=$(create test/mocks/TestPriceFeed.sol:TestPriceFeed 8 "ETH / USD")
FBTC=$(create test/mocks/TestPriceFeed.sol:TestPriceFeed 8 "BTC / USD")
FZEC=$(create test/mocks/TestPriceFeed.sol:TestPriceFeed 8 "ZEC / USD (configured test price)")
for t in "$ZZEC" "$PUSD" "$PBTC" "$PETH" "$FETH" "$FBTC" "$FZEC"; do [ -n "$t" ] || { cat "$WORK/create.log" >&2; exit 1; }; done
for t in "$PUSD" "$PBTC" "$PETH"; do
  cap=$(cast call "$t" "mintCap()(uint256)" --rpc-url "$RPC" | awk '{print $1}')
  cast send "$t" "mint(address,uint256)" "$DEV0" "$cap" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
done
push() { cast send "$1" "pushNow(int256)" "$2" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null; }
push_old() { # push_old <feed> <answer> <seconds back>
  local now
  now=$(cast block latest -f timestamp --rpc-url "$RPC")
  cast send "$1" "push(int256,uint256)" "$2" "$((now - $3))" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
}
ETH_USD=165666000000 BTC_USD=5937999000000 ZEC_USD=82834000000
push "$FETH" $ETH_USD
push "$FBTC" $BTC_USD
push "$FZEC" $ZEC_USD
OUT=out/deploy/pool-v2-swap-$$.json
mkdir -p "$C/out/deploy"
lock=()
[ -n "${FORGE_LOCK:-}" ] && lock=(flock "$FORGE_LOCK")
p2env=() # POOLV2_VERIFIER and POOLV2_SPLIT, set only under P2 (as run-pool.sh)
if [ "$POOL_PARAMS" = p2 ]; then
  p2dir=out/deploy/p2-swap-$$
  (
    cd "$C"
    P2_OUT_DIR=$p2dir timeout 900 "${lock[@]}" forge script script/DeployPoolStarkVerifierP2.s.sol:DeployPoolStarkVerifierP2 --rpc-url "$RPC" \
      --broadcast --slow --unlocked --sender "$DEV0" -j "${FORGE_JOBS:-2}" >"$WORK/p2-deploy.log" 2>&1
  ) || { tail -30 "$WORK/p2-deploy.log" >&2; exit 1; }
  P2V=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["PoolStarkVerifierP2"])' "$C/$p2dir/p2-pool-verifier-31337.json")
  rm -rf "${C:?}/$p2dir"
  stamp "PoolStarkVerifierP2 $P2V (configuration P2)"
  p2env=(POOLV2_VERIFIER="$P2V" POOLV2_SPLIT=1)
fi
(
  cd "$C"
  env "${p2env[@]}" POOLV2_TOKENS="$ZZEC,$PUSD,$PBTC,$PETH" POOLV2_DEPOSIT_CAPS=10000000000,1000000000000,1000000000,600000000000000000000 \
    POOLV2_CAPS=210000000000,20000000000000,10000000000,5000000000000000000000 POOLV2_DEPOSIT_RELAY=1 POOLV2_OUT=$OUT \
    timeout 600 "${lock[@]}" forge script script/private/DeployPoolV2.s.sol:DeployPoolV2 --rpc-url "$RPC" --broadcast --slow --unlocked \
    --sender "$DEV0" -j "${FORGE_JOBS:-2}" >"$WORK/pool-deploy.log" 2>&1
) || { tail -30 "$WORK/pool-deploy.log" >&2; exit 1; }
mv "$C/$OUT" "$WORK/pool.json"
PRICES="$ZZEC=10000000000,$PUSD=1666666667,$PBTC=1666667,$PETH=1000000000000000000"
# The swaps the tab makes: each of the six pairs once, each asset sent and received.
PLAN='[["pUSD","pETH","100000000"],["pETH","pBTC","20000000000000000"],["pBTC","pUSD","100000"],["pUSD","tzZEC","30000000"],["tzZEC","pETH","5000000"],["pBTC","tzZEC","50000"]]'
python3 -I - "$WORK/pool.json" "$C/broadcast/DeployPoolV2.s.sol/31337/run-latest.json" "$POOL_PARAMS" "$RELAYER" "$DEV0" "$PLAN" \
  "$ZZEC" "$PUSD" "$PBTC" "$PETH" >"$WORK/poolcfg.json" <<'EOF'
import json, sys
params = sys.argv.pop(3)  # POOL_PARAMS: "" or p2
d = json.load(open(sys.argv[1]))
if params == "p2" and not (d.get("split") is True):
    sys.exit("POOL_PARAMS=p2: DeployPoolV2 did not deploy the split pool")
receipts = json.load(open(sys.argv[2]))["receipts"]
born = [r["blockNumber"] for r in receipts if (r.get("contractAddress") or "").lower() == d["pool"].lower()]
if len(born) != 1:
    sys.exit(f"the pool's deploy receipt is not in {sys.argv[2]}")
frm = int(born[0], 16) if isinstance(born[0], str) else int(born[0])
relayer, funder, plan, *tokens = sys.argv[3:]
meta = [("Test zZEC (unbacked testnet)", "tzZEC", 8, 100000000), ("p00rtal test USD (no value)", "pUSD", 6, 100000000),
        ("p00rtal test BTC (no value)", "pBTC", 8, 1000000), ("p00rtal test ETH (no value)", "pETH", 18, 500000000000000000)]
assets = [{"id": i + 1, "name": n, "symbol": s, "decimals": dec, "token": t, "try": str(tr)} for i, ((n, s, dec, tr), t) in enumerate(zip(meta, tokens))]
# The relay's gas bounds as in run-pool.sh: about 20% over PrivatePoolV2's measured gas.
cfg = {"address": d["pool"], "depositRelay": d["depositRelay"], "verifier": d["verifier"], "relayer": relayer,
       "funder": funder, "fromBlock": frm, "logChunk": 10000, "roots": "eager", "proofs": "stark", "feeAsset": 1,
       "transport": "http", "relay": {"pricePerEth": {"tzZEC": "10000000000", "pUSD": "1666666667", "pBTC": "1666667", "pETH": "1000000000000000000"},
                                       "marginBps": 2000, "tipWei": "1", "headroomBps": 2500, "gas": {"deposit": 1050000, "transfer": 12200000, "withdrawal": 12250000}},
       "assets": assets, "swap": {"plan": json.loads(plan)}}
if params == "p2":
    # As run-pool.sh: P2's verifier, both parts of a spend about 12.4 M gas, bounds about 20% over;
    # the page checks the module's parameters and sends each spend's two parts.
    cfg["relay"]["gas"].update(transfer=15200000, withdrawal=15250000)
    cfg["params"] = "p2"
    cfg["split"] = True
print(json.dumps(cfg))
EOF
FROM=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["fromBlock"])' "$WORK/poolcfg.json")
POOL=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["address"])' "$WORK/poolcfg.json")
DRELAY=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["depositRelay"])' "$WORK/poolcfg.json")
stamp "pool $POOL deployed in block $FROM; feeds ETH/USD $FETH, BTC/USD $FBTC, ZEC/USD $FZEC (test feeds)"

stamp "== the house's pool wallet: a fresh seed, two notes of each asset deposited by account 0"
python3 -I -c 'import os; print("0x" + os.urandom(64).hex())' >"$WORK/house.seed"
chmod 600 "$WORK/house.seed"
python3 -I - "$HELPER" "$WORK/house.seed" "$POOL" "$FROM" "$POOL_PARAMS" >"$WORK/house-notes.txt" <<'EOF'
import json, os, subprocess, sys
helper, seed_file, pool, birthday, params = sys.argv[1:]
p = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(m):
    p.stdin.write(json.dumps(m) + "\n"); p.stdin.flush()
    r = json.loads(p.stdout.readline())
    if not r.get("ok"):
        sys.exit(f"pool-house: {r.get('error')}")
    return r
o = ask({"cmd": "open", "seed": open(seed_file).read().strip(), "account": 0, "chainId": 31337, "pool": pool, "birthday": int(birthday)})
if params == "p2" and o.get("params") != "p2":
    sys.exit(f"pool-house proves with {o.get('params')} parameters, not P2: set HELPER to a P2 build or leave it unset")
# asset id, amount: 10 test zZEC, 10,000 pUSD, 1 pBTC, 20 pETH; twice each.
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
stamp "house seeded: $(wc -l <"$WORK/house-notes.txt") notes"

stamp "== the house: pool-relayer :$RELAY_PORT, swap-desk :$DESK_PORT (no fold keeper: eager roots)"
for port in "$RELAY_PORT" "$DESK_PORT"; do
  if (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then echo "port $port is in use" >&2; exit 1; fi
done
house_env=(EVM_RPC="$RPC" POOLRELAY_POOLS="$POOL" MAX_TIP_WEI=1 STATE="$WORK/house/state.json")
mkdir -p "$WORK/house"
env "${house_env[@]}" NAME=pool-relayer ACCOUNT=4 LP_DATA="$WORK/house/relayer" POOLRELAY_LISTEN="127.0.0.1:$RELAY_PORT" \
  POOLRELAY_DEPOSIT_RELAY="$DRELAY" POOLRELAY_PRICES="$PRICES" POOLRELAY_FEE_ASSET=1 "$WORKER" pool-relayer >"$WORK/relayer.log" 2>&1 &
RELAYD=$!
env EVM_RPC="$RPC" MAX_TIP_WEI=1 STATE="$WORK/house/state.json" NAME=swap-desk ACCOUNT=6 LP_DATA="$WORK/house/desk" \
  SWAPDESK_LISTEN="127.0.0.1:$DESK_PORT" SWAPDESK_POOL="$POOL" SWAPDESK_POOL_FROM="$FROM" SWAPDESK_HELPER="$HELPER" SWAPDESK_SEED_FILE="$WORK/house.seed" \
  SWAPDESK_ASSETS="tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18" SWAPDESK_PRICES="tzZEC=feed:$FZEC:1500,pUSD=usd:1,pBTC=feed:$FBTC:1500,pETH=feed:$FETH:1500" \
  "$WORKER" swap-desk >"$WORK/desk.log" 2>&1 &
DESKD=$!
for _ in $(seq 1 100); do grep -q "pool relayer on chain" "$WORK/relayer.log" && grep -q "swap desk on chain" "$WORK/desk.log" && break; sleep 0.2; done
grep -q "pool relayer on chain" "$WORK/relayer.log" || { cat "$WORK/relayer.log" >&2; echo "FAIL | house | the pool relayer did not start" >&2; exit 1; }
grep -q "swap desk on chain" "$WORK/desk.log" || { cat "$WORK/desk.log" >&2; echo "FAIL | house | the swap desk did not start" >&2; exit 1; }
sed -n 1,2p "$WORK/desk.log"
fail=0
check() { # check <ok 0/1> <what> <how>
  if [ "$1" = 1 ]; then echo "PASS | desk | $2 | $3"; else echo "FAIL | desk | $2 | $3"; fail=1; fi
}
if [ "$POOL_PARAMS" = p2 ]; then
  LOCK=$(cast call "$POOL" "LOCK_BLOCKS()(uint256)" --rpc-url "$RPC" | awk '{print $1}')
  check "$(grep -q "payouts in two parts on the P2 split pool (lock $LOCK blocks; proofs under p2)" "$WORK/desk.log" && echo 1 || echo 0)" \
    "the desk finds the split pool by itself (SWAPDESK_SPLIT unset) and a P2 helper" "$(grep -o 'payouts [^;]*' "$WORK/desk.log" | head -1)"
fi

stamp "== the desk over HTTP"
DESK=http://127.0.0.1:$DESK_PORT
curl -sS "$DESK/v1/swap/desk" >"$WORK/desk.json"
HOUSE=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["house"])' "$WORK/desk.json")
check "$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(int(len(d["assets"])==4 and d["spreadBps"]==50 and d["wideSpreadBps"]==100))' "$WORK/desk.json")" \
  "the desk describes four assets, spread 50 bps (100 with tzZEC), its sources and its pool address" "house ${HOUSE:0:24}…"
q() { # q <code> <from> <to> <amount in>: prints the body
  curl -sS -X POST "$DESK/v1/swap" -H 'content-type: application/json' --data "{\"v\":1,\"op\":\"quote\",\"code\":\"$1\",\"from\":\"$2\",\"to\":\"$3\",\"amountIn\":\"$4\",\"payTo\":\"$HOUSE\"}"
}
field() { python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("error") or d["quote"]["out"])' "$1"; }
r=$(q gate-http-1 pUSD pETH 100000000)
check "$([ "$(field "$r")" = 0.060060603865609117 ] && echo 1 || echo 0)" "a quote with fresh feeds: 100 pUSD for pETH at 1,656.66 less 0.5%" "$(field "$r") pETH"
push_old "$FETH" $ETH_USD 1600
r=$(q gate-http-2 pUSD pETH 100000000)
check "$([ "$(field "$r")" = stale_price ] && echo 1 || echo 0)" "the ETH/USD feed updated 1,600 s ago (limit 1,500 s): refused" "$(field "$r") ($(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1]).get("detail"))' "$r"))"
r=$(q gate-http-3 pETH tzZEC 10000000000000000)
check "$([ "$(field "$r")" = stale_price ] && echo 1 || echo 0)" "the same feed on the other leg: refused" "$(field "$r")"
r=$(q gate-http-4 pUSD pBTC 100000000)
check "$([ "$(field "$r")" != stale_price ] && echo 1 || echo 0)" "a pair without ETH still quotes" "$(field "$r") pBTC"
push "$FETH" $ETH_USD
r=$(q gate-http-5 pUSD pETH 100000000)
check "$([ "$(field "$r")" = 0.060060603865609117 ] && echo 1 || echo 0)" "the feed fresh again: quoted again" "$(field "$r") pETH"

stamp "== app"
SITE=$WORK/site
python3 -I "$HERE/build.py" --out "$SITE" --sdk "$WORK/pkg/web" --pool "$WORK/pool/web" --dev >"$WORK/sizes.txt"
Z0=0x0000000000000000000000000000000000000000
python3 -I - "$WORK/poolcfg.json" "$SITE/app/config.json" <<EOF
import json, sys
pool = json.load(open(sys.argv[1]))
cfg = {"chainId": 31337, "network": "a local anvil chain (the p00ls and the swap desk; no escrow in this run)", "stage": "local testing",
       "transport": "dev", "escrow": "$Z0", "zzec": "$Z0", "lightClient": "$Z0", "fromBlock": 0,
       "tokenName": "Test zZEC (unbacked testnet)", "house": {"faucet": "$Z0", "lp": "$Z0", "executor": "$Z0"}, "testWallet": "$Z0",
       "pool": pool}
json.dump(cfg, open(sys.argv[2], "w"), indent=1)
EOF

APP=http://127.0.0.1:$WEB_PORT/app/index.html
SHOTS=${SHOTS:-$WORK/shots}
mkdir -p "$SHOTS"
stamp "== firefox (headless): ?auto=swap"
: >"$WORK/swap.jsonl"
python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --dev --poolrelay "$RELAY_PORT" --swapdesk "$DESK_PORT" --results "$WORK/swap.jsonl" >/dev/null &
SERVE=$!
prof=$WORK/profile
mkdir -p "$prof"
printf 'user_pref("marionette.port", %s);\nuser_pref("browser.shell.checkDefaultBrowser", false);\n' "$MN_PORT" >"$prof/user.js"
firefox --headless --marionette --no-remote --profile "$prof" about:blank >"$WORK/firefox.log" 2>&1 &
FF=$!
limit=$([ "$POOL_PARAMS" = p2 ] && echo 2700 || echo 1500)
if [ "$POOL_VIEW" = guided ]; then
  # As run-pool.sh guided: the page asks for the 360 px look ("narrowWanted") once its swaps are
  # done, lays itself out 360 px wide ("narrowShot") for the check and the screenshot.
  steps='[["size",1280,1000],["go","'"$APP"'?auto=swap&view=guided&report=1"],["sleep",60],["shot","'"$SHOTS/swap-guided-working.png"'"],["until","'"$WORK/swap.jsonl"'","narrowWanted",'"$limit"']'
  steps+=',["size",360,900],["sleep",1.5],["js","document.documentElement.dataset.narrow=\"1\""],["until","'"$WORK/swap.jsonl"'","narrowShot",60]'
  steps+=',["sleep",1],["shot","'"$SHOTS/swap-guided-360.png"'"],["js","document.documentElement.dataset.narrow=\"2\""],["wait","'"$WORK/swap.jsonl"'",120]'
  steps+=',["size",1280,1000],["sleep",1],["shot","'"$SHOTS/swap-guided.png"'"]]'
else
  steps='[["size",1280,1000],["go","'"$APP"'?auto=swap&report=1"],["wait","'"$WORK/swap.jsonl"'",'"$limit"'],["js","location.hash=\"explorer\""],["sleep",2],["shot","'"$SHOTS/swap-explorer.png"'"]'
  steps+=',["js","location.hash=\"pools\""],["sleep",2],["shot","'"$SHOTS/swap-pools.png"'"],["size",390,900],["sleep",1],["shot","'"$SHOTS/swap-phone.png"'"]]'
fi
python3 -I "$HERE/marionette.py" "$MN_PORT" "$steps" >"$WORK/marionette.log" 2>&1 &
MN=$!
# The tab asks for a stale price: age the ETH/USD feed, then make it fresh again once it saw it.
aged=0 freshed=0
while kill -0 "$MN" 2>/dev/null; do
  if [ $aged = 0 ] && grep -q '"staleWanted"' "$WORK/swap.jsonl"; then push_old "$FETH" $ETH_USD 1600; aged=1; stamp "ETH/USD test feed aged 1,600 s"; fi
  if [ $aged = 1 ] && [ $freshed = 0 ] && grep -q '"staleSeen"' "$WORK/swap.jsonl"; then push "$FETH" $ETH_USD; freshed=1; stamp "ETH/USD test feed fresh again"; fi
  if [ $aged = 1 ] && [ $freshed = 0 ] && grep -q '"error"' "$WORK/swap.jsonl"; then break; fi
  sleep 1
done
wait "$MN" || { fail=1; tail -5 "$WORK/marionette.log" >&2; }
MN=
kill "$FF" 2>/dev/null || true; wait "$FF" 2>/dev/null || true; FF=
kill "$SERVE" 2>/dev/null || true; wait "$SERVE" 2>/dev/null || true; SERVE=
for p in $DESKD $RELAYD; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
DESKD= RELAYD=

# The desk's own log: six payments (three in the guided run), the stale refusals (the guided run
# asks no stale quote: the HTTP checks' two), the guided run's one quote over the limit, nothing
# failed; no code or address in it.
paid=$(grep -c " settle paid sent$" "$WORK/desk.log" || true)
stale=$(grep -c "quote refused: stale_price" "$WORK/desk.log" || true)
large=$(grep -c "quote refused: too_large" "$WORK/desk.log" || true)
bad=$(grep -cE "settle refused|payout_failed|payout_unconfirmed" "$WORK/desk.log" || true)
again=$(grep -c "missed the lock" "$WORK/desk.log" || true)
leak=$(grep -cE "gate-|p00rpool1" "$WORK/desk.log" || true)
if [ "$POOL_VIEW" = guided ]; then
  check "$([ "$paid" = 3 ] && [ "$bad" = 0 ] && echo 1 || echo 0)" "the desk's log: three swaps paid, no settle refused, no payout failed" "paid $paid, refused or failed $bad, part 2 sent again after the lock $again"
  check "$([ "$stale" = 2 ] && [ "$large" = 1 ] && echo 1 || echo 0)" "the desk's log: the HTTP checks' two stale refusals and the card's one quote over the limit" "stale $stale, too_large $large"
else
  check "$([ "$paid" = 6 ] && [ "$bad" = 0 ] && echo 1 || echo 0)" "the desk's log: six swaps paid, no settle refused, no payout failed" "paid $paid, refused or failed $bad, part 2 sent again after the lock $again"
  check "$([ "$stale" -ge 3 ] && echo 1 || echo 0)" "the desk's log: quotes refused on the stale feed (HTTP and the tab)" "$stale"
fi
check "$([ "$leak" = 0 ] && echo 1 || echo 0)" "the desk's log holds no code and no pool address" "$leak lines"
grep -E "refused|failed" "$WORK/desk.log" | sed 's/^/  desk: /' | head -12

python3 -I - "$WORK/swap.jsonl" "$ZEC_USD" <<'EOF' || fail=1
import json, sys
from decimal import Decimal as D
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
# Every relayer fee is in test zZEC (the fee asset), priced at the ZEC/USD test feed.
zec_usd = D(sys.argv[2]) / 10**8
ok = True
for r in rows:
    if "error" in r:
        print(f"FAIL | swap | stopped | {r['error']}"); ok = False
    elif "done" in r:
        print(f"done | swap | {r['pass']} of {r['of']}")
    elif "swaps" in r:
        print(f"timing | whole run {r['total_s']:.0f} s")
        print("spread | pair | in | out | value USD | spread | spread cost USD | relayer fee (test zZEC; * with a fee note) | fee USD | visitor pays (fees only) | swap time | house payout gas (parts)")
        for s in r["swaps"]:
            usd = D(s["usd"])
            spread_cost = usd * s["spreadBps"] / 10000
            fee_usd = D(s["relayerFee"]) * zec_usd
            total = spread_cost + fee_usd
            print(f"spread | {s['pair']} | {s['in']} | {s['out']} | {usd:.2f} | {s['spreadBps'] / 100:.2f}% | {spread_cost:.4f} | {s['relayerFee']} {s['feeAsset']}{' *' if s['feeNote'] else ''} | {fee_usd:.4f} | {total:.4f} ({total / usd * 100:.3f}%) | {s['ms'] / 1000:.1f} s (prove {s['proveMs'] / 1000:.2f} s, read {s['foldMs'] / 1000:.1f} s) | {s['payoutGas']:,} ({s.get('payoutParts', 1)})")
    elif "log" in r:
        for l in r["log"]:
            print(f"  {l}")
    elif "check" in r:
        print(f"{'PASS' if r['ok'] else 'FAIL'} | swap | {r['section']} | {r['check']} | {r['how']}"); ok &= r["ok"]
ok &= any("done" in r for r in rows)
sys.exit(0 if ok else 1)
EOF
stamp "== leak check: the asset ids each action shows on chain (DECISIONS 2026-12-05)"
# Each swap is two private transfers: the visitor's (relayed: only the fee asset, test zZEC, may
# show) and the house's payout (sent by its own wallet with no fee: no asset may show).
# LEAK_REPORT=1 only counts (for a run of an older wallet).
python3 -I "$HERE/leak-check.py" "$RPC" "$POOL" "$DRELAY" "$FROM" 1 "$ZZEC,$PUSD,$PBTC,$PETH" ${LEAK_REPORT:+--report} | tee "$WORK/leak.txt" || fail=1
echo "screenshots: $SHOTS"
stamp "end"
[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
