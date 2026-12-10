#!/usr/bin/env bash
# The C2 / B11 gate on the hash-based pool (PQ13): the p00ls in a browser tab, on a local
# chain. Stage: local testing.
#
#   web/app/run-pool.sh        # build, deploy PrivatePoolV2 on anvil, Firefox runs the pools view
#
# - Build: the SDK's WASM (crates/p00r-sdk-wasm/build.sh), the pool module's WASM
#   (crates/p00r-pool-wasm/build.sh) after its native tests (a deposit, a transfer and a
#   withdrawal round-trip through the pool's logs; two proofs of one statement differ), and the
#   web app with --pool (build.py pins both .wasm files).
# - Chain: anvil on 127.0.0.1; the four demo assets (the closed test zZEC and the three mock
#   assets, each with its real contract) and contracts/script/private/DeployPoolV2.s.sol, the
#   84532 deploy's script: Poseidon2BB24Hasher, PoolStarkVerifier (PQ9's hash-based STARK
#   verifier with the pool's AIR) and PrivatePoolV2, with the demo's caps, plus a DepositRelay
#   (POOLV2_DEPOSIT_RELAY=1). No Groth16 pool and no development-key verifier are deployed
#   (checked from the broadcast log below). Deposits carry no proof: the pool computes each
#   commitment (DECISIONS 2026-12-04).
# - The house (roadmap C2a): the worker's real `pool-relayer` (anvil dev account 4, the ExtData
#   executor) listens on 127.0.0.1:RELAY_PORT and the page reaches it as it reaches the web box:
#   POST /poolrelay/v1/pool/relay on its own origin (serve.py --poolrelay; the rehearsal's
#   Caddyfile has the same route, body cap 512 KB). It checks the code, the window, the proof's
#   root and nullifiers, simulates, and takes its fee, priced from eth_estimateGas with
#   POOLRELAY_PRICES (below): a deposit's in the asset deposited, a transfer's or withdrawal's in
#   the one fee asset, test zZEC (POOLRELAY_FEE_ASSET=1), from slot 1; it refuses a fee in any
#   other asset and a calldata that names an asset in a slot with no outflow.
# - The leak check (leak-check.py, DECISIONS 2026-12-05): after the run, every pool action's
#   calldata and logs are scanned for asset ids; a relayed private transfer must name only test
#   zZEC, a withdrawal only its own asset and test zZEC. LEAK_REPORT=1 only counts. No fold keeper: the pool pushes a root with
#   every action. Account 0 funds the test assets through the app's dev faucet (dev-house.js; on
#   the demo the faucet pays per code). The visitor's tab key holds no ETH, ever. POOL_RELAY=dev
#   uses the old in-page stand-in instead (a --dev build only).
# - The scan starts at the pool's deploy block (read from forge's broadcast receipts), in
#   chunks of LOG_CHUNK blocks (10,000 here; 200 on the Base test network, R3).
# - Firefox (headless, Marionette), ?auto=pool: the tab makes its words and its tab key, opens
#   the pools view (the pool module is fetched only then, checked against its pin), checks the
#   module's proof parameters, and for each of the four assets: gets it from the dev faucet,
#   deposits it (a permit and a Deposit signed in the tab; depositFor sent by the relayer; the
#   pool's commitment equals the tab's), finds the note and checks its root against the pool's,
#   proves (once) the same transfer twice to show the proof is blinded, proves a transfer to a
#   second pool wallet and a withdrawal to its EVM address in the tab, the relayer sends each, and
#   the pool contract verifies each STARK on chain. The relayer's fees, the time of each step,
#   the gas and calldata of each action, and the module's size are reported.
#
# POOL_PARAMS=p2 (unset by default: everything above, unchanged) runs the same gate under
# configuration P2 (ROADMAP-post-quantum-v0.3 §4, PQ-G17): the module's native tests and its
# WASM with p00r-pool-stark's `params-p2` (build.sh POOL_PARAMS=p2), script/DeployPoolStarkVerifierP2.s.sol first
# (the P2 verifier, its one honest proof and three refused mutations), then DeployPoolV2 with
# POOLV2_VERIFIER set to it (no PoolStarkVerifier deployed), the page told "params": "p2", and
# the relay's gas bounds about 20% over P2's measured verifier gas.
#
# POOL_VIEW=guided (unset by default: the advanced p00ls view, as above) runs the same chain,
# relayer and leak check with the guided page instead (?auto=pool&view=guided, app.js
# autoPoolGuided): keys made in the connect panel, the p00l wallet opened from the p00ls card, and
# each asset deposited (the deposit's max now), sent to the same wallet by its payment link (the
# send's max now; both parts on the split p00l) and withdrawn (the withdrawal's max now) only with
# the card's own controls; a stop's reason in the card, the switch to advanced and back in the
# middle of a send, and the card at 360 px are checked too. The relayer sends 12 requests.
#
# Env: ANVIL_PORT (19871), WEB_PORT (19872), MARIONETTE_PORT (19873), RELAY_PORT (19874),
# LOG_CHUNK (10000), POOL_RELAY (worker | dev), POOL_PARAMS (unset | p2), POOL_VIEW (unset | guided), WORKER (a built
# p00r-worker; unset: built here), FORGE_LOCK, FORGE_JOBS (2), CARGO_JOBS (4), SHOTS (screenshots
# dir). Nothing leaves 127.0.0.1.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SDKW=$ROOT/crates/p00r-sdk-wasm
POOLW=$ROOT/crates/p00r-pool-wasm
C=$ROOT/contracts
WEB_PORT=${WEB_PORT:-19872}
MN_PORT=${MARIONETTE_PORT:-19873}
RELAY_PORT=${RELAY_PORT:-19874}
unset FOLD_EVERY_SECS # the relayer refuses to start with it set
LOG_CHUNK=${LOG_CHUNK:-10000}
POOL_RELAY=${POOL_RELAY:-worker}
case "$POOL_RELAY" in worker | dev) ;; *) echo "POOL_RELAY is worker or dev" >&2; exit 2 ;; esac
POOL_PARAMS=${POOL_PARAMS:-}
p2_test=()
case "$POOL_PARAMS" in
  "") ;;
  p2) p2_test=(--features p00r-pool-stark/params-p2 --target-dir target/p2) ;;
  *) echo "POOL_PARAMS is unset or p2" >&2; exit 2 ;;
esac
export POOL_PARAMS # crates/p00r-pool-wasm/build.sh reads it
POOL_VIEW=${POOL_VIEW:-}
case "$POOL_VIEW" in "" | guided) ;; *) echo "POOL_VIEW is unset or guided" >&2; exit 2 ;; esac
WORK=$(mktemp -d)
chmod 700 "$WORK"
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL= FF= SERVE= MN= RELAYD=
cleanup() {
  for p in $MN $FF $SERVE $RELAYD $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ -n "${KEEP_WORK:-}" ]; then echo "work dir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

echo "== build"
(cd "$POOLW" && cargo test -q --locked -j "${CARGO_JOBS:-4}" --release "${p2_test[@]}" 2>&1 | grep -E "^test result|FAILED|panicked" ) || { echo "FAIL | native | the pool module's tests" >&2; exit 1; }
"$SDKW/build.sh" "$WORK/pkg" >/dev/null
"$POOLW/build.sh" "$WORK/pool" | tee "$WORK/pool-size.txt"
if [ "$POOL_RELAY" = worker ] && [ -z "${WORKER:-}" ]; then
  (cd "$ROOT/crates/p00r-worker" && cargo build -q --release --locked -j "${CARGO_JOBS:-4}") || { echo "FAIL | build | p00r-worker" >&2; exit 1; }
  WORKER=$ROOT/crates/p00r-worker/target/release/p00r-worker
fi

echo "== chain"
start_anvil "${ANVIL_PORT:-19871}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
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
for t in "$ZZEC" "$PUSD" "$PBTC" "$PETH"; do [ -n "$t" ] || { cat "$WORK/create.log" >&2; exit 1; }; done
for t in "$PUSD" "$PBTC" "$PETH"; do
  cap=$(cast call "$t" "mintCap()(uint256)" --rpc-url "$RPC" | awk '{print $1}')
  cast send "$t" "mint(address,uint256)" "$DEV0" "$cap" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
done
OUT=out/deploy/pool-v2-c2-$$.json
mkdir -p "$C/out/deploy"
# The 84532 deploy's script, as the founder runs it, plus a DepositRelay; the demo's caps.
lock=()
[ -n "${FORGE_LOCK:-}" ] && lock=(flock "$FORGE_LOCK")
P2V=
p2env=() # POOLV2_VERIFIER, set only under P2 (DeployPoolV2 deploys its own verifier otherwise)
if [ "$POOL_PARAMS" = p2 ]; then
  # The P2 verifier as its own script deploys it (the 84532 shape: a side deploy, then the pool
  # pointed at it), with its one honest verifyAndLog and the three mutations refused.
  p2dir=out/deploy/p2-$$
  (
    cd "$C"
    P2_OUT_DIR=$p2dir timeout 900 "${lock[@]}" forge script script/DeployPoolStarkVerifierP2.s.sol:DeployPoolStarkVerifierP2 --rpc-url "$RPC" \
      --broadcast --slow --unlocked --sender "$DEV0" -j "${FORGE_JOBS:-2}" >"$WORK/p2-deploy.log" 2>&1
  ) || { tail -30 "$WORK/p2-deploy.log" >&2; exit 1; }
  P2V=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["PoolStarkVerifierP2"])' "$C/$p2dir/p2-pool-verifier-31337.json")
  rm -rf "${C:?}/$p2dir"
  cp "$C/broadcast/DeployPoolStarkVerifierP2.s.sol/31337/run-latest.json" "$WORK/p2-broadcast.json"
  echo "PoolStarkVerifierP2 $P2V (configuration P2: 46 queries, 20 grinding bits over BabyBear^5)"
  # The split pool (DECISIONS 2026-12-07): a P2 transact is over the 131,072-byte transaction
  # limit, so transfers and withdrawals land in two transactions (RECORD-p2-split-2026-12-07).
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
cp "$C/broadcast/DeployPoolV2.s.sol/31337/run-latest.json" "$WORK/pool-broadcast.json"
# What was deployed, from the broadcast log: the hash-based pool and nothing Groth16.
python3 -I - "$WORK/pool-broadcast.json" "$WORK/pool.json" "$P2V" <<'EOF' || exit 1
import json, sys
d = json.load(open(sys.argv[1]))
out = json.load(open(sys.argv[2]))
p2v = sys.argv[3]  # under POOL_PARAMS=p2: the PoolStarkVerifierP2 the pool must point at
names = []
for tx in d["transactions"]:
    if tx.get("transactionType") in ("CREATE", "CREATE2"):
        names.append(tx.get("contractName") or "(raw create: the hasher)")
    names += [a.get("contractName") or "(created by the verifier: data)" for a in tx.get("additionalContracts") or []]
bad = [n for n in names if any(k in n for k in ("Groth16", "PoolTransactVerifier", "PrivatePoolLazyRoot", "DemoPool"))] + [n for n in names if n == "PrivatePool"]
ok = not bad and ("PrivatePoolV2Split" if p2v else "PrivatePoolV2") in names and out.get("groth16Pool") is False
if p2v:
    ok &= "PoolStarkVerifier" not in names and out.get("verifier", "").lower() == p2v.lower() and out.get("split") is True
    what = f"DeployPoolV2 (PrivatePoolV2Split: two transactions a spend) on PoolStarkVerifierP2 {p2v} (configuration P2)"
else:
    ok &= "PoolStarkVerifier" in names
    what = "DeployPoolV2"
print(f"{'PASS' if ok else 'FAIL'} | deploy | {what}: the hash-based pool, no Groth16 pool, no development-key verifier | created: {', '.join(names)}")
sys.exit(0 if ok else 1)
EOF
# The relayer's prices (POOLRELAY_PRICES: base units of the asset per ETH of gas). Test zZEC: the
# fixed nominal 100 test zZEC per ETH the demo uses on test networks (infra/rehearsal/
# rehearsal.env.example, POOLRELAY_PRICES), the bridge executor's ZEC_PER_ETH and the SDK's fee
# model. The three mock assets: the ratios of the demo pool's planned seed (6,000,000 pUSD,
# 60 pBTC, 3,600 pETH; DESIGN-house-quotes-v0.1.md), for this local gate only. Test ratios for
# assets with no value, not market prices; there is no oracle.
PRICES="$ZZEC=10000000000,$PUSD=1666666667,$PBTC=1666667,$PETH=1000000000000000000"
python3 -I - "$WORK/pool.json" "$WORK/pool-broadcast.json" "$POOL_PARAMS" "$POOL_RELAY" "$LOG_CHUNK" "$RELAYER" "$DEV0" "$ZZEC" "$PUSD" "$PBTC" "$PETH" >"$WORK/poolcfg.json" <<'EOF'
import json, sys
params = sys.argv.pop(3)  # POOL_PARAMS: "" or p2
d = json.load(open(sys.argv[1]))
# The pool's deploy block, from the deploy's own receipts: the wallets' birthday and the scan's start.
receipts = json.load(open(sys.argv[2]))["receipts"]
born = [r["blockNumber"] for r in receipts if (r.get("contractAddress") or "").lower() == d["pool"].lower()]
if len(born) != 1:
    sys.exit(f"the pool's deploy receipt is not in {sys.argv[2]}")
frm = int(born[0], 16) if isinstance(born[0], str) else int(born[0])
mode, chunk, relayer, funder, *tokens = sys.argv[3:]
meta = [("Test zZEC (unbacked testnet)", "tzZEC", 8, 100000000), ("p00rtal test USD (no value)", "pUSD", 6, 100000000),
        ("p00rtal test BTC (no value)", "pBTC", 8, 1000000), ("p00rtal test ETH (no value)", "pETH", 18, 500000000000000000)]
assets = [{"id": i + 1, "name": n, "symbol": s, "decimals": dec, "token": t, "try": str(tr)} for i, ((n, s, dec, tr), t) in enumerate(zip(meta, tokens))]
# feeAsset: the one asset every relayed transfer and withdrawal pays its fee in (test zZEC, asset
# 1; the relayer's POOLRELAY_FEE_ASSET), so a transfer names no other asset (DECISIONS 2026-12-05).
cfg = {"address": d["pool"], "depositRelay": d["depositRelay"], "verifier": d["verifier"], "relayer": relayer,
       "funder": funder, "fromBlock": frm, "logChunk": int(chunk), "roots": "eager", "proofs": "stark", "feeAsset": 1}
if mode == "dev":
    cfg.update(transport="dev", fees={})
else:
    # What the relayer charges, as the page asks it (pools.js relayFee): the same prices and
    # margin as the relayer's POOLRELAY_PRICES and POOLRELAY_MARGIN_BPS, its tip cap
    # (MAX_TIP_WEI), a gas bound per kind about 20% over the gas measured on PrivatePoolV2
    # (PQ13's dry run: transfer 10,155,685, withdrawal 10,201,773; a relayed deposit 492,000 to
    # 865,379 in this gate, growing with the tree), and 25% headroom on the base fee. The relayer itself prices each call from its own
    # eth_estimateGas, so the bound only has to be above it.
    cfg.update(transport="http", relay={"pricePerEth": {"tzZEC": "10000000000", "pUSD": "1666666667", "pBTC": "1666667", "pETH": "1000000000000000000"},
                                         "marginBps": 2000, "tipWei": "1", "headroomBps": 2500, "gas": {"deposit": 1050000, "transfer": 12200000, "withdrawal": 12250000}})
    if params == "p2":
        # P2's verifier: 11.41-11.75 M gas a proof (RECORD-p2-verifier-2026-12-06), so about
        # 12.0 M a transfer or withdrawal on the pool; the bounds about 20% over, under EIP-7825's
        # 16,777,216 cap.
        # Split in two transactions (DECISIONS 2026-12-07): both parts together, about 0.4 M over
        # the one transaction (RECORD-p2-split-2026-12-07), plus the relayer's part 2 overhead.
        cfg["relay"]["gas"].update(transfer=15200000, withdrawal=15250000)
if params == "p2":
    cfg["params"] = "p2"  # the page checks the module's parameters against it (app.js autoPool)
    cfg["split"] = True  # PrivatePoolV2Split: the page sends each spend's two parts (pools.js)
cfg["assets"] = assets
print(json.dumps(cfg))
EOF
FROM=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["fromBlock"])' "$WORK/poolcfg.json")
POOL=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["address"])' "$WORK/poolcfg.json")
DRELAY=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["depositRelay"])' "$WORK/poolcfg.json")
echo "pool $POOL ($([ "$POOL_PARAMS" = p2 ] && echo PrivatePoolV2Split || echo PrivatePoolV2)) deployed in block $FROM (the scan starts there); DepositRelay $DRELAY; head $(cast block-number --rpc-url "$RPC")"

if [ "$POOL_RELAY" = worker ]; then
  echo "== the house: pool-relayer on 127.0.0.1:$RELAY_PORT (no fold keeper: the pool's roots are eager)"
  if (exec 3<>/dev/tcp/127.0.0.1/"$RELAY_PORT") 2>/dev/null; then echo "port $RELAY_PORT is in use: set RELAY_PORT" >&2; exit 1; fi
  # Dev accounts on anvil (no keystore). MAX_TIP_WEI=1: anvil suggests a fixed 1 gwei tip over a
  # 0.01 gwei base fee; the page's fee assumes this cap.
  house_env=(EVM_RPC="$RPC" POOLRELAY_POOLS="$POOL" MAX_TIP_WEI=1 STATE="$WORK/house/state.json")
  mkdir -p "$WORK/house"
  env "${house_env[@]}" NAME=pool-relayer ACCOUNT=4 LP_DATA="$WORK/house/relayer" POOLRELAY_LISTEN="127.0.0.1:$RELAY_PORT" \
    POOLRELAY_DEPOSIT_RELAY="$DRELAY" POOLRELAY_PRICES="$PRICES" POOLRELAY_FEE_ASSET=1 "$WORKER" pool-relayer >"$WORK/relayer.log" 2>&1 &
  RELAYD=$!
  # Ready when it says it listens (a probe connection would count as a refused request).
  for _ in $(seq 1 50); do grep -q "pool relayer on chain" "$WORK/relayer.log" && break; sleep 0.2; done
  grep -q "pool relayer on chain" "$WORK/relayer.log" || { cat "$WORK/relayer.log" >&2; echo "FAIL | house | the pool relayer did not start" >&2; exit 1; }
  sed -n 1,3p "$WORK/relayer.log"
fi

echo "== app"
SITE=$WORK/site
python3 -I "$HERE/build.py" --out "$SITE" --sdk "$WORK/pkg/web" --pool "$WORK/pool/web" --dev | tee "$WORK/sizes.txt"
Z0=0x0000000000000000000000000000000000000000
python3 -I - "$WORK/poolcfg.json" "$SITE/app/config.json" <<EOF
import json, sys
pool = json.load(open(sys.argv[1]))
cfg = {"chainId": 31337, "network": "a local anvil chain (the p00ls; no escrow in this run)", "stage": "local testing",
       "transport": "dev", "escrow": "$Z0", "zzec": "$Z0", "lightClient": "$Z0", "fromBlock": 0,
       "tokenName": "Test zZEC (unbacked testnet)", "house": {"faucet": "$Z0", "lp": "$Z0", "executor": "$Z0"}, "testWallet": "$Z0",
       "pool": pool}
json.dump(cfg, open(sys.argv[2], "w"), indent=1)
EOF

APP=http://127.0.0.1:$WEB_PORT/app/index.html
SHOTS=${SHOTS:-$WORK/shots}
mkdir -p "$SHOTS"
fail=0
echo "== firefox (headless): ?auto=pool${POOL_VIEW:+&view=$POOL_VIEW}"
: >"$WORK/pool.jsonl"
relay_arg=()
[ "$POOL_RELAY" = worker ] && relay_arg=(--poolrelay "$RELAY_PORT")
python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --dev "${relay_arg[@]}" --results "$WORK/pool.jsonl" >/dev/null &
SERVE=$!
prof=$WORK/profile
mkdir -p "$prof"
printf 'user_pref("marionette.port", %s);\nuser_pref("browser.shell.checkDefaultBrowser", false);\n' "$MN_PORT" >"$prof/user.js"
firefox --headless --marionette --no-remote --profile "$prof" about:blank >"$WORK/firefox.log" 2>&1 &
FF=$!
limit=900
if [ "$POOL_VIEW" = guided ]; then
  # The page asks for the 360 px look ("narrowWanted") once its actions are done, and checks it.
  steps='[["size",1280,1000],["go","'"$APP"'?auto=pool&view=guided&report=1"],["sleep",40],["shot","'"$SHOTS/pools-guided-working.png"'"],["until","'"$WORK/pool.jsonl"'","narrowWanted",'"$limit"']'
  # Headless Firefox keeps a window at least 500 px wide: the page lays itself out 360 px wide
  # ("narrowShot") for the check and this screenshot.
  steps+=',["size",360,900],["sleep",1.5],["js","document.documentElement.dataset.narrow=\"1\""],["until","'"$WORK/pool.jsonl"'","narrowShot",60]'
  steps+=',["sleep",1],["shot","'"$SHOTS/pools-guided-360.png"'"],["js","document.documentElement.dataset.narrow=\"2\""],["wait","'"$WORK/pool.jsonl"'",120]'
  steps+=',["size",1280,1000],["sleep",1],["shot","'"$SHOTS/pools-guided.png"'"]]'
else
  steps='[["size",1280,1000],["go","'"$APP"'?auto=pool&report=1"],["sleep",40],["shot","'"$SHOTS/pools-working.png"'"],["wait","'"$WORK/pool.jsonl"'",'"$limit"'],["js","location.hash=\"pools\""],["sleep",2],["shot","'"$SHOTS/pools.png"'"]'
  steps+=',["size",390,900],["sleep",1],["shot","'"$SHOTS/pools-phone.png"'"]]'
fi
python3 -I "$HERE/marionette.py" "$MN_PORT" "$steps" >"$WORK/marionette.log" 2>&1 &
MN=$!
peak=0
while kill -0 "$MN" 2>/dev/null; do
  pids=$({ pgrep -P "$FF" 2>/dev/null || true; } | tr '\n' ',')"$FF"
  r=$(ps -o rss= -p "$pids" 2>/dev/null | awk '{s+=$1} END {print s+0}')
  [ "$r" -gt "$peak" ] && peak=$r
  sleep 2
done
wait "$MN" || { fail=1; tail -5 "$WORK/marionette.log" >&2; }
MN=
kill "$FF" 2>/dev/null || true; wait "$FF" 2>/dev/null || true; FF=
kill "$SERVE" 2>/dev/null || true; wait "$SERVE" 2>/dev/null || true; SERVE=
for p in $RELAYD; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
RELAYD=

if [ "$POOL_RELAY" = worker ]; then
  # The house's own log: every page request sent, none refused. 12 actions (4 deposits, 4
  # transfers, 4 withdrawals) plus one fee note for each asset but the fee asset (a transfer of
  # test zZEC to oneself: a transfer with change in another asset spends a whole small fee note).
  want=$(python3 -I -c 'import json,sys; print(next((json.loads(l)["timing"]["relays"] for l in open(sys.argv[1]) if "\"timing\"" in l), 0))' "$WORK/pool.jsonl")
  sent=$(grep -c " sent$" "$WORK/relayer.log" || true)
  refused=$(grep -c " refused: " "$WORK/relayer.log" || true)
  r_ok=$([ "$sent" = "$want" ] && [ "$sent" -ge 12 ] && [ "$refused" = 0 ] && echo PASS || echo FAIL)
  echo "$r_ok | house | the worker's pool-relayer sent every page request ($want: 4 deposits, 4 transfers, 4 withdrawals and the fee notes; each transfer and withdrawal about 100 KB of calldata), refused none | sent $sent, refused $refused"
  [ "$r_ok" = PASS ] || { fail=1; grep -E "refused|failed|ALARM" "$WORK/relayer.log" | head -20 >&2; }
fi

python3 -I - "$WORK/pool.jsonl" <<'EOF' || fail=1
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
ok = True
s = lambda ms: f"{ms / 1000:.1f} s"
for r in rows:
    if "error" in r:
        print(f"FAIL | pool | stopped | {r['error']}"); ok = False
    elif "done" in r:
        print(f"done | pool | {r['pass']} of {r['of']}")
    elif "timing" in r:
        t = r["timing"]
        print(f"timing | proofs: {t['proofSystem']}; module {t['wasmBytes']:,} bytes loaded in {t['loadMs']} ms; whole run {t['total_s']:.0f} s")
        for p in t["proofs"]:
            print(f"timing | {p['asset']} | transfer proof {p['transferProveMs']} ms, withdrawal proof {p['withdrawProveMs']} ms | gas: deposit {p['depositGas']:,}, transfer {p['transferGas']:,}, withdrawal {p['withdrawGas']:,} | calldata: transfer {p['transferBytes']:,} B, withdrawal {p['withdrawBytes']:,} B")
            for k in ("transfer", "withdraw"):
                q = p.get(f"{k}Parts")
                if q:
                    print(f"split | {p['asset']} | {k}: part 1 {q['bytes'][0]:,} B calldata ({q['bytes'][0] + 116:,} B signed), {q['gas'][0]:,} gas; part 2 {q['bytes'][1]:,} B ({q['bytes'][1] + 116:,} B signed), {q['gas'][1]:,} gas")
            w = p["foldWaitMs"]
            print(f"steps | {p['asset']} | deposit relay {s(p['depositRelayMs'])}, read {s(w[0])} | transfer: prove {s(p['transferTotalMs'])}, relay {s(p['transferRelayMs'])}, read {s(w[1])} | withdrawal: prove {s(p['withdrawTotalMs'])}, relay {s(p['withdrawRelayMs'])}, read {s(w[2])}")
            d, f, fd, fs = p["decimals"], p["fees"], p["feeDecimals"], p["feeSymbol"]
            note = " (with its fee note's transfer)" if p["feeNote"] else ""
            print(f"fees | {p['asset']} | deposit {int(f['deposit']) / 10**d:g} {p['asset']}; transfer{note} {int(f['transfer']) / 10**fd:g}, withdrawal {int(f['withdrawal']) / 10**fd:g} {fs}")
        proves = sorted(x for p in t["proofs"] for x in (p["transferProveMs"], p["withdrawProveMs"]))
        if proves:
            print(f"steps | proofs in the tab: {len(proves)}, median {proves[len(proves) // 2]} ms, longest {proves[-1]} ms")
    elif "log" in r:
        for l in r["log"]:
            print(f"  {l}")
    else:
        print(f"{'PASS' if r['ok'] else 'FAIL'} | pool | {r['section']} | {r['check']} | {r['how']}"); ok &= r["ok"]
ok &= any("done" in r for r in rows)
sys.exit(0 if ok else 1)
EOF
echo "== leak check: the asset ids each action shows on chain (DECISIONS 2026-12-05)"
# LEAK_REPORT=1 only counts (for a run of an older wallet); otherwise a relayed transfer must
# name only the fee asset, a withdrawal only its own asset and the fee asset.
python3 -I "$HERE/leak-check.py" "$RPC" "$POOL" "$DRELAY" "$FROM" 1 "$ZZEC,$PUSD,$PBTC,$PETH" ${LEAK_REPORT:+--report} | tee "$WORK/leak.txt" || fail=1
echo "Firefox peak resident memory (all its processes): $((peak / 1024)) MiB"
echo "== bundle"
grep -E "pkg/|app/ total|pools.js|pool-worker.js" "$WORK/sizes.txt"
echo "screenshots: $SHOTS"
[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
