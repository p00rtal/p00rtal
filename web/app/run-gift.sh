#!/usr/bin/env bash
# The p00l gift's gate (DECISIONS 2026-12-08): one faucet claim lands notes inside the p00l, and
# a fresh tab swaps or sends with no deposit of its own. Stage: local testing; test assets with no
# value. Nothing leaves 127.0.0.1.
#
#   web/app/run-gift.sh
#
# - Nothing is compiled but the faucet (crates/p00r-faucet, the server without its Zcash backend,
#   which this gate does not use). The contracts are deployed from built artifacts with `cast`
#   (ARTIFACTS: a contracts/out holding PoolStarkVerifierP2, PrivatePoolV2Split, Poseidon2BB24Hasher,
#   DepositRelay, TestAsset and TestZZECClosed; default this checkout's, else the main checkout's):
#   box C's shape, the split p00l on configuration P2's verifier, the four demo assets.
# - The web packages are prebuilt (SDK_PKG and POOL_PKG, as web/app/test-layout.mjs: the
#   rehearsal's SDK and the P2 pool module from ops/webnew-p2), the pool relayer is a built
#   p00r-worker (WORKER; default this checkout's, else the main checkout's).
# - The house: the worker's pool-relayer (anvil dev account 4). Its tzZEC price is set so that one
#   relayed spend's fee is about 0.0006 tzZEC (the box's measured 0.00052-0.00078), with the tip
#   at 1 gwei so anvil's falling base fee moves it by under 2%.
# - The faucet: `p00r-faucet serve` paying on anvil from its own hot key, which holds test ETH,
#   tzZEC, pUSD, pBTC and pETH; role `light` gets the gift: 0.01 tzZEC and two 0.0009 tzZEC fee
#   notes, 25 pUSD, 0.0005 pBTC, 0.015 pETH. One code (light=1) for the tab.
# - Firefox (headless, Marionette), ?auto=gift#r=<code> (app.js autoGift): words, tab key, the
#   faucet step (proof of work in the tab, the gift's notes made in the tab's p00l wallet and
#   sealed to the faucet), the notes found in the p00l, a check that the tab's EVM address sent
#   nothing, then 10 pUSD sent inside the p00l with change (its fee one of the gift's small tzZEC
#   notes: no fee note made first) and 0.002 tzZEC. After it, the faucet's own transactions are
#   read back: the gas of each approval and deposit.
#
# Env: ANVIL_PORT (19881), WEB_PORT (19882), MARIONETTE_PORT (19883), RELAY_PORT (19884),
# FAUCET_PORT (19885), SDK_PKG, POOL_PKG, ARTIFACTS, WORKER, FAUCET_BIN, CARGO_JOBS (2), SHOTS.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
MAIN=$(cd "$ROOT" && git worktree list --porcelain | awk '/^worktree / && !n {print $2; n = 1}')
WEB_PORT=${WEB_PORT:-19882}
MN_PORT=${MARIONETTE_PORT:-19883}
RELAY_PORT=${RELAY_PORT:-19884}
FAUCET_PORT=${FAUCET_PORT:-19885}
unset FOLD_EVERY_SECS
first() { for p in "$@"; do [ -e "$p" ] && { echo "$p"; return; }; done; }
SDK_PKG=${SDK_PKG:-$(first "$ROOT/infra/rehearsal/state/sdk-pkg/web" "$MAIN/infra/rehearsal/state/sdk-pkg/web")}
POOL_PKG=${POOL_PKG:-$(first "$ROOT/../ops/webnew-p2/pool-p2/web" "$MAIN/../ops/webnew-p2/pool-p2/web")}
ARTIFACTS=${ARTIFACTS:-$(first "$ROOT/contracts/out/PoolStarkVerifierP2.sol" "$MAIN/contracts/out/PoolStarkVerifierP2.sol")}
ARTIFACTS=${ARTIFACTS%/PoolStarkVerifierP2.sol}
WORKER=${WORKER:-$(first "$ROOT/crates/p00r-worker/target/release/p00r-worker" "$MAIN/crates/p00r-worker/target/release/p00r-worker")}
for v in SDK_PKG POOL_PKG ARTIFACTS WORKER; do [ -n "${!v}" ] || { echo "no $v: set it (see the header)" >&2; exit 2; }; done
WORK=$(mktemp -d)
chmod 700 "$WORK"
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL= FF= SERVE= MN= RELAYD= FAU=
cleanup() {
  for p in $MN $FF $SERVE $RELAYD $FAU $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ -n "${KEEP_WORK:-}" ]; then echo "work dir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

echo "== build: the faucet (server, no Zcash backend)"
FBIN=${FAUCET_BIN:-$ROOT/crates/p00r-faucet/target/release/p00r-faucet}
if [ -z "${FAUCET_BIN:-}" ]; then
  (cd "$ROOT/crates/p00r-faucet" && cargo build -q --release --locked -j "${CARGO_JOBS:-2}" --no-default-features --features server) || { echo "FAIL | build | p00r-faucet" >&2; exit 1; }
fi
echo "packages: SDK $SDK_PKG, pool $POOL_PKG; artifacts $ARTIFACTS; worker $WORKER"

echo "== chain"
start_anvil "${ANVIL_PORT:-19881}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
DEV0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil's public test account 0: deployer and minter
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
RELAYER=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[4])' "$WORK/accounts.json")
code() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["bytecode"]["object"])' "$ARTIFACTS/$1"; }
# create <artifact> [<constructor signature> <args...>]: deploys from DEV0, prints the address.
create() {
  local bc args=""
  bc=$(code "$1")
  [ $# -gt 1 ] && args=$(cast abi-encode "$2" "${@:3}" | sed 's/^0x//')
  cast send --unlocked --from "$DEV0" --rpc-url "$RPC" --json --create "$bc$args" 2>>"$WORK/create.log" |
    python3 -I -c 'import json,sys; r=json.load(sys.stdin); assert r["status"] in ("0x1", 1), r; print(r["contractAddress"])'
}
ZZEC=$(create TestZZEC.sol/TestZZECClosed.json "f(address,uint256)" "$DEV0" 210000000000)
PUSD=$(create TestAsset.sol/TestAsset.json "f(string,string,uint8,address,uint256)" "p00rtal test USD (no value)" pUSD 6 "$DEV0" 1000000000000)
PBTC=$(create TestAsset.sol/TestAsset.json "f(string,string,uint8,address,uint256)" "p00rtal test BTC (no value)" pBTC 8 "$DEV0" 1000000000)
PETH=$(create TestAsset.sol/TestAsset.json "f(string,string,uint8,address,uint256)" "p00rtal test ETH (no value)" pETH 18 "$DEV0" 600000000000000000000)
for t in "$PUSD" "$PBTC" "$PETH"; do
  cast send -q "$t" "mint(address,uint256)" "$DEV0" "$(cast call "$t" "mintCap()(uint256)" --rpc-url "$RPC" | awk '{print $1}')" --unlocked --from "$DEV0" --rpc-url "$RPC"
done
HASHER=$(create Poseidon2BB24Hasher.sol/Poseidon2BB24Hasher.json)
P2V=$(create PoolStarkVerifierP2.sol/PoolStarkVerifierP2.json)
FROM=$(cast block-number --rpc-url "$RPC")
# The demo's caps (web/app/run-pool.sh) and DeployPoolV2's default minimums (a millionth of each cap).
POOL=$(create PrivatePoolV2Split.sol/PrivatePoolV2Split.json "f(address,address,address[],uint256[],uint256[],uint256[])" "$P2V" "$HASHER" \
  "[$ZZEC,$PUSD,$PBTC,$PETH]" "[10000000000,1000000000000,1000000000,600000000000000000000]" \
  "[210000000000,20000000000000,10000000000,5000000000000000000000]" "[10000,1000000,1000,600000000000000]")
DRELAY=$(create DepositRelay.sol/DepositRelay.json)
for a in "$ZZEC" "$PUSD" "$PBTC" "$PETH" "$HASHER" "$P2V" "$POOL" "$DRELAY"; do [ -n "$a" ] || { tail -20 "$WORK/create.log" >&2; echo "FAIL | deploy" >&2; exit 1; }; done
[ "$(cast call "$POOL" "LOCK_BLOCKS()(uint256)" --rpc-url "$RPC" 2>/dev/null | awk '{print $1}')" != "" ] || { echo "FAIL | deploy | the pool is not the split p00l" >&2; exit 1; }
echo "PASS | deploy | PrivatePoolV2Split $POOL on PoolStarkVerifierP2 $P2V (from built artifacts; nothing compiled), block $FROM"

# One relayed spend's fee about 0.0006 tzZEC: the page's bound (15,200,000 gas a transfer on the
# split p00l) x (2 x base fee + a 1 gwei tip) x price x 1.2 margin x 1.25 headroom.
TIP=1000000000
TZ_PER_ETH=$(python3 -I -c 'print(round(60000 * 10**18 / (15200000 * (2 * 10**7 + 10**9) * 1.5)))')
PRICES="$ZZEC=$TZ_PER_ETH,$PUSD=1429010000,$PBTC=3049100,$PETH=1000000000000000000"
echo "relayer prices (base units per ETH of gas; test ratios, no value): tzZEC $TZ_PER_ETH"

echo "== the house: pool-relayer on 127.0.0.1:$RELAY_PORT"
if (exec 3<>/dev/tcp/127.0.0.1/"$RELAY_PORT") 2>/dev/null; then echo "port $RELAY_PORT is in use: set RELAY_PORT" >&2; exit 1; fi
mkdir -p "$WORK/house"
env EVM_RPC="$RPC" POOLRELAY_POOLS="$POOL" MAX_TIP_WEI=$TIP STATE="$WORK/house/state.json" NAME=pool-relayer ACCOUNT=4 LP_DATA="$WORK/house/relayer" \
  POOLRELAY_LISTEN="127.0.0.1:$RELAY_PORT" POOLRELAY_DEPOSIT_RELAY="$DRELAY" POOLRELAY_PRICES="$PRICES" POOLRELAY_FEE_ASSET=1 "$WORKER" pool-relayer >"$WORK/relayer.log" 2>&1 &
RELAYD=$!
for _ in $(seq 1 50); do grep -q "pool relayer on chain" "$WORK/relayer.log" && break; sleep 0.2; done
grep -q "pool relayer on chain" "$WORK/relayer.log" || { cat "$WORK/relayer.log" >&2; echo "FAIL | house | the pool relayer did not start" >&2; exit 1; }

echo "== the faucet, with the p00l gift"
python3 -I - "$WORK/faucet.json" "$RPC" "$FAUCET_PORT" "$WORK/faucet-state" "$POOL" "$ZZEC" "$PUSD" "$PBTC" "$PETH" <<'EOF'
import json, sys
out, rpc, port, state, pool, zzec, pusd, pbtc, peth = sys.argv[1:]
cfg = {"faucet_id": "p00rtal-gift-gate", "listen": f"127.0.0.1:{port}", "state_dir": state, "tree_cap": 10,
       # The faucet's default memory and passes, fewer bits: about 2^8 hashes in the tab.
       "pow": {"m_kib": 16384, "t": 2, "p": 1, "difficulty": 8},
       "roles": {"light": {"zec": 1, "evm": 1}},
       "evm": {"backend": "rpc", "rpc": rpc, "chain_id": 31337, "eth_wei": "2000000000000000",
               "eth_daily_cap_wei": "1000000000000000000", "per_key_per_day": 1, "max_fee_gwei": 50, "confirm_secs": 30,
               "tokens": [{"symbol": "tzZEC", "address": zzec, "amount": "30000000", "daily_cap": "1000000000"}]},
       # The gift proposed for box C (DECISIONS 2026-12-08), caps for 100 claims a day.
       "p00l": {"pool": pool, "roles": ["light"], "assets": [
           {"id": 1, "symbol": "tzZEC", "token": zzec, "decimals": 8, "notes": ["1000000", "90000", "90000"], "daily_cap": "118000000"},
           {"id": 2, "symbol": "pUSD", "token": pusd, "decimals": 6, "notes": ["25000000"], "daily_cap": "2500000000"},
           {"id": 3, "symbol": "pBTC", "token": pbtc, "decimals": 8, "notes": ["50000"], "daily_cap": "5000000"},
           {"id": 4, "symbol": "pETH", "token": peth, "decimals": 18, "notes": ["15000000000000000"], "daily_cap": "1500000000000000000"}]}}
json.dump(cfg, open(out, "w"), indent=1)
EOF
FLOAT=$("$FBIN" init -c "$WORK/faucet.json" | awk '/^evm float/{print $NF}')
cast rpc anvil_setBalance "$FLOAT" 0x56BC75E2D63100000 --rpc-url "$RPC" >/dev/null # 100 test ETH
cast send -q --unlocked --from "$DEV0" --rpc-url "$RPC" "$ZZEC" 'transfer(address,uint256)' "$FLOAT" 2000000000
cast send -q --unlocked --from "$DEV0" --rpc-url "$RPC" "$PUSD" 'transfer(address,uint256)' "$FLOAT" 5000000000
cast send -q --unlocked --from "$DEV0" --rpc-url "$RPC" "$PBTC" 'transfer(address,uint256)' "$FLOAT" 10000000
cast send -q --unlocked --from "$DEV0" --rpc-url "$RPC" "$PETH" 'transfer(address,uint256)' "$FLOAT" 3000000000000000000
CODE=$("$FBIN" admin issue -c "$WORK/faucet.json" --slots light=1 2>/dev/null)
"$FBIN" serve -c "$WORK/faucet.json" 2>"$WORK/faucet.log" &
FAU=$!
for _ in $(seq 50); do curl -sf "http://127.0.0.1:$FAUCET_PORT/healthz" >/dev/null && break; sleep 0.2; done
sleep 1 # the float's first balance read
curl -sf "http://127.0.0.1:$FAUCET_PORT/v1/info" | python3 -I -c 'import json,sys; g=json.load(sys.stdin)["p00l"]; print("faucet: p00l gift of", len(g["notes"]), "notes for roles", g["roles"])'

echo "== app"
SITE=$WORK/site
python3 -I "$HERE/build.py" --out "$SITE" --sdk "$SDK_PKG" --pool "$POOL_PKG" --dev >"$WORK/sizes.txt"
python3 -I - "$SITE/app/config.json" "$POOL" "$DRELAY" "$P2V" "$RELAYER" "$FROM" "$TZ_PER_ETH" "$TIP" "$ZZEC" "$PUSD" "$PBTC" "$PETH" <<'EOF'
import json, sys
out, pool, drelay, verifier, relayer, frm, tz, tip, *tokens = sys.argv[1:]
meta = [("Test zZEC (unbacked testnet)", "tzZEC", 8, "100000000"), ("p00rtal test USD (no value)", "pUSD", 6, "100000000"),
        ("p00rtal test BTC (no value)", "pBTC", 8, "1000000"), ("p00rtal test ETH (no value)", "pETH", 18, "500000000000000000")]
Z0 = "0x" + "0" * 40
cfg = {"chainId": 31337, "network": "a local anvil chain (the p00l gift; no escrow in this run)", "stage": "local testing",
       "transport": "dev", "escrow": Z0, "zzec": tokens[0], "lightClient": Z0, "fromBlock": 0,
       "tokenName": "Test zZEC (unbacked testnet)", "house": {"faucet": Z0, "lp": Z0, "executor": Z0}, "testWallet": Z0,
       "faucet": "/faucet",
       "pool": {"address": pool, "depositRelay": drelay, "verifier": verifier, "relayer": relayer, "fromBlock": int(frm), "logChunk": 10000,
                "roots": "eager", "proofs": "stark", "feeAsset": 1, "transport": "http", "split": True, "params": "p2",
                "relay": {"pricePerEth": {"tzZEC": tz, "pUSD": "1429010000", "pBTC": "3049100", "pETH": "1000000000000000000"},
                          "marginBps": 2000, "tipWei": tip, "headroomBps": 2500, "gas": {"deposit": 1050000, "transfer": 15200000, "withdrawal": 15250000}},
                "assets": [{"id": i + 1, "name": n, "symbol": s, "decimals": d, "token": t, "try": tr} for i, ((n, s, d, tr), t) in enumerate(zip(meta, tokens))]}}
json.dump(cfg, open(out, "w"), indent=1)
EOF

echo "== firefox (headless): ?auto=gift"
APP=http://127.0.0.1:$WEB_PORT/app/index.html
SHOTS=${SHOTS:-$WORK/shots}
mkdir -p "$SHOTS"
: >"$WORK/gift.jsonl"
python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --dev --faucet "$FAUCET_PORT" --poolrelay "$RELAY_PORT" --results "$WORK/gift.jsonl" >/dev/null &
SERVE=$!
prof=$WORK/profile
mkdir -p "$prof"
printf 'user_pref("marionette.port", %s);\nuser_pref("browser.shell.checkDefaultBrowser", false);\n' "$MN_PORT" >"$prof/user.js"
firefox --headless --marionette --no-remote --profile "$prof" about:blank >"$WORK/firefox.log" 2>&1 &
FF=$!
steps='[["size",1280,1000],["go","'"$APP"'?auto=gift&report=1#r='"$CODE"'"],["wait","'"$WORK/gift.jsonl"'",900],["sleep",1],["shot","'"$SHOTS/gift-trip.png"'"]'
steps+=',["js","location.hash=\"pools\""],["sleep",2],["shot","'"$SHOTS/gift-pools.png"'"],["size",390,900],["sleep",1],["shot","'"$SHOTS/gift-pools-phone.png"'"]]'
fail=0
python3 -I "$HERE/marionette.py" "$MN_PORT" "$steps" >"$WORK/marionette.log" 2>&1 || { fail=1; tail -5 "$WORK/marionette.log" >&2; }
for p in $FF $SERVE $RELAYD; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
FF= SERVE= RELAYD=

python3 -I - "$WORK/gift.jsonl" <<'EOF' || fail=1
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
ok = True
for r in rows:
    if "error" in r:
        print(f"FAIL | gift | stopped | {r['error']}"); ok = False
    elif "done" in r:
        print(f"done | gift | {r['pass']} of {r['of']}")
    elif "gift" in r:
        g = r["gift"]
        print(f"timing | code to coins and p00l notes {g['claim_s']:.0f} s (proof of work included); first send in the p00l {g['firstSend_s']:.1f} s; whole run {g['total_s']:.0f} s")
        print(f"timing | fees paid from the gift: {', '.join(g['fees'])} tzZEC; left in the p00l: {g['left']}")
        for k, v in g["tabNotes"].items():
            print(f"tab | {k}: {v}")
    elif "log" in r:
        for l in r["log"]:
            print(f"  {l}")
    elif "check" in r:
        print(f"{'PASS' if r['ok'] else 'FAIL'} | gift | {r['section']} | {r['check']} | {r['how']}"); ok &= r["ok"]
ok &= any("done" in r for r in rows)
sys.exit(0 if ok else 1)
EOF

echo "== the faucet's transactions (its hot key $FLOAT), read back from the chain"
python3 -I - "$RPC" "$FLOAT" "$FROM" "$POOL" <<'EOF' || fail=1
import json, sys, urllib.request
rpc, me, frm, pool = sys.argv[1], sys.argv[2].lower(), int(sys.argv[3]), sys.argv[4].lower()
def call(m, p):
    r = json.load(urllib.request.urlopen(urllib.request.Request(rpc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(), {"Content-Type": "application/json"})))
    return r["result"]
head = int(call("eth_blockNumber", []), 16)
kinds = {"0x095ea7b3": "approve", "0xa9059cbb": "token transfer", "0x": "ETH"}
rows = []
for b in range(frm, head + 1):
    for tx in call("eth_getBlockByNumber", [hex(b), True])["transactions"]:
        if tx["from"].lower() != me:
            continue
        rc = call("eth_getTransactionReceipt", [tx["hash"]])
        sel = tx["input"][:10] if len(tx["input"]) > 2 else "0x"
        kind = "deposit" if (tx["to"] or "").lower() == pool else kinds.get(sel, sel)
        rows.append((b, kind, int(rc["gasUsed"], 16), rc["status"]))
deps = [g for _, k, g, s in rows if k == "deposit" and s == "0x1"]
for b, k, g, s in rows:
    print(f"faucet tx | block {b} | {k} | {g:,} gas | status {s}")
blocks = sorted({b for b, *_ in rows})
ok = len(deps) == 6 and all(s == "0x1" for *_, s in rows)
print(f"{'PASS' if ok else 'FAIL'} | gas | one claim: {len(rows)} transactions from the faucet's key ({len(deps)} deposits: {min(deps or [0]):,} to {max(deps or [0]):,} gas, {sum(deps):,} in all; {sum(g for _, k, g, _ in rows if k == 'approve'):,} gas of first-time approvals), in {len(blocks)} blocks")
sys.exit(0 if ok else 1)
EOF
grep -E "refused|ALARM" "$WORK/relayer.log" | head -5 || true
echo "screenshots: $SHOTS"
[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; tail -20 "$WORK/faucet.log" >&2; exit 1; }
