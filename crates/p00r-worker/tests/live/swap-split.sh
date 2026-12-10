#!/usr/bin/env bash
# The S0 swap desk on the P2 split p00l (PrivatePoolV2Split, DECISIONS 2026-12-07) on a local
# chain, end to end, without a browser. Stage: local testing; test assets with no value.
#
#   crates/p00r-worker/tests/live/swap-split.sh
#
# - Build: the worker (release) and the pool module's native `pool-house` under configuration P2
#   (`--features p00r-pool-stark/params-p2`, the feature build.sh takes with POOL_PARAMS=p2, in
#   crates/p00r-pool-wasm/target/p2).
# - Chain: anvil on 127.0.0.1. The four demo assets, PoolStarkVerifierP2
#   (script/DeployPoolStarkVerifierP2.s.sol) and DeployPoolV2 with POOLV2_VERIFIER and
#   POOLV2_SPLIT=1, as web/app/run-pool.sh does with POOL_PARAMS=p2.
# - The house: `pool-relayer` (account 4) and `swap-desk` (account 6) on the split pool, the
#   desk's wallet a P2 `pool-house` from a fresh seed, seeded by account 0 with two notes of each
#   asset. The desk must find the split pool by itself (SWAPDESK_SPLIT unset).
# - The visitor: a second P2 `pool-house` (the tab's wallet, natively) with 100 pUSD and 5 test
#   zZEC (the fee asset). Two swaps, pUSD -> pETH, then the pETH it got -> pUSD: a quote, A to the
#   house by a split transfer through the pool relayer (both parts in one request, as the tab
#   sends them), a settle with part 1's hash (refused: the outputs are on part 2), then with part
#   2's; the desk pays B in two parts from its own key, and the visitor finds exactly the quoted
#   B. Checked: both payout parts from the desk's address, part 1 with TransactBegun, part 2 with
#   Transacted; the demo swap names both; the desk's log, with no code and no pool address.
#
# Env: ANVIL_PORT (19891), RELAY_PORT (19894), DESK_PORT (19895), WORKER (a built p00r-worker;
# unset: built here), HELPER (a P2 pool-house; unset: built here), FORGE_LOCK, FORGE_JOBS (2),
# CARGO_JOBS (2), KEEP_WORK. Nothing leaves 127.0.0.1.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
POOLW=$ROOT/crates/p00r-pool-wasm
C=$ROOT/contracts
RELAY_PORT=${RELAY_PORT:-19894}
DESK_PORT=${DESK_PORT:-19895}
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
WORK=$(mktemp -d)
chmod 700 "$WORK"
# shellcheck source=../../../p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL= RELAYD= DESKD=
cleanup() {
  for p in $DESKD $RELAYD $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ -n "${KEEP_WORK:-}" ]; then echo "work dir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT
T0=$(date +%s)
stamp() { echo "[$(($(date +%s) - T0)) s] $*"; }

stamp "== build"
if [ -z "${WORKER:-}" ]; then
  (cd "$ROOT/crates/p00r-worker" && cargo build -q --release --locked -j "${CARGO_JOBS:-2}") || { echo "FAIL | build | p00r-worker" >&2; exit 1; }
  WORKER=$ROOT/crates/p00r-worker/target/release/p00r-worker
fi
if [ -z "${HELPER:-}" ]; then
  (cd "$POOLW" && cargo build -q --release --locked -j "${CARGO_JOBS:-2}" --bin pool-house --features p00r-pool-stark/params-p2 --target-dir target/p2) ||
    { echo "FAIL | build | pool-house (P2)" >&2; exit 1; }
  HELPER=$POOLW/target/p2/release/pool-house
fi

stamp "== chain"
start_anvil "${ANVIL_PORT:-19891}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
DEV0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil's public test account 0: deployer, minter, the float
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
acct() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[int(sys.argv[2])])' "$WORK/accounts.json" "$1"; }
RELAYER=$(acct 4)
DESKKEY=$(acct 6)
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
lock=()
[ -n "${FORGE_LOCK:-}" ] && lock=(flock "$FORGE_LOCK")
mkdir -p "$C/out/deploy"
p2dir=out/deploy/p2-split-desk-$$
(
  cd "$C"
  P2_OUT_DIR=$p2dir timeout 900 "${lock[@]}" forge script script/DeployPoolStarkVerifierP2.s.sol:DeployPoolStarkVerifierP2 --rpc-url "$RPC" \
    --broadcast --slow --unlocked --sender "$DEV0" -j "${FORGE_JOBS:-2}" >"$WORK/p2-deploy.log" 2>&1
) || { tail -30 "$WORK/p2-deploy.log" >&2; exit 1; }
P2V=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["PoolStarkVerifierP2"])' "$C/$p2dir/p2-pool-verifier-31337.json")
rm -rf "${C:?}/$p2dir"
OUT=out/deploy/pool-v2-split-desk-$$.json
(
  cd "$C"
  POOLV2_VERIFIER="$P2V" POOLV2_SPLIT=1 POOLV2_TOKENS="$ZZEC,$PUSD,$PBTC,$PETH" POOLV2_DEPOSIT_CAPS=10000000000,1000000000000,1000000000,600000000000000000000 \
    POOLV2_CAPS=210000000000,20000000000000,10000000000,5000000000000000000000 POOLV2_OUT=$OUT \
    timeout 600 "${lock[@]}" forge script script/private/DeployPoolV2.s.sol:DeployPoolV2 --rpc-url "$RPC" --broadcast --slow --unlocked \
    --sender "$DEV0" -j "${FORGE_JOBS:-2}" >"$WORK/pool-deploy.log" 2>&1
) || { tail -30 "$WORK/pool-deploy.log" >&2; exit 1; }
mv "$C/$OUT" "$WORK/pool.json"
POOL=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["pool"])' "$WORK/pool.json")
FROM=$(python3 -I - "$C/broadcast/DeployPoolV2.s.sol/31337/run-latest.json" "$POOL" <<'EOF'
import json, sys
rs = [r for r in json.load(open(sys.argv[1]))["receipts"] if (r.get("contractAddress") or "").lower() == sys.argv[2].lower()]
b = rs[0]["blockNumber"]
print(int(b, 16) if isinstance(b, str) else int(b))
EOF
)
LOCK=$(cast call "$POOL" "LOCK_BLOCKS()(uint256)" --rpc-url "$RPC" | awk '{print $1}')
stamp "PrivatePoolV2Split $POOL (block $FROM, LOCK_BLOCKS $LOCK) on PoolStarkVerifierP2 $P2V"

stamp "== notes: the house's (two of each asset) and the visitor's (100 pUSD, 5 test zZEC), deposited by account 0"
for who in house visitor; do
  python3 -I -c 'import os; print("0x" + os.urandom(64).hex())' >"$WORK/$who.seed"
  chmod 600 "$WORK/$who.seed"
done
notes() { # notes <seed file> <asset:amount ...>: prints asset amount p ciphertext per note
  python3 -I - "$HELPER" "$1" "$POOL" "$FROM" "${@:2}" <<'EOF'
import json, os, subprocess, sys
helper, seed_file, pool, birthday, *want = sys.argv[1:]
p = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(m):
    p.stdin.write(json.dumps(m) + "\n"); p.stdin.flush()
    r = json.loads(p.stdout.readline())
    if not r.get("ok"):
        sys.exit(f"pool-house: {r.get('error')}")
    return r
o = ask({"cmd": "open", "seed": open(seed_file).read().strip(), "account": 0, "chainId": 31337, "pool": pool, "birthday": int(birthday)})
if o.get("params") != "p2":
    sys.exit(f"pool-house proves with {o.get('params')} parameters, not P2")
for w in want:
    asset, amount = w.split(":")
    r = ask({"cmd": "depositNote", "asset": int(asset), "amount": amount, "rseed": "0x" + os.urandom(32).hex()})
    print(asset, amount, r["p"], r["ciphertext"])
p.stdin.close(); p.wait()
EOF
}
notes "$WORK/house.seed" 1:1000000000 2:10000000000 3:100000000 4:20000000000000000000 1:1000000000 2:10000000000 3:100000000 4:20000000000000000000 >"$WORK/notes.txt"
notes "$WORK/visitor.seed" 2:100000000 1:500000000 >>"$WORK/notes.txt"
TOKENS=(x "$ZZEC" "$PUSD" "$PBTC" "$PETH")
while read -r asset amount p ct; do
  cast send "${TOKENS[$asset]}" "approve(address,uint256)" "$POOL" "$amount" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
  cast send "$POOL" "deposit(uint32,uint96,uint256,bytes)" "$asset" "$amount" "$p" "$ct" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
done <"$WORK/notes.txt"
stamp "$(wc -l <"$WORK/notes.txt") notes deposited"

stamp "== the house: pool-relayer :$RELAY_PORT, swap-desk :$DESK_PORT"
for port in "$RELAY_PORT" "$DESK_PORT"; do
  if (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then echo "port $port is in use" >&2; exit 1; fi
done
mkdir -p "$WORK/house"
env EVM_RPC="$RPC" MAX_TIP_WEI=1 STATE="$WORK/house/state.json" NAME=pool-relayer ACCOUNT=4 LP_DATA="$WORK/house/relayer" POOLRELAY_POOLS="$POOL" \
  POOLRELAY_LISTEN="127.0.0.1:$RELAY_PORT" POOLRELAY_PRICES="$ZZEC=10000000000,$PUSD=1666666667,$PBTC=1666667,$PETH=1000000000000000000" POOLRELAY_FEE_ASSET=1 \
  "$WORKER" pool-relayer >"$WORK/relayer.log" 2>&1 &
RELAYD=$!
# Test prices (local chains only; labelled so in every quote): ZEC 828.34, BTC 59,379.99, ETH 2,000.
env EVM_RPC="$RPC" MAX_TIP_WEI=1 STATE="$WORK/house/state.json" NAME=swap-desk ACCOUNT=6 LP_DATA="$WORK/house/desk" \
  SWAPDESK_LISTEN="127.0.0.1:$DESK_PORT" SWAPDESK_POOL="$POOL" SWAPDESK_POOL_FROM="$FROM" SWAPDESK_HELPER="$HELPER" SWAPDESK_SEED_FILE="$WORK/house.seed" \
  SWAPDESK_ASSETS="tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18" SWAPDESK_PRICES="tzZEC=test:828.34,pUSD=usd:1,pBTC=test:59379.99,pETH=test:2000" \
  "$WORKER" swap-desk >"$WORK/desk.log" 2>&1 &
DESKD=$!
for _ in $(seq 1 150); do grep -q "pool relayer on chain" "$WORK/relayer.log" && grep -q "swap desk on chain" "$WORK/desk.log" && break; sleep 0.2; done
grep -q "pool relayer on chain" "$WORK/relayer.log" || { cat "$WORK/relayer.log" >&2; echo "FAIL | house | the pool relayer did not start" >&2; exit 1; }
grep -q "swap desk on chain" "$WORK/desk.log" || { cat "$WORK/desk.log" >&2; echo "FAIL | house | the swap desk did not start" >&2; exit 1; }
fail=0
check() { # check <ok 0/1> <what> <how>
  if [ "$1" = 1 ]; then echo "PASS | desk | $2 | $3"; else echo "FAIL | desk | $2 | $3"; fail=1; fi
}
check "$(grep -q "payouts in two parts on the P2 split pool (lock $LOCK blocks; proofs under p2)" "$WORK/desk.log" && echo 1 || echo 0)" \
  "the desk finds the split pool by itself (SWAPDESK_SPLIT unset) and a P2 helper" "$(grep -o 'payouts [^;]*' "$WORK/desk.log" | head -1)"

stamp "== the visitor: two swaps through the relayer and the desk"
python3 -I - "$HELPER" "$WORK/visitor.seed" "$POOL" "$FROM" "$RPC" "http://127.0.0.1:$RELAY_PORT" "http://127.0.0.1:$DESK_PORT" "$RELAYER" "$DESKKEY" >"$WORK/visitor.txt" 2>&1 <<'EOF' || fail=1
import json, os, subprocess, sys, time, urllib.request
helper, seed_file, pool, birthday, rpc_url, relay, desk, relayer, deskkey = sys.argv[1:]
net = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"content-type": "application/json"})
    try:
        with net.open(req, timeout=600) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read())
def get(url):
    with net.open(url, timeout=60) as r:
        return json.loads(r.read())
def rpc(method, params):
    r = post(rpc_url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if "error" in r:
        raise SystemExit(f"rpc {method}: {r['error']}")
    return r["result"]
p = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(m):
    p.stdin.write(json.dumps(m) + "\n"); p.stdin.flush()
    r = json.loads(p.stdout.readline())
    if not r.get("ok"):
        raise SystemExit(f"pool-house: {r.get('error')}")
    return r
me = ask({"cmd": "open", "seed": open(seed_file).read().strip(), "account": 0, "chainId": 31337, "pool": pool, "birthday": int(birthday)})["address"]
read_to = int(birthday) - 1
state = {}
def sync():
    global read_to, state
    head = int(rpc("eth_blockNumber", []), 16)
    logs = rpc("eth_getLogs", [{"address": pool, "fromBlock": hex(read_to + 1), "toBlock": hex(head)}]) if head > read_to else []
    state = ask({"cmd": "ingest", "logs": [{"blockNumber": int(l["blockNumber"], 16), "topics": l["topics"], "data": l["data"]} for l in logs]})["state"]
    read_to = head
def notes(asset):
    return sorted(int(n["value"]) for n in state.get("notes", []) if n.get("spendable") and n.get("asset") == asset)
ok = True
def check(c, what, how):
    global ok
    print(f"{'PASS' if c else 'FAIL'} | split swap | {what} | {how}")
    ok &= bool(c)
TOPIC_BEGUN = "0x" + subprocess.run(["cast", "keccak", "TransactBegun(bytes32,uint256,uint256,uint256,bytes32)"], capture_output=True, text=True).stdout.strip()[2:]
TOPIC_TX = "0x" + subprocess.run(["cast", "keccak", "Transacted(uint256,uint256,uint256,uint256,uint256,uint256,bytes,bytes)"], capture_output=True, text=True).stdout.strip()[2:]
def receipt(h):
    return rpc("eth_getTransactionReceipt", [h])
def has(rc, topic):
    return any(l["address"].lower() == pool.lower() and l["topics"][0] == topic for l in rc["logs"])
house = get(desk + "/v1/swap/desk")["house"]
syms = {1: "tzZEC", 2: "pUSD", 3: "pBTC", 4: "pETH"}
ids = {v: k for k, v in syms.items()}
sync()
check(notes(2) == [100000000] and notes(1) == [500000000], "the visitor's notes read", f"pUSD {notes(2)}, tzZEC {notes(1)}")
fee = 100000000  # 1 test zZEC: the relayer fee, well over the gas at anvil's base fee
amount_in = 100000000
pair = ("pUSD", "pETH")
times = []
for n in range(2):
    a, b = pair
    t0 = time.time()
    code = f"split-e2e-{n + 1}"
    q = post(desk + "/v1/swap", {"v": 1, "op": "quote", "code": code, "from": a, "to": b, "amountIn": str(amount_in), "payTo": me})
    if not q.get("ok"):
        check(False, f"quote {a} -> {b}", q); break
    q = q["quote"]
    out = int(q["amountOut"]) if "amountOut" in q else None
    head = int(rpc("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)
    req = {"asset": ids[a], "amount": str(amount_in), "to": house, "executor": relayer, "fee": str(fee), "feeAsset": 1, "maxFee": str(2 * fee),
           "validAfter": 0, "deadline": head + 3600, "split": True}
    tp = time.time()
    r = ask({"cmd": "transact", "request": req, "entropy": "0x" + os.urandom(96).hex()})
    prove_s = time.time() - tp
    s = r["split"]
    rel = post(relay + "/v1/pool/relay", {"v": 1, "code": code, "to": pool, "data": s["calldata1"], "data2": s["calldata2"]})
    if not rel.get("ok"):
        check(False, f"{a} to the house through the relayer (split)", rel); break
    # Part 1's hash is not the payment: its receipt has TransactBegun only.
    st1 = post(desk + "/v1/swap", {"v": 1, "op": "settle", "code": code, "quote": q["id"], "tx": rel["tx1"]})
    check(st1.get("error") == "not_a_transfer", f"settle {a} -> {b} with part 1's hash is refused", st1.get("error"))
    ts = time.time()
    st = post(desk + "/v1/swap", {"v": 1, "op": "settle", "code": code, "quote": q["id"], "tx": rel["tx"]})
    settle_s = time.time() - ts
    if not st.get("ok"):
        check(False, f"settle {a} -> {b} with part 2's hash", st); break
    rc1, rc2 = receipt(st["tx1"]), receipt(st["tx"])
    check(rc1["from"].lower() == deskkey.lower() and rc2["from"].lower() == deskkey.lower() and rc1["status"] == rc2["status"] == "0x1",
          f"the payout {b}: both parts from the desk's own key, both mined", f"part 1 block {int(rc1['blockNumber'], 16)}, part 2 block {int(rc2['blockNumber'], 16)}")
    check(has(rc1, TOPIC_BEGUN) and not has(rc1, TOPIC_TX) and has(rc2, TOPIC_TX), "part 1 locks (TransactBegun), part 2 lands the outputs (Transacted)",
          f"gas {int(rc1['gasUsed'], 16):,} + {int(rc2['gasUsed'], 16):,}; calldata {(len(s['calldata1']) - 2) // 2:,} B / {(len(s['calldata2']) - 2) // 2:,} B on the visitor's side")
    want = int(st["amount"])
    sync()
    got = notes(ids[b])
    check(want == out and want in got and st["asset"] == b,f"the visitor finds exactly the quoted {b}", f"{q['out']} {b} quoted, notes {got}")
    times.append((a, b, time.time() - t0, prove_s, settle_s, int(rc1["gasUsed"], 16) + int(rc2["gasUsed"], 16)))
    pair, amount_in = (b, a), want
recent = get(desk + "/v1/swap/recent")["swaps"]
check(len(recent) == 2 and all(x.get("payoutPart1") and x.get("payout") for x in recent), "the demo swaps name both payout parts", f"{len(recent)} swaps")
for a, b, t, pr, se, gas in times:
    print(f"timing | {a} -> {b} | whole swap {t:.1f} s (visitor's proof {pr:.1f} s, settle with the desk's split payout {se:.1f} s) | payout gas {gas:,}")
p.stdin.close(); p.wait()
sys.exit(0 if ok else 1)
EOF
cat "$WORK/visitor.txt"
for p in $DESKD $RELAYD; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
DESKD= RELAYD=
paid=$(grep -c " settle paid sent$" "$WORK/desk.log" || true)
again=$(grep -c "missed the lock" "$WORK/desk.log" || true)
bad=$(grep -cE "payout_failed|payout_unconfirmed" "$WORK/desk.log" || true)
leak=$(grep -cE "split-e2e|p00rpool1" "$WORK/desk.log" || true)
check "$([ "$paid" = 2 ] && [ "$bad" = 0 ] && echo 1 || echo 0)" "the desk's log: two swaps paid in two parts, no payout failed" "paid $paid, failed $bad, part 2 sent again after the lock $again"
check "$([ "$leak" = 0 ] && echo 1 || echo 0)" "the desk's log holds no code and no pool address" "$leak lines"
grep -E "refused|failed" "$WORK/desk.log" | sed 's/^/  desk: /' | head -8
stamp "end"
[ "$fail" = 0 ] && echo "swap-split: pass" || { echo "swap-split: FAIL" >&2; exit 1; }
