#!/usr/bin/env bash
# Two RFQ makers in one p00l on a local chain: the house S0 desk and a second, automatic maker
# (`p00r-worker maker`, src/maker.rs). Stage: local testing; phase 1 (no on-chain rewards).
#
#   web/app/run-makers.sh      # build, deploy the demo p00l and test feeds on anvil, swap with both
#
# - Build: the worker and the pool module's native `pool-house` helper (each maker's p00l wallet,
#   and here the taker's too). No web app, no browser: a script plays the taker.
# - Chain: anvil on 127.0.0.1, the four demo assets, PrivatePoolV2 and three TestPriceFeed
#   contracts, as web/app/run-swap.sh deploys them (nothing is read from a public network).
# - Makers: `swap-desk` (account 6) priced from the test feeds alone, as today: 50 bps (100 with
#   tzZEC), 120 s quotes. `maker` (account 7): accept list tzZEC, pUSD, pETH with inventory
#   bounds, 30 bps, skew 10 bps, a 500 USD largest quote, 30 s quotes, and the reference price
#   over four **loopback fake** exchange sources (`loopback-1..4`, a local server in Coinbase's
#   ticker shape; no real exchange is read) plus the on-chain test feed: 3 agreeing of 5, the feed
#   among them. Each maker has its own p00l seed and notes, and pays by its own private transfer.
# - The taker (account 8, its own p00l wallet): six swaps, three with each maker; each a quote,
#   A to the maker by a private transfer, `settle`, and the exact quoted B found in its wallet.
# - The halt: three fake sources move 5% (a shared fault): the maker refuses (`reference_halt`),
#   the feed-only desk still quotes; three sources go stale (past 60 s): refused again; all fresh:
#   the maker quotes again.
# - Logs: both makers' logs carry no code and no p00l address; scripts/check-no-ip-logging.py
#   on the new files.
#
# Env: ANVIL_PORT (19891), DESK_PORT (19895), MAKER_PORT (19896), FAKE_PORT (19897), WORKER,
# HELPER (built binaries; unset: built here), FORGE_LOCK, FORGE_JOBS (2), CARGO_JOBS (4).
# Nothing leaves 127.0.0.1.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
POOLW=$ROOT/crates/p00r-pool-wasm
C=$ROOT/contracts
DESK_PORT=${DESK_PORT:-19895}
MAKER_PORT=${MAKER_PORT:-19896}
FAKE_PORT=${FAKE_PORT:-19897}
WORK=$(mktemp -d)
chmod 700 "$WORK"
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL= DESKD= MAKERD= FAKED=
cleanup() {
  for p in $MAKERD $DESKD $FAKED $ANVIL; do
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
  (cd "$ROOT/crates/p00r-worker" && cargo build -q --release --locked -j "${CARGO_JOBS:-4}") || { echo "FAIL | build | p00r-worker" >&2; exit 1; }
  WORKER=$ROOT/crates/p00r-worker/target/release/p00r-worker
fi
if [ -z "${HELPER:-}" ]; then
  (cd "$POOLW" && cargo build -q --release --locked -j "${CARGO_JOBS:-4}" --bin pool-house) || { echo "FAIL | build | pool-house" >&2; exit 1; }
  HELPER=$POOLW/target/release/pool-house
fi

stamp "== chain"
start_anvil "${ANVIL_PORT:-19891}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
DEV0=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # anvil's public test account 0: deployer, minter
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
acct() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[int(sys.argv[2])])' "$WORK/accounts.json" "$1"; }
TAKER=$(acct 8)
create() {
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
push "$FETH" 165666000000
push "$FBTC" 5937999000000
push "$FZEC" 82834000000
OUT=out/deploy/pool-v2-makers-$$.json
mkdir -p "$C/out/deploy"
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
read -r POOL FROM < <(python3 -I - "$WORK/pool.json" "$C/broadcast/DeployPoolV2.s.sol/31337/run-latest.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
born = [r["blockNumber"] for r in json.load(open(sys.argv[2]))["receipts"] if (r.get("contractAddress") or "").lower() == d["pool"].lower()]
if len(born) != 1:
    sys.exit("the pool's deploy receipt is missing")
print(d["pool"], int(born[0], 16) if isinstance(born[0], str) else int(born[0]))
EOF
)
stamp "pool $POOL deployed in block $FROM"

# seed <name> <asset:amount ...>: a fresh p00l seed for <name>, its notes deposited by account 0.
TOKENS=(x "$ZZEC" "$PUSD" "$PBTC" "$PETH")
seed() {
  local who=$1
  shift
  python3 -I -c 'import os; print("0x" + os.urandom(64).hex())' >"$WORK/$who.seed"
  chmod 600 "$WORK/$who.seed"
  python3 -I - "$HELPER" "$WORK/$who.seed" "$POOL" "$FROM" "$@" >"$WORK/$who-notes.txt" <<'EOF'
import json, os, subprocess, sys
helper, seed_file, pool, birthday, *notes = sys.argv[1:]
p = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(m):
    p.stdin.write(json.dumps(m) + "\n"); p.stdin.flush()
    r = json.loads(p.stdout.readline())
    if not r.get("ok"):
        sys.exit(f"pool-house: {r.get('error')}")
    return r
ask({"cmd": "open", "seed": open(seed_file).read().strip(), "account": 0, "chainId": 31337, "pool": pool, "birthday": int(birthday)})
for n in notes:
    asset, amount = n.split(":")
    r = ask({"cmd": "depositNote", "asset": int(asset), "amount": amount, "rseed": "0x" + os.urandom(32).hex()})
    print(asset, amount, r["p"], r["ciphertext"])
p.stdin.close(); p.wait()
EOF
  while read -r asset amount p ct; do
    cast send "${TOKENS[$asset]}" "approve(address,uint256)" "$POOL" "$amount" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
    cast send "$POOL" "deposit(uint32,uint96,uint256,bytes)" "$asset" "$amount" "$p" "$ct" --unlocked --from "$DEV0" --rpc-url "$RPC" >/dev/null
  done <"$WORK/$who-notes.txt"
  stamp "$who seeded: $(wc -l <"$WORK/$who-notes.txt") notes"
}
stamp "== wallets: the house desk, the maker, the taker (each its own seed)"
# House: 10 tzZEC, 10,000 pUSD, 1 pBTC, 20 pETH, twice each. Maker: 10 tzZEC, 5,000 pUSD, 2 pETH,
# twice each. Taker: what it swaps.
seed house 1:1000000000 2:10000000000 3:100000000 4:20000000000000000000 1:1000000000 2:10000000000 3:100000000 4:20000000000000000000
seed maker 1:1000000000 2:5000000000 4:2000000000000000000 1:1000000000 2:5000000000 4:2000000000000000000
seed taker 2:200000000 1:20000000 4:30000000000000000 2:200000000

stamp "== the fake exchange sources (loopback, Coinbase's ticker shape) and the two makers"
cat >"$WORK/fake-prices.json" <<'EOF'
{"loopback-1": {"ZEC": ["828.50", 3], "ETH": ["1657.10", 3]},
 "loopback-2": {"ZEC": ["828.10", 5], "ETH": ["1656.20", 5]},
 "loopback-3": {"ZEC": ["828.90", 2], "ETH": ["1656.90", 2]},
 "loopback-4": {"ZEC": ["827.95", 9], "ETH": ["1656.40", 9]}}
EOF
cp "$WORK/fake-prices.json" "$WORK/fake-prices.good.json"
python3 -I - "$FAKE_PORT" "$WORK/fake-prices.json" >"$WORK/fake.log" 2>&1 <<'EOF' &
import http.server, json, sys, time
port, state = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):  # no access log (scripts/check-no-ip-logging.py)
        pass
    def do_GET(self):
        parts = self.path.strip("/").split("/")
        try:
            price, age = json.load(open(state))[parts[0]][parts[1]]
        except Exception:
            self.send_response(503); self.send_header("content-length", "0"); self.end_headers(); return
        t = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - age))
        b = json.dumps({"price": price, "time": t, "size": "1"}).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
EOF
FAKED=$!
for port in "$DESK_PORT" "$MAKER_PORT"; do
  if (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then echo "port $port is in use" >&2; exit 1; fi
done
common=(EVM_RPC="$RPC" MAX_TIP_WEI=1 SWAPDESK_POOL="$POOL" SWAPDESK_POOL_FROM="$FROM" SWAPDESK_HELPER="$HELPER"
  SWAPDESK_ASSETS="tzZEC:1:8,pUSD:2:6,pBTC:3:8,pETH:4:18" SWAPDESK_PRICES="tzZEC=feed:$FZEC:1500,pUSD=usd:1,pBTC=feed:$FBTC:1500,pETH=feed:$FETH:1500")
mkdir -p "$WORK/desk" "$WORK/maker"
env "${common[@]}" NAME=swap-desk ACCOUNT=6 LP_DATA="$WORK/desk" STATE="$WORK/desk/state.json" SWAPDESK_LISTEN="127.0.0.1:$DESK_PORT" \
  SWAPDESK_SEED_FILE="$WORK/house.seed" "$WORKER" swap-desk >"$WORK/desk.log" 2>&1 &
DESKD=$!
env "${common[@]}" NAME=maker ACCOUNT=7 LP_DATA="$WORK/maker" STATE="$WORK/maker/state.json" SWAPDESK_LISTEN="127.0.0.1:$MAKER_PORT" \
  SWAPDESK_SEED_FILE="$WORK/maker.seed" MAKER_ACCEPT="tzZEC:1:40,pUSD:100:20000,pETH:0.5:8" MAKER_SPREAD_BPS=30 MAKER_SKEW_BPS=10 \
  MAKER_MAX_QUOTE_USD=500 REFPRICE_SOURCES=loopback-1,loopback-2,loopback-3,loopback-4 REFPRICE_BASES=tzZEC=ZEC,pETH=ETH \
  REFPRICE_URL_LOOPBACK_1="http://127.0.0.1:$FAKE_PORT/loopback-1/{base}" REFPRICE_URL_LOOPBACK_2="http://127.0.0.1:$FAKE_PORT/loopback-2/{base}" \
  REFPRICE_URL_LOOPBACK_3="http://127.0.0.1:$FAKE_PORT/loopback-3/{base}" REFPRICE_URL_LOOPBACK_4="http://127.0.0.1:$FAKE_PORT/loopback-4/{base}" \
  "$WORKER" maker >"$WORK/maker.log" 2>&1 &
MAKERD=$!
for _ in $(seq 1 150); do grep -q "swap desk on chain" "$WORK/desk.log" && grep -q "maker on chain" "$WORK/maker.log" && break; sleep 0.2; done
grep -q "swap desk on chain" "$WORK/desk.log" || { cat "$WORK/desk.log" >&2; echo "FAIL | house | the swap desk did not start" >&2; exit 1; }
grep -q "maker on chain" "$WORK/maker.log" || { cat "$WORK/maker.log" >&2; echo "FAIL | maker | the maker did not start" >&2; exit 1; }
sed -n 1,3p "$WORK/desk.log" "$WORK/maker.log"

stamp "== the taker: six swaps, three with each maker, then the halt"
fail=0
python3 -I - "$HELPER" "$WORK/taker.seed" "$POOL" "$FROM" "$RPC" "$TAKER" "http://127.0.0.1:$DESK_PORT" "http://127.0.0.1:$MAKER_PORT" \
  "$WORK/fake-prices.json" "$WORK/fake-prices.good.json" >"$WORK/taker.out" 2>&1 <<'EOF' || fail=1
import json, os, shutil, subprocess, sys, time, urllib.request
helper, seed, pool, birthday, rpc, taker, desk, maker, fake, fake_good = sys.argv[1:]
ok = True
def check(c, what, how):
    global ok
    print(f"{'PASS' if c else 'FAIL'} | makers | {what} | {how}"); ok &= bool(c)
def rpc_call(method, params):
    req = urllib.request.Request(rpc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(), {"content-type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=60))
    if "error" in r:
        raise RuntimeError(r["error"])
    return r["result"]
def http(url, body=None):
    req = urllib.request.Request(url, json.dumps(body).encode() if body is not None else None, {"content-type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req, timeout=120))
    except urllib.error.HTTPError as e:
        return json.load(e)
p = subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(m):
    p.stdin.write(json.dumps(m) + "\n"); p.stdin.flush()
    r = json.loads(p.stdout.readline())
    if not r.get("ok"):
        raise RuntimeError(f"pool-house: {r.get('error')}")
    return r
me = ask({"cmd": "open", "seed": open(seed).read().strip(), "account": 0, "chainId": 31337, "pool": pool, "birthday": int(birthday)})["address"]
read_to = int(birthday) - 1
def sync():
    global read_to
    head = int(rpc_call("eth_blockNumber", []), 16)
    logs = []
    if head > read_to:
        for l in rpc_call("eth_getLogs", [{"address": pool, "fromBlock": hex(read_to + 1), "toBlock": hex(head)}]):
            logs.append({"blockNumber": int(l["blockNumber"], 16), "topics": l["topics"], "data": l["data"]})
        read_to = head
    return ask({"cmd": "ingest", "logs": logs})["state"]
def notes(st, asset):
    return sorted(int(n["value"]) for n in st["notes"] if n["asset"] == asset and n.get("spendable") and not n.get("spent"))
ids = {"tzZEC": 1, "pUSD": 2, "pBTC": 3, "pETH": 4}
def quote(url, code, a, b, amount):
    return http(url + "/v1/swap", {"v": 1, "op": "quote", "code": code, "from": a, "to": b, "amountIn": str(amount), "payTo": me})
rows = []
def swap(who, url, code, a, b, amount):
    t0 = time.time()
    r = quote(url, code, a, b, amount)
    if not r.get("ok"):
        check(False, f"{who}: {a} -> {b} quoted", r.get("error")); return
    q = r["quote"]
    before = notes(sync(), ids[b])
    head = rpc_call("eth_getBlockByNumber", ["latest", False])
    t = ask({"cmd": "transact", "request": {"asset": ids[a], "amount": str(amount), "to": q["house"], "executor": taker, "fee": "0", "validAfter": 0, "deadline": int(head["timestamp"], 16) + 600},
             "entropy": "0x" + os.urandom(96).hex()})
    tx = rpc_call("eth_sendTransaction", [{"from": taker, "to": pool, "data": t["calldata"], "gas": hex(16_000_000)}])
    for _ in range(100):
        rec = rpc_call("eth_getTransactionReceipt", [tx])
        if rec: break
        time.sleep(0.1)
    check(rec and rec["status"] == "0x1", f"{who}: {a} -> {b}: A sent to the maker by a private transfer", f"gas {int(rec['gasUsed'], 16):,}")
    s = http(url + "/v1/swap", {"v": 1, "op": "settle", "code": code, "quote": q["id"], "tx": tx})
    check(s.get("ok") and not s.get("late"), f"{who}: {a} -> {b}: settled, B paid by the maker's own private transfer", s.get("error") or "paid")
    after, want = notes(sync(), ids[b]), int(q["amountOut"])
    check(after.count(want) > before.count(want), f"{who}: {a} -> {b}: the taker's wallet holds exactly the quoted B", f"{q['out']} {b}")
    rows.append((who, f"{a} -> {b}", q["in"], q["out"], q["spreadBps"], q["expires"] - int(head["timestamp"], 16), f"{time.time() - t0:.1f} s", q["prices"][0]["source"][:40] if a != "pUSD" else q["prices"][1]["source"][:40]))
sync()
swap("house desk", desk, "taker-d1", "pUSD", "pETH", 100_000_000)
swap("maker", maker, "taker-m1", "pUSD", "tzZEC", 50_000_000)
swap("maker", maker, "taker-m2", "tzZEC", "pUSD", 5_000_000)
swap("house desk", desk, "taker-d2", "tzZEC", "pETH", 5_000_000)
swap("maker", maker, "taker-m3", "pETH", "pUSD", 20_000_000_000_000_000)
swap("house desk", desk, "taker-d3", "pUSD", "tzZEC", 50_000_000)
print("swaps | maker | pair | in | out | half-spread bps | quote life s | time | price")
for r in rows:
    print("swap | " + " | ".join(str(x) for x in r))
info = http(maker + "/v1/swap/desk")
check(info.get("maker", {}).get("accepts") == ["pETH", "pUSD", "tzZEC"], "the maker describes its accept list, not its inventory", ",".join(info.get("maker", {}).get("accepts", [])))
# The halt: a shared 5% fault on three sources.
good = json.load(open(fake_good))
bad = json.loads(json.dumps(good))
for s in ("loopback-1", "loopback-2", "loopback-3"):
    bad[s]["ZEC"][0] = "870.00"
json.dump(bad, open(fake, "w"))
time.sleep(21)  # past the maker's 20 s poll
r = quote(maker, "taker-h1", "pUSD", "tzZEC", 50_000_000)
check(r.get("error") == "reference_halt", "three sources share a wrong ZEC price: the maker halts", f"{r.get('error')} ({r.get('detail')})")
r = quote(desk, "taker-h2", "pUSD", "tzZEC", 50_000_000)
check(r.get("ok"), "the house desk on its feed alone still quotes", r.get("error") or "quoted")
r = quote(maker, "taker-h3", "pUSD", "pETH", 50_000_000)
check(r.get("ok"), "the maker's ETH leg is unaffected and still quotes", r.get("error") or "quoted")
stale = json.loads(json.dumps(good))
for s in ("loopback-1", "loopback-2", "loopback-3"):
    stale[s]["ZEC"][1] = 120
json.dump(stale, open(fake, "w"))
time.sleep(21)
r = quote(maker, "taker-h4", "pUSD", "tzZEC", 50_000_000)
check(r.get("error") == "reference_halt", "three sources stale (120 s): the maker halts", f"{r.get('error')} ({r.get('detail')})")
shutil.copy(fake_good, fake)
time.sleep(21)
r = quote(maker, "taker-h5", "pUSD", "tzZEC", 50_000_000)
check(r.get("ok"), "all sources fresh again: the maker quotes", r.get("error") or "quoted")
p.stdin.close(); p.wait()
sys.exit(0 if ok else 1)
EOF
cat "$WORK/taker.out"
for p in $MAKERD $DESKD; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
MAKERD= DESKD=
check() { if [ "$1" = 1 ]; then echo "PASS | logs | $2 | $3"; else echo "FAIL | logs | $2 | $3"; fail=1; fi; }
dpaid=$(grep -c " settle paid sent$" "$WORK/desk.log" || true)
mpaid=$(grep -c " settle paid sent$" "$WORK/maker.log" || true)
halts=$(grep -c "quote refused: reference_halt" "$WORK/maker.log" || true)
leak=$(cat "$WORK/desk.log" "$WORK/maker.log" | grep -cE "taker-|p00rpool1" || true)
check "$([ "$dpaid" = 3 ] && [ "$mpaid" = 3 ] && echo 1 || echo 0)" "three swaps paid by each maker" "desk $dpaid, maker $mpaid"
check "$([ "$halts" = 2 ] && echo 1 || echo 0)" "the maker's log: two quotes refused on a halted reference, with the reason" "$halts"
check "$([ "$leak" = 0 ] && echo 1 || echo 0)" "no code and no p00l address in either log" "$leak lines"
grep -E "refused" "$WORK/maker.log" | sed 's/^/  maker: /' | head -6
python3 -I "$ROOT/scripts/check-no-ip-logging.py" "$ROOT/web/app/run-makers.sh" "$ROOT/crates/p00r-worker/src/maker.rs" "$ROOT/crates/p00r-worker/src/refprice.rs" \
  "$ROOT/crates/p00r-worker/src/makerscore.rs" "$ROOT/crates/p00r-worker/src/swapdesk.rs" || fail=1
stamp "end"
[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
