#!/usr/bin/env bash
# The W2/W3 gate: the web app's Zcash wallet on a local private Zcash chain. Stage: local testing.
#
#   web/app/run-zc.sh          # build, start (or reuse) the chain, the bridge and the app; Firefox runs it twice
#
# - The chain: infra/zcash-private/bench/local.sh (two rootless podman pods, zebrad 7.1.0 with
#   p00rpriv's parameters, zingod; both miners pay the "house" key). Reused when it already runs;
#   started here otherwise, and stopped at the end unless ZC_KEEP=1.
# - The bridge: infra/zcash-private/zcbridge on 127.0.0.1, in front of zingod (or lightwalletd
#   with ZC_UPSTREAM). The app's dev server forwards /zc/ to it (serve.py --zc), so the page
#   talks to its own origin only.
# - The house: crates/p00r-zweb/examples/house.rs, the same scan and builder natively, with the
#   miners' key. It pays the visitor and checks, as the LP, the payment the tab makes.
# - Firefox (headless, Marionette):
#     ?auto=zcmake  a fresh seed in the tab: its unified address and birthday (our tip, via /zc/)
#     ?auto=zc      a returning visitor: Marionette types a test mnemonic (made here by
#                   p00r-zminer keygen, deleted at the end) and its birthday into the restore box.
#                   The tab scans to the tip (timed); the house pays the address; the tab finds it
#                   ("test ZEC arrived"); the tab pays the house LP a practice fill from that note
#                   and sends it through /zc/; the chain mines it; the tab sees the spend and change.
#   Then the house checks the payment as the LP would (trial decryption, fill memo, memo rule),
#   and scans the visitor's words natively: its balance must equal the tab's.
#
# Env: ZC_CHUNK (1000), ZC_BIRTHDAY (0: scan the whole chain), ZC_PAY (50000000 zat), ZC_UPSTREAM
# (http://127.0.0.1:28937, zingod), ZC_MIN_HEIGHT (20), ZC_KEEP, SHOTS (screenshots dir),
# WEB_PORT (18744), MARIONETTE_PORT (18745), BRIDGE_PORT (28938), ANVIL_PORT (18559), WASI_SDK,
# CARGO_JOBS (4). Nothing leaves 127.0.0.1; no public Zcash server is contacted.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SDKW=$ROOT/crates/p00r-sdk-wasm
ZWEB=$ROOT/crates/p00r-zweb
ZP=$ROOT/infra/zcash-private
WEB_PORT=${WEB_PORT:-18744}
MN_PORT=${MARIONETTE_PORT:-18745}
BRIDGE_PORT=${BRIDGE_PORT:-28938}
UPSTREAM=${ZC_UPSTREAM:-http://127.0.0.1:28937}
ZRPC=http://127.0.0.1:${ZC_RPC:-28932}
CHUNK=${ZC_CHUNK:-1000}
PAY=${ZC_PAY:-50000000}
WASI=${WASI_SDK:-$HOME/.local/opt/wasi-sdk-34.0-x86_64-linux}
J=${CARGO_JOBS:-4}
WORK=$(mktemp -d)
chmod 700 "$WORK"
HOUSE_KEY=$ZP/state/local/keys/house.mnemonic
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL= FF= SERVE= BRIDGE= MN= STARTED=
cleanup() {
  for p in $MN $FF $SERVE $BRIDGE $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ -n "$STARTED" ] && [ "${ZC_KEEP:-0}" != 1 ]; then "$ZP/bench/local.sh" down; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[k]
print(d)' "$1"; }

# A shared machine: let other builds finish before each of ours (by PID, never by pattern).
wait_builds() { for p in $(pgrep -x forge) $(pgrep -x cargo) $(pgrep -x rustc); do tail --pid="$p" -f /dev/null; done; }

echo "== build"
wait_builds
"$SDKW/build.sh" "$WORK/pkg" >/dev/null
[ -x "$WASI/bin/clang" ] || { echo "no wasm32 clang at $WASI (set WASI_SDK; an internal record §2)" >&2; exit 1; }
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

echo "== chain"
if ! podman pod exists p00r-zpriv-l-seed 2>/dev/null; then
  "$ZP/bench/local.sh" up
  STARTED=1
fi
"$ZP/zcbridge/target/release/p00r-zcbridge" --listen "127.0.0.1:$BRIDGE_PORT" --upstream "$UPSTREAM" --chunk "$CHUNK" 2>"$WORK/bridge.log" &
BRIDGE=$!
B=http://127.0.0.1:$BRIDGE_PORT
HOUSE_UA=$("$HOUSE" ua "$HOUSE_KEY")
# Wait for blocks, the light server, and a house note the payment can spend.
for i in $(seq 1 360); do
  tip=$(curl -sf "$B/zc/v1/info" | field tip 2>/dev/null || echo 0)
  if [ "$tip" -ge "${ZC_MIN_HEIGHT:-20}" ] && "$HOUSE" scan "$HOUSE_KEY" "$B" >"$WORK/house0.json" 2>/dev/null &&
     [ "$(field spendable <"$WORK/house0.json")" -ge $((PAY + 10000)) ]; then break; fi
  [ "$i" = 360 ] && { echo "the chain is at $tip and the house can't pay yet (bridge log: $(tail -2 "$WORK/bridge.log"))" >&2; exit 1; }
  sleep 10
done
echo "tip $tip; house holds $(field total <"$WORK/house0.json") zat; native scan: $(field scan <"$WORK/house0.json")"

echo "== app"
start_anvil "${ANVIL_PORT:-18559}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
SITE=$WORK/site
python3 -I "$HERE/build.py" --out "$SITE" --sdk "$WORK/pkg/web" --zweb "$WORK/zweb" --dev | tee "$WORK/sizes.txt"
Z0=0x0000000000000000000000000000000000000000
cat >"$SITE/app/config.json" <<EOF
{"chainId": 31337, "network": "a local anvil chain (no contracts: this run tests the Zcash side)", "stage": "local testing",
 "transport": "dev", "escrow": "$Z0", "zzec": "$Z0", "lightClient": "$Z0", "fromBlock": 0,
 "tokenName": "Test zZEC (unbacked testnet)", "house": {"faucet": "$Z0", "lp": "$Z0", "executor": "$Z0"}, "testWallet": "$Z0",
 "zc": true, "zcPoll": 5, "zcHouse": "$HOUSE_UA"}
EOF

# The visitor's words: made here, typed into the tab by Marionette, deleted at the end.
"$ZP/zminer/target/release/p00r-zminer" keygen "$WORK/keys" visitor >/dev/null
VISITOR_KEY=$WORK/keys/visitor.mnemonic
VISITOR_UA=$("$HOUSE" ua "$VISITOR_KEY")
WORDS=$(tr -s ' \n' ' ' <"$VISITOR_KEY" | sed 's/ $//')

APP=http://127.0.0.1:$WEB_PORT/app/index.html
SHOTS=${SHOTS:-$WORK/shots}
mkdir -p "$SHOTS"
fail=0
firefox_run() { # firefox_run <name> <steps json>
  local prof=$WORK/profile-$1
  mkdir -p "$prof"
  printf 'user_pref("marionette.port", %s);\nuser_pref("browser.shell.checkDefaultBrowser", false);\n' "$MN_PORT" >"$prof/user.js"
  firefox --headless --marionette --no-remote --profile "$prof" about:blank >"$WORK/firefox-$1.log" 2>&1 &
  FF=$!
  python3 -I "$HERE/marionette.py" "$MN_PORT" "$2" >"$WORK/marionette-$1.log" 2>&1 &
  MN=$!
}
ff_rss_kb() { # the Firefox processes' resident memory, summed
  local pids; pids=$(pgrep -P "$FF" 2>/dev/null | tr '\n' ',')"$FF"
  ps -o rss= -p "$pids" 2>/dev/null | awk '{s+=$1} END {print s+0}'
}
stop_run() {
  kill "$FF" 2>/dev/null || true; wait "$FF" 2>/dev/null || true; FF=
  kill "$SERVE" 2>/dev/null || true; wait "$SERVE" 2>/dev/null || true; SERVE=
}
report() { # report <name> <jsonl>
  python3 -I - "$1" "$2" <<'EOF'
import json, sys
mode, rows = sys.argv[1], [json.loads(l) for l in open(sys.argv[2]) if l.strip()]
ok = True
for r in rows:
    if "error" in r:
        print(f"FAIL | {mode} | stopped | {r['error']}"); ok = False
    elif "done" in r:
        print(f"done | {mode} | {r['pass']} of {r['of']}")
    else:
        print(f"{'PASS' if r['ok'] else 'FAIL'} | {mode} | {r['section']} | {r['check']} | {r['how']}"); ok &= r["ok"]
ok &= any("done" in r for r in rows)
sys.exit(0 if ok else 1)
EOF
}

echo "== firefox: a fresh seed (zcmake)"
: >"$WORK/zcmake.jsonl"
python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --zc "$BRIDGE_PORT" --dev --results "$WORK/zcmake.jsonl" >/dev/null &
SERVE=$!
firefox_run zcmake '[["size",1280,1000],["go","'"$APP"'?auto=zcmake&report=1"],["wait","'"$WORK/zcmake.jsonl"'",300],["js","location.hash=\"keys\""],["sleep",1],["shot","'"$SHOTS/zc-fresh-keys.png"'"]]'
wait "$MN" || fail=1
MN=
stop_run
report zcmake "$WORK/zcmake.jsonl" || fail=1

echo "== firefox: a returning visitor; the house pays; the tab pays the house LP (zc)"
: >"$WORK/zc.jsonl"
python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --zc "$BRIDGE_PORT" --dev --results "$WORK/zc.jsonl" >/dev/null &
SERVE=$!
restore='document.getElementById("b-restore-open").click(); document.getElementById("i-restore").value="'"$WORDS"'"; document.getElementById("i-birthday").value="'"${ZC_BIRTHDAY:-0}"'"; document.getElementById("b-restore").click();'
steps='[["size",1280,1000],["go","'"$APP"'?auto=zc&report=1"],["sleep",2],["js",'"$(printf '%s' "$restore" | python3 -I -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"'],["wait","'"$WORK/zc.jsonl"'",1800]'
steps+=',["js","location.hash=\"keys\""],["sleep",1],["shot","'"$SHOTS/zc-keys.png"'"],["js","location.hash=\"bridge\""],["sleep",1],["shot","'"$SHOTS/zc-bridge.png"'"]'
steps+=',["size",390,900],["sleep",1],["shot","'"$SHOTS/zc-bridge-phone.png"'"],["js","location.hash=\"explorer\""],["sleep",2],["size",1280,1000],["shot","'"$SHOTS/zc-explorer.png"'"]]'
firefox_run zc "$steps"
peak=0
paid_at=
while kill -0 "$MN" 2>/dev/null; do
  r=$(ff_rss_kb); [ "$r" -gt "$peak" ] && peak=$r
  if [ -z "$paid_at" ] && grep -q '"ready": *true' "$WORK/zc.jsonl"; then
    echo "the tab is at the tip; the house pays $PAY zat to $VISITOR_UA"
    "$HOUSE" pay "$HOUSE_KEY" "$B" "$VISITOR_UA" "$PAY" | tee "$WORK/house-pay.json"
    paid_at=$(date +%s)
  fi
  sleep 2
done
wait "$MN" || fail=1
MN=
stop_run
report zc "$WORK/zc.jsonl" || fail=1
echo "Firefox peak resident memory (all its processes): $((peak / 1024)) MiB"

echo "== the house checks the tab's payment as the LP, and scans the visitor's words natively"
python3 -I - "$WORK/zc.jsonl" >"$WORK/paid.txt" <<'EOF'
import json, sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if "paid" in r:
        p = r["paid"]; print(p["txid"], p["binding"], p["opening"])
EOF
if [ -s "$WORK/paid.txt" ]; then
  read -r txid binding opening <"$WORK/paid.txt"
  "$HOUSE" lpcheck "$HOUSE_KEY" "$ZRPC" "$txid" "$binding" "$opening" | tee "$WORK/lpcheck.json"
  python3 -I - "$WORK/lpcheck.json" <<'EOF' || fail=1
import json, sys
r = json.load(open(sys.argv[1]))
ok = r["height"] != "mempool" and any(x["fill_memo"] and x["memo_rule"] and x["value"] == 100000 for x in r["received"])
print(f"{'PASS' if ok else 'FAIL'} | lp | mined at {r['height']}; the LP's key finds 0.001 test ZEC with the fill memo, and the opening passes the memo rule")
sys.exit(0 if ok else 1)
EOF
else
  echo "FAIL | lp | no payment from the tab"; fail=1
fi
"$HOUSE" scan "$VISITOR_KEY" "$B" >"$WORK/visitor-cli.json"
python3 -I - "$WORK/zc.jsonl" "$WORK/visitor-cli.json" <<'EOF' || fail=1
import json, sys
tab = [json.loads(l) for l in open(sys.argv[1])]
final = next((r["final"] for r in tab if "final" in r), None)
cli = json.load(open(sys.argv[2]))
ok = final is not None and final == cli["total"]
print(f"{'PASS' if ok else 'FAIL'} | cli | the native scan of the same words: {cli['total']} zat in {cli['unspent']} notes; the tab: {final}")
print(f"native scan: {cli['scan']}")
sys.exit(0 if ok else 1)
EOF
echo "screenshots: $SHOTS"
[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
