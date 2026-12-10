#!/usr/bin/env bash
# The C4 gate: the SDK's WASM build signs an entry in a browser tab. Stage: local testing.
#
#   web/sdk-test/run.sh            # headless: Node vectors, then Firefox with a tab key and with an EIP-6963 test wallet
#   web/sdk-test/run.sh --manual   # deploy, serve the page, and wait (for a real browser wallet; see below)
#
# Builds the binding (crates/p00r-sdk-wasm/build.sh), runs its Node vector test, starts anvil on
# 127.0.0.1 and deploys the escrow as the C1a gate does (crates/p00r-sdk/tests/live/deploy.sh),
# then serves this page with /rpc forwarded to anvil. Headless, Firefox opens the page twice:
#   ?auto=tab                      a key made in the tab signs (WASM, in memory)
#   ?auto=wallet&testwallet=anvil  an EIP-6963 wallet signs with eth_signTypedData_v4 (an anvil
#                                  dev account behind a test provider: anvil-wallet.js)
# Each run signs a ReserveIntent (entry) and a permit and an OpenIntent (exit), and the house
# executor submits them to the escrow; the page checks the escrow's events with the SDK.
#
# Manual, with a real browser wallet: run with --manual, add a network to the wallet with RPC
# http://127.0.0.1:$ANVIL_PORT and chain id 31337 (the wallet uses its own RPC; the page uses its
# origin's /rpc), switch the wallet to it, open the printed URL in that browser, connect the
# wallet, and press the two buttons. The wallet only signs typed data (a permit, a ReserveIntent
# and an OpenIntent); it sends no transaction. Ctrl-C stops everything.
#
# Env: ANVIL_PORT (18548), WEB_PORT (18733), FORGE_LOCK, FORGE_JOBS (2), CARGO_JOBS (4). Needs
# anvil, forge, cast, cargo, wasm-bindgen 0.2.129, node, python3, firefox, and contracts/lib
# populated. Nothing leaves 127.0.0.1 from the page; no Zcash chain runs.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SDKW=$ROOT/crates/p00r-sdk-wasm
WEB_PORT=${WEB_PORT:-18733}
MANUAL=0
[ "${1:-}" = "--manual" ] && MANUAL=1
WORK=$(mktemp -d)
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL=
FF=
SERVE=
cleanup() {
  for p in $FF $SERVE $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "== build"
"$SDKW/build.sh" "$WORK/pkg"
echo "== node"
node "$SDKW/test-node.cjs" "$WORK/pkg/node"

echo "== chain"
start_anvil "${ANVIL_PORT:-18548}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
deploy_escrow "$WORK" sdk-c4
SITE=$WORK/site
mkdir -p "$SITE"
cp "$HERE"/index.html "$HERE"/style.css "$HERE"/app.js "$HERE"/anvil-wallet.js "$SITE"/
cp -r "$WORK/pkg/web" "$SITE/pkg"
# The house: anvil dev accounts (as in the C1a gate: LP 3, executor 4, wallet 7) and the deployer as the faucet.
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
python3 -I - "$WORK/state.json" "$WORK/accounts.json" "$SITE/config.json" <<'EOF'
import json, sys
st, accts = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
cfg = {"chainId": st["chainId"], "escrow": st["escrow"], "zzec": st["zzec"], "lightClient": st["lightClient"],
       "tokenName": "Test zZEC (unbacked testnet)",
       "house": {"faucet": st["deployer"], "lp": accts[3], "executor": accts[4], "wallet": accts[7]}}
json.dump(cfg, open(sys.argv[3], "w"), indent=1)
EOF

if [ "$MANUAL" = 1 ]; then
  python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}"
  exit 0
fi

echo "== firefox (headless)"
fail=0
for mode in tab wallet; do
  url="http://127.0.0.1:$WEB_PORT/index.html?auto=$mode&report=1"
  [ "$mode" = wallet ] && url="$url&testwallet=anvil"
  : >"$WORK/$mode.jsonl"
  python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" "$WORK/$mode.jsonl" &
  SERVE=$!
  mkdir -p "$WORK/profile-$mode"
  firefox --headless --no-remote --profile "$WORK/profile-$mode" "$url" >"$WORK/firefox-$mode.log" 2>&1 &
  FF=$!
  for _ in $(seq 1 600); do kill -0 "$SERVE" 2>/dev/null || break; sleep 0.2; done
  kill "$FF" 2>/dev/null || true
  wait "$FF" 2>/dev/null || true
  FF=
  if kill -0 "$SERVE" 2>/dev/null; then
    echo "$mode: the page did not finish in 120 s" >&2
    kill "$SERVE"
    fail=1
  fi
  wait "$SERVE" 2>/dev/null || true
  SERVE=
  python3 -I - "$mode" "$WORK/$mode.jsonl" <<'EOF' || fail=1
import json, sys
mode, rows = sys.argv[1], [json.loads(l) for l in open(sys.argv[2]) if l.strip()]
ok = True
for r in rows:
    if "error" in r:
        print(f"FAIL | {mode} | stopped | {r['error']}"); ok = False
    elif "done" in r:
        print(f"done | {mode} | signer: {r['signer']}")
    else:
        print(f"{'PASS' if r['ok'] else 'FAIL'} | {mode} | {r['section']} | {r['check']} | {r['how']}"); ok &= r["ok"]
ok &= any("done" in r for r in rows)
sys.exit(0 if ok else 1)
EOF
done

echo "== bundle"
for f in pkg/p00r_sdk_wasm_bg.wasm pkg/p00r_sdk_wasm.js app.js index.html style.css; do
  printf '%-26s %8s bytes %8s gzip -9\n' "$f" "$(wc -c <"$SITE/$f")" "$(gzip -9c "$SITE/$f" | wc -c)"
done
[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
