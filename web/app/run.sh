#!/usr/bin/env bash
# The C5 gate: a visitor enters and exits from a browser, in the web app. Stage: local testing.
#
#   web/app/run.sh            # headless: build, deploy on a local anvil, Firefox drives the app twice
#   web/app/run.sh --manual   # build, deploy, serve the app and wait (a real browser; see below)
#
# Builds the SDK's WASM binding (crates/p00r-sdk-wasm/build.sh) and runs its Node vectors; builds
# the browser Zcash builder (crates/p00r-zweb) when a wasm32 clang is found (WASI_SDK, see
# an internal record §7; ZWEB_BUILD=0 skips it); starts anvil and deploys
# the escrow as the C1a and C4 gates do (crates/p00r-sdk/tests/live/deploy.sh); builds the app
# with --dev (the house's stand-in: executor, faucet, an LP's entry order, from anvil dev
# accounts) and serves it with /rpc forwarded to anvil. Headless Firefox, driven over Marionette
# (web/app/marionette.py), runs the visitor's whole path twice:
#   ?auto=tab&zweb=1&entrywait=1   the key from the visitor's words, in the tab; plus the
#                                  practice payment built and proven by p00r-zweb in a worker,
#                                  and the bridge back waiting for an entry order (none at first)
#   ?auto=wallet&testwallet=anvil  an EIP-6963 test wallet (web/sdk-test/anvil-wallet.js)
# Each run: the page's checks (WASM pin, CSP, status line, nothing stored), keys (24 words, the
# save step refusing a wrong word, then passing), test coins, the exit (permit + OpenIntent via
# the executor), cancel (the wallet's own transaction; for the tab key the order expires and the
# house reclaims it, since a tab key sends no raw transaction), withdraw (WithdrawIntent), the
# entry (ReserveIntent; the house sponsor posts the bond), and the explorer's two series. With
# SHOTS=<dir>, screenshots of each view are written there.
#
# Test coins come from the code-gated faucet (roadmap B3): the real `p00r-faucet serve` on
# 127.0.0.1, paying test ETH and test zZEC on the anvil chain from its own float (EVM backend
# "rpc"; no Zcash kind), behind serve.py's /faucet/ as behind Caddy on the boxes. Each run gets a
# code in its link (#r=<code>): the tab run a `light` code (a key made in the tab redeems it, the
# Argon2id proof of work is mined in the tab, the claim goes out with the address sealed), the
# wallet run a `user` code (paid at redemption, the demo's path). FAUCET=0 falls back to the dev
# stand-in's transfer; FAUCET_BIN names a built binary (else it is built, as infra/faucet/e2e.sh).
#
# Real here: every signature, the escrow's acceptance of each, the decoded events and state.
# Stubbed or not run: the Zcash legs (no Zcash chain; the LP pays nothing; the exit's receiver is
# a Lane T stand-in), the executor (a dev stand-in in the tab, until the
# worker's POST /v1/intent), and the light-server bridge. The Zcash side (the /zc/ bridge, the
# wallet's scan and a payment sent to a local chain) has its own gate: web/app/run-zc.sh.
#
# Manual: run with --manual, open the printed URL. With a real wallet extension, add a network
# with RPC http://127.0.0.1:$ANVIL_PORT and chain id 31337 and switch to it first.
#
# Env: ANVIL_PORT (18549), WEB_PORT (18734), MARIONETTE_PORT (18735), FAUCET_PORT (18736), FAUCET
# (1|0), FAUCET_BIN, SHOTS, WASI_SDK, ZWEB_BUILD (auto|0|1), FORGE_LOCK, FORGE_JOBS (2), CARGO_JOBS (4). Nothing leaves 127.0.0.1.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SDKW=$ROOT/crates/p00r-sdk-wasm
ZWEB=$ROOT/crates/p00r-zweb
WEB_PORT=${WEB_PORT:-18734}
MN_PORT=${MARIONETTE_PORT:-18735}
WASI=${WASI_SDK:-$HOME/.local/opt/wasi-sdk-34.0-x86_64-linux}
MANUAL=0
[ "${1:-}" = "--manual" ] && MANUAL=1
WORK=$(mktemp -d)
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL=
FF=
SERVE=
FAU=
cleanup() {
  for p in $FF $SERVE $FAU $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "== build: the SDK"
"$SDKW/build.sh" "$WORK/pkg"
node "$SDKW/test-node.cjs" "$WORK/pkg/node"
ZW=()
if [ "${ZWEB_BUILD:-auto}" != 0 ] && [ -x "$WASI/bin/clang" ]; then
  echo "== build: the browser Zcash builder"
  (
    cd "$ZWEB"
    export RUSTFLAGS="--remap-path-prefix=$HOME=/home --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rustc --remap-path-prefix=$ROOT=/p00rtal"
    CC_wasm32_unknown_unknown=$WASI/bin/clang AR_wasm32_unknown_unknown=$WASI/bin/llvm-ar \
      cargo build -q --locked -j "${CARGO_JOBS:-4}" --release --target wasm32-unknown-unknown
  )
  wasm-bindgen --target web --out-dir "$WORK/zweb" "$ZWEB/target/wasm32-unknown-unknown/release/p00r_zweb.wasm"
  if grep -q -a -e "$HOME" "$WORK/zweb/p00r_zweb_bg.wasm"; then echo "a host path is in p00r_zweb_bg.wasm" >&2; exit 1; fi
  ZW=(--zweb "$WORK/zweb")
elif [ "${ZWEB_BUILD:-auto}" = 1 ]; then
  echo "no wasm32 clang at $WASI (set WASI_SDK)" >&2
  exit 1
else
  echo "== no wasm32 clang: the app is built without the practice payment"
fi

echo "== chain"
start_anvil "${ANVIL_PORT:-18549}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
deploy_escrow "$WORK" app-c5

FAUCET_PORT=${FAUCET_PORT:-18736}
FAUCET_ARGS=()
declare -A CODE=([tab]= [wallet]=)
if [ "${FAUCET:-1}" != 0 ]; then
  echo "== the code-gated faucet (B3), paying on the anvil chain"
  FBIN=${FAUCET_BIN:-$ROOT/crates/p00r-faucet/target/release/p00r-faucet}
  if [ -z "${FAUCET_BIN:-}" ]; then (cd "$ROOT/crates/p00r-faucet" && cargo build -q --release --locked -j "${CARGO_JOBS:-4}"); fi
  python3 -I - "$WORK/state.json" "$WORK/faucet.json" "$RPC" "$FAUCET_PORT" "$WORK/faucet-state" <<'EOF'
import json, sys
st, out, rpc, port, state = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
cfg = {"faucet_id": "p00rtal-app-gate", "listen": f"127.0.0.1:{port}", "state_dir": state, "tree_cap": 10,
       # The faucet's default memory and passes, fewer bits: about 2^8 hashes in the tab.
       "pow": {"m_kib": 16384, "t": 2, "p": 1, "difficulty": 8},
       "roles": {"light": {"zec": 1, "evm": 1},
                 "user": {"at_redeem": True, "evm": {"ETH": "100000000000000", "tzZEC": "30000000"}}},
       "evm": {"backend": "rpc", "rpc": rpc, "chain_id": st["chainId"], "eth_wei": "100000000000000",
               "eth_daily_cap_wei": "1000000000000000000", "per_key_per_day": 1, "max_fee_gwei": 50, "confirm_secs": 30,
               "tokens": [{"symbol": "tzZEC", "address": st["zzec"], "amount": "30000000", "daily_cap": "1000000000"}]}}
json.dump(cfg, open(out, "w"), indent=1)
EOF
  FLOAT=$("$FBIN" init -c "$WORK/faucet.json" | awk '/^evm float/{print $NF}')
  DEPLOYER=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["deployer"])' "$WORK/state.json")
  ZZEC=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["zzec"])' "$WORK/state.json")
  cast rpc anvil_setBalance "$FLOAT" 0x56BC75E2D63100000 --rpc-url "$RPC" >/dev/null # 100 ETH
  cast send -q --unlocked --from "$DEPLOYER" --rpc-url "$RPC" "$ZZEC" 'transfer(address,uint256)' "$FLOAT" 200000000
  CODE[tab]=$("$FBIN" admin issue -c "$WORK/faucet.json" --slots light=1 2>/dev/null)
  CODE[wallet]=$("$FBIN" admin issue -c "$WORK/faucet.json" --slots user=1 2>/dev/null)
  "$FBIN" serve -c "$WORK/faucet.json" 2>"$WORK/faucet.log" &
  FAU=$!
  for _ in $(seq 50); do curl -sf "http://127.0.0.1:$FAUCET_PORT/healthz" >/dev/null && break; sleep 0.2; done
  sleep 1 # the float's first balance read
  FAUCET_ARGS=(--faucet "$FAUCET_PORT")
fi

echo "== app"
SITE=$WORK/site
python3 -I "$HERE/build.py" --out "$SITE" --sdk "$WORK/pkg/web" "${ZW[@]}" --dev | tee "$WORK/sizes.txt"
# The house: anvil dev accounts as in the C1a and C4 gates (LP 3, executor 4) and the deployer as
# the faucet; dev account 7 is the test wallet, a visitor, so it is not in the house's list.
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
python3 -I - "$WORK/state.json" "$WORK/accounts.json" "$SITE/app/config.json" "${#FAUCET_ARGS[@]}" <<'EOF'
import json, sys
st, accts = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
cfg = {"chainId": st["chainId"], "network": "a local anvil chain", "stage": "local testing", "transport": "dev",
       "escrow": st["escrow"], "zzec": st["zzec"], "lightClient": st["lightClient"], "fromBlock": 0,
       "tokenName": "Test zZEC (unbacked testnet)",
       "house": {"faucet": st["deployer"], "lp": accts[3], "executor": accts[4]}, "testWallet": accts[7]}
if sys.argv[4] != "0":
    cfg["faucet"] = "/faucet"  # the code-gated faucet behind serve.py (B3)
json.dump(cfg, open(sys.argv[3], "w"), indent=1)
EOF

if [ "$MANUAL" = 1 ]; then
  [ "${#FAUCET_ARGS[@]}" = 0 ] || echo "faucet codes (each pays once): light ${CODE[tab]}, user ${CODE[wallet]}"
  python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --dev "${FAUCET_ARGS[@]}"
  exit 0
fi

echo "== firefox (headless, Marionette)"
fail=0
APP=http://127.0.0.1:$WEB_PORT/app/index.html
for mode in tab wallet; do
  : >"$WORK/$mode.jsonl"
  python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --dev "${FAUCET_ARGS[@]}" --results "$WORK/$mode.jsonl" >/dev/null &
  SERVE=$!
  prof=$WORK/profile-$mode
  mkdir -p "$prof"
  printf 'user_pref("marionette.port", %s);\nuser_pref("browser.shell.checkDefaultBrowser", false);\n' "$MN_PORT" >"$prof/user.js"
  firefox --headless --marionette --no-remote --profile "$prof" about:blank >"$WORK/firefox-$mode.log" 2>&1 &
  FF=$!
  # The tab run also checks the bridge back's wait (&entrywait=1): the house LP opens its entry
  # order only after the page has looked once, so the page must wait and look again.
  if [ "$mode" = tab ]; then url="$APP?auto=tab&report=1&zweb=1&entrywait=1"; else url="$APP?auto=wallet&report=1&testwallet=anvil"; fi
  # B3: the run's faucet code in its link, as a visitor's invitation carries it.
  [ -z "${CODE[$mode]}" ] || url="$url#r=${CODE[$mode]}"
  steps='[["size",1280,1000],["go","'"$url"'"],["wait","'"$WORK/$mode.jsonl"'",900]'
  if [ -n "${SHOTS:-}" ]; then
    mkdir -p "$SHOTS"
    for v in keys bridge explorer; do
      steps+=',["js","location.hash=\"'"$v"'\""],["sleep",2],["shot","'"$SHOTS/$mode-$v.png"'"]'
    done
    if [ "$mode" = tab ]; then
      steps+=',["size",390,900],["sleep",1],["shot","'"$SHOTS/tab-explorer-phone.png"'"],["size",1280,1000]'
      # The save step as a visitor sees it: a fresh tab, the words shown, then the check.
      # (#keys: the full controls; a first visit without # opens the guided flow, run-entry.sh guided)
      steps+=',["go","'"$APP"'#keys"],["sleep",2],["shot","'"$SHOTS/start-keys.png"'"]'
      steps+=',["js","document.getElementById(\"b-make\").click()"],["sleep",1],["shot","'"$SHOTS/save-words.png"'"]'
      steps+=',["js","document.getElementById(\"b-written\").click()"],["sleep",1],["shot","'"$SHOTS/save-check.png"'"]'
      steps+=',["js","location.hash=\"bridge\""],["sleep",1],["shot","'"$SHOTS/bridge-locked.png"'"]'
    fi
  fi
  steps+=']'
  python3 -I "$HERE/marionette.py" "$MN_PORT" "$steps" || fail=1
  kill "$FF" 2>/dev/null || true
  wait "$FF" 2>/dev/null || true
  FF=
  kill "$SERVE" 2>/dev/null || true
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
        print(f"done | {mode} | signer: {r['signer']} | {r['pass']} of {r['of']}")
    else:
        print(f"{'PASS' if r['ok'] else 'FAIL'} | {mode} | {r['section']} | {r['check']} | {r['how']}"); ok &= r["ok"]
ok &= any("done" in r for r in rows)
sys.exit(0 if ok else 1)
EOF
done

[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
