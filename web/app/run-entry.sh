#!/usr/bin/env bash
# The W5 gate: the joined entry in the tab, on one local setup. Stage: local testing.
#
#   web/app/run-entry.sh            the round trip below (about 10 minutes after the builds)
#   web/app/run-entry.sh bench      W4: proving keys and proofs in headless Firefox (with and
#                                   without COOP/COEP) and in a Chromium browser if one is installed
#   web/app/run-entry.sh rescan N…  W4: mine the chain to N blocks and time a tab's rescan from 0
#                                   to the tip (and from tip−N for each further N)
#   web/app/run-entry.sh guided     L-30, the guided flow (an internal record): the same
#                                   set-up, then one fresh tab (?auto=guided) clicks the five guided
#                                   steps and the seed check as a first visitor would. The gate
#                                   stands in for the faucet code (it sends GUIDED_FAUCET zat of test
#                                   zZEC when the tab asks) and for the exit's LP (the house key pays
#                                   the tab's shielded address once the exit order is open: the page's
#                                   exit keeps a Lane T stand-in receiver here, app.js laneP). The bridge back
#                                   is the tour's (W7b): the house fronts after GUIDED_EARLY (3)
#                                   confirmations, before any proof (0: the classic path). With SHOTS, one
#                                   screenshot per step at 390 and 1280 px (guided-N-phone.png,
#                                   guided-N-desktop.png).
#
# The local-fast timing approach (as scripts/local-fast.sh): our Zcash chain is p00rpriv's
# consensus with `disable_pow`, mined on demand (infra/zcash-private/bench/fast.sh), a block every
# ZC_BLOCK_SECS (4) seconds; the contract side is anvil with a block a second and the escrow deployed
# with the private chain's local-fast params (16 s challenge windows, a 16 s sponsor head start,
# a 40 s claim grace). Everything else is real:
#
# - the bridge: infra/zcash-private/zcbridge in front of zingod, every final chunk cross-checked
#   with lightwalletd (--second);
# - the escrow and light client: Deploy.s.sol with the chain's real genesis block, hash, Ironwood
#   root and chain work (crates/p00r-sdk/tests/live/deploy.sh);
# - the house: p00r-worker roles poster (checkpoints, finalized), executor (the intent endpoint
#   the tab posts to, through serve.py --intent), user (the LP: Lane P entry orders, receivers
#   published to RECEIVERS) and fronter (buys a pending claim's payout once it has checked the
#   Lane P proof and the payer's opening, with the receiver leaf from the tab's v2 record: it
#   holds no receivers file of its own). The house key (bench/fast.sh's coinbase) pays the tab.
# - the visitor: fresh words in headless Firefox; reserve (ReserveIntent), pay the fill from the
#   tab (fill memo from the escrow's fillBinding, expiry hPay), prove Lane P against a final
#   checkpoint, hand the claim kit to the executor, sealed to its published hybrid key (PQ4: every
#   item the tab posts is an X25519 + ML-KEM-768 box; serve.py --capture keeps the loopback bytes
#   and the gate checks no opening is in them) (the fill's sponsor claims within its head
#   start; claimWithSig only as the fallback), front (test zZEC to the tab), and the fill settles
#   to the fronter with the sponsor's bonds returned.
#
# Env: ZC_BLOCK_SECS (4), ZC_HOUSE_PAY (100000000 zat), GUIDED_FAUCET (100000000 zat), ZFAST_NAME
# (fast: the chain's pods and state, infra/zcash-private/bench/fast.sh), ZC_KEEP=1 (leave the chain up), SHOTS,
# WEB_PORT (18764), MARIONETTE_PORT (18765), BRIDGE_PORT (28948), ANVIL_PORT (18569),
# INTENT_PORT (18571), WASI_SDK, CARGO_JOBS (4), FORGE_LOCK, LOGS_OUT (a directory the run's
# worker logs and results are copied to at the end). Nothing leaves 127.0.0.1.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
SDKW=$ROOT/crates/p00r-sdk-wasm
ZWEB=$ROOT/crates/p00r-zweb
ZP=$ROOT/infra/zcash-private
WK=$ROOT/crates/p00r-worker
MODE=${1:-entry}
WEB_PORT=${WEB_PORT:-18764}
MN_PORT=${MARIONETTE_PORT:-18765}
BRIDGE_PORT=${BRIDGE_PORT:-28948}
INTENT_PORT=${INTENT_PORT:-18571}
ZRPC=http://127.0.0.1:${ZC_RPC:-28942}
ZGRPC=http://127.0.0.1:${ZC_GRPC:-28947}
ZLWD=http://127.0.0.1:${ZC_LWD:-28977}
BLOCK_SECS=${ZC_BLOCK_SECS:-4}
PAY=${ZC_HOUSE_PAY:-100000000}
WASI=${WASI_SDK:-$HOME/.local/opt/wasi-sdk-34.0-x86_64-linux}
J=${CARGO_JOBS:-4}
WORK=$(mktemp -d)
chmod 700 "$WORK"
HOUSE_KEY=$ZP/state/${ZFAST_NAME:-fast}/keys/house.mnemonic # ZFAST_NAME: a chain beside another gate's (bench/fast.sh)
# shellcheck source=../../crates/p00r-sdk/tests/live/deploy.sh
. "$ROOT/crates/p00r-sdk/tests/live/deploy.sh"

ANVIL= FF= SERVE= BRIDGE= MN= CLOCK= STARTED= WORKERS=()
cleanup() {
  for p in $MN $FF $SERVE $CLOCK "${WORKERS[@]}" $BRIDGE $ANVIL; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  if [ -n "${LOGS_OUT:-}" ] && [ -d "$WORK/logs" ]; then mkdir -p "$LOGS_OUT" && cp -r "$WORK/logs" "$WORK"/*.jsonl "$WORK"/bridge.log "$LOGS_OUT"/ 2>/dev/null || true; fi
  if [ -n "$STARTED" ] && [ "${ZC_KEEP:-0}" != 1 ]; then "$ZP/bench/fast.sh" down; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin)
for k in sys.argv[1].split("."): d=d[k]
print(d)' "$1"; }
zr() { curl -sf -m 60 -H 'content-type: application/json' --data-binary "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "$ZRPC" | field result; }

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
SITE=$WORK/site
APP=http://127.0.0.1:$WEB_PORT/app/index.html
SHOTS_GIVEN=${SHOTS:+1}
SHOTS=${SHOTS:-$WORK/shots}
mkdir -p "$SHOTS" "$WORK/logs"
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
    elif "check" not in r:
        continue  # the tab's signals to the gate (shots, faucetWanted, zecWanted)
    else:
        extra = {k: v for k, v in r.items() if k in ("timing", "fronted", "claim", "bond", "bench", "scan", "warm", "tip", "from", "wallMs", "isolated")}
        print(f"{'PASS' if r['ok'] else 'FAIL'} | {mode} | {r['section']} | {r['check']} | {r['how']}" + (f" | {json.dumps(extra)}" if extra else "")); ok &= r["ok"]
ok &= any("done" in r for r in rows)
sys.exit(0 if ok else 1)
EOF
}
site_config() { # site_config <json>: the built tree's config.json
  printf '%s\n' "$1" >"$SITE/app/config.json"
}

if [ "$MODE" = bench ]; then
  echo "== W4: proving in the browser (no chain); this machine: $(nproc) cores, load $(cut -d" " -f1-3 /proc/loadavg); browsers: firefox $(firefox --version 2>/dev/null | awk "{print \$NF}")"
  start_anvil "${ANVIL_PORT:-18569}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
  python3 -I "$HERE/build.py" --out "$SITE" --sdk "$WORK/pkg/web" --zweb "$WORK/zweb" --dev >/dev/null
  Z0=0x0000000000000000000000000000000000000000
  site_config '{"chainId": 31337, "network": "a local anvil chain (W4 bench)", "stage": "local testing", "transport": "dev", "escrow": "'$Z0'", "zzec": "'$Z0'", "lightClient": "'$Z0'", "fromBlock": 0, "tokenName": "Test zZEC (unbacked testnet)", "house": {"faucet": "'$Z0'", "lp": "'$Z0'", "executor": "'$Z0'"}, "testWallet": "'$Z0'", "zc": true}'
  for iso in plain isolated; do
    : >"$WORK/bench-$iso.jsonl"
    flag=(); [ "$iso" = isolated ] && flag=(--isolate)
    python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" "${flag[@]}" --dev --results "$WORK/bench-$iso.jsonl" >/dev/null &
    SERVE=$!
    firefox_run "bench-$iso" '[["size",1280,1000],["go","'"$APP"'?auto=bench&report=1"],["wait","'"$WORK/bench-$iso.jsonl"'",1800]]'
    wait "$MN" || fail=1
    MN=
    stop_run
    report "firefox-$iso" "$WORK/bench-$iso.jsonl" || fail=1
  done
  # A Chromium browser, if one is installed (none is installed here for this).
  CHROME=$(command -v chromium || command -v chromium-browser || command -v google-chrome || command -v brave-browser || true)
  [ -z "$CHROME" ] && [ -x /opt/brave.com/brave/brave ] && CHROME=/opt/brave.com/brave/brave
  if [ -n "$CHROME" ]; then
    : >"$WORK/bench-chromium.jsonl"
    python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --dev --results "$WORK/bench-chromium.jsonl" >/dev/null &
    SERVE=$!
    # The page reports by itself (?auto=bench&report=1): no driver needed.
    "$CHROME" --headless=new --no-first-run --no-default-browser-check --disable-extensions --user-data-dir="$WORK/chromium" \
      "$APP?auto=bench&report=1" >"$WORK/chromium.log" 2>&1 &
    FF=$!
    for _ in $(seq 1 900); do grep -q '"done"\|"error"' "$WORK/bench-chromium.jsonl" && break; sleep 2; done
    stop_run
    # Its helper processes outlive the main one: only ours carry this run's profile directory.
    pkill -f -- "--user-data-dir=$WORK/chromium" || true
    report "chromium ($(basename "$CHROME"))" "$WORK/bench-chromium.jsonl" || fail=1
  else
    echo "no Chromium browser installed: not measured"
  fi
  [ "$fail" = 0 ] && echo "bench: done" || { echo "bench: FAIL" >&2; exit 1; }
  exit 0
fi

wait_builds
(cd "$ZWEB" && cargo build -q --locked -j "$J" --release --example house)
HOUSE=$ZWEB/target/release/examples/house
wait_builds
(cd "$ZP/zcbridge" && cargo build -q --locked -j "$J" --release)
wait_builds
(cd "$ZP/zminer" && cargo build -q --locked -j "$J" --release)
if [ "$MODE" = entry ] || [ "$MODE" = guided ]; then
  wait_builds
  (cd "$WK" && cargo build -q --locked -j "$J" --release --features simwallet)
fi
W=$WK/target/release/p00r-worker

echo "== Zcash: the fast local chain (p00rpriv's consensus, disable_pow)"
if ! podman pod exists "p00r-z${ZFAST_NAME:-fast}-seed" 2>/dev/null; then
  LIGHTD=both "$ZP/bench/fast.sh" up
  STARTED=1
fi
"$ZP/bench/fast.sh" mine 3 # past NU7 (height 2) before anything reads the chain
"$ZP/zcbridge/target/release/p00r-zcbridge" --listen "127.0.0.1:$BRIDGE_PORT" --upstream "$ZGRPC" --second "$ZLWD" 2>"$WORK/bridge.log" &
BRIDGE=$!
B=http://127.0.0.1:$BRIDGE_PORT

if [ "$MODE" = rescan ]; then
  shift
  start_anvil "${ANVIL_PORT:-18569}" "$WORK" || exit 1
  python3 -I "$HERE/build.py" --out "$SITE" --sdk "$WORK/pkg/web" --zweb "$WORK/zweb" --dev >/dev/null
  Z0=0x0000000000000000000000000000000000000000
  site_config '{"chainId": 31337, "network": "a local anvil chain (W4 rescan)", "stage": "local testing", "transport": "dev", "escrow": "'$Z0'", "zzec": "'$Z0'", "lightClient": "'$Z0'", "fromBlock": 0, "tokenName": "Test zZEC (unbacked testnet)", "house": {"faucet": "'$Z0'", "lp": "'$Z0'", "executor": "'$Z0'"}, "testWallet": "'$Z0'", "zc": true, "zcPoll": 3600}'
  top=$(printf '%s\n' "$@" | sort -n | tail -1)
  h=$(zr getblockcount)
  if [ "$h" -lt "$top" ]; then
    t0=$(date +%s.%N)
    "$ZP/bench/fast.sh" mine $((top - h))
    echo "mined $((top - h)) blocks in $(python3 -I -c "import time,sys; print(round(time.time()-float(sys.argv[1]),1))" "$t0") s"
  fi
  tip=$(zr getblockcount)
  for n in "$@"; do
    from=$((tip - n)); [ "$from" -lt 0 ] && from=0
    for _ in $(seq 1 120); do [ "$(curl -sf "$B/zc/v1/info" | field tip 2>/dev/null || echo 0)" -ge "$tip" ] && break; sleep 2; done
    : >"$WORK/rescan-$n.jsonl"
    python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --zc "$BRIDGE_PORT" --dev --results "$WORK/rescan-$n.jsonl" >/dev/null &
    SERVE=$!
    firefox_run "rescan-$n" '[["size",1280,1000],["go","'"$APP"'?auto=zcscan&from='"$from"'&report=1"],["wait","'"$WORK/rescan-$n.jsonl"'",3600]]'
    wait "$MN" || fail=1
    MN=
    stop_run
    report "rescan $n blocks" "$WORK/rescan-$n.jsonl" || fail=1
  done
  echo "bridge: $(grep -c . "$WORK/bridge.log") log lines; cross-check refusals: $(grep -c 'disagree' "$WORK/bridge.log" || true)"
  [ "$fail" = 0 ] && echo "rescan: done" || { echo "rescan: FAIL" >&2; exit 1; }
  exit 0
fi

"$ZP/bench/fast.sh" mine 30 # the house's coinbase notes, spendable after 3 blocks
H0=$(zr getblockcount)
GH_HASH=0x$(zr getblockhash "[$H0]")
GH_ROOT=0x$(zr z_gettreestate "[\"$H0\"]" | python3 -I -c 'import ast,sys; print(ast.literal_eval(sys.stdin.read())["ironwood"]["commitments"]["finalRoot"])')
printf '{"activation_heights": {"canopy": 1, "nu5": 2, "nu6": 2, "nu6_1": 2, "nu6_2": 2, "nu6_3": 2, "nu7": 2}}\n' >"$WORK/heights.json"
ZENV=(ZEBRA_RPC="$ZRPC" ZCASH_POW=skip ZCASH_NETWORK=p00rpriv ZCASH_HEIGHTS_FILE="$WORK/heights.json" PRIVACY=off ALLOW_CLEARNET=1)
# The chain work at the genesis, from the worker's own reading of the headers (ZCASH_POW=skip:
# this chain's headers carry no Equihash solution).
GH_WORK=$(env "${ZENV[@]}" "$W" chainwork "$H0" | tail -1) # the last line: the worker logs its network mode first
echo "genesis for the light client: height $H0, $GH_HASH, Ironwood root $GH_ROOT, chain work $GH_WORK"

# the workers read the chain's RPC address from this variable
echo "== contracts: anvil (a block a second) and the escrow"
# Gas as the tab prices it (2 x the base fee, Base's tip being ~0): anvil's base fee at its floor
# of 7 wei, so it never moves, and the executor capped at 14 wei a gas (MAX_FEE_GWEI below);
# anvil's suggested tip is a fixed 1 gwei, which no flag turns off.
ANVIL_BLOCK_TIME=1 ANVIL_BASE_FEE=7 start_anvil "${ANVIL_PORT:-18569}" "$WORK" || { echo "set ANVIL_PORT to a free port" >&2; exit 1; }
DEPLOY_GENESIS_HEIGHT=$H0 DEPLOY_GENESIS_HASH=$GH_HASH DEPLOY_GENESIS_ROOT=$GH_ROOT DEPLOY_GENESIS_CHAINWORK=$GH_WORK \
  deploy_escrow "$WORK" app-w5
cast rpc eth_accounts --rpc-url "$RPC" >"$WORK/accounts.json"
acct() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[int(sys.argv[2])])' "$WORK/accounts.json" "$1"; }
ZZEC=$(field zzec <"$WORK/state.json")
DEPLOYER=$(field deployer <"$WORK/state.json")
# The house's roles (anvil dev accounts): LP 3, executor 4, poster 5, fronter 6. The closed test
# token's supply is the deployer's: it hands each role 100 test zZEC for bonds and liquidity.
for i in 3 4 5 6; do
  cast send --unlocked --from "$DEPLOYER" --rpc-url "$RPC" "$ZZEC" "transfer(address,uint256)" "$(acct $i)" 10000000000 >/dev/null
done

echo "== the house's workers"
mkdir -p "$WORK/receivers" "$WORK/keys"
chmod 700 "$WORK/keys"
env "${ZENV[@]}" "$W" zkeygen "$WORK/keys/lp.zseed" >/dev/null
worker() { # worker <role> <name> <account> [VAR=value …]
  local role=$1 name=$2 acct=$3
  shift 3
  env -i PATH="$PATH" HOME="$HOME" "${ZENV[@]}" "EVM_RPC=$RPC" STATE="$WORK/state.json" NAME="$name" ACCOUNT="$acct" \
    RECEIVERS="$WORK/receivers" LP_DATA="$WORK/lpdata/$name" DISPUTES="$WORK/disputes" INTERVAL=1 TX_TIMEOUT=20 \
    INTENTS="$WORK/intents" FRONT_OFFERS="$WORK/fronts" KITS="$WORK/kits" ZCASH_BLOCK_SECS="$BLOCK_SECS" \
    RESPOND_COMMIT_SECS=6 CHALLENGE_COMMIT_SECS=4 "$@" "$W" "$role" >"$WORK/logs/$name.log" 2>&1 &
  WORKERS+=($!)
}
# PQ4: the intent endpoint's hybrid seal key (X25519 + ML-KEM-768), published in config.json; the
# tab seals every item to it and the endpoint refuses a plain kit.
SEAL_PUB=$(INTENT_SEAL_KEY="$WORK/keys/intent-seal.key" "$W" seal-key intent | tail -1 | field public)
worker poster poster 5
# The guided flow's bridge back is the tour's (W7b, as run-speedrun.sh): the house fronts after
# GUIDED_EARLY (3) confirmations of the payment, before any proof; the executor signs its consent
# with a keystore for the same anvil test account (test coins only, local chain only).
EARLY=0 exe_env=() front_env=()
if [ "$MODE" = guided ]; then
  EARLY=${GUIDED_EARLY:-3}
fi
if [ "$EARLY" -gt 0 ]; then
  pw=$WORK/keys/executor.pw
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$pw"
  chmod 600 "$pw"
  cast wallet import executor --keystore-dir "$WORK/keys" --unsafe-password "$(cat "$pw")" \
    --private-key "$(cast wallet private-key "test test test test test test test test test test test junk" 4)" >/dev/null
  # cast's keystore has no store secret; since PQ5 the worker refuses it until this adds one.
  env "${ZENV[@]}" KEYSTORE_PASSWORD_FILE="$pw" "$W" keystore-upgrade "$WORK/keys/executor" >/dev/null
  exe_env=(INTENT_FRONTER="$(acct 6)" KEYSTORE="$WORK/keys/executor" KEYSTORE_PASSWORD_FILE="$pw")
  front_env=(FRONT_EARLY_CONFS="$EARLY")
fi
worker executor executor 4 INTENT_LISTEN="127.0.0.1:$INTENT_PORT" MAX_FEE_GWEI=0.000000014 INTENT_SEAL_KEY="$WORK/keys/intent-seal.key" "${exe_env[@]}"
# The LP's order takes fills from 0.005 test zZEC: the entry tab's test-network default (BACK_DEFAULT,
# 0.008, as this build has no stand-in) and the guided flow's 0.03 both fit it.
worker user lp 3 DIRECTION=1 ORDER_LANES=P ORDER_ZAT=10000000 ORDER_MIN_FILL=500000 ORDER_PERIOD=3600 ORDER_TTL=3600 \
  FAUCET=0 POOL_FUND_ZAT=0 RECEIVER_KEY_FILE="$WORK/keys/lp.zseed"
# The entry's fronter holds no copy of the LP's receivers (an empty RECEIVERS), as on box C, where
# the house fronter mounts only some LPs' receivers: the tab's front offer carries the receiver
# leaf itself (a v2 dispute record), or the fronter skips it ("shielded fill without the payer's
# dispute opening", the founder's run of 2026-12-07). The guided flow's early front checks the
# payment against the order's receivers before any proof, so that fronter keeps them.
front_recv=$WORK/receivers
if [ "$EARLY" -eq 0 ]; then
  front_recv=$WORK/fronter-receivers
  mkdir -p "$front_recv"
fi
worker fronter fronter 6 RECEIVERS="$front_recv" "${front_env[@]}"

# The chain's clock: a block every BLOCK_SECS seconds from here on.
"$ZP/bench/fast.sh" clock "$BLOCK_SECS" >"$WORK/logs/clock.log" 2>&1 &
CLOCK=$!

# The LP's entry order, and a checkpoint above the genesis, before the visitor arrives.
for i in $(seq 1 120); do
  if [ -n "$(ls "$WORK/receivers" 2>/dev/null)" ] && grep -q "open offer" "$WORK/logs/lp.log" && grep -qi "final" "$WORK/logs/poster.log"; then break; fi
  [ "$i" = 120 ] && { echo "the house did not start (logs: $WORK/logs)" >&2; tail -5 "$WORK"/logs/*.log >&2; exit 1; }
  sleep 2
done
echo "the LP's order is open (Lane P receivers published); the poster finalizes checkpoints"

echo "== the app"
python3 -I "$HERE/build.py" --out "$SITE" --sdk "$WORK/pkg/web" --zweb "$WORK/zweb" --stage "local testing" | tee "$WORK/sizes.txt"
GFAUCET=${GUIDED_FAUCET:-100000000}
STANDIN=
[ "$MODE" = guided ] && STANDIN=$GFAUCET
python3 -I - "$WORK/state.json" "$WORK/accounts.json" "$SITE/app/config.json" "$SEAL_PUB" "$STANDIN" "$EARLY" <<'EOF'
import json, sys
st, accts = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
cfg = {"chainId": st["chainId"], "network": "a local anvil chain", "stage": "local testing", "transport": "http", "sealKey": sys.argv[4],
       "escrow": st["escrow"], "zzec": st["zzec"], "lightClient": st["lightClient"], "fromBlock": 0,
       "tokenName": "Test zZEC (unbacked testnet)",
       "house": {"faucet": st["deployer"], "lp": accts[3], "executor": accts[4], "poster": accts[5], "fronter": accts[6]},
       "testWallet": accts[7], "zc": True, "zcPoll": 3, "receivers": True}
if sys.argv[5]:
    cfg["standIn"] = {"faucetZat": sys.argv[5], "gate": True}  # the gate stands in for the faucet code and the exit's LP
if int(sys.argv[6]):
    cfg["earlyConfs"] = int(sys.argv[6])  # W7b: the house fronter fronts after this many confirmations
json.dump(cfg, open(sys.argv[3], "w"), indent=1)
EOF

if [ "$MODE" = guided ]; then
  echo "== firefox: the guided flow, five steps"
  R=$WORK/guided.jsonl
  : >"$R"
  python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --intent "$INTENT_PORT" --zc "$BRIDGE_PORT" --receivers "$WORK/receivers" --results "$R" >/dev/null &
  SERVE=$!
  # A first visit: no # in the address, so the page opens in guided mode (the dapp card,
  # an internal record). With SHOTS, the tab waits at each shot until the driver has
  # taken four screenshots (390 and 1280 px wide, day and night): 1 the first view, 2 after the
  # keys, 3 after the faucet, 4 after the bridge out, 5 after the bridge back, 6 the explorer;
  # and, without stopping the tab, mid-trip while it waits for the shielded test ZEC.
  shots=0
  [ -n "$SHOTS_GIVEN" ] && shots=1
  steps='[["size",1280,1000],["go","'"$APP"'?auto=guided&report=1&shots='"$shots"'"]'
  shoot() { # shoot <name> [pause]: the four screenshots, then the theme back to the system's
    for theme in day night; do
      t=light; [ "$theme" = night ] && t=dark
      steps+=',["js","document.documentElement.dataset.theme=\"'"$t"'\""]'
      steps+=',["size",390,900],["sleep",'"${2:-1.5}"'],["shot","'"$SHOTS/guided-$1-phone-$theme.png"'"]'
      steps+=',["size",1280,1000],["sleep",'"${2:-1.5}"'],["shot","'"$SHOTS/guided-$1-desktop-$theme.png"'"]'
    done
    steps+=',["js","delete document.documentElement.dataset.theme"]'
  }
  if [ "$shots" = 1 ]; then
    names=(x 1-first-view 2-keys 3-coins 4-out 5-back 6-explorer)
    for n in 1 2 3 4 5 6; do
      steps+=',["until","'"$R"'","\"shot\":'"$n"'",3600]'
      shoot "${names[$n]}"
      steps+=',["js","document.documentElement.dataset.shot=\"'"$n"'\""]'
      [ "$n" = 3 ] && { steps+=',["until","'"$R"'","\"zecWanted\"",3600]'; shoot mid-out 0.4; }
    done
  fi
  steps+=',["wait","'"$R"'",3600]]'
  firefox_run guided "$steps"
  faucet= zec=
  while kill -0 "$MN" 2>/dev/null; do
    if [ -z "$faucet" ] && grep -q '"faucetWanted"' "$R"; then
      a=$(python3 -I -c 'import json,sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if r.get("faucetWanted"): print(r["address"])' "$R")
      echo "the tab asks the faucet; the gate sends $GFAUCET zat of test zZEC to $a"
      cast send --async --unlocked --from "$DEPLOYER" --rpc-url "$RPC" "$ZZEC" "transfer(address,uint256)" "$a" "$GFAUCET" >/dev/null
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
      echo "the exit order is open; the house pays $zat zat (the amount locked) to the tab's shielded address"
      for _ in $(seq 1 30); do "$HOUSE" pay "$HOUSE_KEY" "$B" "$ua" "$zat" >"$WORK/house-pay.json" 2>"$WORK/house-pay.err" && break; sleep 4; done
      zec=1
    fi
    sleep 0.5
  done
  wait "$MN" || { fail=1; tail -3 "$WORK/marionette-guided.log" >&2; }
  MN=
  stop_run
  report guided "$R" || fail=1
  python3 -I - "$R" <<'EOF'
import json, sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if "shot" in r:
        print(f"step {r['shot']} done at {r['s']:.1f} s in the tab")
    elif "total_s" in r:
        print(f"the guided flow: {r['total_s']:.1f} s in the tab")
EOF
  [ "$shots" = 1 ] && echo "screenshots: $SHOTS/guided-{1-first-view,2-keys,3-coins,mid-out,4-out,5-back,6-explorer}-{phone,desktop}-{day,night}.png"
  [ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
  exit 0
fi

echo "== firefox: the joined entry"
: >"$WORK/entry.jsonl"
python3 -I "$HERE/serve.py" "$SITE" "$WEB_PORT" "${RPC##*:}" --intent "$INTENT_PORT" --zc "$BRIDGE_PORT" --receivers "$WORK/receivers" --results "$WORK/entry.jsonl" --capture "$WORK/intent-wire.bin" >/dev/null &
SERVE=$!
steps='[["size",1280,1000],["go","'"$APP"'?auto=entry&report=1"],["wait","'"$WORK/entry.jsonl"'",3600]'
steps+=',["js","location.hash=\"bridge\""],["sleep",1],["shot","'"$SHOTS/w5-entry.png"'"]'
steps+=',["size",390,900],["sleep",1],["js","document.getElementById(\"s-entry\").scrollIntoView()"],["sleep",1],["shot","'"$SHOTS/w5-entry-phone.png"'"]'
steps+=',["size",1280,1000],["js","location.hash=\"keys\""],["sleep",1],["shot","'"$SHOTS/w5-keys.png"'"],["js","location.hash=\"explorer\""],["sleep",2],["shot","'"$SHOTS/w5-explorer.png"'"]]'
firefox_run entry "$steps"
paid=
while kill -0 "$MN" 2>/dev/null; do
  if [ -z "$paid" ] && grep -q '"ready": *true' "$WORK/entry.jsonl"; then
    ua=$(python3 -I -c 'import json,sys
for l in open(sys.argv[1]):
    r = json.loads(l)
    if r.get("ready"): print(r["address"])' "$WORK/entry.jsonl")
    echo "the tab is at the tip; the house pays $PAY zat to $ua"
    for _ in $(seq 1 30); do "$HOUSE" pay "$HOUSE_KEY" "$B" "$ua" "$PAY" >"$WORK/house-pay.json" 2>"$WORK/house-pay.err" && break; sleep 4; done
    cat "$WORK/house-pay.json"
    paid=1
  fi
  sleep 2
done
wait "$MN" || fail=1
MN=
stop_run
report entry "$WORK/entry.jsonl" || fail=1

# PQ4 (gate PQ-G4, its loopback part): every body the tab sent to the intent endpoint, as it
# crossed the loopback below TLS, is a sealed box; none holds an opening, a dispute record or a
# claim kit's fields in clear.
python3 -I - "$WORK/intent-wire.bin" <<'EOF' || fail=1
import sys
data, bodies, at = open(sys.argv[1], "rb").read(), [], 0
while at < len(data):
    n = int.from_bytes(data[at:at + 4], "big"); bodies.append(data[at + 4:at + 4 + n]); at += 4 + n
sealed = [b for b in bodies if b[:1] == b"\x01" and (len(b) - 1145) % 1024 == 0]
clear = [w for w in (b'"opening"', b'"dispute"', b'"kind"', b'"sig"') if any(w in b for b in bodies)]
ok = len(bodies) > 0 and len(sealed) == len(bodies) and not clear
sizes = sorted({len(b) for b in bodies})
print(f"{'PASS' if ok else 'FAIL'} | entry | loopback | every intent-endpoint body on the wire is a hybrid sealed box, nothing in clear | {len(sealed)} of {len(bodies)} sealed, sizes {sizes} B, clear fields seen: {clear or 'none'}")
sys.exit(0 if ok else 1)
EOF

echo "== the house's view"
for n in executor fronter poster lp; do
  echo "-- $n (last lines)"
  grep -v '^\s*$' "$WORK/logs/$n.log" | tail -6
done
echo "bridge: cross-check refusals $(grep -c 'disagree' "$WORK/bridge.log" || true); $(grep -c . "$WORK/bridge.log") log lines"
echo "screenshots: $SHOTS"
[ "$fail" = 0 ] && echo "gate: pass" || { echo "gate: FAIL" >&2; exit 1; }
