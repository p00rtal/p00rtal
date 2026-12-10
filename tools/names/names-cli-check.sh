#!/usr/bin/env bash
# p00r names from the CLI, end to end on the site (the CLI twin of tools/browser/scenarios/
# names-check.json). Stage: private testnet (Base Sepolia 84532); test assets with no value.
# Every request goes through the SOCKS5h proxy (Tor) to the site's onion; nothing is direct.
#
#   PAYER_WORDS=F CODE_PAYEE=... CODE_PAYER=... tools/names/names-cli-check.sh
#
# What it does, each step a line of its own:
#   1. fresh words for the payee (written to a mode-600 file in a temporary directory, deleted at
#      exit; never printed), and a fresh name alice-<6 hex>;
#   2. name show (not claimed); refusals said before anything is signed: a label the gate does not
#      vouch (ab), an unknown ending (.p0or), a non-ASCII look-alike (Cyrillic a);
#   3. name claim with CODE_PAYEE (--register: the payee's p00l key published first), timed;
#   4. name show and name resolve under the four endings and in capitals: one record, timed (the
#      resolve time over Tor);
#   5. the payer's claim of the same name: "taken", nothing sent; name renew by the payee;
#   6. pay NAME pUSD 1 from the payer (PAYER_WORDS: a wallet with pUSD and a tzZEC fee note in the
#      p00l; CODE_PAYER: its relayer code), from the chain's record when the site runs no resolver;
#   7. pool balance of the payee: the 1 pUSD note;
#   8. name transfer to a fresh name key: its payment records cleared in the same intent; then
#      pay NAME is refused ("changed owner and has no payment address yet; nothing sent"), name
#      show says not payable and the new owner's next step, name resolve offers nothing to pay.
#
# Env: P00R (the binary; default the main checkout's crates/p00r-cli/target/release/p00r),
# P00R_PROXY (default socks5h://127.0.0.1:19050), P00R_BASE (default the CLI's onion), PAYER_WORDS
# (a words file, chmod 600), CODE_PAYEE (an invite code not yet used for a name), CODE_PAYER (the
# payer's invite code for the pool relayer), AMOUNT (default 1), KEEP_PAYEE=DIR (keep the payee's
# words file in DIR, mode 600, to look at the note later; default: deleted).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
MAIN=$(cd "$ROOT" && git worktree list --porcelain | awk '/^worktree / && !n {print $2; n = 1}')
P00R=${P00R:-$MAIN/crates/p00r-cli/target/release/p00r}
export P00R_PROXY=${P00R_PROXY:-socks5h://127.0.0.1:19050}
AMOUNT=${AMOUNT:-1}
: "${PAYER_WORDS:?a words file of a wallet with pUSD and tzZEC in the p00l}"
: "${CODE_PAYEE:?an invite code not yet used for a name}"
: "${CODE_PAYER:?the invite code of the payer, for the pool relayer}"
[ -x "$P00R" ] || { echo "no p00r binary at $P00R (set P00R)"; exit 2; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
umask 077
PAYEE="$TMP/payee.words"
"$P00R" words new --show --json | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["words"])' > "$PAYEE"
LABEL="alice-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
NAME="$LABEL.p00r"
pass=0
fail=0
t0() { date +%s.%N; }
secs() {
  local now
  now=$(t0)
  awk -v a="$1" -v b="$now" 'BEGIN { printf "%.1f", b - a }'
}
ok() { echo "PASS | $*"; pass=$((pass + 1)); }
bad() { echo "FAIL | $*"; fail=$((fail + 1)); }
# expect_refused WHAT REGEX CMD...: the command fails, and says REGEX.
expect_refused() {
  local what=$1 re=$2
  shift 2
  local out
  if out=$("$@" 2>&1); then bad "$what: not refused: $out"; return; fi
  if grep -Eq "$re" <<<"$out"; then ok "$what: $(tail -1 <<<"$out" | cut -c1-160)"; else bad "$what: $(tail -1 <<<"$out")"; fi
}

echo "names CLI check · $(date -u +%FT%TZ) · proxy $P00R_PROXY · name $NAME"

s=$(t0)
j=$("$P00R" --json name show "$NAME")
grep -q '"claimed":false' <<<"$j" && ok "name show $NAME: not claimed ($(secs "$s") s)" || bad "name show: $j"

expect_refused "claim ab (the gate vouches 3 to 63)" "3 to 63 characters" "$P00R" --words-file "$PAYEE" --code "$CODE_PAYEE" --yes name claim ab
expect_refused "claim a_b (a-z, 0-9, hyphens)" "only the letters a to z" "$P00R" --words-file "$PAYEE" --code "$CODE_PAYEE" --yes name claim a_b
expect_refused "show $LABEL.p0or (o and 0 mixed)" "unknown ending" "$P00R" name show "$LABEL.p0or"
expect_refused "show a Cyrillic look-alike" "Unicode normalizer" "$P00R" name show "$(printf '\xd0\xb0')lice.p00r"

s=$(t0)
if out=$("$P00R" --words-file "$PAYEE" --code "$CODE_PAYEE" --register --yes name claim "$LABEL" 2>&1); then
  ok "name claim $LABEL ($(secs "$s") s): $(tail -1 <<<"$out" | cut -c1-160)"
else
  bad "name claim $LABEL: $(tail -3 <<<"$out")"
  echo "$pass passed, $fail failed"
  exit 1
fi

for n in "$NAME" "$LABEL.POOR" "$(tr a-z A-Z <<<"$LABEL").pobre" "$LABEL.pauvre"; do
  s=$(t0)
  j=$("$P00R" --json name show "$n")
  t=$(secs "$s")
  if grep -q '"active":true' <<<"$j" && grep -q "\"label\":\"$LABEL\"" <<<"$j"; then ok "name show $n: active, one record ($t s)"; else bad "name show $n: $j"; fi
done
s=$(t0)
j=$("$P00R" --json name resolve "$NAME")
t=$(secs "$s")
grep -q '"target":"p00l"' <<<"$j" && ok "name resolve $NAME: pays the p00l, private ($t s over Tor)" || bad "name resolve: $j"

expect_refused "the payer claims $LABEL too" "is taken" "$P00R" --words-file "$PAYER_WORDS" --code "$CODE_PAYER" --yes name claim "$LABEL"

s=$(t0)
if out=$("$P00R" --words-file "$PAYEE" --yes name renew "$NAME" 2>&1); then ok "name renew $NAME ($(secs "$s") s): $(tail -1 <<<"$out" | cut -c1-120)"; else bad "name renew: $(tail -2 <<<"$out")"; fi

s=$(t0)
if out=$("$P00R" --words-file "$PAYER_WORDS" --code "$CODE_PAYER" --yes pay "$NAME" pUSD "$AMOUNT" 2>&1); then
  ok "pay $NAME pUSD $AMOUNT ($(secs "$s") s): $(tail -1 <<<"$out" | cut -c1-200)"
else
  bad "pay $NAME: $(tail -3 <<<"$out")"
fi

s=$(t0)
j=$("$P00R" --words-file "$PAYEE" --json pool balance 2>/dev/null || true)
# {"assets": {"pUSD": {"balance": "1", "notes": ["1"]}, ...}}: the payee took no other pUSD.
if python3 -Ic 'import json,sys; a=json.loads(sys.argv[1])["assets"]["pUSD"]; sys.exit(0 if float(a["balance"]) >= float(sys.argv[2]) and len(a["notes"]) == 1 else 1)' "$j" "$AMOUNT" 2>/dev/null; then
  ok "the payee's p00l holds the $AMOUNT pUSD note ($(secs "$s") s)"
else
  bad "the payee's pool balance: $(cut -c1-300 <<<"$j")"
fi

# 8. A transfer clears the name's payment records (the founder's decision of 2026-12-09): the
# payee transfers it to a fresh name key (a third set of words, deleted at exit); then paying it by
# name is refused before the payer's wallet is read, and name show says the records are void and
# what its new owner does next.
NEXT="$TMP/next.words"
"$P00R" words new --show --json | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["words"])' > "$NEXT"
TO=$("$P00R" --words-file "$NEXT" --json name key | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["nameKey"])')
s=$(t0)
if out=$("$P00R" --words-file "$PAYEE" --yes name transfer "$NAME" "$TO" 2>&1); then
  ok "name transfer $NAME to a fresh name key ($(secs "$s") s): $(grep -m1 '^transferred' <<<"$out" | cut -c1-160)"
else
  bad "name transfer $NAME: $(tail -3 <<<"$out")"
fi
s=$(t0)
j=$("$P00R" --json name show "$NAME")
if python3 -Ic 'import json,sys; j=json.loads(sys.argv[1]); sys.exit(0 if j["owner"].lower() == sys.argv[2].lower() and j["payable"] is False and j["p00lAddrHash"] in (None, "0x" + "0" * 64) and (j["next"] or "").startswith("set your payment records: p00r name set") else 1)' "$j" "$TO"; then
  ok "name show $NAME after the transfer: new owner, records cleared, not payable, the next step said ($(secs "$s") s)"
else
  bad "name show after the transfer: $(cut -c1-400 <<<"$j")"
fi
expect_refused "pay $NAME after its transfer" "changed owner and has no payment address yet; nothing sent" "$P00R" --words-file "$PAYER_WORDS" --code "$CODE_PAYER" --yes pay "$NAME" pUSD "$AMOUNT"
j=$("$P00R" --json name resolve "$NAME" 2>&1 || true)
grep -q '"pay":null' <<<"$j" && ok "name resolve $NAME after the transfer: nothing to pay" || bad "name resolve after the transfer: $(cut -c1-300 <<<"$j")"

if [ -n "${KEEP_PAYEE:-}" ]; then
  install -m 600 "$PAYEE" "$KEEP_PAYEE/payee-$LABEL.words"
  echo "the payee's words: $KEEP_PAYEE/payee-$LABEL.words"
fi
echo "$pass passed, $fail failed · name $NAME"
[ "$fail" -eq 0 ]
