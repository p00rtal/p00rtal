"""The bridges' waits from one run-waits.sh run's logs (web/app/run-waits.sh; local testing).

    python3 -I web/app/waits-results.py LOGDIR MODE ZC_POLL ZC_BLOCK_SECS RESULTS.json

LOGDIR holds the run's out.log and back.log (the CLI's lines, stamped as they printed, between
START and END lines) and exitlp.log (the exit LP worker's). Prints a table, writes RESULTS.json.
"""
import json, re, statistics, sys
logs, mode, poll, block, res = sys.argv[1:6]
outl, backl, lpl = (f"{logs}/{n}.log" for n in ("out", "back", "exitlp"))
poll = float(poll)
def runs(path, kind):
    rs, cur = [], None
    for l in open(path):
        p = l.rstrip("\n").split(" ", 1)
        if len(p) < 2:
            continue
        t, msg = float(p[0]), p[1]
        if msg.startswith(f"START {kind}"):
            cur = {"start": t, "lines": []}
        elif msg.startswith(f"END {kind}") and cur:
            cur["end"] = t; rs.append(cur); cur = None
        elif cur is not None:
            cur["lines"].append((t, msg))
    return rs
def first(r, pat):
    for t, m in r["lines"]:
        if re.search(pat, m):
            return t
    return None
lp_pays = []
for l in open(lpl):
    m = re.match(r"(\d+) \[exitlp\] (.*)", l)
    if m and re.match(r"paid \d+ zat to .* for fill #\d+: tx [0-9a-f]{64}", m.group(2)):
        lp_pays.append(int(m.group(1)))
outs = []
for r in runs(outl, "out"):
    arr = first(r, r"shielded ZEC arrived")
    d = {"order": first(r, r"order mined"), "reserved": first(r, r"fill reserved"), "arrived": arr}
    rel = {k: (v - r["start"]) if v else None for k, v in d.items()}
    sent = [t for t in lp_pays if d["reserved"] and t >= d["reserved"] - 2 and (arr is None or t <= arr + 1)]
    rel["lp_paid"] = (sent[0] - r["start"]) if sent else None
    # The CLI's own "seen in the mempool" line when it has one; else the LP's payment plus one look.
    seen = first(r, r"seen in the mempool, confirming")
    rel["seen"] = (seen - r["start"]) if seen else (rel["lp_paid"] + poll) if rel["lp_paid"] is not None else None
    rel["seen_from"] = "cli" if seen else "lp+poll" if rel["lp_paid"] is not None else None
    outs.append(rel)
backs = []
for r in runs(backl, "back"):
    paid = first(r, r"\] paid: txid")
    got = first(r, r"test zZEC received|a fronter .* bought your payout")
    backs.append({"pay_to_received": (got - paid) if paid and got else None, "start_to_paid": (paid - r["start"]) if paid else None})
def summ(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    return {"n": len(xs), "median": round(statistics.median(xs), 1), "min": round(min(xs), 1), "max": round(max(xs), 1),
            "le25": sum(x <= 25 for x in xs), "le20": sum(x <= 20 for x in xs), "each": [round(x, 1) for x in xs]}
out = {"mode": mode, "zc_block_secs_mean": float(block), "zc_poll": poll,
       "bridge_back_pay_to_received": summ([b["pay_to_received"] for b in backs]),
       "bridge_out_start_to_arrived": summ([o["arrived"] for o in outs]),
       "bridge_out_start_to_seen": summ([o["seen"] for o in outs]),
       "bridge_out_parts": outs, "bridge_back_runs": backs}
json.dump(out, open(res, "w"), indent=1)
for k in ("bridge_back_pay_to_received", "bridge_out_start_to_arrived", "bridge_out_start_to_seen"):
    s = out[k]
    print(f"{mode} | {k} | " + ("no run" if not s else f"n={s['n']} median {s['median']} s, min {s['min']}, max {s['max']}, <=25 s {s['le25']}/{s['n']}, <=20 s {s['le20']}/{s['n']}; each {s['each']}"))
print(f"results: {res}")
