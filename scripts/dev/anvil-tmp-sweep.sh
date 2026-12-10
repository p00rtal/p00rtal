#!/usr/bin/env bash
# Removes anvil's orphaned historical-state folders from ~/.foundry/anvil/tmp. Stage: local testing.
#
#   scripts/dev/anvil-tmp-sweep.sh [--dry-run] [--max-age-h H] [--quiet]
#   (--quiet: one line, only when it removed something; the web gates' start_anvil and
#   scripts/local-fast.sh's cleanup run it that way, about 0.3 s)
#
# anvil 1.x without --prune-history or --max-persisted-states 0 writes old blocks' states to
# ~/.foundry/anvil/tmp/anvil-state-<UTC date>-<random>/ (about 780 MB per 4,500 blocks) and does
# not remove them when it exits, on SIGTERM or SIGINT. Every anvil we start now runs with one of
# them (an internal record, "anvil's state folders"); this sweeps what older runs, or an anvil
# started by hand, left behind.
#
# A folder is removed only when all of these hold:
#   - it is a real directory (not a symlink) named anvil-state-* directly under ~/.foundry/anvil/tmp;
#   - nothing in it changed for H hours (the folder's mtime; default 6, ANVIL_SWEEP_MAX_AGE_H);
#   - no process holds a file in it open or has it as its working directory (/proc/*/fd, /proc/*/cwd);
#   - no running anvil could own it: anvil creates the folder after it starts (at its first
#     eviction, about 500 blocks in) and holds no file in it open between writes, so a folder
#     created before every running anvil started is an orphan; one created after some running
#     anvil started is kept. The creation time comes from the folder's name (anvil writes it in
#     UTC to the minute; read as UTC and as local time, the later one plus a minute is used).
#
# Nothing else under ~/.foundry is listed, read or touched. No sudo, no pgrep -f: processes are
# found by their exact name in /proc/*/comm.
set -euo pipefail

DRY=0 QUIET=0 MAX_AGE_H=${ANVIL_SWEEP_MAX_AGE_H:-6}
while [ $# -gt 0 ]; do
  case $1 in
    --dry-run) DRY=1 ;;
    --quiet) QUIET=1 ;;
    --max-age-h) MAX_AGE_H=${2:?--max-age-h needs hours}; shift ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "anvil-tmp-sweep: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

TMP=$HOME/.foundry/anvil/tmp
[ -d "$TMP" ] && [ ! -L "$TMP" ] || { [ "$QUIET" = 1 ] || echo "anvil-tmp-sweep: no $TMP, nothing to do"; exit 0; }

exec python3 -I - "$TMP" "$MAX_AGE_H" "$DRY" "$QUIET" <<'PY'
import os, re, shutil, sys, time, calendar, glob

tmp, max_age_h, dry, quiet = sys.argv[1], float(sys.argv[2]), sys.argv[3] == "1", sys.argv[4] == "1"
now = time.time()
NAME = re.compile(r"^anvil-state-(\d\d)-(\d\d)-(\d{4})-(\d\d)-(\d\d)")


def say(*a):
    if not quiet or dry:
        print(*a)


def du(path):
    n = 0
    for d, _, fs in os.walk(path):
        for f in fs:
            try:
                n += os.lstat(os.path.join(d, f)).st_blocks * 512
            except OSError:
                pass
    return n


# Running anvils' start times (any user's we can see; containers' anvils too: they only make
# the sweep keep more).
with open("/proc/stat") as f:
    btime = next(int(l.split()[1]) for l in f if l.startswith("btime "))
hz = os.sysconf("SC_CLK_TCK")
starts = []
for p in glob.glob("/proc/[0-9]*"):
    try:
        if open(p + "/comm").read().strip() != "anvil":
            continue
        st = open(p + "/stat").read()
        starts.append(btime + int(st[st.rindex(")") + 2:].split()[19]) / hz)
    except (OSError, ValueError, IndexError):
        continue

# Folders under tmp that some process holds (open file, or working directory).
held = set()
prefix = os.path.join(tmp, "")
for link in glob.glob("/proc/[0-9]*/fd/*") + glob.glob("/proc/[0-9]*/cwd"):
    try:
        t = os.readlink(link)
    except OSError:
        continue
    if t.startswith(prefix):
        held.add(t[len(prefix):].split("/", 1)[0])

removed = kept = freed = 0
for name in sorted(os.listdir(tmp)):
    path = os.path.join(tmp, name)
    if not name.startswith("anvil-state-") or os.path.islink(path) or not os.path.isdir(path):
        continue
    if os.path.dirname(os.path.realpath(path)) != os.path.realpath(tmp):
        continue
    mtime = os.lstat(path).st_mtime
    age_h = (now - mtime) / 3600
    m = NAME.match(name)
    if m:
        d, mo, y, hh, mi = map(int, m.groups())
        t = (y, mo, d, hh, mi, 0, 0, 0, -1)
        born = max(calendar.timegm(t), time.mktime(t)) + 60
        born = min(born, mtime)  # both bound the creation time from above
    else:
        born = mtime
    why = None
    if name in held:
        why = "held open by a process"
    elif age_h < max_age_h:
        why = f"changed {age_h:.1f} h ago (< {max_age_h:g} h)"
    elif any(s <= born for s in starts):
        why = "a running anvil started before it was created"
    size = du(path)
    if why:
        kept += 1
        say(f"keep    {name}  {size / 2**20:9.1f} MiB  {why}")
        continue
    removed += 1
    freed += size
    if dry:
        say(f"would rm {name}  {size / 2**20:9.1f} MiB  idle {age_h:.1f} h, no owner")
    else:
        shutil.rmtree(path)
        say(f"removed {name}  {size / 2**20:9.1f} MiB  idle {age_h:.1f} h, no owner")
verb = "would free" if dry else "freed"
if removed or not quiet:
    print(f"anvil-tmp-sweep: {removed} folder(s) {'to remove' if dry else 'removed'}, {kept} kept, "
          f"{verb} {freed / 2**20:.1f} MiB ({len(starts)} anvil process(es) running, max age {max_age_h:g} h)")
PY
