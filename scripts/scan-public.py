#!/usr/bin/env python3
"""Scan a tree that is about to be published for personal data and secrets. Stdlib only.

    python3 -I scripts/scan-public.py [DIR ...]        # default: web/
    python3 -I scripts/scan-public.py --sums [DIR]     # also print SHA256SUMS lines for every file

Checks every text file (html, js, css, svg, txt, md, json) for:
- e-mail addresses outside URLs (public contacts in ALLOW are fine);
- every author and committer e-mail in this repository's git history, anywhere, even inside URLs;
- this machine's user name in a path, home directories (/home/x/, /Users/x, C:\\Users\\), the host name;
- key material: PEM private keys, keystore JSON, raw 32-byte keys labelled as private, BIP39-like
  phrases, Zcash spending keys, xprv keys.
Prints each finding with file and line, then a summary (files, bytes). Exit 1 on any finding.
Nothing is sent anywhere; the git e-mails are only compared, never printed in full.
"""

import getpass
import hashlib
import re
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT = {".html", ".js", ".css", ".svg", ".txt", ".md", ".json", ".xml"}
ALLOW = {
    "security@1inch.io",  # quoted from upstream source code (RESEARCH-hashlocked)
    "sntrup761x25519-sha512@openssh.com",  # an OpenSSH key-exchange name (sshd_config), not an address
}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
URL = re.compile(r"https?://[^\s\"'<>)]+")
SECRET = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\"ciphertext\"\s*:|\"crypto\"\s*:\s*\{|"
    r"private[_ -]?key[^a-z].{0,8}0x[0-9a-fA-F]{64}|secret-extended-key|\bxprv[1-9A-HJ-NP-Za-km-z]{20}|"
    r"\b(abandon|zoo)( [a-z]{3,8}){11,23}\b", re.I)
# /home/zebra/ is the upstream zebrad container user's cache path, not a private home.
HOME = re.compile(r"/home/(?!zebra/)[a-z_][a-z0-9_-]*/|/Users/[A-Za-z][^/\s]*|[A-Za-z]:\\Users\\|/root/")


def git_emails():
    try:
        r = subprocess.run(["git", "log", "--all", "--format=%ae%n%ce"], cwd=ROOT,
                           capture_output=True, text=True, check=False)
    except OSError:
        return set()
    return {e.strip().lower() for e in r.stdout.splitlines() if "@" in e and "noreply" not in e}


def mask(e):
    user, _, dom = e.partition("@")
    return f"{user[:1]}***@{dom}"


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    dirs = [Path(a).resolve() for a in args] or [ROOT / "web"]
    personal = git_emails()
    user = getpass.getuser()
    host = socket.gethostname()
    words = [w for w in (user, host) if w and len(w) >= 4 and w not in ("root", "localhost")]
    findings, nfiles, nbytes, sums = [], 0, 0, []
    for d in dirs:
        for f in sorted(p for p in d.rglob("*") if p.is_file()):
            data = f.read_bytes()
            nfiles += 1
            nbytes += len(data)
            rel = f.relative_to(d.parent).as_posix()
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
            if f.suffix.lower() not in TEXT:
                continue
            text = data.decode("utf-8", "replace")
            text = re.sub(r"base64,[A-Za-z0-9+/=]+", "base64,", text)  # font payloads
            low = text.lower()
            for e in personal:
                if e in low:
                    findings.append(f"{rel}: a git author e-mail ({mask(e)})")
            for w in words:
                if re.search(rf"(?<![A-Za-z0-9]){re.escape(w)}(?![A-Za-z0-9])", text):
                    findings.append(f"{rel}: this machine's user or host name")
            for n, line in enumerate(text.splitlines(), 1):
                for m in EMAIL.finditer(URL.sub(" ", line)):
                    if m.group(0).lower() not in ALLOW:
                        findings.append(f"{rel}:{n}: e-mail address {mask(m.group(0))}")
                for m in HOME.finditer(line):
                    findings.append(f"{rel}:{n}: home path {m.group(0)[:24]}")
                for m in SECRET.finditer(line):
                    findings.append(f"{rel}:{n}: key material? {m.group(0)[:16]}…")
    if "--sums" in sys.argv:
        print("\n".join(sums))
    for x in findings:
        print("FOUND", x)
    print(f"scanned {nfiles} files, {nbytes:,} bytes in {', '.join(d.name + '/' for d in dirs)}; "
          f"{len(personal)} git e-mails checked; {len(findings)} findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
