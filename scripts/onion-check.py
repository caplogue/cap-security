"""Checks the onion entrance serves exactly what the clearnet vault serves (docs/onion.md).

Fetches /, /sw.js and every script and stylesheet the page names, once directly and once through Tor
(a local Tor with SOCKS on 127.0.0.1:9050; set CAP_TOR_SOCKS=127.0.0.1:9150 for Tor Browser's), and
compares their SHA-256. Also checks that the clearnet
page announces the onion with Onion-Location (when it is published) and that the onion does not.

    python scripts/onion-check.py http://<56 letters>.onion https://<the vault's host>
"""
import hashlib
import os
import re
import subprocess
import sys


def get(url: str, tor: bool) -> tuple[bytes, str]:
    cmd = ["curl", "-sS", "--max-time", "90", "-D", "-", url]
    if tor:
        cmd[1:1] = ["--socks5-hostname", os.environ.get("CAP_TOR_SOCKS") or "127.0.0.1:9050"]
    out = subprocess.run(cmd, capture_output=True, check=True).stdout
    head, _, body = out.partition(b"\r\n\r\n")
    return body, head.decode("latin-1")


def main() -> int:
    # vault.<onion> when one onion carries several sites (docs/onion.md): the bare onion is then the public site
    if len(sys.argv) != 3 or not re.fullmatch(r"http://(?:[a-z0-9-]+\.)*[a-z2-7]{56}\.onion", sys.argv[1]) or not sys.argv[2].startswith("https://"):
        print(__doc__)
        return 2
    onion, clear = sys.argv[1], sys.argv[2].rstrip("/")
    page, head = get(clear + "/", False)
    named = {m.decode() for m in re.findall(rb'(?:src|href)="(/[^"?#]+\.(?:js|css))"', page)}
    paths = ["/", "/sw.js"] + sorted(named)
    bad = 0
    for p in paths:
        a = hashlib.sha256(get(clear + p, False)[0]).hexdigest()
        b = hashlib.sha256(get(onion + p, True)[0]).hexdigest()
        ok = a == b
        bad += not ok
        print(("same " if ok else "DIFF ") + p, a[:16], b[:16])
    loc = re.search(r"(?im)^onion-location:\s*(\S+)", head)
    print("clearnet Onion-Location:", loc.group(1) if loc else "(none: the onion is not announced)")
    if loc and not loc.group(1).startswith(onion):
        print("DIFF Onion-Location names another onion")
        bad += 1
    if re.search(r"(?im)^onion-location:", get(onion + "/", True)[1]):
        print("DIFF the onion itself sends Onion-Location (the relay key is not reaching the vault)")
        bad += 1
    print("ok" if bad == 0 else f"{bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
