"""Pure-Python crunch-style wordlist generator (charset x min-max length)."""
import itertools
import time
import re

from .. import config


def estimate(charset, minlen, maxlen):
    n = len(charset)
    total = 0
    for l in range(minlen, maxlen + 1):
        total += n ** l
    return total


def available():
    return True


def generate(jid, job, tasks, params):
    charset = params.get("charset") or "abcdefghijklmnopqrstuvwxyz0123456789"
    charset = re.sub(r"[\r\n\t]", "", charset)
    if not charset:
        tasks.log(jid, "[!] Empty charset.\n")
        return None, 0
    try:
        minlen = max(1, int(params.get("minlen", 4)))
        maxlen = min(12, int(params.get("maxlen", 6)))
    except Exception:  # noqa
        tasks.log(jid, "[!] Invalid lengths.\n")
        return None, 0
    if minlen > maxlen:
        minlen, maxlen = maxlen, minlen

    total = estimate(charset, minlen, maxlen)
    try:
        cap = int(params.get("cap", 20_000_000) or 20_000_000)
    except Exception:  # noqa
        cap = 20_000_000
    tasks.log(jid, f"[*] Charset={len(charset)} len {minlen}-{maxlen} => ~{total:,} combos "
                   f"(cap {cap:,})\n")
    if total > cap:
        tasks.log(jid, "[!] Combination count exceeds cap; limiting to first "
                       f"{cap:,}.\n")

    fname = f"crunch_{int(time.time())}.txt"
    path = config.WORDLIST_DIR / fname
    count = 0
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        for l in range(minlen, maxlen + 1):
            for combo in itertools.product(charset, repeat=l):
                fh.write("".join(combo) + "\n")
                count += 1
                if count % 50_000 == 0:
                    tasks.log(jid, f"  ... {count:,} words\n")
                if job.get("cancel"):
                    tasks.log(jid, "[!] Cancelled.\n")
                    return None, 0
                if count >= cap:
                    tasks.log(jid, "[!] Cap reached.\n")
                    return str(path), count
    tasks.log(jid, f"[+] Wordlist saved: {path} ({count:,} words)\n")
    return str(path), count
