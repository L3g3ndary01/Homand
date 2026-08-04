"""Personalized wordlist generator (pure-Python reimplementation of cupp)."""
import itertools
import re
import time
from datetime import datetime

from .. import config

LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "g": "9", "b": "8", "t": "7", "l": "1"}
YEARS = [str(y) for y in range(1950, 2027)]
SUFFIXES = ["", "1", "12", "123", "1234", "!", "!", "!", "1!", "12!", "123!", "1234!",
            "@", "#", ".", "00", "000", "0000", "01", "12345", "123456", "2020", "2021",
            "2022", "2023", "2024", "2025", "2026"]


def _leet(w):
    out = "".join(LEET.get(c, c) for c in w)
    return out if out != w else ""


def _caps(w):
    variants = {w, w.lower(), w.capitalize(), w.upper()}
    return list(variants)


def _dates(parts):
    out = set()
    nums = []
    for p in parts:
        p = re.sub(r"\D", "", p)
        if p:
            nums.append(p)
    for n in nums:
        if len(n) == 8:
            out.add(n)
            out.add(n[2:])
        elif len(n) == 6:
            out.add(n)
        if len(n) == 4:
            out.add(n)
    return list(out)


def available():
    return True


def generate(jid, job, tasks, params):
    words = []
    for k in ("firstname", "surname", "nickname", "partner", "kid1", "kid2",
              "kid3", "pet", "company", "username"):
        w = (params.get(k) or "").strip()
        if w:
            words.extend(_caps(w))
    phone = re.sub(r"\D", "", params.get("phone") or "")
    if phone:
        if len(phone) >= 10:
            words.append(phone)
            words.append(phone[-8:])
            words.append(phone[-6:])
    email = (params.get("email") or "").strip()
    if "@" in email:
        words.append(email.split("@")[0])
    bday = params.get("birthdate") or ""
    for d in _dates([bday]):
        words.append(d)
        words.append(d[::-1])
    keywords = [k.strip() for k in re.split(r"[,;\s]+", params.get("keywords") or "") if k.strip()]
    for kw in keywords:
        words.extend(_caps(kw))

    first = (params.get("firstname") or "").strip().lower()
    last = (params.get("surname") or "").strip().lower()
    combos = []
    if first and last:
        for sep in ("", ".", "_", "-", "@"):
            combos.append(first + sep + last)
            combos.append(last + sep + first)

    words = [w for w in dict.fromkeys(words) if len(w) >= 4]
    combos = [c for c in dict.fromkeys(combos) if len(c) >= 5]

    base = words + combos

    mutations = set(base)
    for w in base:
        if len(w) < 4:
            continue
        lw = _leet(w)
        if lw:
            mutations.add(lw)
        for sfx in SUFFIXES:
            mutations.add(w + sfx)
            if lw:
                mutations.add(lw + sfx)
    if bday:
        yy = re.sub(r"\D", "", bday)[-2:]
        yy4 = re.sub(r"\D", "", bday)[-4:]
        for w in base:
            if yy:
                mutations.add(w + yy)
                mutations.add(w + yy4)
            mutations.add(w + yy4[::-1])

    mutations = [w for w in mutations if 3 <= len(w) <= 32]
    fname = f"cupp_{int(time.time())}.txt"
    path = config.WORDLIST_DIR / fname
    tasks.log(jid, f"[*] Generating wordlist: {len(mutations)} candidates...\n")
    with open(path, "w", encoding="utf-8", errors="replace") as fh:
        for i, w in enumerate(mutations):
            fh.write(w + "\n")
            if i % 5000 == 0 and job.get("cancel"):
                tasks.log(jid, "[!] Cancelled.\n")
                return None, 0
    tasks.log(jid, f"[+] Wordlist saved: {path} ({len(mutations)} words)\n")
    return str(path), len(mutations)
