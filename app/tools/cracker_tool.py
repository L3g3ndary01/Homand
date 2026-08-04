"""Hash cracker (native wordlist attack for common hash types).

Uses Python's hashlib for md5/sha1/sha2/sha3/blake2, the OS `crypt` module for
shadow formats ($1$ md5crypt, $5$ sha256crypt, $6$ sha512crypt, $2b$ bcrypt),
a small pure-Python MD4 for NTLM hashes, and the optional `bcrypt` library when
present. Uses an uploaded wordlist when available, otherwise falls back to an
embedded top-common-passwords list.
"""
import hashlib
import itertools
import re
import time

from .. import config
from .base import best_password_wordlist, build_charset, safe_int, safe_target

# rough prefix map: hashtype -> (description, expected hex length)
_ALGOS = {
    "md5": ("md5", 32),
    "ntlm": ("ntlm", 32),
    "sha1": ("sha1", 40),
    "sha224": ("sha224", 56),
    "sha256": ("sha256", 64),
    "sha384": ("sha384", 96),
    "sha512": ("sha512", 128),
    "sha3_256": ("sha3_256", 64),
    "sha3_512": ("sha3_512", 128),
    "blake2b": ("blake2b", 128),
    "blake2s": ("blake2s", 64),
}

# types whose hash is a $x$...$... shadow string (checked via OS crypt)
_CRYPT_TYPES = {
    "$1$": "md5crypt",
    "$5$": "sha256crypt",
    "$6$": "sha512crypt",
    "$2a$": "bcrypt",
    "$2b$": "bcrypt",
    "$2x$": "bcrypt",
    "$2y$": "bcrypt",
}

_COMMON = [
    "password", "123456", "12345678", "123456789", "1234567890", "qwerty",
    "abc123", "111111", "123123", "admin", "letmein", "welcome", "monkey",
    "dragon", "sunshine", "princess", "football", "shadow", "master",
    "superman", "iloveyou", "1234", "12345", "passw0rd", "password1",
    "hunter2", "trustno1", "qwerty123", "login", "000000", "666666",
    "88888888", "1q2w3e4r", "azerty", "monkey123", "batman", "admin123",
    "root", "toor", "changeme", "default", "test", "guest", "qwertyuiop",
    "letmein1", "football1", "princess1", "whatever", "michelle", "jordan23",
    "liverpool", "arsenal", "chelsea", "warcraft", "baseball", "freedom",
    "whatever1", "starwars", "pokemon", "michael", "jennifer", "mustang",
    "blink182", "ncc1701", "metallica", "whatever12", "hello", "hello123",
    "secret", "secret1", "123qwe", "qwe123", "1qaz2wsx", "zaq12wsx",
    "killer", "ninja", "phantom", "pepper", "puppy", "solo", "summer",
    "thunder", "tigger", "trouble", "zxcvbnm", "asdfghjkl",
    "computer", "internet", "internet1", "letmein123", "qwerty1", "pass123",
    "pass", "pass1", "pass1234", "p@ssw0rd", "P@ssw0rd", "P@ssword1",
    "Password1", "Welcome1", "Winter2016", "summer2016", "soccer", "charlie",
]


def available():
    return True


def _fmt_dur(sec):
    sec = max(0, int(sec))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60}s"
    if sec < 86400:
        return f"{sec // 3600}h {(sec % 3600) // 60}m"
    return f"{sec // 86400}d {(sec % 86400) // 3600}h"


def _md4(data: bytes) -> bytes:
    """Pure-Python MD4 (RFC 1320), used for NTLM hashes."""
    import struct

    def _lrot(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    nblocks = ((len(data) + 8) // 64) + 1
    padded = data + b"\x80" + b"\x00" * (nblocks * 64 - len(data) - 1 - 8)
    padded += struct.pack("<Q", len(data) * 8)

    F = lambda x, y, z: (x & y) | (~x & z) & 0xFFFFFFFF
    G = lambda x, y, z: (x & y) | (x & z) | (y & z)
    H = lambda x, y, z: x ^ y ^ z
    R2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
    R3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]

    for off in range(0, len(padded), 64):
        X = list(struct.unpack("<16I", padded[off:off + 64]))
        A, B, C, D = a0, b0, c0, d0
        for i in range(16):
            A = _lrot((A + F(B, C, D) + X[i]) & 0xFFFFFFFF, (3, 7, 11, 19)[i % 4])
            A, B, C, D = D, A, B, C
        for i in range(16):
            A = _lrot((A + G(B, C, D) + X[R2[i]] + 0x5A827999) & 0xFFFFFFFF, (3, 5, 9, 13)[i % 4])
            A, B, C, D = D, A, B, C
        for i in range(16):
            A = _lrot((A + H(B, C, D) + X[R3[i]] + 0x6ED9EBA1) & 0xFFFFFFFF, (3, 9, 11, 15)[i % 4])
            A, B, C, D = D, A, B, C
        a0 = (a0 + A) & 0xFFFFFFFF
        b0 = (b0 + B) & 0xFFFFFFFF
        c0 = (c0 + C) & 0xFFFFFFFF
        d0 = (d0 + D) & 0xFFFFFFFF
    return struct.pack("<4I", a0, b0, c0, d0)


def _guess_type(h):
    h = h.strip().lower()
    for prefix, name in _CRYPT_TYPES.items():
        if h.startswith(prefix):
            return name
    n = len(h)
    if re.match(r"^[a-f0-9]{32}$", h):
        return "md5"
    if re.match(r"^[a-f0-9]{40}$", h):
        return "sha1"
    if re.match(r"^[a-f0-9]{56}$", h):
        return "sha224"
    if re.match(r"^[a-f0-9]{64}$", h):
        return "sha256"
    if re.match(r"^[a-f0-9]{96}$", h):
        return "sha384"
    if re.match(r"^[a-f0-9]{128}$", h):
        return "sha512"
    return "unknown"


def _crypt_verify(hash_str, candidate):
    """Verify a shadow-format hash ($1$/$5$/$6$/$2b$) via the OS crypt()."""
    try:
        import crypt
    except Exception:  # noqa
        return None
    try:
        return crypt.crypt(candidate, hash_str) == hash_str
    except Exception:  # noqa
        return None


def _try_bcrypt(h, candidate):
    try:
        import bcrypt
        return bcrypt.checkpw(candidate.encode(), h.encode())
    except Exception:  # noqa
        return False


def _wordlist_path(wl_id=None):
    path = best_password_wordlist(wl_id)
    if path:
        return path
    return str(config.BUILTIN_WORDLIST_DIR / "subdomains.txt")


def run(jid, job, tasks, params):
    raw = safe_target(params.get("hash", ""), r"[A-Za-z0-9$./:]+").strip()
    h = raw.lower() if not raw.startswith("$") else raw
    htype = params.get("hashtype", "auto")
    wl_id = params.get("wordlist_id")

    pw_mode = params.get("pw_mode") or "wordlist"
    brute = pw_mode == "brute"
    charset = build_charset(params) if brute else ""
    min_len = safe_int(params.get("min_len"), 4, 1, 32)
    max_len = safe_int(params.get("max_len"), 8, 1, 32)
    if max_len < min_len:
        max_len = min_len
    if brute and not charset:
        tasks.log(jid, "[!] Brute-force mode needs at least one character group selected "
                       "(lowercase, uppercase, digits, symbols or custom characters).\n")
        return

    if not h:
        tasks.log(jid, "[!] Missing hash.\n")
        return
    if htype == "auto":
        htype = _guess_type(h)
    tasks.log(jid, f"[*] Hash cracker (authorized tests only).\n")
    tasks.log(jid, f"[*] Hash: {h[:24]}{'...' if len(h) > 24 else ''} | type: {htype}\n")

    if htype == "unknown":
        tasks.log(jid, "[!] Could not detect hash type. Supported: md5, sha1, sha224, sha256, sha384, sha512, sha3_256, sha3_512, blake2b, blake2s, NTLM, bcrypt, md5crypt ($1$), sha256crypt ($5$), sha512crypt ($6$).\n")
        return
    if htype == "bcrypt":
        v = _crypt_verify(h, "bcrypt-probe")
        if v is None:
            try:
                import bcrypt  # noqa
            except Exception:  # noqa
                tasks.log(jid, "[!] bcrypt hashes need the system crypt() module. Install with:\n    python3 -m pip install --user bcrypt\n")
                return
    if len(h) == 64 and htype == "sha256":
        tasks.log(jid, "[*] Note: 64-char hex hashes are also produced by SHA3-256 and BLAKE2s. "
                       "If 'not cracked', try setting the type explicitly.\n")

    candidates = None
    if not brute:
        candidates = _wordlist_path(wl_id)
        tasks.log(jid, f"[*] Wordlist: {candidates}\n")
        if "subdomains.txt" in str(candidates) and not wl_id:
            tasks.log(jid, "[!] No password wordlist selected - using built-in common passwords only. "
                           "For better results upload a wordlist (Wordlists tab).\n")

    def matches(candidate, algo):
        if algo == "ntlm":
            return _md4(candidate.encode("utf-16le")).hex() == h
        if algo in _CRYPT_TYPES.values():
            if algo == "bcrypt":
                r = _crypt_verify(h, candidate)
                return r if r is not None else _try_bcrypt(h, candidate)
            return _crypt_verify(h, candidate) is True
        name, _ln = _ALGOS[algo]
        fn = getattr(hashlib, name)
        return fn(candidate.encode()).hexdigest() == h

    count = 0
    tried = 0
    hit = None
    is_slow = htype in _CRYPT_TYPES.values()
    total_combos = 0
    if brute:
        total_combos = sum(len(charset) ** ln for ln in range(min_len, max_len + 1))
        raw_cap = params.get("cap")
        try:
            user_cap = int(float(str(raw_cap or "").strip()))
        except (TypeError, ValueError):
            user_cap = 0
        cap = user_cap if user_cap > 0 else total_combos
        tasks.log(jid, f"[*] Brute-force: charset '{charset}' ({len(charset)} chars), "
                       f"length {min_len}-{max_len}.\n")
        tasks.log(jid, f"[*] Will try {total_combos:,} passwords in total (cap {cap:,}).\n")
    else:
        cap = 20000 if is_slow else 400000
        tasks.log(jid, "[*] Cracking (wordlist + common passwords)...\n")

    def stream_words():
        if brute:
            for ln in range(min_len, max_len + 1):
                for tup in itertools.product(charset, repeat=ln):
                    yield "".join(tup)
            return

        def file_lines():
            try:
                with open(candidates, encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        w = line.strip()
                        if w:
                            yield w
            except Exception:  # noqa
                pass
        if is_slow:
            for w in _COMMON:
                yield w
            yield from file_lines()
        else:
            yield from file_lines()
            for w in _COMMON:
                yield w

    def check(candidate):
        nonlocal tried, hit
        if hit is not None:
            return
        tried += 1
        if matches(candidate, htype):
            hit = candidate

    started = time.time()
    last_progress = 0.0
    last_attempt = 0.0
    show_attempts = bool(params.get("show_attempts"))
    for base in stream_words():
        if job.get("cancel"):
            tasks.log(jid, "\n[!] Cracking stopped by user.\n")
            break
        if count > cap:
            if brute and cap >= total_combos:
                tasks.log(jid, f"[*] Full combination space ({total_combos:,} passwords) exhausted.\n")
            else:
                tasks.log(jid, f"[*] Reached the {cap:,} candidate cap - giving up. "
                               "Raise the cap or narrow the character set.\n")
            break
        check(base)
        if hit:
            break
        count += 1
        now = time.time()
        if show_attempts and now - last_attempt >= 0.3:
            tasks.log(jid, f"[*] trying '{base}'\n")
            last_attempt = now
        if brute and now - last_progress >= 2.0:
            rate = count / (now - started) if now > started else 0.0
            eta = (total_combos - count) / rate if rate > 0 else 0.0
            tasks.log(jid, f"[*] ... {count:,} / {total_combos:,} tried "
                           f"({count / total_combos * 100:.2f}%, {rate:,.0f}/s, "
                           f"ETA ~{_fmt_dur(eta)}) | now trying '{base}'\n")
            last_progress = now
        elif not brute and count % 50000 == 0:
            tasks.log(jid, f"[*] ... {count:,} candidates tried\n")
        if job.get("cancel"):
            break
    if not brute and hit is None:
        tasks.log(jid, "[*] Trying common words + number suffixes (1, 12, 123, 1234, 2020-2026)...\n")
        suffixes = ["", "1", "12", "123", "1234", "!", "@", "2020", "2021", "2022", "2023", "2024", "2025", "2026"]
        for w, sfx in itertools.product(_COMMON[:200], suffixes):
            if job.get("cancel"):
                break
            check(w + sfx)
            if hit:
                break

    tasks.log(jid, "\n" + "=" * 56 + "\n")
    if hit:
        if htype == "ntlm":
            proof = _md4(hit.encode("utf-16le")).hex()
        elif htype in _CRYPT_TYPES.values():
            proof = htype
        else:
            name, _ln = _ALGOS[htype]
            proof = getattr(hashlib, name)(hit.encode()).hexdigest()
        tasks.log(jid, f"[+] CRACKED: {hit}\n")
        tasks.log(jid, f"[+] The password for that hash is: {hit}\n")
        tasks.log(jid, f"[+] Verified: {htype}({hit}) = {proof}\n")
    else:
        if brute and count >= total_combos:
            tasks.log(jid, f"[-] Not cracked - the full {total_combos:,} combination space was tried.\n")
        else:
            tasks.log(jid, f"[-] Not cracked after {tried:,} candidates. "
                           "Try a bigger wordlist (upload one in Wordlists), "
                           "or set the hash type explicitly if it is SHA3-256 / BLAKE2s / NTLM.\n")
    tasks.log(jid, "=" * 56 + "\n")
    tasks.log(jid, "[!] Authorized use only.\n")
    tasks.step(jid, "Cracker finished.")
