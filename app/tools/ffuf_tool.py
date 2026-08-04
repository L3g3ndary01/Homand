"""Ffuf web/content fuzzer wrapper (subdomains, directories, parameters)."""
import re
from pathlib import Path

from .. import config
from ..db import list_wordlists
from .base import check_binary, parse_custom, safe_target, stream_subprocess

_ROOT = Path(config.DATA_DIR).resolve().parents[0]


def available():
    from .base import which
    return which("ffuf")


def _match_db_path(name):
    """Try to match a bare filename or partial path against a stored wordlist."""
    target = str(name).replace("\\", "/").lower()
    target_name = target.rsplit("/", 1)[-1]
    exact = []
    fuzzy = []
    for w in list_wordlists():
        p = str(w["path"]).replace("\\", "/").lower()
        base = Path(p).name.lower()
        if p == target or base == target_name or p.endswith("/" + target):
            exact.append(w["path"])
        elif base.endswith(target_name) and len(target_name) >= 3:
            fuzzy.append(w["path"])
    if exact:
        return exact[0]
    if len(fuzzy) == 1:
        return fuzzy[0]
    return None


def _resolve_custom(raw):
    """Resolve a user-supplied wordlist (optionally with a :KEYWORD suffix).

    Accepts absolute paths, paths relative to the app root (e.g. wordlists/commn.txt),
    paths relative to data/wordlists, or a bare filename matched against stored
    wordlists. Returns (resolved_path, keyword) or (None, keyword).
    """
    raw = str(raw or "").strip()
    keyword = None
    m = re.search(r":([A-Za-z0-9_]+)\s*$", raw)
    if m:
        keyword = m.group(1)
        raw = raw[: m.start()].rstrip()
    raw = safe_target(raw, r"[A-Za-z0-9._:/\- ]")
    if not raw:
        return None, keyword

    p = Path(raw).expanduser()
    if p.is_absolute():
        return (str(p), keyword) if p.is_file() else (None, keyword)

    candidates = [
        _ROOT / raw,
        _ROOT / "wordlists" / raw,
        config.DATA_DIR / "wordlists" / raw,
    ]
    for c in candidates:
        if c.is_file():
            return str(c), keyword

    hit = _match_db_path(raw)
    if hit:
        return hit, keyword
    return None, keyword


def resolve_wordlist(wl_id=None, custom_path=None):
    """Pick a wordlist file path from id, custom path or the built-in subdomains list.

    Returns (path, keyword). The keyword is None unless the custom path carried a
    :KEYWORD suffix (e.g. 'wordlists/common.txt:FUZZ').
    """
    if wl_id:
        for w in list_wordlists():
            if str(w["id"]) == str(wl_id):
                return w["path"], None
    if custom_path:
        path, keyword = _resolve_custom(custom_path)
        if path:
            return path, keyword
    return str(config.BUILTIN_WORDLIST_DIR / "subdomains.txt"), None


def run(jid, job, tasks, params):
    binary = check_binary("ffuf", jid, tasks)
    if not binary:
        return
    url = safe_target(params.get("url", ""), r"[A-Za-z0-9._:/\-?=&%+,{}\[\]@~!]")
    if "FUZZ" not in url:
        tasks.log(jid, "[!] URL must contain the FUZZ keyword, e.g. https://example.com/FUZZ or https://FUZZ.example.com\n")
        return
    wl, keyword = resolve_wordlist(params.get("wordlist_id"), params.get("wordlist_path"))
    if not Path(wl).is_file():
        tasks.log(jid, f"[!] Wordlist not found: {params.get('wordlist_path')}\n"
                       f"    Give a path like 'wordlists/commn.txt:FUZZ', 'commn.txt', "
                       f"or select a stored wordlist.\n")
        return
    wl_arg = f"{wl}:{keyword}" if keyword else wl
    cmd = [binary, "-u", url, "-w", wl_arg]
    if params.get("extensions"):
        cmd += ["-e", safe_target(params.get("extensions"), r"[A-Za-z0-9,._]")]
    cmd += ["-t", str(params.get("threads") or 40)]
    if params.get("mc"):
        cmd += ["-mc", safe_target(params.get("mc"), r"[0-9, ]")]
    else:
        cmd += ["-mc", "200,204,301,302,307,401,403"]
    if params.get("recursion"):
        cmd += ["-recursion"]
    if not params.get("no_ic"):
        cmd += ["-ic"]
    custom = parse_custom(params.get("custom_args", ""))
    if custom:
        cmd += custom
    tasks.log(jid, f"[*] ffuf {' '.join(cmd[:4])} ...\n{'='*60}\n")
    stream_subprocess(jid, job, tasks, cmd)
