"""Web search tool: real-time public web results for the assistant and Autopilot.

Uses the multi-provider search helper already in HOMAND (DuckDuckGo, Brave,
Startpage, Bing, Mojeek with fallback and an SQLite result cache). No API key
is needed.
"""
import base64
import re
from urllib.parse import parse_qs, urlparse

from ..modules.name_search import ddg_search


def available():
    return True


def _clean_query(q):
    q = re.sub(r"\s+", " ", str(q or "")).strip()
    return q[:300]


def _clean_result_url(url):
    """Decode Bing click-tracking links into the real destination URL."""
    u = str(url or "").strip()
    if "bing.com/ck/a" not in u:
        return u
    try:
        qs = parse_qs(urlparse(u).query)
        raw = (qs.get("u") or [""])[0]
        if raw.startswith("a1"):
            raw = raw[2:]
            raw += "=" * (-len(raw) % 4)
            dec = base64.urlsafe_b64decode(raw).decode("utf-8", "replace")
            if dec.startswith(("http://", "https://")):
                return dec
    except Exception:  # noqa
        pass
    return u


def run(jid, job, tasks, params):
    query = _clean_query(params.get("query") or params.get("q") or params.get("target") or "")
    if not query:
        tasks.log(jid, "[!] No search query given. Set the 'query' parameter.\n")
        return
    try:
        count = int(params.get("count") or 8)
    except (TypeError, ValueError):
        count = 8
    count = max(1, min(15, count))
    tasks.log(jid, f"[*] Web search: {query} (max {count} results)\n")
    try:
        results = ddg_search(query, n=count)
    except Exception as e:  # noqa
        tasks.log(jid, f"[!] Web search failed: {str(e)[:200]}\n")
        return
    if not results:
        tasks.log(jid, "[!] No results returned. The search providers may be rate-limiting. "
                       "Try a shorter or different query, or webfetch a known URL.\n")
        return
    lines = [f"[+] {len(results)} result(s) for \"{query}\":"]
    for i, r in enumerate(results, 1):
        title = re.sub(r"\s+", " ", str(r.get("title") or "")).strip()[:200]
        url = _clean_result_url(r.get("url") or "")[:500]
        snippet = re.sub(r"\s+", " ", str(r.get("snippet") or "")).strip()[:300]
        lines.append(f"{i}. {title or '(no title)'}\n   {url}" + (f"\n   {snippet}" if snippet else ""))
    tasks.log(jid, "\n".join(lines) + "\n")
    tasks.log(jid, "[+] WebSearch done. Use webfetch on a result URL to read it in full.\n")
