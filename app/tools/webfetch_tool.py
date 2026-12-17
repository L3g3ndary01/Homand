"""Fetch one URL and return readable content for the assistant and Autopilot.

Returns HTTP status, key response headers, title/meta, clean text, links,
scripts, forms and HTML comments. Used for research and target reading:
docs, CVEs, robots.txt, sitemap.xml, JS bundles, API pages, target pages.
"""
import re
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup, Comment

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
_KEY_HEADERS = ("server", "x-powered-by", "content-type", "content-length", "location",
                "content-security-policy", "strict-transport-security", "x-frame-options",
                "x-content-type-options", "referrer-policy", "permissions-policy",
                "access-control-allow-origin", "set-cookie")


def available():
    return True


def _norm_url(raw):
    u = str(raw or "").strip()
    if not u:
        return ""
    if not re.match(r"^https?://", u, re.I):
        u = "https://" + u
    try:
        p = urlparse(u)
    except Exception:  # noqa
        return ""
    if p.scheme not in ("http", "https") or not p.hostname:
        return ""
    host = str(p.hostname or "")
    if re.search(r"\s", u) or not re.match(r"^[a-z0-9.\-:]+$", host, re.I):
        return ""
    return u


def _clean(text, limit):
    return re.sub(r"\s+", " ", str(text or "")).strip()[:limit]


def run(jid, job, tasks, params):
    url = _norm_url(params.get("url") or params.get("target") or "")
    if not url:
        tasks.log(jid, "[!] Invalid URL. Set the 'url' parameter, for example https://example.com/page\n")
        return
    try:
        max_chars = int(params.get("max_chars") or 8000)
    except (TypeError, ValueError):
        max_chars = 8000
    max_chars = max(500, min(30000, max_chars))
    tasks.log(jid, f"[*] Fetching: {url}\n")
    try:
        with httpx.Client(timeout=15, follow_redirects=True, verify=False,
                          headers={"User-Agent": UA}) as client:
            r = client.get(url)
    except Exception as e:  # noqa
        tasks.log(jid, f"[!] Request failed: {str(e)[:200]}\n")
        return

    ctype = (r.headers.get("content-type") or "").lower()
    tasks.log(jid, f"[+] HTTP {r.status_code} from {r.url} ({ctype or 'unknown type'})\n")
    hdrs = []
    for k in _KEY_HEADERS:
        try:
            vals = r.headers.get_list(k) if hasattr(r.headers, "get_list") else (
                [r.headers.get(k)] if r.headers.get(k) else [])
        except Exception:  # noqa
            vals = []
        for v in vals[:4]:
            if k == "set-cookie":
                v = str(v).split(";")[0]  # cookie name=value only
            hdrs.append(f"  {k}: {str(v)[:300]}")
    if hdrs:
        tasks.log(jid, "HEADERS:\n" + "\n".join(hdrs) + "\n")

    raw = r.content or b""
    if len(raw) > 2_000_000:
        raw = raw[:2_000_000]
    body = raw.decode(r.encoding or "utf-8", "replace") if raw else ""
    is_html = ("html" in ctype or body.lstrip()[:200].lower().startswith(("<!doctype html", "<html")))
    if is_html:
        soup = BeautifulSoup(body, "html.parser")
        title = _clean(soup.title.get_text(" ", strip=True) if soup.title else "", 200)
        if title:
            tasks.log(jid, f"TITLE: {title}\n")
        meta = []
        for m in soup.find_all("meta")[:30]:
            nm = str(m.get("name") or m.get("property") or "").strip()
            content = str(m.get("content") or "").strip()
            if nm and content:
                meta.append(f"{nm}={content[:160]}")
        if meta:
            tasks.log(jid, "META: " + "; ".join(meta[:12]) + "\n")
        base = str(r.url)
        links = []
        for a in soup.find_all("a", href=True):
            href = urljoin(base, str(a["href"]).strip())
            if href.startswith(("http://", "https://")) and href not in links:
                links.append(href[:300])
            if len(links) >= 40:
                break
        scripts = []
        for sc in soup.find_all("script", src=True):
            src = urljoin(base, str(sc["src"]).strip())
            if src not in scripts:
                scripts.append(src[:300])
            if len(scripts) >= 20:
                break
        forms = []
        for fm in soup.find_all("form")[:8]:
            act = urljoin(base, str(fm.get("action") or "").strip() or base)
            fields = []
            for tag in fm.find_all(["input", "textarea", "select"]):
                nm = str(tag.get("name") or tag.get("id") or "").strip()[:40]
                if nm:
                    fields.append(nm)
            forms.append(f"{str(fm.get('method') or 'GET').upper()} {act} fields={','.join(fields[:15]) or '-'}")
        comments = []
        for c in soup.find_all(string=lambda t: isinstance(t, Comment)):
            txt = _clean(c, 200)
            if txt and len(txt) > 8 and txt not in comments:
                comments.append(txt)
            if len(comments) >= 10:
                break
        for tag in soup(["script", "style", "noscript", "svg"]):
            tag.decompose()
        text = _clean(soup.get_text(" ", strip=True), max_chars)
        if text:
            tasks.log(jid, "TEXT:\n" + text + "\n")
        if links:
            tasks.log(jid, "LINKS:\n" + "\n".join(f"  {u}" for u in links) + "\n")
        if scripts:
            tasks.log(jid, "SCRIPTS:\n" + "\n".join(f"  {u}" for u in scripts) + "\n")
        if forms:
            tasks.log(jid, "FORMS:\n" + "\n".join(f"  {f}" for f in forms) + "\n")
        if comments:
            tasks.log(jid, "HTML COMMENTS:\n" + "\n".join(f"  - {c}" for c in comments) + "\n")
    else:
        text = body[:max_chars]
        tasks.log(jid, "CONTENT:\n" + text + ("\n... [shortened]" if len(body) > max_chars else "") + "\n")
    tasks.log(jid, "[+] WebFetch done.\n")
