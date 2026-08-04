"""Passive web search (multi-provider fallback: DuckDuckGo, Brave, Bing,
Mojeek), page fetch + contact extraction. No API key required."""
import re
import time
from urllib.parse import urlparse, parse_qs

import httpx
from bs4 import BeautifulSoup

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?:\+?\d{1,3}[\s\-\.]?)?(?:\(\d{1,4}\)[\s\-\.]?)?\d{3}[\s\-\.]?\d{3,4}[\s\-\.]?\d{0,4}")

SOCIAL_DOMAINS = [
    ("linkedin.com", "LinkedIn"), ("github.com", "GitHub"), ("twitter.com", "Twitter"),
    ("x.com", "Twitter"), ("facebook.com", "Facebook"), ("instagram.com", "Instagram"),
    ("youtube.com", "YouTube"), ("tiktok.com", "TikTok"), ("t.me", "Telegram"),
    ("reddit.com", "Reddit"), ("medium.com", "Medium"), ("keybase.io", "Keybase"),
    ("mastodon.social", "Mastodon"), ("chess.com", "Chess.com"), ("steamcommunity.com", "Steam"),
    ("gitlab.com", "GitLab"), ("bitbucket.org", "Bitbucket"), ("scratch.mit.edu", "Scratch"),
]

_BLOCK_HOSTS = {"brave.com", "bing.com", "duckduckgo.com", "mojeek.com", "startpage.com"}
_LAST_SEARCH = [0.0]


def _throttle(gap=0.9):
    """Min gap between outbound search-engine requests (avoids rate limiting)."""
    now = time.time()
    wait = gap - (now - _LAST_SEARCH[0])
    if wait > 0:
        time.sleep(wait)
    _LAST_SEARCH[0] = time.time()


def _clean_href(href):
    if not href:
        return ""
    if href.startswith("//"):
        href = "https:" + href
    if "duckduckgo.com/l/" in href and "uddg=" in href:
        qs = parse_qs(urlparse(href).query)
        return qs.get("uddg", [""])[0]
    return href


def _res(title, url, snippet=""):
    return {"title": title, "url": url, "snippet": (snippet or "")[:300]}


def _ddg(query, n, timeout):
    try:
        r = httpx.post("https://html.duckduckgo.com/html/", data={"q": query},
                       timeout=timeout, headers={"User-Agent": UA},
                       follow_redirects=True)
    except Exception:  # noqa
        return []
    if r.status_code != 200:
        return []
    soup = BeautifulSoup(r.text, "html.parser")
    results = []
    for a in soup.select("a.result__a")[:n]:
        title = a.get_text(" ", strip=True)
        href = _clean_href(a.get("href", ""))
        parent = a.find_parent("div", class_="result")
        snippet = ""
        if parent:
            sn = parent.select_one(".result__snippet")
            snippet = sn.get_text(" ", strip=True) if sn else ""
        if href and not href.startswith("javascript"):
            results.append(_res(title, href, snippet))
    return results


def _brave(query, n, timeout):
    try:
        r = httpx.get("https://search.brave.com/search", params={"q": query},
                      timeout=timeout, headers={"User-Agent": UA},
                      follow_redirects=True)
    except Exception:  # noqa
        return []
    if r.status_code != 200:
        return []
    soup = BeautifulSoup(r.text, "html.parser")
    results = []
    for block in soup.select("div.snippet")[:n]:
        a = block.select_one("a[href^='http']")
        if not a:
            continue
        href = a.get("href")
        host = (urlparse(href).netloc or "").lower()
        if any(host == b or host.endswith("." + b) for b in _BLOCK_HOSTS):
            continue
        t = block.select_one("div.title")
        title = (t.get_text(" ", strip=True) if t else a.get_text(" ", strip=True)) or href
        snippet = ""
        for cand in block.select("div.snippet-description, p, div[class*='snippet']"):
            txt = cand.get_text(" ", strip=True)
            if len(txt) > 40 and txt != title:
                snippet = txt
                break
        results.append(_res(title, href, snippet))
    return results


def _bing(query, n, timeout):
    try:
        r = httpx.get("https://www.bing.com/search", params={"q": query},
                      timeout=timeout, headers={"User-Agent": UA},
                      follow_redirects=True)
    except Exception:  # noqa
        return []
    if r.status_code != 200 or "b_algo" not in r.text:
        return []
    soup = BeautifulSoup(r.text, "html.parser")
    results = []
    for it in soup.select("li.b_algo")[:n]:
        a = it.select_one("h2 a")
        if not a:
            continue
        href = _clean_href(a.get("href", ""))
        p = it.select_one(".b_caption p") or it.select_one("p")
        results.append(_res(a.get_text(" ", strip=True), href,
                            p.get_text(" ", strip=True) if p else ""))
    return results


def _mojeek(query, n, timeout):
    try:
        r = httpx.get("https://www.mojeek.com/search", params={"q": query},
                      timeout=timeout, headers={"User-Agent": UA},
                      follow_redirects=True)
    except Exception:  # noqa
        return []
    if r.status_code != 200:
        return []
    soup = BeautifulSoup(r.text, "html.parser")
    results = []
    for li in soup.select("ul.results-standard li")[:n]:
        a = li.select_one("h2 a") or li.select_one("a.title")
        if not a:
            continue
        href = _clean_href(a.get("href", ""))
        p = li.select_one("p.s")
        results.append(_res(a.get_text(" ", strip=True), href,
                            p.get_text(" ", strip=True) if p else ""))
    return results


def _startpage(query, n, timeout):
    try:
        r = httpx.post("https://www.startpage.com/sp/search", data={"query": query},
                       timeout=timeout, headers={"User-Agent": UA,
                                                 "Referer": "https://www.startpage.com/"},
                       follow_redirects=True)
    except Exception:  # noqa
        return []
    if r.status_code != 200:
        return []
    soup = BeautifulSoup(r.text, "html.parser")
    results = []
    for block in soup.select("div.result")[:n]:
        a = block.select_one("a.result-link")
        if not a:
            continue
        href = (a.get("href") or "").strip()
        if not href.startswith("http"):
            continue
        h2 = block.select_one("h2")
        title = (h2.get_text(" ", strip=True) if h2 else a.get_text(" ", strip=True)) or href
        title = re.split(r"\s*\|\s*", title)[0].strip()
        sn = (block.select_one(".result-snippet") or block.select_one("p")
              or block.select_one("div.w-gl__description"))
        snippet = sn.get_text(" ", strip=True) if sn else ""
        results.append(_res(title, href, snippet))
    return results


def ddg_search(query, n=8, timeout=8):
    """Search the web with provider fallback (DDG -> Brave -> Startpage ->
    Bing -> Mojeek), tried in parallel so rate-limited providers don't stack
    latency. Results are cached in SQLite for an hour."""
    cached = _cache_get(query)
    if cached is not None:
        return cached[:n]
    _throttle()
    import concurrent.futures as cf
    providers = (_ddg, _brave, _startpage, _bing, _mojeek)
    best = []
    with cf.ThreadPoolExecutor(max_workers=len(providers)) as ex:
        futs = {ex.submit(p, query, n, timeout): p for p in providers}
        for f in cf.as_completed(futs):
            try:
                res = f.result()
            except Exception:  # noqa
                res = []
            if len(res) > len(best):
                best = res
    _cache_put(query, best)
    return best[:n]


def _cache_get(query):
    try:
        from ..db import get_cached_search
        return get_cached_search(query)
    except Exception:  # noqa
        return None


def _cache_put(query, results):
    try:
        from ..db import put_cached_search
        put_cached_search(query, results)
    except Exception:  # noqa
        pass


def search_many(queries, n=6, cap=24):
    """Run several dork queries in parallel, dedupe by URL, keep `cap` results."""
    if not queries:
        return []
    import concurrent.futures as cf
    out = []
    seen = set()
    with cf.ThreadPoolExecutor(max_workers=min(len(queries), 6)) as ex:
        futs = {ex.submit(ddg_search, q, n): q for q in queries}
        for f in cf.as_completed(futs):
            try:
                res = f.result()
            except Exception:  # noqa
                res = []
            for r in res:
                key = r["url"]
                if key in seen:
                    continue
                seen.add(key)
                out.append({**r, "query": futs[f]})
    return out[:cap]


def search_person(name, hints=None, n=6):
    """Dork expansion for a person's name, optionally enriched with hints
    (hobbies, city, school, workplace...)."""
    name = name.strip()
    queries = [
        f'"{name}"',
        f'"{name}" linkedin',
        f'"{name}" github',
        f'"{name}" twitter',
        f'"{name}" profile',
    ]
    for kw in _hint_keywords(hints, max_kw=3):
        queries.append(f'"{name}" "{kw}"')
    return search_many(queries, n=n, cap=24)


_PEOPLE_SITES = [
    ("truepeoplesearch.com", "TruePeopleSearch"), ("fastpeoplesearch.com", "FastPeopleSearch"),
    ("whitepages.com", "WhitePages"), ("peekyou.com", "PeekYou"), ("spokeo.com", "Spokeo"),
    ("radaris.com", "Radaris"), ("facebook.com", "Facebook"), ("instagram.com", "Instagram"),
    ("twitter.com", "Twitter"), ("x.com", "X"), ("linkedin.com", "LinkedIn"),
    ("tiktok.com", "TikTok"), ("youtube.com", "YouTube"),
]


def search_people(name, hints=None, n=6):
    """Professional people-lookup dorks: full-name search targeting people-search
    directories + the biggest social platforms, plus location-aware queries."""
    name = name.strip()
    quoted = f'"{name}"'
    queries = [quoted]
    for dom, _label in _PEOPLE_SITES:
        queries.append(f"{quoted} site:{dom}")
    for kw in _hint_keywords(hints, max_kw=4):
        queries.append(f"{quoted} \"{kw}\"")
        queries.append(f"{quoted} \"{kw}\" (profile | bio | about)")
    queries.append(f"{quoted} (age | born | from | lives in)")
    return search_many(queries, n=n, cap=30)


def search_email(email, name=None):
    """Dork expansion for an email; aims to surface LinkedIn/social/contact pages."""
    email = email.strip().lower()
    local = email.split("@")[0]
    queries = [
        f'"{email}"',
        f'"{email}" linkedin',
        f'"{email}" "contact"',
        f'"{email}" site:linkedin.com',
    ]
    if name:
        queries.append(f'"{name}" "{email}"')
    if local:
        queries.append(f'"{email}" OR "{local}" social')
    return search_many(queries, n=6, cap=18)


def fetch_page(url, timeout=14):
    """Fetch a URL; returns (html, clean_text) or (None, None)."""
    try:
        r = httpx.get(url, timeout=timeout, headers={"User-Agent": UA},
                      follow_redirects=True)
    except Exception:  # noqa
        return None, None
    if r.status_code not in (200, 203):
        return None, None
    html = r.text
    try:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup(["script", "style", "noscript", "svg", "header", "footer", "nav"]):
            tag.decompose()
        text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))[:8000]
    except Exception:  # noqa
        text = re.sub(r"\s+", " ", html)[:8000]
    return html, text


def extract_emails(text):
    out = []
    for m in EMAIL_RE.findall(text or ""):
        low = m.lower()
        if low not in out and not low.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
            out.append(low)
    return out[:20]


def extract_phones(text):
    out = []
    for m in PHONE_RE.findall(text or ""):
        digits = re.sub(r"\D", "", m)
        if len(digits) >= 7:
            out.append(digits[:15])
    return out[:10]


def extract_social_links(html, text):
    """Scan html + text for social profile URLs; returns list of dicts."""
    found = []
    joined = " " + (html or "") + " " + (text or "")
    for domain, label in SOCIAL_DOMAINS:
        pat = re.compile(r"https?://(?:www\.|m\.)?(?:[a-z0-9\-]+\.)?" +
                         re.escape(domain) + r"/[A-Za-z0-9_.@/+\-]{1,80}")
        for m in pat.findall(joined):
            m = m.rstrip(".,;)")
            low = m.lower()
            if re.search(r"\.(?:png|jpe?g|gif|svg|ico|css|js|woff2?)(?:[?#]|$)", low):
                continue
            if re.search(r"//(?:api|collector|avatars?|assets?|static|support|help|news|developer|raw|status|blog|careers|policies|about|miro|cdn)\.",
                         low):
                continue
            if re.search(r"/feed/|/v\d+/|\.svg", low):
                continue
            if domain == "github.com" and re.search(r"/login\b|/features|/docs|/topics|/collections|/sponsors|/mcp\b|/settings", low, re.I):
                continue
            if domain in ("linkedin.com", "facebook.com", "twitter.com", "x.com", "instagram.com", "tiktok.com"):
                if len(urlparse(m).path.strip("/")) < 2:
                    continue
            if domain == "medium.com" and not re.search(r"^https?://medium\.com/@[\w.\-]+/?$", m, re.I):
                continue
            if m not in [x["url"] for x in found]:
                found.append({"platform": label, "url": m[:200]})
    return found[:15]


_IMG_EXT = re.compile(r"\.(?:jpe?g|png|gif|webp)(?:\?|#|$)", re.I)


def extract_images(html, base_url="", limit=6):
    """Extract og:image + plausible profile/avatar image URLs from a page."""
    out = []
    if not html:
        return out
    for m in re.finditer(r'property="og:image"[^>]*content="([^"]+)"', html):
        u = m.group(1).strip()
        if u and u not in out:
            out.append(u)
    # avatar/photo alt attributes
    for m in re.finditer(r'<img[^>]+(?:alt|title)="(?:[^"]*(?:avatar|profile|photo|picture)[^"]*)"[^>]+src="([^"]+)"',
                         html, re.I):
        u = m.group(1).strip()
        if u and u not in out:
            out.append(u)
    for m in re.finditer(r'<img[^>]+src="([^"]+)"[^>]+(?:alt|title)="(?:[^"]*(?:avatar|profile|photo|picture)[^"]*)"',
                         html, re.I):
        u = m.group(1).strip()
        if u and u not in out:
            out.append(u)
    for m in re.finditer(r'<img[^>]+src="([^"]+)"', html):
        u = m.group(1).strip()
        if not u or u.startswith("data:"):
            continue
        if _IMG_EXT.search(u.split("?")[0]) and len(u) > 12 and u not in out:
            out.append(u)
    resolved = []
    for u in out:
        if u.startswith("//"):
            u = "https:" + u
        elif u.startswith("/"):
            u = (urlparse(base_url).scheme or "https") + "://" + \
                (urlparse(base_url).netloc or "") + u
        if u.startswith("http") and u not in resolved:
            resolved.append(u)
    return resolved[:limit]


def find_social_urls(urls, label=None, limit=8):
    """Filter a list of search-result URLs down to social/profile pages."""
    out = []
    for u in urls:
        host = urlparse(u).netloc.lower()
        for domain, lab in SOCIAL_DOMAINS:
            if host == domain or host.endswith("." + domain):
                if label and lab.lower() != label.lower():
                    continue
                out.append({"platform": lab, "url": u})
                break
    return out[:limit]


def profile_from_url(url):
    """Best-effort parse of a profile URL into (platform, username).

    Returns (platform, username) or (None, None). Skips non-profile paths
    (post links, videos, login, etc.)."""
    try:
        parsed = urlparse(url)
        host = (parsed.netloc or "").lower()
        path = (parsed.path or "").rstrip("/")
    except Exception:  # noqa
        return None, None

    def slug(parts, start, end=None):
        parts = [p for p in parts[start:end] if p]
        return parts[0] if parts else ""

    if host in ("github.com", "www.github.com"):
        u = slug(path.split("/"), 0)
        return ("GitHub", u) if u else (None, None)
    if host in ("google.com", "www.google.com", "maps.google.com"):
        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "maps" and parts[1] == "contrib":
            u = parts[2]
            return ("Google Maps", u) if u else (None, None)
        return (None, None)
    if host in ("gitlab.com", "www.gitlab.com"):
        u = slug(path.split("/"), 0)
        return ("GitLab", u) if u else (None, None)
    if host in ("twitter.com", "x.com", "www.twitter.com", "www.x.com"):
        parts = path.split("/")
        u = parts[0] if parts and parts[0] not in ("status", "hashtag", "search", "home", "share", "i", "intent", "explore") else ""
        return ("Twitter", u) if u else (None, None)
    if host in ("youtube.com", "www.youtube.com", "m.youtube.com"):
        parts = path.split("/")
        u = parts[0]
        if u.startswith("@"):
            return ("YouTube", u[1:])
        if u in ("c", "channel", "user") and len(parts) > 1:
            return ("YouTube", parts[1])
        return (None, None)
    if host in ("instagram.com", "www.instagram.com"):
        parts = path.split("/")
        u = parts[0]
        if u and u not in ("p", "explore", "reels", "accounts", "stories"):
            return ("Instagram", u)
        return (None, None)
    if host in ("t.me", "telegram.me"):
        u = slug(path.split("/"), 0)
        return ("Telegram", u) if u else (None, None)
    if host in ("soundcloud.com", "www.soundcloud.com"):
        u = slug(path.split("/"), 0)
        if u and u not in ("search", "explore", "stream"):
            return ("SoundCloud", u)
        return (None, None)
    if host in ("linkedin.com", "www.linkedin.com") or host.endswith(".linkedin.com"):
        parts = [p for p in path.split("/") if p]
        if parts and parts[0] == "in" and len(parts) > 1:
            return ("LinkedIn", parts[1]) if parts[1] else (None, None)
        return (None, None)
    if host in ("reddit.com", "www.reddit.com"):
        parts = path.split("/")
        if parts and parts[0] == "user":
            u = slug(parts, 1)
            return ("Reddit", u) if u else (None, None)
        return (None, None)
    if host in ("chess.com", "www.chess.com"):
        parts = path.split("/")
        if parts and parts[0] in ("member", "members"):
            u = slug(parts, 1)
            return ("Chess.com", u) if u else (None, None)
        return (None, None)
    if host in ("medium.com", "www.medium.com"):
        u = slug(path.split("/"), 0)
        if u.startswith("@"):
            return ("Medium", u[1:])
        return (None, None)
    if host in ("keybase.io", "www.keybase.io"):
        u = slug(path.split("/"), 0)
        return ("Keybase", u) if u else (None, None)
    if host in ("twitch.tv", "www.twitch.tv"):
        parts = path.split("/")
        u = parts[0]
        return ("Twitch", u) if u and u not in ("directory", "videos", "followers") else (None, None)
    if host in ("steamcommunity.com", "www.steamcommunity.com"):
        parts = path.split("/")
        if parts and parts[0] == "id":
            u = slug(parts, 1)
            return ("Steam", u) if u else (None, None)
        return (None, None)
    if host in ("tiktok.com", "www.tiktok.com"):
        u = slug(path.split("/"), 0)
        if u and u.startswith("@"):
            return ("TikTok", u[1:])
        return (None, None)
    if host in ("facebook.com", "www.facebook.com"):
        u = slug(path.split("/"), 0)
        if u and u not in ("login", "pages", "groups", "events", "watch", "me", "profile", "share"):
            return ("Facebook", u)
        return (None, None)
    if host in ("pinterest.com", "www.pinterest.com"):
        u = slug(path.split("/"), 0)
        return ("Pinterest", u) if u else (None, None)
    if host in ("behance.net", "www.behance.net"):
        u = slug(path.split("/"), 0)
        return ("Behance", u) if u else (None, None)
    if host in ("dribbble.com", "www.dribbble.com"):
        u = slug(path.split("/"), 0)
        return ("Dribbble", u) if u else (None, None)
    if host in ("vimeo.com", "www.vimeo.com"):
        u = slug(path.split("/"), 0)
        if u and not u.isdigit():
            return ("Vimeo", u)
        return (None, None)
    if host in ("flickr.com", "www.flickr.com"):
        parts = path.split("/")
        if parts and parts[0] == "people":
            u = slug(parts, 1)
            return ("Flickr", u) if u else (None, None)
        return (None, None)
    if host in ("dev.to", "www.dev.to"):
        u = slug(path.split("/"), 0)
        return ("Dev.to", u) if u else (None, None)
    if host in ("codepen.io", "www.codepen.io"):
        u = slug(path.split("/"), 0)
        return ("CodePen", u) if u else (None, None)
    if host in ("patreon.com", "www.patreon.com"):
        u = slug(path.split("/"), 0)
        return ("Patreon", u) if u and u not in ("home", "explore") else (None, None)
    if host in ("pastebin.com", "www.pastebin.com"):
        parts = path.split("/")
        if parts and parts[0] == "u":
            u = slug(parts, 1)
            return ("Pastebin", u) if u else (None, None)
        return (None, None)
    return None, None


def candidates_from_search(search_results):
    """Convert search-result URLs into candidate account dicts."""
    seen = set()
    out = []
    for r in search_results or []:
        url = (r.get("url") or "")
        plat, user = profile_from_url(url)
        if not (plat and user):
            continue
        key = (plat, user.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "platform": plat, "username": user,
            "url": url, "snippet": (r.get("snippet") or "")[:200],
            "avatar": "", "from": "web_search",
        })
    return out


def _hint_keywords(hints, max_kw=5):
    if not hints:
        return []
    kws = re.split(r"[,;\n]+", str(hints))
    out = []
    for kw in kws:
        kw = kw.strip().strip(".").strip()
        if len(kw) >= 3 and kw.lower() not in out:
            out.append(kw)
    return out[:max_kw]
