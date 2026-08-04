"""Best-effort LinkedIn intelligence.

LinkedIn aggressively blocks automated access (HTTP 999 / login walls), so the
lookup is opportunistic: we discover candidate profile URLs via search dorks,
then try to fetch a public profile and parse its metadata. If the user pastes a
`li_at` session cookie into Settings, the fetch uses it, which unlocks the full
experience / education / skills data. Any failure is reported transparently as
"blocked / unverified" rather than fabricated.
"""
import json
import re

import httpx

from .name_search import UA, search_many

LINKEDIN_IN_RE = re.compile(
    r"(?:https?:)?//(?:[a-z]{2}\.|www\.)?linkedin\.com/in/[A-Za-z0-9\-_.]{1,90}",
    re.I,
)

_ASCII = {"ı": "i", "ş": "s", "ğ": "g", "ü": "u", "ö": "o", "ç": "c",
          "İ": "i", "Ş": "s", "Ğ": "g", "Ü": "u", "Ö": "o", "Ç": "c"}


def _norm_word(w):
    return "".join(_ASCII.get(ch, ch) for ch in w)


def find_linkedin_profiles(email=None, names=None, n=6):
    """Search dorks (one parallel batch) for candidate LinkedIn profile URLs."""
    queries = []
    if email:
        queries.append(f'"{email}" linkedin')
        queries.append(f'"{email}" site:linkedin.com')
        queries.append(f'"{email}" "profile" linkedin')
    for nm in (names or [])[:2]:
        queries.append(f'"{nm}" linkedin')
        queries.append(f'"{nm}" site:linkedin.com/in/')
        if email:
            queries.append(f'"{nm}" "{email}" linkedin')
    found = []
    for r in search_many(queries, n=n, cap=12) or []:
        for m in LINKEDIN_IN_RE.findall(r["url"] or ""):
            url = m if m.startswith("http") else "https:" + m
            url = url.replace("http://", "https://")
            url = re.sub(r"[?#].*$", "", url.rstrip("/"))
            if url not in found:
                found.append(url)
    return found[:6]


def likely_name_match(cand, name_cands):
    """True when a candidate account's text overlaps the names derived from an
    email (used to drop unrelated LinkedIn profiles / accounts)."""
    tokens = set()
    for nc in name_cands:
        for t in re.findall(r"[A-Za-z]+", _norm_word(nc.lower())):
            if len(t) >= 4:
                tokens.add(t)
    if not tokens:
        return True
    hay = f"{cand.get('username') or ''} {cand.get('snippet') or ''}".lower()
    return sum(1 for t in tokens if t in hay) >= 1


def rank_linkedin(profiles, name_cands):
    """Order LinkedIn profiles by how strongly their name/slug overlaps the
    derived name (best match first); flag weak ones."""
    tokens = {t for nc in name_cands
              for t in re.findall(r"[A-Za-z]+", _norm_word(nc.lower()))
              if len(t) >= 4}
    ranked = []
    for p in profiles:
        hay = f"{p.get('name') or ''} {p.get('username') or ''}".lower()
        overlap = sum(1 for t in tokens if t in hay)
        p = dict(p)
        p["name_overlap"] = overlap
        if tokens and overlap < 1:
            p["weak_match"] = True
        ranked.append((overlap, p))
    ranked.sort(key=lambda x: -x[0])
    return [p for _, p in ranked]


# ---------------------------------------------------------------- JSON extractors
def _obj_at(html, idx):
    depth = 0
    i = idx
    n = len(html)
    while i < n:
        c = html[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return html[idx:i + 1]
        i += 1
    return None


def _try_load(s):
    for cand in (s, s.replace('\\"', '"').replace("\\\\", "\\")):
        try:
            return json.loads(cand)
        except Exception:  # noqa
            pass
    return None


def _objects_for_marker(html, marker, maxn=10):
    out = []
    for m in re.finditer(re.escape(marker) + r"[^a-zA-Z0-9_]", html):
        if len(out) >= maxn:
            break
        start = html.rfind("{", 0, m.start())
        if start < 0 or m.start() - start > 4000:
            continue
        obj = _obj_at(html, start)
        if obj is None or len(obj) > 12000:
            continue
        data = _try_load(obj)
        if isinstance(data, dict) and data:
            out.append(data)
    return out


def _extract_sections(html):
    """Extract experience / education / skills / stats from the LinkedIn page
    (richest when fetched with a session cookie)."""
    out = {"experience": [], "education": [], "skills": [], "connections": None,
           "followers": None}

    for obj in _objects_for_marker(html, '"companyName"'):
        title = str(obj.get("title") or "")
        comp = str(obj.get("companyName") or obj.get("company") or "")
        if not (title or comp):
            continue
        entry = {"title": title[:160], "company": comp[:160],
                 "location": str(obj.get("locationName") or "")[:120]}
        dr = obj.get("dateRange") or {}
        if isinstance(dr, dict):
            s, e = dr.get("start") or {}, dr.get("end") or {}
            entry["start"] = (s or {}).get("year") if isinstance(s, dict) else None
            entry["end"] = (e or {}).get("year") if isinstance(e, dict) else None
            entry["current"] = bool(dr.get("end") is None or dr.get("end") == {})
        entry["description"] = re.sub(r"\s+", " ", str(obj.get("description") or ""))[:400]
        if entry not in out["experience"]:
            out["experience"].append(entry)
        if len(out["experience"]) >= 8:
            break

    for obj in _objects_for_marker(html, '"schoolName"'):
        school = str(obj.get("schoolName") or "")
        deg = str(obj.get("degreeName") or "")
        if not (school or deg):
            continue
        entry = {"school": school[:160], "degree": deg[:120],
                 "field": str(obj.get("fieldOfStudy") or "")[:120]}
        if entry not in out["education"]:
            out["education"].append(entry)
        if len(out["education"]) >= 6:
            break

    for obj in _objects_for_marker(html, '"skillName"'):
        s = str(obj.get("skillName") or "")
        if s and s not in out["skills"]:
            out["skills"].append(s[:80])
        if len(out["skills"]) >= 15:
            break

    for key in ("connectionCount", "connectionsCount"):
        m = re.search(r'"%s"\s*:\s*(\d+)' % key, html)
        if m:
            out["connections"] = int(m.group(1))
            break
    m = re.search(r'"followerCount"\s*:\s*(\d+)', html)
    if m:
        out["followers"] = int(m.group(1))
    return out


# ---------------------------------------------------------------- profile fetch
def _parse_profile(html, url):
    """Extract public profile metadata from the raw page (best effort)."""
    out = {"url": url}
    # JSON-LD person object, when LinkedIn serves it.
    try:
        for m in re.finditer(r'<script[^>]*type="application/ld\+json"[^>]*>(.*?)</script>',
                             html, re.S | re.I):
            try:
                data = json.loads(m.group(1))
            except Exception:  # noqa
                continue
            if isinstance(data, dict):
                data = [data]
            for item in data:
                if isinstance(item, dict) and item.get("@type") in ("Person", "profile"):
                    for k, v in item.items():
                        if v and k not in ("@context", "@type"):
                            out[str(k).lower()] = v
                    return out
    except Exception:  # noqa
        pass
    # OpenGraph / meta fallback.
    for pat, key in [
        (r'property="og:title"\s+content="([^"]+)"', "title"),
        (r'property="og:description"\s+content="([^"]+)"', "description"),
        (r'property="og:image"\s+content="([^"]+)"', "image"),
    ]:
        m = re.search(pat, html, re.I)
        if m:
            out[key] = m.group(1)
    for pat, key in [
        (r'<meta[^>]+name="headline"[^>]+content="([^"]+)"', "headline"),
        (r'<title[^>]*>(.*?)</title>', "title"),
    ]:
        m = re.search(pat, html, re.I | re.S)
        if m and key not in out:
            out[key] = re.sub(r"\s+", " ", m.group(1)).strip()
    return out


def _org_name(v):
    if isinstance(v, dict):
        return (v.get("name") or v.get("legalName") or "")[:120]
    return str(v or "")[:120]


def _norm_li(data):
    """Normalize raw JSON-LD Person fields into readable summary keys."""
    out = {}
    name = data.get("name") or data.get("title") or ""
    name = re.sub(r"[\s\-|]*(LinkedIn|Profile|Linked In)[\s\-|]*$", "", name, flags=re.I).strip()
    out["name"] = name or ""
    out["headline"] = str(data.get("jobtitle") or data.get("headline") or "")[:200]
    addr = data.get("address") or {}
    if isinstance(addr, dict):
        loc = " ".join([str(addr.get(k) or "") for k in ("addressLocality", "addressRegion", "addressCountry")])
        out["location"] = re.sub(r"\s+", " ", loc).strip()[:120]
    wf = data.get("worksfor") or data.get("worksFor")
    if wf:
        out["company"] = _org_name(wf)
    edu = data.get("alumniof") or data.get("alumniOf") or data.get("education")
    if edu:
        if isinstance(edu, dict):
            edu = [edu]
        out["educations"] = [{"school": _org_name(e), "degree": str(e.get("degree") or "")[:120]}
                             for e in edu if isinstance(e, dict)][:6]
    sk = data.get("knowsabout") or data.get("knowsAbout") or data.get("skills")
    if isinstance(sk, list):
        out["skills"] = [str(s)[:80] for s in sk if s][:15]
    for k in ("image", "url", "description"):
        if data.get(k):
            out[k] = data[k]
    return out


def linkedin_profile(username, cookie=None):
    """Fetch one public LinkedIn profile by username slug. Best effort.
    `cookie` (li_at session cookie) unlocks full experience/education/skills."""
    username = username.strip().lstrip("/")
    url = f"https://www.linkedin.com/in/{username}/"
    headers = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}
    if cookie:
        headers["Cookie"] = f"li_at={cookie};"
    try:
        r = httpx.get(url, timeout=14, headers=headers, follow_redirects=True)
    except Exception as e:  # noqa
        return {"platform": "LinkedIn", "username": username, "url": url,
                "error": f"unreachable ({str(e)[:60]})"}
    html = r.text or ""
    if r.status_code == 999 or "Bot" in html[:2000] or "challenge" in html.lower()[:4000]:
        return {"platform": "LinkedIn", "username": username, "url": url,
                "error": "blocked by LinkedIn anti-bot (public profile not readable)"}
    if r.status_code == 404 or "This profile is not available" in html or "profile does not exist" in html.lower():
        return {"platform": "LinkedIn", "username": username, "url": url,
                "error": "not found"}
    if r.status_code not in (200, 203):
        return {"platform": "LinkedIn", "username": username, "url": url,
                "error": f"HTTP {r.status_code}"}

    data = _parse_profile(html, url)
    norm = _norm_li(data)
    if not (norm.get("name") or norm.get("headline")):
        name = data.get("name") or data.get("title") or ""
        norm["name"] = re.sub(r"[\s\-|]*(LinkedIn|Profile|Linked In)[\s\-|]*$", "", name, flags=re.I).strip()
        norm["headline"] = str(data.get("headline") or data.get("jobtitle") or "")[:200]
        norm["location"] = str(data.get("address") or data.get("location") or "")[:120]
        norm["avatar"] = data.get("image") or ""
    norm.setdefault("avatar", data.get("image") or "")
    norm.update({
        "platform": "LinkedIn", "username": username, "url": url,
        "note": "public profile metadata (best effort)",
        "authenticated": bool(cookie),
    })

    sections = _extract_sections(html)
    for k in ("experience", "education", "skills", "connections", "followers"):
        if sections.get(k):
            norm[k] = sections[k]
    return norm
