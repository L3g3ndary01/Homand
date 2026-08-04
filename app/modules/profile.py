"""Structured identity profiling.

After the deep dive we know confirmed accounts + mined pages. This module:
- detects country / city from locations & bio text
- finds the person's own website / blog and analyzes it
- assembles an "everything about the person" profile (age, country, occupation,
  education, skills, interests, languages, websites, contact) - regex first,
  then refined by the AI engine when available.
"""
import json
import re
from urllib.parse import urlparse

from .name_search import extract_emails, extract_social_links, fetch_page

# ---------------------------------------------------------------- country map
_COUNTRIES = {
    "qatar": "Qatar", "usa": "United States", "us": "United States",
    "united states": "United States", "uk": "United Kingdom",
    "united kingdom": "United Kingdom", "britain": "United Kingdom",
    "uae": "United Arab Emirates", "saudi arabia": "Saudi Arabia",
    "egypt": "Egypt", "jordan": "Jordan", "lebanon": "Lebanon",
    "syria": "Syria", "iraq": "Iraq", "iran": "Iran", "kuwait": "Kuwait",
    "bahrain": "Bahrain", "oman": "Oman", "yemen": "Yemen", "israel": "Israel",
    "palestine": "Palestine", "turkey": "Turkey", "india": "India",
    "pakistan": "Pakistan", "bangladesh": "Bangladesh", "china": "China",
    "japan": "Japan", "south korea": "South Korea", "korea": "South Korea",
    "vietnam": "Vietnam", "thailand": "Thailand", "philippines": "Philippines",
    "indonesia": "Indonesia", "malaysia": "Malaysia", "singapore": "Singapore",
    "australia": "Australia", "new zealand": "New Zealand", "canada": "Canada",
    "mexico": "Mexico", "brazil": "Brazil", "argentina": "Argentina",
    "chile": "Chile", "colombia": "Colombia", "peru": "Peru", "venezuela": "Venezuela",
    "germany": "Germany", "france": "France", "spain": "Spain", "italy": "Italy",
    "portugal": "Portugal", "netherlands": "Netherlands", "belgium": "Belgium",
    "switzerland": "Switzerland", "austria": "Austria", "sweden": "Sweden",
    "norway": "Norway", "denmark": "Denmark", "finland": "Finland",
    "poland": "Poland", "ukraine": "Ukraine", "russia": "Russia",
    "greece": "Greece", "ireland": "Ireland", "czech republic": "Czech Republic",
    "romania": "Romania", "hungary": "Hungary", "bulgaria": "Bulgaria",
    "croatia": "Croatia", "serbia": "Serbia", "south africa": "South Africa",
    "nigeria": "Nigeria", "kenya": "Kenya", "morocco": "Morocco",
    "algeria": "Algeria", "tunisia": "Tunisia", "ethiopia": "Ethiopia",
}

_CITY_TO_COUNTRY = {
    "doha": "Qatar", "al rayyan": "Qatar", "dubai": "United Arab Emirates",
    "abu dhabi": "United Arab Emirates", "sharjah": "United Arab Emirates",
    "riyadh": "Saudi Arabia", "jeddah": "Saudi Arabia", "mecca": "Saudi Arabia",
    "cairo": "Egypt", "alexandria": "Egypt", "amman": "Jordan", "beirut": "Lebanon",
    "damascus": "Syria", "baghdad": "Iraq", "tehran": "Iran", "kuwait city": "Kuwait",
    "manama": "Bahrain", "muscat": "Oman", "sana'a": "Yemen", "istanbul": "Turkey",
    "ankara": "Turkey", "new delhi": "India", "delhi": "India", "mumbai": "India",
    "bengaluru": "India", "bangalore": "India", "hyderabad": "India",
    "karachi": "Pakistan", "islamabad": "Pakistan", "lahore": "Pakistan",
    "dhaka": "Bangladesh", "beijing": "China", "shanghai": "China",
    "tokyo": "Japan", "osaka": "Japan", "seoul": "South Korea", "hanoi": "Vietnam",
    "ho chi minh": "Vietnam", "bangkok": "Thailand", "manila": "Philippines",
    "jakarta": "Indonesia", "kuala lumpur": "Malaysia", "singapore": "Singapore",
    "sydney": "Australia", "melbourne": "Australia", "perth": "Australia",
    "auckland": "New Zealand", "toronto": "Canada", "vancouver": "Canada",
    "montreal": "Canada", "ottawa": "Canada", "mexico city": "Mexico",
    "sao paulo": "Brazil", "rio de janeiro": "Brazil", "buenos aires": "Argentina",
    "santiago": "Chile", "bogota": "Colombia", "lima": "Peru", "caracas": "Venezuela",
    "berlin": "Germany", "munich": "Germany", "hamburg": "Germany",
    "paris": "France", "lyon": "France", "madrid": "Spain", "barcelona": "Spain",
    "rome": "Italy", "milan": "Italy", "lisbon": "Portugal", "amsterdam": "Netherlands",
    "brussels": "Belgium", "geneva": "Switzerland", "zurich": "Switzerland",
    "vienna": "Austria", "stockholm": "Sweden", "oslo": "Norway", "copenhagen": "Denmark",
    "helsinki": "Finland", "warsaw": "Poland", "kyiv": "Ukraine", "moscow": "Russia",
    "athens": "Greece", "dublin": "Ireland", "prague": "Czech Republic",
    "bucharest": "Romania", "budapest": "Hungary", "cetown": "South Africa",
    "cape town": "South Africa", "lagos": "Nigeria", "nairobi": "Kenya",
    "casablanca": "Morocco", "alger": "Algeria", "tunis": "Tunisia", "london": "United Kingdom",
}

# website candidates that are obviously NOT the person's own site
_PLATFORM_HOSTS = {
    "github.com", "gitlab.com", "bitbucket.org", "linkedin.com", "facebook.com",
    "instagram.com", "x.com", "twitter.com", "tiktok.com", "reddit.com",
    "youtube.com", "youtu.be", "medium.com", "dev.to", "behance.net",
    "dribbble.com", "pinterest.com", "snapchat.com", "discord.com",
    "twitch.tv", "mastodon.social", "keybase.io", "steamcommunity.com",
    "chess.com", "scratch.mit.edu", "telegram.me", "t.me", "whatsapp.com",
    "mail.google.com", "accounts.google.com", "amazon.com", "ebay.com",
    "imdb.com", "spotify.com", "soundcloud.com", "patreon.com", "quora.com",
    "stackoverflow.com", "stackexchange.com", "wikipedia.org", "google.com",
    "bing.com", "duckduckgo.com", "yahoo.com", "baidu.com", "archive.org",
}

_SKILL_KEYWORDS = [
    "python", "java", "javascript", "typescript", "golang", "go ", "rust", "c++",
    "c#", "php", "ruby", "swift", "kotlin", "sql", "react", "node", "django",
    "flask", "fastapi", "angular", "vue", "tensorflow", "pytorch", "machine learning",
    "deep learning", "artificial intelligence", "data science", "data analysis",
    "cybersecurity", "penetration testing", "offensive security", "defensive security",
    "network security", "cloud security", "incident response", "threat hunting",
    "malware analysis", "digital forensics", "osint", "linux", "bash", "powershell",
    "docker", "kubernetes", "aws", "azure", "gcp", "devops", "ci/cd", "git",
    "information security", "cryptography", "ethical hacking", "burp suite",
    "nmap", "wireshark", "metasploit", "kali linux", "computer science",
    "software engineering", "web development", "mobile development", "flutter",
    "react native", "html", "css", "tailwind", "bootstrap", "graphql", "rest api",
    "mongodb", "postgresql", "mysql", "redis", "firebase", "tensorflow",
    "blockchain", "iot", "automation", "ui/ux", "product management",
    "project management", "agile", "scrum", "public speaking", "leadership",
    "team management", "digital marketing", "content creation", "photography",
    "video editing", "graphic design", "writing", "translation", "teaching",
]

_AI_SYSTEM = (
    "You are an expert OSINT analyst for an authorized training tool. Given "
    "evidence collected about one person (account bios, search results, mined "
    "pages, a personal website analysis), produce a single structured profile. "
    "Rules: use ONLY evidence present; leave a field null/empty when unknown; "
    "never guess or fabricate; keep lists concise. Output STRICT JSON with "
    "exactly these keys: {\"full_name\", \"age\", \"birth_year\", \"country\", "
    "\"city\", \"occupation\", \"employer\", \"education\" (array), "
    "\"skills\" (array), \"interests\" (array), \"languages\" (array), "
    "\"websites\" (array), \"summary\" (2-3 sentences max), "
    "\"confidence\" (\"high\"|\"medium\"|\"low\")}. "
    "Output ONLY the JSON object, nothing else."
)

_AGE_PATTERNS = [
    re.compile(r"(?:age|aged)[:\s]+(\d{1,2})(?:\s+years?)?\b", re.I),
    re.compile(r"(\d{1,2})\s+years?\s+old\b", re.I),
    re.compile(r"\b(19[5-9]\d|20[0-4]\d)\b"),
]
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# lookbehind avoids matching number segments of usernames/slugs like "-431589198"
_PHONE_RE = re.compile(r"(?<![A-Za-z0-9]\-)(?:\+?\d{1,3}[\s\-\.]?)?(?:\(\d{1,4}\)[\s\-\.]?)?\d{3}[\s\-\.]?\d{3,4}[\s\-\.]?\d{0,4}")
_URL_RE = re.compile(r"https?://\S+")


def _plausible_phone(d):
    if len(d) < 7 or len(d) > 15 or len(set(d)) == 1:
        return False
    if d.startswith("00") or (len(d) >= 12 and d.endswith("0000")):
        return False
    return True


# ---------------------------------------------------------------- country/city
def _known_place(words, country_map, city_map):
    """Try full 2-word then 1-word forms of a captured phrase."""
    for c in (" ".join(words), words[0]):
        if c in country_map:
            return country_map[c]
        if c in city_map:
            return city_map[c]
    return None


def detect_country(*texts):
    """Best-guess country from location strings + free text."""
    blob = " ".join(str(t or "") for t in texts).lower()
    _WORD = r"[a-z][a-z0-9'.-]*(?:\s+[a-z][a-z0-9'.-]*)?"
    # "<city>, <country>" and "based in <country>"
    for m in re.finditer(rf"\b({_WORD})\s*,\s*({_WORD})\b", blob):
        city = m.group(1).strip().rstrip(",")
        got = _known_place(m.group(2).strip().split(), _COUNTRIES, _CITY_TO_COUNTRY)
        if got:
            return got
        if city in _CITY_TO_COUNTRY:
            return _CITY_TO_COUNTRY[city]
    for kw in ("based in", "living in", "lives in", "located in", "from"):
        for m in re.finditer(rf"{kw}\s+({_WORD})\b", blob):
            got = _known_place(m.group(1).strip().split(), _COUNTRIES, _CITY_TO_COUNTRY)
            if got:
                return got
    for name, label in _COUNTRIES.items():
        if re.search(rf"\b{re.escape(name)}\b", blob):
            return label
    for city, label in _CITY_TO_COUNTRY.items():
        if re.search(rf"\b{re.escape(city)}\b", blob):
            return label
    return None


def _clean_city(place):
    place = re.sub(r"[,.]", "", place).strip()
    words = [w for w in place.split()
             if w.lower() not in ("in", "at", "on", "near", "the", "a", "an",
                                  "lives", "living", "located", "based", "from",
                                  "of")]
    return " ".join(w.capitalize() for w in words)


def detect_city(*texts):
    blob = " ".join(str(t or "") for t in texts).lower()
    _WORD = r"[a-z][a-z0-9'.-]*(?:\s+[a-z][a-z0-9'.-]*)?"
    for m in re.finditer(rf"\b({_WORD})\s*,\s*({_WORD})\b", blob):
        city = m.group(1).strip().rstrip(",")
        if city in _CITY_TO_COUNTRY:
            return _clean_city(city)
    for kw in ("based in", "living in", "lives in", "located in"):
        for m in re.finditer(rf"{kw}\s+({_WORD})\b", blob):
            place = m.group(1).strip()
            if place in _CITY_TO_COUNTRY:
                return _clean_city(place)
    return None


# ---------------------------------------------------------------- website find
# org/company directory hosts that are almost never a person's personal site
_ORG_HOSTS = {
    "theorg.com", "www.theorg.com", "crunchbase.com", "pitchbook.com",
    "zoominfo.com", "glassdoor.com", "linkedin.com", "www.linkedin.com",
    "linkedin.cn", "companycheck.co.uk", "opencorporates.com",
}


def _is_personal_website(url):
    try:
        host = urlparse(url).netloc.lower()
        path = urlparse(url).path.lower()
    except Exception:  # noqa
        return False
    if not host:
        return False
    if host in _PLATFORM_HOSTS or any(host.endswith("." + p) for p in _PLATFORM_HOSTS):
        return False
    if host in _ORG_HOSTS or any(host.endswith("." + o) for o in _ORG_HOSTS):
        return False
    if re.search(r"/(company|organizations?|orgs?)/", path) or path.startswith("/company"):
        return False
    if host in {"www.linkedin.com", "linkedin.com"}:
        return False
    return True


# personal blogs hosted on platforms (the person's own writing, worth analyzing)
_BLOG_HOSTS = {
    "github.io", "medium.com", "dev.to", "wordpress.com", "blogspot.com",
    "blogger.com", "hashnode.dev", "hashnode.com", "substack.com",
    "notion.site", "ghost.io", "blog.dev", "vercel.app", "netlify.app",
    "pages.dev", "web.app", "firebaseapp.com", "carrd.co", "linktr.ee",
}


def _is_blog_url(url, usernames):
    try:
        host = urlparse(url).netloc.lower()
        path = urlparse(url).path.lower()
    except Exception:  # noqa
        return False
    for b in _BLOG_HOSTS:
        if host == b or host.endswith("." + b):
            if b == "medium.com":
                return "/@" in url or any(u and u.lower() in path for u in usernames)
            return True
    return False


def collect_website_candidates(deep, leads, usernames=None):
    """Personal sites: github 'blog' field, bitbucket website, lead pages on a
    standalone domain, the person's hosted blogs, and links inside bios."""
    usernames = [u for u in (usernames or []) if u]
    urls = []
    seen = set()
    for d in deep or []:
        for k in ("blog", "website", "homepage"):
            u = (d.get(k) or "").strip()
            if u and (_is_personal_website(u) or _is_blog_url(u, usernames)) and u not in seen:
                seen.add(u)
                urls.append({"url": u, "source": d.get("platform", ""), "title": ""})
    for p in (leads or {}).get("pages", []):
        u = (p.get("url") or "").strip()
        if u and (_is_personal_website(u) or _is_blog_url(u, usernames)) and u not in seen:
            seen.add(u)
            urls.append({"url": u, "source": p.get("title") or p.get("query") or "",
                         "title": p.get("title") or ""})
    # links inside confirmed bios / headlines
    for d in deep or []:
        blob = " ".join(str(d.get(k) or "") for k in ("bio", "summary", "headline", "location"))
        for m in re.findall(r"https?://[^\s'\"<>]+", blob):
            u = m.rstrip(".,);:]\u2026")
            if (_is_personal_website(u) or _is_blog_url(u, usernames)) and u not in seen:
                seen.add(u)
                urls.append({"url": u, "source": d.get("platform", ""), "title": ""})
    return urls[:4]


# ---------------------------------------------------------------- analyze site
def _skills_in(text):
    low = text.lower()
    out = []
    for sk in _SKILL_KEYWORDS:
        if re.search(rf"\b{re.escape(sk.strip())}\b", low):
            if sk.strip() not in out:
                out.append(sk.strip())
    return out[:15]


def _interests_in(text):
    """Pull hobby/interest phrases (loves X, passionate about Y...)."""
    _WORD = r"[A-Za-z][A-Za-z0-9&+'-]*(?:\s+[A-Za-z][A-Za-z0-9&+'-]*){0,4}"
    out = []
    for m in re.findall(rf"(?:loves?|likes?|enjoys?|passionate about|interested in|hobbies? include)\s+({_WORD})",
                        text, re.I):
        v = m.strip(" .,;:()")
        if v and v not in out:
            out.append(v[:60])
    return out[:10]


def analyze_website(entry):
    """Fetch a personal website/blog (plus an /about page) and extract the
    person's own description, skills, projects and contact details."""
    url = entry["url"]
    html, text = fetch_page(url)
    if not text:
        return {**entry, "ok": False, "error": "unreachable"}
    out = {**entry, "ok": True, "text": text[:3000], "emails": [], "socials": [],
           "skills": _skills_in(text), "title": entry.get("title") or ""}
    m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
    if m:
        out["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:150]
    md = re.search(r'<meta\s+name="description"\s+content="([^"]*)"', html or "", re.I)
    if md:
        out["description"] = md.group(1)[:300]
    for e in extract_emails(text):
        if e and e not in out["emails"] and not e.lower().endswith((".png", ".jpg", ".jpeg")):
            out["emails"].append(e)
    out["socials"] = extract_social_links(html, text)[:6]

    about_href = None
    for m in re.finditer(r'<a[^>]+href="([^"#]+)"[^>]*>([^<]*)</a>', html or "", re.I):
        href, label = m.group(1), m.group(2).strip().lower()
        if re.search(r"\b(about|bio|profile|who)\b", label) and not re.search(
                r"\.(css|js|png|jpe?g|gif|svg|ico|woff)", href, re.I):
            about_href = href
            break
    if about_href:
        full = about_href if about_href.startswith("http") else (
            url + about_href if about_href.startswith("/") else url + "/" + about_href)
        _, about_text = fetch_page(full, timeout=10)
        if about_text:
            out["about"] = about_text[:3000]
            for sk in _skills_in(about_text):
                if sk not in out["skills"]:
                    out["skills"].append(sk)
            for e in extract_emails(about_text):
                if e and e not in out["emails"]:
                    out["emails"].append(e)
    out["skills"] = out["skills"][:15]
    return out


# ---------------------------------------------------------------- profile build
def _collect_evidence(results):
    deep = results.get("deep", [])
    parts = []
    for d in deep:
        for k in ("name", "realname", "username", "bio", "headline", "summary",
                  "location", "company", "email"):
            if d.get(k):
                parts.append(f"{k}: {d[k]}")
        if d.get("education"):
            parts.append("education: " + ", ".join(d["education"][:6]))
        if d.get("experience"):
            parts.append("experience: " + "; ".join(str(x)[:120] for x in d["experience"][:6]))
        if d.get("skills"):
            parts.append("skills: " + ", ".join(d["skills"][:15]))
    for f in (results.get("leads") or {}).get("findings", [])[:30]:
        parts.append(f"{f.get('type')}: {f.get('value')} (source: {f.get('source')})")
    for p in (results.get("leads") or {}).get("pages", [])[:8]:
        if p.get("snippet"):
            parts.append("page: " + p["snippet"][:400])
    hints = results.get("hints") or ""
    if hints:
        parts.append("hints: " + str(hints)[:300])
    return "\n".join(parts)[:9000]


def _regex_profile(evidence, deep):
    """Deterministic fallback profile built from evidence without AI."""
    prof = {"full_name": None, "age": None, "birth_year": None, "country": None,
            "city": None, "occupation": None, "employer": None, "education": [],
            "skills": [], "interests": [], "languages": [], "websites": [],
            "contact": {"emails": [], "phones": []}, "summary": "",
            "confidence": "low"}

    names = set()
    for d in deep:
        for k in ("name", "realname"):
            if d.get(k) and d[k] not in names:
                names.add(d[k])
    if names:
        prof["full_name"] = max(names, key=len)

    for m in _AGE_PATTERNS:
        if prof["age"] is not None:
            break
        for mo in m.finditer(evidence):
            v = mo.group(1) if mo.lastindex else mo.group(0)
            if re.fullmatch(r"\d{4}", v):
                try:
                    yr = int(v)
                    if 1920 <= yr <= 2015:
                        prof["birth_year"] = yr
                        prof["age"] = 2026 - yr
                        break
                except Exception:  # noqa
                    pass
            elif re.fullmatch(r"\d{1,2}", v):
                prof["age"] = int(v)
                break

    prof["country"] = detect_country(evidence, *[d.get("location", "") for d in deep])
    prof["city"] = detect_city(evidence, *[d.get("location", "") for d in deep])

    # occupation / employer from LinkedIn-style headline & company fields
    for d in deep:
        head = str(d.get("headline") or "")
        m = re.match(r"\s*(.+?)\s+at\s+(.+?)\s*$", head, re.I)
        if m:
            prof["occupation"] = m.group(1).strip()[:80]
            prof["employer"] = m.group(2).strip()[:80]
            break
    if not prof["occupation"]:
        for d in deep:
            if d.get("company"):
                prof["employer"] = str(d["company"])[:80]
                break
    if not prof["occupation"]:
        m = re.search(
            r"(?:^|[.?!]\s+)(?:works?\s+as\s+(?:an?\s+)?|is\s+(?:an?\s+)?|currently\s+(?:an?\s+)?)?"
            r"([A-Z][A-Za-z0-9 /&+-]{2,50}?)\s+at\s+"
            r"([A-Z][^.;!?\n]{2,60})",
            evidence, re.I)
        if m:
            prof["occupation"] = m.group(1).strip(" .,;:")[:80]
            emp = m.group(2).strip(" .,;:")
            emp = re.split(r"\s+(?:for|since|until)\s+", emp, maxsplit=1)[0]
            emp = re.split(r"\s+-\s+|\s+/\s+", emp, maxsplit=1)[0]
            emp = re.sub(r"\s+(?:of|the|and|in|at|for|&)\s*$", "", emp).strip()
            prof["employer"] = emp[:80]

    for d in deep:
        for e in d.get("education") or []:
            if e and e not in prof["education"]:
                prof["education"].append(str(e)[:120])
        for s in d.get("skills") or []:
            if s and s not in prof["skills"]:
                prof["skills"].append(str(s)[:60])
    for d in deep:
        for k in ("bio", "headline", "summary"):
            b = str(d.get(k) or "")
            prof["skills"] += [s for s in _skills_in(b) if s not in prof["skills"]]
        prof["interests"] += _interests_in(str(d.get("bio", "")))
    # scan the whole evidence too (websites, lead pages, bios)
    prof["skills"] += [s for s in _skills_in(evidence) if s not in prof["skills"]]
    prof["interests"] += _interests_in(evidence)
    # languages
    langs = {"english", "arabic", "french", "spanish", "german", "hindi", "urdu",
             "urdu", "portuguese", "russian", "chinese", "mandarin", "japanese",
             "turkish", "dutch", "italian", "korean", "indonesian", "malay", "swedish",
             "norwegian", "danish", "finnish", "polish", "ukrainian", "hebrew"}
    for ln in langs:
        if re.search(rf"\b{re.escape(ln)}\b", evidence.lower()):
            prof["languages"].append(ln.title())

    for e in _EMAIL_RE.findall(evidence):
        if e and e not in prof["contact"]["emails"] and not e.lower().endswith((".png", ".jpg", ".jpeg")):
            prof["contact"]["emails"].append(e)
    # strip URLs + slug-number tokens (e.g. "alnaama-431589198") before phones
    phone_src = _URL_RE.sub(" ", evidence)
    phone_src = re.sub(r"\b[a-zA-Z][a-zA-Z0-9_]*-\d{3,}\b", " ", phone_src)
    for ph in _PHONE_RE.findall(phone_src):
        d = re.sub(r"\D", "", ph)
        if _plausible_phone(d) and d[:15] not in prof["contact"]["phones"]:
            prof["contact"]["phones"].append(d[:15])
    for u in re.findall(r"https?://[^\s'\"<>]+", evidence):
        u2 = u.rstrip(".,);:]\u2026")
        if _is_personal_website(u2) and u2 not in prof["websites"]:
            prof["websites"].append(u2)
    prof["contact"]["emails"] = prof["contact"]["emails"][:8]
    prof["contact"]["phones"] = prof["contact"]["phones"][:4]
    prof["skills"] = prof["skills"][:20]
    prof["interests"] = prof["interests"][:10]
    prof["languages"] = prof["languages"][:8]
    prof["websites"] = prof["websites"][:6]
    return prof


def build_profile(jid, tasks, engine, results, website_analyses):
    """Return a structured profile dict. AI refines it when available."""
    evidence = _collect_evidence(results)
    for w in website_analyses or []:
        if w.get("ok") and w.get("text"):
            evidence += f"\nwebsite {w.get('url')}: {w.get('title', '')} {w.get('text', '')}"
            evidence += f" about: {w.get('about', '')}"
    evidence = evidence[:14000]

    prof = _regex_profile(evidence, results.get("deep", []))

    if engine.available and evidence.strip():
        data = engine.generate_json(_AI_SYSTEM, "Evidence:\n" + evidence[:12000])
        if isinstance(data, dict):
            for k in ("full_name", "age", "birth_year", "country", "city",
                      "occupation", "employer", "confidence"):
                if data.get(k) not in (None, "", "null"):
                    prof[k] = data[k]
            for k in ("education", "skills", "interests", "languages", "websites"):
                if isinstance(data.get(k), list):
                    prof[k] = [str(x)[:120] for x in data[k] if str(x).strip()][:20]
            if data.get("summary"):
                prof["summary"] = str(data["summary"])[:500]
            if prof.get("skills") or prof.get("age") or prof.get("country"):
                prof["confidence"] = data.get("confidence") or "medium"

    # merge website analysis into the profile
    sites = []
    for w in website_analyses or []:
        if w.get("ok"):
            sites.append(w["url"])
            for sk in w.get("skills") or []:
                if sk not in prof["skills"]:
                    prof["skills"].append(sk)
            for e in w.get("emails") or []:
                if e not in prof["contact"]["emails"]:
                    prof["contact"]["emails"].append(e)
    for u in sites:
        if u not in prof["websites"]:
            prof["websites"].append(u)

    if not prof["full_name"]:
        for c in results.get("candidates", [])[:10]:
            if c.get("name") and "error" not in str(c.get("name")):
                prof["full_name"] = c["name"]
                break
    prof["skills"] = prof["skills"][:20]
    prof["websites"] = prof["websites"][:6]

    tasks.log(jid, "[+] Profile: {} | {} | {} | {} skill(s) | {} website(s)\n".format(
        prof.get("full_name") or "no name", prof.get("country") or "no country",
        prof.get("occupation") or "no occupation", len(prof.get("skills") or []),
        len(prof.get("websites") or [])))
    return prof
