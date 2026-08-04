"""AI-driven lead expansion: after a deep dive, generate follow-up search dorks
from confirmed facts, mine the top pages for new contacts & accounts, and have
the AI summarize the highest-value findings."""
import json
import re
from urllib.parse import urlparse

from .name_search import (ddg_search, extract_emails, extract_images,
                          extract_phones, extract_social_links, fetch_page)

SKIP_HOSTS = {
    "html.duckduckgo.com", "duckduckgo.com", "www.google.com", "google.com",
    "www.bing.com", "bing.com", "search.yahoo.com", "yahoo.com", "accounts.google.com",
    "www.facebook.com", "facebook.com", "login.", "support.", "help.",
    "www.linkedin.com", "linkedin.com", "yandex.com", "yandex.ru", "ecosia.org",
    "search.brave.com", "brave.com", "mojeek.com", "startpage.com",
}


def _is_search_result(url):
    host = urlparse(url).netloc.lower()
    if host in ("google.com", "www.google.com", "bing.com", "www.bing.com",
                "duckduckgo.com", "yahoo.com", "yandex.com", "yandex.ru",
                "ecosia.org", "mojeek.com", "startpage.com"):
        return True
    path = urlparse(url).path.lower()
    return "/search" in path and ("q=" in url or "query=" in url.lower())


def _plausible_social(url):
    """Drop platform-internal / navigation links that are NOT a person's page."""
    try:
        host = urlparse(url).netloc.lower()
        path = urlparse(url).path.lower()
    except Exception:  # noqa
        return False
    if any(u in path for u in ("/login", "/signup", "/password", "/join", "/pricing",
                               "/features", "/docs", "/documentation", "/blog", "/about",
                               "/explore", "/topics", "/collections", "/welcome",
                               "/create", "/contact", "/terms", "/privacy", "/careers")):
        return False
    if host.startswith(("api.", "collector.", "avatars.", "assets.", "static.",
                        "support.", "help.", "news.", "about.", "developer.", "raw.")):
        return False
    if any(host.endswith("." + s) for s in ("google.com", "facebook.com", "twitter.com",
                                            "linkedin.com", "github.com")):
        if not path.strip("/"):
            return False
    if path.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".js", ".woff")):
        return False
    return True

_DORK_SYSTEM = (
    "You generate OSINT search-engine dork queries for an authorized training "
    "tool. Given a confirmed person profile, return exactly 6 short web-search "
    "queries (each under 70 characters, plain text, no quotes around the array) "
    "designed to surface the person's other profiles, emails, resumes, "
    "publications and contact pages. Output STRICT JSON: {\"queries\": [\"...\"]}"
)

_EXTRACT_SYSTEM = (
    "You are an OSINT analyst for an authorized training tool. Given page "
    "snippets found by searching for a person, return only facts you can see "
    "in them. Output STRICT JSON: {\"findings\": [{\"type\": "
    "\"email|phone|name|location|account|workplace|education|interest|other\", "
    "\"value\": \"...\", \"source\": \"url\"}]}. Max 12 findings. Do not invent."
)


def _profile_brief(results):
    bits = []
    deep = results.get("deep", [])
    for d in deep:
        name = d.get("name") or d.get("display_name") or d.get("realname") or ""
        if name:
            bits.append(f"name={name}")
        for k in ("username", "location", "bio", "headline", "email"):
            if d.get(k):
                bits.append(f"{k}={d[k]}")
    email = results.get("email", {}).get("email") or ""
    if email:
        bits.append(f"email={email}")
    hints = results.get("hints") or ""
    if hints:
        bits.append(f"hints={hints}")
    names = results.get("name") or ""
    if names:
        bits.append(f"searched_name={names}")
    return "; ".join(bits[:8])


def _template_dorks(profile, usernames):
    dorks = []
    names = re.findall(r"name=([^;]+)", profile)
    if names:
        n = names[0].strip()
        dorks.append(f'"{n}"')
        dorks.append(f'"{n}" "email"')
        dorks.append(f'"{n}" linkedin')
    email = re.findall(r"email=([^;]+)", profile)
    if email:
        dorks.append(f'"{email[0].strip()}"')
    for u in usernames[:3]:
        dorks.append(f'"{u}" profile')
    if names:
        dorks.append(f'"{names[0].strip()}" resume')
    return dorks[:6]


def expand_leads(jid, job, tasks, engine, results):
    """Run after deep dive; returns a leads dict (or None). Bounded work."""
    profile = _profile_brief(results)
    if not profile:
        return None
    usernames = [d.get("username", "") for d in results.get("deep", []) if d.get("username")]

    tasks.log(jid, "[*] Lead expansion: generating follow-up search dorks...\n")
    dorks = []
    if engine.available:
        data = engine.generate_json(_DORK_SYSTEM,
                                    "Confirmed profile: " + profile)
        if data and isinstance(data.get("queries"), list):
            dorks = [str(q)[:80] for q in data["queries"] if str(q).strip()][:6]
    if not dorks:
        dorks = _template_dorks(profile, usernames)

    links = []
    seen = set()
    for q in dorks:
        try:
            res = ddg_search(q, n=4)
        except Exception:  # noqa
            res = []
        for r in res:
            u = r["url"]
            host = urlparse(u).netloc.lower()
            if _is_search_result(u) or any(host == s or host.endswith("." + s) for s in SKIP_HOSTS):
                continue
            if u in seen:
                continue
            seen.add(u)
            links.append({**r, "query": q})
        if len(links) >= 10:
            break
        if job.get("cancel"):
            break

    # always fill the mining budget with the confirmed profile pages / repos:
    # they frequently carry contact info even when search engines are blocked.
    for d in results.get("deep", []):
        u = d.get("url")
        if u and not _is_search_result(u) and u not in seen:
            seen.add(u)
            links.append({"url": u, "title": d.get("name") or d.get("username") or "",
                          "query": "confirmed profile"})
        for repo in d.get("repos") or []:
            ru = repo.get("url") or repo.get("html_url")
            if ru and ru not in seen and len(links) < 12:
                seen.add(ru)
                links.append({"url": ru, "title": repo.get("name") or "",
                              "query": "github repo"})
        if len(links) >= 12:
            break

    if not links:
        return {"dorks": dorks, "pages": [], "findings": []}

    tasks.log(jid, f"[*] Mining {min(len(links), 8)} candidate page(s) for contacts...\n")
    pages = []
    for r in links[:8]:
        if job.get("cancel"):
            break
        html, text = fetch_page(r["url"])
        if not text:
            continue
        emails = [e for e in extract_emails(text) if e]
        phones = extract_phones(text)
        socials = [s for s in extract_social_links(html, text) if _plausible_social(s.get("url", ""))]
        images = extract_images(html, r["url"])
        title = r.get("title") or ""
        m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:150]
        pages.append({
            "url": r["url"], "title": title, "query": r.get("query", ""),
            "emails": emails, "phones": phones, "socials": socials,
            "images": images,
            "snippet": (text[:500] if not (emails or phones or socials) else ""),
        })

    findings = []
    if pages:
        compact = [{
            "url": p["url"], "title": p["title"],
            "text": (p.get("snippet") or " ".join(p["emails"] + p["phones"] + [s["url"] for s in p["socials"]]))[:1500],
        } for p in pages]
        if engine.available:
            data = engine.generate_json(_EXTRACT_SYSTEM,
                                        "Person profile: " + profile + "\n\nPages:\n"
                                        + json.dumps(compact, ensure_ascii=False, indent=1))
            if data and isinstance(data.get("findings"), list):
                findings = [
                    {k: str(v)[:300] for k, v in f.items()}
                    for f in data["findings"] if isinstance(f, dict)
                ][:12]
        # regex-derived fallback findings
        for p in pages:
            for e in p["emails"]:
                findings.append({"type": "email", "value": e, "source": p["url"]})
            for ph in p["phones"]:
                findings.append({"type": "phone", "value": ph, "source": p["url"]})
            for s in p["socials"]:
                findings.append({"type": "account", "value": s["platform"] + ": " + s["url"],
                                 "source": p["url"]})

    seen_f = set()
    dedup = []
    for f in findings:
        key = (f.get("type"), f.get("value"))
        if key in seen_f:
            continue
        seen_f.add(key)
        dedup.append(f)
    return {"dorks": dorks, "pages": pages, "findings": dedup[:24]}
