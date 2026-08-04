"""Email intelligence: Gravatar, HIBP breaches, emailrep.io, Microsoft
presence, search dorks, LinkedIn discovery, contact-page exploration and a
behindtheemail-style profile summary."""
import hashlib
import re
from urllib.parse import urlparse

import httpx

from .linkedin import (find_linkedin_profiles, likely_name_match, linkedin_profile,
                       rank_linkedin)
from .name_search import (UA, extract_emails, extract_phones, extract_social_links,
                          fetch_page, search_email, search_person)

SKIP_HOSTS = {
    "html.duckduckgo.com", "duckduckgo.com", "www.google.com", "google.com",
    "www.bing.com", "search.yahoo.com", "linkedin.com", "www.linkedin.com",
    "facebook.com", "www.facebook.com", "twitter.com", "x.com", "login.",
}


def _gravatar(email):
    h = hashlib.md5(email.strip().lower().encode()).hexdigest()
    url = f"https://gravatar.com/{h}.json"
    try:
        r = httpx.get(url, timeout=10, headers={"User-Agent": UA})
        if r.status_code != 200:
            return None
        data = r.json()
        entry = (data.get("entry") or [{}])[0]
        out = {
            "display_name": entry.get("displayName") or "",
            "about": entry.get("aboutMe") or "",
            "location": entry.get("currentLocation") or "",
            "urls": [u.get("value") for u in (entry.get("urls") or [])],
            "avatar": (entry.get("thumbnailUrl") or ""),
        }
        return out
    except Exception:  # noqa
        return None


def _hibp(email, key):
    if not key:
        return None
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=true"
    try:
        r = httpx.get(url, timeout=15, headers={"hibp-api-key": key, "User-Agent": UA})
        if r.status_code == 200:
            return [b["Name"] for b in r.json()]
        if r.status_code == 404:
            return []
        return None
    except Exception:  # noqa
        return None


def _emailrep(email, key=""):
    try:
        headers = {"User-Agent": UA}
        if key:
            headers["KEY"] = key
        r = httpx.get(f"https://emailrep.io/{email}", timeout=12, headers=headers)
        if r.status_code == 200:
            return r.json()
        if r.status_code == 401:
            return {"error": "invalid EmailRep.io API key"}
    except Exception:  # noqa
        pass
    return None


_HOLEHE_SITES = {
    "google.com": "Google", "twitter.com": "Twitter", "github.com": "GitHub",
    "instagram.com": "Instagram", "facebook.com": "Facebook", "linkedin.com": "LinkedIn",
    "reddit.com": "Reddit", "tiktok.com": "TikTok", "pinterest.com": "Pinterest",
    "spotify.com": "Spotify", "soundcloud.com": "SoundCloud", "tumblr.com": "Tumblr",
    "medium.com": "Medium", "keybase.io": "Keybase", "telegram.org": "Telegram",
    "protonmail.com": "Proton Mail", "mastodon.social": "Mastodon",
    "steamcommunity.com": "Steam", "chess.com": "Chess.com", "flickr.com": "Flickr",
    "vimeo.com": "Vimeo", "pinterest": "Pinterest", "youtube.com": "YouTube",
    "twitch.tv": "Twitch", "wordpress.com": "WordPress.com", "duolingo.com": "Duolingo",
    "etsy.com": "Etsy", "strava.com": "Strava", "adobe.com": "Adobe",
    "dropbox.com": "Dropbox", "trello.com": "Trello", "notion.so": "Notion",
    "gravatar.com": "Gravatar", "paypal.com": "PayPal", "amazon.com": "Amazon",
    "ebay.com": "eBay", "venmo.com": "Venmo", "snapchat.com": "Snapchat",
    "discord.com": "Discord", "quora.com": "Quora", "stackoverflow.com": "Stack Overflow",
    "dribbble.com": "Dribbble", "behance.net": "Behance", "gitlab.com": "GitLab",
    "bitbucket.org": "Bitbucket", "npmjs.com": "npm", "pypi.org": "PyPI",
    "last.fm": "Last.fm", "mymail": "Mail provider",
}


def _holehe(email):
    """Run the free holehe CLI against an email and list which sites have a
    linked account. Keyless; just needs the holehe binary on PATH."""
    import shutil
    import subprocess
    import re
    if not shutil.which("holehe"):
        return None
    try:
        r = subprocess.run(["holehe", email, "--no-color"], capture_output=True,
                           text=True, timeout=45)
    except Exception:  # noqa
        return None
    text = (r.stdout or "") + "\n" + (r.stderr or "")
    found = []
    for m in re.finditer(r"^\[\+\]\s+([a-z0-9.\-]+)", text, re.M):
        dom = m.group(1).lower().strip(".")
        label = _HOLEHE_SITES.get(dom, dom.replace(".com", "").replace(".org", "").title())
        if label not in [f["label"] for f in found]:
            found.append({"site": dom, "label": label})
    if not found:
        return {"checked": None, "found": []}
    cm = re.search(r"(\d+)\s+websites checked", text)
    return {"checked": int(cm.group(1)) if cm else None, "found": found}


def _microsoft(email):
    """Microsoft account / Microsoft 365 presence check via the public
    GetCredentialType endpoint. IfExistsResult: 0 = exists, 6 = exists
    (throttled), 1 = not found, 5 = no consumer/org identity detected."""
    try:
        r = httpx.post("https://login.microsoftonline.com/common/GetCredentialType",
                       json={
                           "Username": email, "IsOtherIdpSupported": True,
                           "CheckPhones": False, "IsRemoteNGCSupported": True,
                           "IsCookieBannerShown": False, "IsFidoSupported": True,
                           "OriginalRequest": "", "Country": "US",
                           "Forceotclogin": False, "IsRDCPhySupported": False,
                           "ShowSignupOptions": False, "UseMultipleFirstStep": False,
                           "FlowToken": "", "IsAccessPassSupported": True,
                           "IsRecoveryPromptSupported": False,
                           "FocusedFieldBorders": "{}", "fvm": "Q==",
                           "Lpu": "https://login.microsoftonline.com/",
                           "IsSignup": False, "IsExistingUser": True,
                           "IsEdgeAccessPassSupport": False,
                       },
                       headers={"User-Agent": UA, "Accept": "application/json"},
                       timeout=15)
        j = r.json()
        code = j.get("IfExistsResult")
        if code == 0:
            return {"exists": True, "status": "Microsoft account found",
                    "credentials_type": j.get("CredentialsType") or "unknown"}
        if code == 6:
            return {"exists": True, "status": "Microsoft account found (verification throttled)"}
        if code == 1:
            return {"exists": False, "status": "No Microsoft account found"}
        if code == 5:
            return {"exists": False, "status": "No Microsoft 365 identity for this address",
                    "note": "consumer address"}
        return {"exists": None, "status": f"unknown result ({code})"}
    except Exception as e:  # noqa
        return {"exists": None, "status": f"check unavailable ({str(e)[:80]})"}


def _explore_pages(results, cap=2):
    """Fetch a few promising (non-social) pages found via dorks and extract
    emails / phone numbers / social links from them. Page text is cached so
    repeated scans are fast."""
    out = []
    n = 0
    for r in results:
        host = urlparse(r["url"]).netloc.lower()
        if any(host == s or host.endswith("." + s) for s in SKIP_HOSTS):
            continue
        if n >= cap:
            break
        try:
            from ..db import get_cached_page, put_cached_page
            cached = get_cached_page(r["url"])
        except Exception:  # noqa
            cached = None
        if cached is not None:
            text = cached
        else:
            html, text = fetch_page(r["url"], timeout=10)
            if not text:
                continue
            try:
                put_cached_page(r["url"], text)
            except Exception:  # noqa
                pass
        emails = [e for e in extract_emails(text) if e]
        phones = extract_phones(text)
        socials = extract_social_links("", text)
        if not (emails or phones or socials):
            continue
        out.append({
            "url": r["url"], "title": (r.get("title") or "")[:150],
            "emails": emails, "phones": phones, "socials": socials,
        })
        n += 1
    return out


def _linkedin(email, name=None, extra_urls=None, cap=2, cookie=None):
    """Discover LinkedIn profiles from search dorks (email + derived names)
    plus URLs already surfaced in the general web search, then fetch public
    profiles. Best effort."""
    found = []
    urls = list(find_linkedin_profiles(email=email, names=name))
    for u in (extra_urls or []):
        if u not in urls:
            urls.append(u)
    for url in urls:
        slug = url.rstrip("/").split("/")[-1]
        if not slug or not re.fullmatch(r"[A-Za-z0-9\-_.]+", slug):
            continue
        found.append(linkedin_profile(slug, cookie=cookie))
        if len(found) >= cap:
            break
    if name:
        found = rank_linkedin(found, name)
    return found


def _summary(email, out):
    """Collate a behindtheemail-style profile summary from whatever was found."""
    names, usernames, photos, links, locations = set(), set(), [], [], set()
    grav = out.get("gravatar") or {}
    if grav.get("display_name"):
        names.add(grav["display_name"])
    if grav.get("location"):
        locations.add(grav["location"])
    for li in out.get("linkedin", []):
        if li.get("error"):
            continue
        if li.get("name"):
            names.add(li["name"])
        if li.get("location"):
            locations.add(li["location"])
        if li.get("avatar"):
            photos.append({"url": li["avatar"], "source": "LinkedIn"})
    for acc in out.get("accounts", []):
        if acc.get("username"):
            usernames.add(acc["username"])
        if acc.get("avatar"):
            photos.append({"url": acc["avatar"], "source": acc.get("platform", "")})
        if acc.get("url"):
            links.append({"url": acc["url"], "source": acc.get("platform", "")})
    for pg in out.get("pages", []):
        for s in pg.get("socials", []):
            u = s.get("url")
            if u:
                links.append({"url": u, "source": s.get("platform", "")})
    for r in out.get("search_results", []):
        if r.get("url"):
            links.append({"url": r["url"], "source": "search"})
    if not usernames and email:
        usernames.add(email.split("@")[0])
    return {
        "email": email,
        "names": sorted(names)[:8],
        "usernames": sorted(usernames)[:12],
        "photos": photos[:12],
        "links": links[:24],
        "locations": sorted(locations)[:6],
    }


def collect(email, cfg, hints=None, name_hints=None):
    email = email.strip().lower()
    out = {"email": email}

    g = _gravatar(email)
    if g:
        out["gravatar"] = g
        if g.get("avatar"):
            out["accounts"] = out.get("accounts", []) + [
                {"platform": "Gravatar", "username": email.split("@")[0],
                 "url": f"https://gravatar.com/{email}",
                 "snippet": (g.get("about") or g.get("display_name") or "")[:300],
                 "avatar": g.get("avatar") or "",
                 "from": "gravatar"}
            ]

    breaches = _hibp(email, cfg.get("hibp_api_key", ""))
    if breaches is not None:
        out["breaches"] = breaches

    rep = _emailrep(email, cfg.get("emailrep_api_key", ""))
    if rep:
        if "error" in rep:
            out["emailrep_error"] = rep["error"]
        else:
            out["reputation"] = {
                "reputation": rep.get("reputation"),
                "details": rep.get("details") or {},
                "domain": rep.get("domain") or "",
                "references": (rep.get("references") or 0),
            }
            # social profiles attached to the email (EmailRep.io)
            for prof in (rep.get("details") or {}).get("profiles", []) or []:
                u = (prof or {}).get("url")
                if not u:
                    continue
                from .name_search import profile_from_url
                plat, user = profile_from_url(u)
                if not (plat and user):
                    continue
                out["accounts"] = out.get("accounts", []) + [
                    {"platform": plat, "username": user, "url": u,
                     "snippet": "linked to this email (EmailRep.io)", "avatar": "",
                     "from": "emailrep"}]

    # ---- holehe: account existence across 100+ sites (keyless) ----
    try:
        hh = _holehe(email)
        if hh is not None:
            out["holehe"] = hh
    except Exception:  # noqa
        pass

    # ---- Microsoft / Microsoft 365 presence ----
    try:
        out["microsoft"] = _microsoft(email)
    except Exception:  # noqa
        pass

    # ---- search dorks (multi-query: email + derived name) ----
    try:
        sr = search_email(email, name=(name_hints or [None])[0])
        for nm in (name_hints or [])[:2]:
            sr += search_person(nm, hints=hints, n=5)
        seen = set()
        dedup = []
        for r in sr:
            if r["url"] in seen:
                continue
            seen.add(r["url"])
            dedup.append(r)
        if dedup:
            out["search_results"] = dedup
    except Exception:  # noqa
        pass

    # ---- LinkedIn discovery (email + derived name + URLs already in search) ----
    try:
        li_urls = []
        for r in out.get("search_results", []):
            m = re.search(r"https?://(?:[a-z]{2}\.|www\.)?linkedin\.com/in/[A-Za-z0-9\-_.]+",
                          r.get("url") or "", re.I)
            if m:
                u = re.sub(r"[?#].*$", "", m.group(0).rstrip("/"))
                if u not in li_urls:
                    li_urls.append(u)
        li = _linkedin(email, name=name_hints, extra_urls=li_urls, cap=2,
                       cookie=cfg.get("linkedin_cookie", ""))
        if name_hints and li:
            li = [p for p in li if likely_name_match(
                {"username": p.get("username", ""),
                 "snippet": (p.get("name") or "") + " " + (p.get("headline") or "")},
                name_hints)]
        if li:
            out["linkedin"] = li
            for prof in li:
                if prof.get("error"):
                    continue
                cand = {"platform": "LinkedIn", "username": prof.get("username", ""),
                        "url": prof.get("url", ""),
                        "snippet": (prof.get("name") or "")[:120] +
                                   (f" — {prof.get('headline')}" if prof.get("headline") else ""),
                        "avatar": prof.get("avatar") or "",
                        "from": "email_linkedin"}
                if name_hints and not likely_name_match(cand, name_hints):
                    continue
                out["accounts"] = out.get("accounts", []) + [cand]
    except Exception:  # noqa
        pass

    # ---- explore contact pages ----
    try:
        pages = _explore_pages(out.get("search_results", []), cap=3)
        if pages:
            out["pages"] = pages
    except Exception:  # noqa
        pass

    out["summary"] = _summary(email, out)
    return out
