"""Deep-dive lookups against public platform APIs for confirmed accounts."""
import re
import xml.etree.ElementTree as ET

import httpx

from .linkedin import linkedin_profile
from .username_enum import UA


def _slug(name):
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:24]


def _get(url, timeout=12, headers=None):
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    return httpx.get(url, timeout=timeout, headers=h, follow_redirects=True)


def github(username):
    r = _get(f"https://api.github.com/users/{username}")
    if r.status_code != 200:
        return {"platform": "GitHub", "username": username, "error": f"HTTP {r.status_code}"}
    d = r.json()
    out = {
        "platform": "GitHub", "username": d.get("login"),
        "name": d.get("name") or "", "bio": d.get("bio") or "",
        "company": d.get("company") or "", "location": d.get("location") or "",
        "email": d.get("email") or "", "blog": d.get("blog") or "",
        "twitter": d.get("twitter_username") or "",
        "followers": d.get("followers"), "following": d.get("following"),
        "public_repos": d.get("public_repos"),
        "created_at": d.get("created_at"),
        "avatar": d.get("avatar_url") or "",
        "url": d.get("html_url") or "",
    }
    try:
        rr = _get(f"https://api.github.com/users/{username}/repos?sort=pushed&per_page=8")
        if rr.status_code == 200:
            out["repos"] = [
                {"name": x.get("name"), "language": x.get("language"),
                 "description": (x.get("description") or "")[:200],
                 "url": x.get("html_url"), "updated_at": x.get("pushed_at")}
                for x in rr.json()
            ]
    except Exception:  # noqa
        pass
    return out


def reddit(username):
    r = _get(f"https://www.reddit.com/user/{username}/about.json")
    if r.status_code != 200:
        return {"platform": "Reddit", "username": username, "error": f"HTTP {r.status_code}"}
    try:
        d = r.json()["data"]
    except Exception:  # noqa
        return {"platform": "Reddit", "username": username, "error": "parse failed"}
    return {
        "platform": "Reddit", "username": d.get("name"),
        "bio": d.get("subreddit", {}).get("public_description") or "",
        "link_karma": d.get("link_karma"), "comment_karma": d.get("comment_karma"),
        "created_utc": d.get("created_utc"),
        "avatar": d.get("icon_img") or d.get("snoovatar_img") or "",
        "url": f"https://www.reddit.com/user/{username}",
        "verified": d.get("verified"),
    }


def chess(username):
    r = _get(f"https://api.chess.com/pub/player/{username}")
    if r.status_code != 200:
        return {"platform": "Chess.com", "username": username, "error": f"HTTP {r.status_code}"}
    d = r.json()
    country = d.get("country", "").split("/")[-1]
    return {
        "platform": "Chess.com", "username": d.get("username"),
        "name": d.get("name") or "", "country": country,
        "joined": d.get("joined"), "last_online": d.get("last_online"),
        "followers": d.get("followers"), "avatar": d.get("avatar") or "",
        "url": f"https://www.chess.com/member/{username}",
        "status": d.get("status"),
    }


def mastodon(username, instance="mastodon.social"):
    try:
        r = _get(f"https://{instance}/api/v1/accounts/lookup?acct={username}")
    except Exception as e:  # noqa
        return {"platform": f"Mastodon ({instance})", "username": username, "error": str(e)[:100]}
    if r.status_code != 200:
        return {"platform": f"Mastodon ({instance})", "username": username, "error": f"HTTP {r.status_code}"}
    d = r.json()
    return {
        "platform": f"Mastodon ({instance})", "username": d.get("username"),
        "name": d.get("display_name") or "", "bio": (d.get("note") or "")[:500],
        "followers_count": d.get("followers_count"), "following_count": d.get("following_count"),
        "created_at": d.get("created_at"),
        "avatar": d.get("avatar") or "",
        "url": d.get("url") or "",
    }


def keybase(username):
    r = _get(f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={username}")
    if r.status_code != 200:
        return {"platform": "Keybase", "username": username, "error": f"HTTP {r.status_code}"}
    try:
        d = r.json()
        if d.get("status", {}).get("code") != 0 or not d.get("them"):
            return {"platform": "Keybase", "username": username, "error": "not found"}
        them = d["them"][0]
        proofs = [
            {"service": p.get("service"), "name": p.get("nametag")}
            for p in (them.get("proofs_summary", {}).get("all", []) or [])
        ]
        return {
            "platform": "Keybase", "username": username,
            "name": (them.get("profile", {}).get("full_name") or ""),
            "bio": (them.get("profile", {}).get("bio") or ""),
            "location": (them.get("profile", {}).get("location") or ""),
            "proofs": proofs,
            "avatar": them.get("picture_url") or "",
            "url": f"https://keybase.io/{username}",
        }
    except Exception:  # noqa
        return {"platform": "Keybase", "username": username, "error": "parse failed"}


def telegram(username):
    try:
        r = _get(f"https://t.me/{username}")
    except Exception as e:  # noqa
        return {"platform": "Telegram", "username": username, "error": str(e)[:100]}
    html = r.text
    if r.status_code != 200 or "tgme_page_title" not in html:
        return {"platform": "Telegram", "username": username,
                "url": f"https://t.me/{username}", "error": "not found or blocked"}
    def og(prop):
        m = re.search(rf'property="og:{prop}"\s+content="([^"]+)"', html)
        return m.group(1) if m else ""
    def og2(prop):
        m = re.search(rf'<meta[^>]+(?:property|name)="(?:og:)?{prop}"[^>]+content="([^"]+)"', html)
        return m.group(1) if m else ""
    name = og2("title") or og("title")
    name = re.sub(r"^(Telegram: Contact |Telegram )?", "", name).strip()
    return {
        "platform": "Telegram", "username": username,
        "name": name or "",
        "bio": og2("description") or og("description") or "",
        "avatar": og("image") or "",
        "url": f"https://t.me/{username}",
        "verified": "verified" in html[:4000],
    }


def gitlab(username):
    r = _get(f"https://gitlab.com/api/v4/users?username={username}")
    if r.status_code != 200:
        return {"platform": "GitLab", "username": username, "error": f"HTTP {r.status_code}"}
    try:
        arr = r.json()
    except Exception:  # noqa
        return {"platform": "GitLab", "username": username, "error": "parse failed"}
    if not arr:
        return {"platform": "GitLab", "username": username, "error": "not found"}
    d = arr[0]
    return {
        "platform": "GitLab", "username": d.get("username"),
        "name": d.get("name") or "",
        "url": d.get("web_url") or "",
        "avatar": d.get("avatar_url") or "",
        "state": d.get("state"),
    }


def bitbucket(username):
    r = _get(f"https://api.bitbucket.org/2.0/users/{username}")
    if r.status_code != 200:
        return {"platform": "Bitbucket", "username": username, "error": f"HTTP {r.status_code}"}
    try:
        d = r.json()
    except Exception:  # noqa
        return {"platform": "Bitbucket", "username": username, "error": "parse failed"}
    return {
        "platform": "Bitbucket", "username": d.get("nickname") or username,
        "name": d.get("display_name") or "",
        "location": d.get("location") or "",
        "website": d.get("website") or "",
        "created_at": d.get("created_on"),
        "url": (d.get("links", {}).get("html", {}).get("href")) or f"https://bitbucket.org/{username}",
    }


def scratch(username):
    r = _get(f"https://api.scratch.mit.edu/users/{username}")
    if r.status_code != 200:
        return {"platform": "Scratch", "username": username, "error": f"HTTP {r.status_code}"}
    try:
        d = r.json()
    except Exception:  # noqa
        return {"platform": "Scratch", "username": username, "error": "parse failed"}
    prof = d.get("profile", {})
    return {
        "platform": "Scratch", "username": d.get("username"),
        "bio": (prof.get("bio") or "")[:400],
        "location": prof.get("country") or "",
        "joined": d.get("history", {}).get("joined"),
        "avatar": (prof.get("images", {}) or {}).get("480x480") or "",
        "url": f"https://scratch.mit.edu/users/{username}/",
    }


def steam(username):
    try:
        r = _get(f"https://steamcommunity.com/id/{username}/?xml=1", timeout=14)
    except Exception as e:  # noqa
        return {"platform": "Steam", "username": username, "error": str(e)[:100]}
    if r.status_code != 200 or not r.text.strip().startswith("<?xml"):
        return {"platform": "Steam", "username": username,
                "url": f"https://steamcommunity.com/id/{username}/", "error": "not found or blocked"}
    try:
        root = ET.fromstring(r.text)
    except Exception:  # noqa
        return {"platform": "Steam", "username": username, "error": "parse failed"}
    def tag(name):
        el = root.find(name)
        return (el.text or "").strip() if el is not None and el.text else ""
    if not tag("steamID"):
        return {"platform": "Steam", "username": username, "error": "not found"}
    return {
        "platform": "Steam", "username": username,
        "name": tag("steamID"),
        "realname": tag("realname"),
        "location": tag("location") or tag("country") or "",
        "bio": tag("summary")[:500],
        "created_at": tag("memberSince"),
        "url": f"https://steamcommunity.com/id/{username}/",
        "avatar": tag("avatarFull") or tag("avatarMedium") or "",
    }


def medium(username):
    """Best-effort Medium profile scrape: name, bio, avatar + recent post titles."""
    try:
        r = _get(f"https://medium.com/@{username}")
    except Exception as e:  # noqa
        return {"platform": "Medium", "username": username, "error": str(e)[:100]}
    if r.status_code != 200:
        return {"platform": "Medium", "username": username,
                "url": f"https://medium.com/@{username}", "error": f"HTTP {r.status_code}"}
    html = r.text

    def og(prop):
        m = re.search(rf'<meta[^>]+(?:property|name)="(?:og:)?{prop}"[^>]+content="([^"]+)"', html)
        return re.sub(r"<[^>]+>", " ", m.group(1)).strip() if m else ""

    title = og("title") or ""
    if title.endswith(" — Medium") or title.endswith("- Medium") or title.endswith("– Medium"):
        title = re.sub(r"\s+[—|\-|–]+\s*Medium$", "", title).strip()
    posts = []
    for m in re.finditer(r'<h2[^>]*>(.*?)</h2>', html, re.S):
        t = re.sub(r"<[^>]+>", " ", m.group(1)).strip()
        if t and t not in posts:
            posts.append(t)
        if len(posts) >= 12:
            break
    if not posts:
        for m in re.finditer(r'<h3[^>]*>(.*?)</h3>', html, re.S):
            t = re.sub(r"<[^>]+>", " ", m.group(1)).strip()
            if t and t not in posts:
                posts.append(t)
        posts = posts[:12]
    return {
        "platform": "Medium", "username": username,
        "name": title or "",
        "bio": og("description") or "",
        "avatar": og("image") or "",
        "url": f"https://medium.com/@{username}",
        "posts": [{"type": "article", "title": t, "text": "", "url": "",
                   "date": "", "score": None} for t in posts[:12]],
    }


def download_avatar(url, out_dir, prefix):
    """Download an avatar to out_dir; returns relative path or empty string."""
    if not url:
        return ""
    try:
        r = httpx.get(url, timeout=12, headers={"User-Agent": UA}, follow_redirects=True)
        if r.status_code == 200 and r.content and len(r.content) < 2_000_000:
            ext = "png" if "png" in r.headers.get("content-type", "") else "jpg"
            path = out_dir / f"{prefix}.{ext}"
            path.write_bytes(r.content)
            return f"evidence/{out_dir.name}/{path.name}"
    except Exception:  # noqa
        pass
    return ""


DEEP_LOOKUPS = {
    "github": github,
    "reddit": reddit,
    "chess.com": chess,
    "mastodon.social": mastodon,
    "keybase": keybase,
    "telegram": telegram,
    "gitlab": gitlab,
    "bitbucket": bitbucket,
    "scratch": scratch,
    "steam": steam,
    "medium": medium,
    "linkedin": linkedin_profile,
}


_FALLBACK_URLS = {
    "medium": "https://medium.com/@{u}",
    "disqus": "https://disqus.com/by/{u}/",
    "github": "https://github.com/{u}",
    "gitlab": "https://gitlab.com/{u}",
    "dev.to": "https://dev.to/{u}",
    "twitter": "https://x.com/{u}",
    "tiktok": "https://www.tiktok.com/@{u}",
    "instagram": "https://www.instagram.com/{u}/",
    "facebook": "https://www.facebook.com/{u}",
    "youtube": "https://www.youtube.com/@{u}",
    "pinterest": "https://pinterest.com/{u}",
    "behance": "https://www.behance.net/{u}",
    "dribbble": "https://dribbble.com/{u}",
    "tumblr": "https://{u}.tumblr.com",
    "reddit": "https://www.reddit.com/user/{u}",
    "steam": "https://steamcommunity.com/id/{u}",
    "pastebin": "https://pastebin.com/u/{u}",
    "last.fm": "https://www.last.fm/user/{u}",
    "keybase": "https://keybase.io/{u}",
    "linkedin": "https://www.linkedin.com/in/{u}/",
}


def deep_lookup(platform, username, cfg):
    key = platform.lower()
    if key == "linkedin":
        return linkedin_profile(username, cookie=cfg.get("linkedin_cookie") or None)
    fn = None
    for k, f in DEEP_LOOKUPS.items():
        if k in key:
            fn = f
            break
    if not fn:
        url = f"https://www.google.com/search?q={username}"
        for k, tmpl in _FALLBACK_URLS.items():
            if k in key:
                url = tmpl.format(u=username)
                break
        return {"platform": platform, "username": username, "url": url}
    return fn(username)
