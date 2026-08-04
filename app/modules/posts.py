"""Recent public posts / activity collection + analysis for confirmed accounts.

Several platforms expose a public feed that the deep dive can read without
authentication (GitHub repos, Reddit submissions, Mastodon statuses, Hacker
News activity, Telegram channel previews). This module grabs those posts and
runs a deterministic analysis (topics, links, emails, phones, interests) so the
report can show *what the person actually posts about* instead of only the bio.
"""
import re
from datetime import datetime
from urllib.parse import urlparse

import httpx

from .username_enum import UA

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"https?://[^\s'\"<>]+")
PHONE_RE = re.compile(r"(?<![A-Za-z0-9]\-)(?:\+?\d{1,3}[\s\-\.]?)?(?:\(\d{1,4}\)[\s\-\.]?)?\d{3}[\s\-\.]?\d{3,4}[\s\-\.]?\d{0,4}")
HASHTAG_RE = re.compile(r"#([A-Za-z0-9_]{2,40})")
MENTION_RE = re.compile(r"@([A-Za-z0-9_]{2,40})")
SKIP_URL_HOSTS = {
    "reddit.com", "www.reddit.com", "old.reddit.com", "github.com",
    "www.github.com", "mastodon.social", "t.me", "telegram.me",
    "news.ycombinator.com", "i.redd.it", "redd.it", "twitter.com",
    "x.com", "instagram.com", "facebook.com", "youtube.com", "youtu.be",
}
TOPIC_KEYWORDS = [
    "python", "java", "javascript", "typescript", "golang", "rust", "c++", "php",
    "react", "node", "django", "flask", "fastapi", "tensorflow", "pytorch",
    "machine learning", "deep learning", "ai", "data science", "data analysis",
    "cybersecurity", "hacking", "security", "osint", "linux", "docker",
    "kubernetes", "aws", "azure", "devops", "blockchain", "crypto", "web3",
    "ui/ux", "design", "photography", "travel", "fitness", "gaming", "music",
    "football", "soccer", "cooking", "reading", "books", "movies", "startup",
    "business", "marketing", "education", "teaching", "science", "sports",
    "cryptography", "networking", "cloud", "api", "html", "css", "sql",
    "engineering", "software", "coding", "programming", "career", "work",
]


def _clean_text(raw):
    text = re.sub(r"<[^>]+>", " ", raw or "")
    text = re.sub(r"&#x27;|&quot;|&amp;|&lt;|&gt;|&nbsp;", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:400]


def _fmt_date(ts):
    if isinstance(ts, (int, float)):
        if ts > 10_000_000_000:
            ts = ts / 1000
        try:
            return datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d")
        except Exception:  # noqa
            return ""
    return str(ts or "")[:10]


def fetch_reddit_posts(username, limit=12):
    try:
        r = httpx.get(
            f"https://www.reddit.com/user/{username}/submitted.json?limit={limit}&raw_json=1",
            headers={"User-Agent": UA}, timeout=12, follow_redirects=True)
        if r.status_code != 200:
            return []
        posts = []
        for c in r.json().get("data", {}).get("children", []):
            d = c.get("data", {})
            if d.get("over_18"):
                continue
            posts.append({
                "type": "post",
                "title": (d.get("title") or "")[:200],
                "text": _clean_text(d.get("selftext") or ""),
                "url": f"https://www.reddit.com{d.get('permalink', '')}" if d.get("permalink") else "",
                "date": _fmt_date(d.get("created_utc")),
                "subreddit": (d.get("subreddit") or ""),
                "score": d.get("score"),
                "url_overridden": d.get("url") or "",
            })
        return posts
    except Exception:  # noqa
        return []


def fetch_reddit_comments(username, limit=10):
    try:
        r = httpx.get(
            f"https://www.reddit.com/user/{username}/comments.json?limit={limit}&raw_json=1",
            headers={"User-Agent": UA}, timeout=12, follow_redirects=True)
        if r.status_code != 200:
            return []
        posts = []
        for c in r.json().get("data", {}).get("children", []):
            d = c.get("data", {})
            posts.append({
                "type": "comment",
                "title": "comment on r/" + (d.get("subreddit") or ""),
                "text": _clean_text(d.get("body") or ""),
                "url": f"https://www.reddit.com{d.get('permalink', '')}" if d.get("permalink") else "",
                "date": _fmt_date(d.get("created_utc")),
                "score": d.get("score"),
            })
        return posts
    except Exception:  # noqa
        return []


def fetch_mastodon_posts(username, instance="mastodon.social", limit=12):
    try:
        r = httpx.get(f"https://{instance}/api/v1/accounts/lookup?acct={username}",
                      headers={"User-Agent": UA}, timeout=12, follow_redirects=True)
        if r.status_code != 200:
            return []
        acct = r.json()
        r2 = httpx.get(f"https://{instance}/api/v1/accounts/{acct['id']}/statuses?limit={limit}",
                       headers={"User-Agent": UA}, timeout=12, follow_redirects=True)
        if r2.status_code != 200:
            return []
        posts = []
        for s in r2.json():
            posts.append({
                "type": "post",
                "title": (acct.get("display_name") or username),
                "text": _clean_text(s.get("content") or ""),
                "url": s.get("url") or "",
                "date": (s.get("created_at") or "")[:10],
                "reblogs": s.get("reblogs_count"),
                "favourites": s.get("favourites_count"),
            })
        return posts
    except Exception:  # noqa
        return []


def fetch_hn_posts(username, limit=12):
    """Hacker News activity via the public Algolia API (stories + comments)."""
    out = []
    try:
        for tag in ("story", "comment"):
            r = httpx.get(
                f"https://hn.algolia.com/api/v1/search?tags={tag},author_{username}&hitsPerPage={limit // 2}",
                headers={"User-Agent": UA}, timeout=12)
            if r.status_code != 200:
                continue
            for h in r.json().get("hits", []):
                text = _clean_text(h.get("comment_text") or h.get("story_text") or "")
                out.append({
                    "type": tag,
                    "title": (h.get("title") or f"{tag} on HN")[:200],
                    "text": text,
                    "url": h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID', '')}",
                    "date": (h.get("created_at") or "")[:10],
                    "points": h.get("points"),
                })
        return out
    except Exception:  # noqa
        return []


def fetch_telegram_posts(username, limit=8):
    """Telegram channel preview: recent messages rendered in the public page."""
    try:
        r = httpx.get(f"https://t.me/s/{username}", headers={"User-Agent": UA},
                      timeout=12, follow_redirects=True)
        if r.status_code != 200:
            return []
        posts = []
        for m in re.finditer(
                r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>',
                r.text, re.S):
            text = _clean_text(m.group(1))
            if text:
                posts.append({"type": "post", "title": f"Telegram message {len(posts)+1}",
                              "text": text, "url": f"https://t.me/{username}",
                              "date": "", "score": None})
            if len(posts) >= limit:
                break
        return posts
    except Exception:  # noqa
        return []


def fetch_account_posts(platform, username, deep):
    """Fetch recent public posts for a confirmed account across platforms."""
    key = (platform or "").lower()
    try:
        if "github" in key:
            return [
                {"type": "repo", "title": (r.get("name") or ""),
                 "text": (r.get("description") or ""),
                 "url": r.get("url") or "",
                 "date": (r.get("updated_at") or "")[:10],
                 "score": None,
                 "metadata": r.get("language")}
                for r in (deep.get("repos") or [])
            ]
        if "reddit" in key:
            return fetch_reddit_posts(username) + fetch_reddit_comments(username)
        if "mastodon" in key:
            return fetch_mastodon_posts(username)
        if "hacker news" in key or key in ("hn", "hackernews", "news.ycombinator.com"):
            return fetch_hn_posts(username)
        if "telegram" in key:
            return fetch_telegram_posts(username)
    except Exception:  # noqa
        pass
    return []


def _plausible_phone(d):
    if len(d) < 7 or len(d) > 15 or len(set(d)) == 1:
        return False
    if d.startswith("00"):
        return False
    return True


def analyze_posts(posts):
    """Deterministic analysis of a list of posts -> what the person posts about."""
    if not posts:
        return None
    blob = " ".join(
        f"{p.get('title') or ''} {p.get('text') or ''} {p.get('subreddit') or ''} {p.get('metadata') or ''}"
        for p in posts).lower()
    topics = []
    for kw in TOPIC_KEYWORDS:
        if re.search(rf"\b{re.escape(kw)}\b", blob):
            topics.append(kw)
    topics = list(dict.fromkeys(topics))[:12]

    links, emails, phones, hashtags, mentions = [], [], [], [], []
    for p in posts:
        txt = f"{p.get('title') or ''} {p.get('text') or ''}"
        for m in URL_RE.findall(txt):
            u = m.rstrip(".,);:]}\u2026")
            host = urlparse(u).netloc.lower()
            host = host[4:] if host.startswith("www.") else host
            if host not in SKIP_URL_HOSTS and not u.lower().endswith(
                    (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")):
                if u not in links:
                    links.append(u)
        for e in EMAIL_RE.findall(txt):
            if e.lower() not in emails and not e.lower().endswith(
                    (".png", ".jpg", ".jpeg")):
                emails.append(e.lower())
        for ph in PHONE_RE.findall(URL_RE.sub(" ", txt)):
            d = re.sub(r"\D", "", ph)
            if _plausible_phone(d) and d[:15] not in phones:
                phones.append(d[:15])
        for h in HASHTAG_RE.findall(txt):
            if h.lower() not in hashtags:
                hashtags.append(h.lower())
        for m in MENTION_RE.findall(txt):
            if m.lower() not in mentions:
                mentions.append(m.lower())

    return {
        "count": len(posts),
        "topics": topics,
        "links": links[:12],
        "emails": emails[:8],
        "phones": phones[:4],
        "hashtags": hashtags[:10],
        "mentions": mentions[:10],
        "post_types": {t: sum(1 for p in posts if p.get("type") == t) for t in set(p.get("type", "post") for p in posts)},
    }


def render_posts_markdown(posts, analysis, indent="  "):
    """Compact markdown block describing the posts + their analysis."""
    if not posts:
        return indent + "_No public posts found._\n"
    lines = [f"{indent}{len(posts)} recent public item(s):"]
    for p in posts[:10]:
        title = (p.get("title") or "").strip()
        text = (p.get("text") or "").strip()
        date = f" ({p.get('date')})" if p.get("date") else ""
        score = f" score={p.get('score')}" if p.get("score") is not None else ""
        meta = f" [{p.get('metadata')}]" if p.get("metadata") else ""
        lines.append(f"{indent}- **{title or p.get('type', 'post')}**{meta}{date}{score}")
        if text:
            lines.append(f"{indent}  > {text[:180]}")
    if analysis:
        bits = []
        if analysis.get("topics"):
            bits.append("topics: " + ", ".join(f"`{t}`" for t in analysis["topics"]))
        if analysis.get("hashtags"):
            bits.append("hashtags: " + ", ".join("#" + h for h in analysis["hashtags"]))
        if analysis.get("links"):
            bits.append("links: " + ", ".join(analysis["links"][:6]))
        if analysis.get("emails"):
            bits.append("emails: " + ", ".join(f"`{e}`" for e in analysis["emails"]))
        if analysis.get("phones"):
            bits.append("phones: " + ", ".join(f"`{p}`" for p in analysis["phones"]))
        if bits:
            lines.append(indent + "**Analysis:** " + "; ".join(bits))
    return "\n".join(lines) + "\n"
