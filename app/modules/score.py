"""Candidate scoring: how likely is each account the same person as the query.

Weights (0..100):
  name overlap        30  (query tokens / derived-name tokens vs candidate text)
  clue/hint overlap   20  (hobby/city/school/age keywords found in candidate text)
  photo similarity    40  (local face match against an uploaded photo)
  platform signal     10  (identity-rich platforms score higher)
"""
import re

_ASCII = {"ı": "i", "ş": "s", "ğ": "g", "ü": "u", "ö": "o", "ç": "c",
          "İ": "i", "Ş": "s", "Ğ": "g", "Ü": "u", "Ö": "o", "Ç": "c"}


def _normalize_word(w):
    return "".join(_ASCII.get(ch, ch) for ch in w)


_HINT_STOP = {
    "the", "and", "for", "with", "his", "her", "who", "likes", "liked", "from",
    "year", "years", "old", "age", "name", "user", "profile", "account", "pages",
}

PLATFORM_WEIGHT = {
    "LinkedIn": 10, "GitHub": 9, "Twitter": 8, "Instagram": 8, "Facebook": 7,
    "Telegram": 7, "Google Maps": 6, "TikTok": 6, "Reddit": 5, "Steam": 5,
    "YouTube": 5, "Medium": 4, "Chess.com": 4, "Twitch": 4, "Discord": 4,
    "SoundCloud": 3, "Mastodon": 3, "Keybase": 3, "Behance": 3, "Dribbble": 3,
}


def _tokens(text):
    return [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word((text or "").lower()))
            if len(t) >= 3]


def _hint_keywords(hints):
    kws = [k.strip().strip(".").strip().lower() for k in re.split(r"[,;\n]+", str(hints or ""))]
    return [k for k in kws if len(k) >= 3 and k not in _HINT_STOP][:8]


def _text_of(cand):
    parts = [cand.get("username") or "", cand.get("platform") or "",
             cand.get("snippet") or "", cand.get("url") or "",
             cand.get("bio") or "", cand.get("name") or ""]
    return " ".join(parts).lower()


def _name_overlap(cand, name_tokens):
    if not name_tokens:
        return 0.5  # no name to compare - neutral
    text = _normalize_word(_text_of(cand))
    if not text:
        return 0.0
    hit = sum(1 for t in name_tokens if t in text)
    return hit / len(name_tokens)


def _clue_overlap(cand, keywords):
    if not keywords:
        return 0.0
    text = _text_of(cand)
    hit = sum(1 for k in keywords if k in text)
    return hit / len(keywords)


def score_candidates(candidates, query, hints=None, name_tokens=None,
                     photo_scores=None):
    """Attach a `score` (0..100) to each candidate dict in place and return
    the list. `photo_scores` maps the candidate index to a 0..1 similarity."""
    photo_scores = photo_scores or {}
    kw = _hint_keywords(hints)
    nt = name_tokens or [t for t in _tokens(query) if len(t) >= 3]
    # drop common single-letter junk
    nt = [t for t in nt if t not in {"the", "and", "for"}]

    scored = []
    for i, cand in enumerate(candidates):
        if isinstance(cand.get("score"), (int, float)) and "photo_sim" not in cand:
            cand["score"] = min(100, max(0, int(round(cand["score"]))))
            scored.append(cand)
            continue

        n = _name_overlap(cand, nt)
        c = _clue_overlap(cand, kw)
        p = max(0.0, min(1.0, float(photo_scores.get(i, 0.0))))

        plat_w = min(10, PLATFORM_WEIGHT.get(cand.get("platform"), 2))
        exact = 0.0
        if query and str(cand.get("username") or "").lower() == _normalize_word(query.lower()):
            exact = 1.0
        elif query and re.sub(r"[^a-z0-9]", "", str(cand.get("username") or "").lower()) == \
                re.sub(r"[^a-z0-9]", "", query.lower()):
            exact = 1.0

        if photo_scores and p == 0.0 and not cand.get("avatar"):
            # photo mode: no avatar available for this candidate
            photo_part = 0.0
        else:
            photo_part = 40 * p

        total = (30 * n + 20 * c + photo_part + plat_w + 10 * exact)
        if cand.get("verified"):
            total += 20  # name confirmed on the profile page - strong signal
        cand["score"] = min(100, max(0, int(round(total))))
        cand["photo_sim"] = round(p, 3)
        scored.append(cand)
    scored.sort(key=lambda c: (c.get("score") or 0), reverse=True)
    return scored
