"""Photo intelligence: match an uploaded person photo against candidate
accounts using local face detection + perceptual hash + LBPH similarity."""
import re
from concurrent.futures import ThreadPoolExecutor

import httpx

from .. import config
from . import name_search, vision
from .username_enum import UA

_CACHE_DIR = config.EVIDENCE_DIR / "_cache" / "avatars"


def _avatar_url(cand):
    """Remote avatar for a candidate: existing URL, else og:image of the
    candidate's profile page."""
    if cand.get("avatar"):
        return cand["avatar"]
    url = cand.get("url")
    if not url:
        return ""
    html, _ = name_search.fetch_page(url, timeout=10)
    if not html:
        return ""
    m = re.search(r'property="og:image"[^>]*content="([^"]+)"', html)
    if not m:
        m = re.search(r'<meta[^>]+content="([^"]+)"[^>]+property="og:image"', html)
    return m.group(1) if m else ""


def _grab(url):
    try:
        r = httpx.get(url, timeout=8, headers={"User-Agent": UA},
                      follow_redirects=True)
        if r.status_code == 200 and r.content and len(r.content) < 3_000_000:
            return r.content
    except Exception:  # noqa
        pass
    return None


def _sim_against(upload_bgr, cand):
    avatar = _avatar_url(cand)
    if not avatar:
        return None
    if not cand.get("avatar"):
        cand["avatar"] = avatar
    data = _grab(avatar)
    if not data:
        return None
    cand_bgr = vision.load_rgb(data)
    if cand_bgr is None:
        return None
    return vision.face_similarity(upload_bgr, cand_bgr)


def match_candidates(candidates, upload_path, max_cands=26, progress=None,
                     prefer=None):
    """Compute photo similarity (0..1) for up to `max_cands` candidates that
    have a resolvable URL or avatar. Discovered avatar URLs are attached to
    each candidate. Returns {index: similarity}. `prefer` is an ordered list
    of indices checked first (relevance-ranked) so real profiles are not
    starved by the cap."""
    if not vision.available():
        return {}
    upload_bgr = vision.load_rgb(upload_path)
    if upload_bgr is None:
        return {}
    has = [i for i, c in enumerate(candidates) if (c.get("url") or c.get("avatar"))]
    order = [i for i in (prefer or []) if i in has]
    order += [i for i in has if i not in order]
    target = order[:max_cands]
    if not target:
        return {}
    results = {}

    def work(i):
        try:
            return i, _sim_against(upload_bgr, candidates[i])
        except Exception:  # noqa
            return i, None

    with ThreadPoolExecutor(max_workers=8) as ex:
        for done, (i, sim) in enumerate(ex.map(work, target)):
            if sim is not None:
                results[i] = sim
            if progress:
                try:
                    progress(done + 1, len(target))
                except Exception:  # noqa
                    pass
    return results
