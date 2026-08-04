"""Username enumeration across the curated platform list (Sherlock-style)."""
import concurrent.futures as cf
import re

import httpx

from .platforms import PLATFORMS

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)


def normalize_username(u: str) -> str:
    u = u.strip().lstrip("@").strip()
    u = re.sub(r"\s+", "", u)
    return u[:64]


def _check_one(platform, username, timeout):
    if platform.get("blocked"):
        return {"platform": platform["name"], "username": username,
                "status": "blocked", "url": platform["url"].format(user=username)}
    url = platform["url"].format(user=username)
    try:
        with httpx.Client(
            timeout=httpx.Timeout(timeout, connect=5.0),
            follow_redirects=True,
            max_redirects=2,
            verify=not platform.get("insecure"),
            headers={"User-Agent": UA},
        ) as client:
            r = client.get(url)
    except Exception as e:  # noqa
        return {"platform": platform["name"], "username": username,
                "status": "error", "url": url, "note": str(e)[:100]}
    status = r.status_code
    body = r.text
    if status == 404:
        return {"platform": platform["name"], "username": username,
                "status": "not_found", "url": str(r.url)}
    if status in (401, 403):
        return {"platform": platform["name"], "username": username,
                "status": "blocked", "url": str(r.url)}
    if status == 429:
        return {"platform": platform["name"], "username": username,
                "status": "ratelimited", "url": str(r.url)}
    if status >= 500:
        return {"platform": platform["name"], "username": username,
                "status": "error", "url": str(r.url), "note": "HTTP %d" % status}

    found = platform.get("found") or []
    not_found = platform.get("not_found") or []
    if found:
        ok = any(s in body for s in found)
    elif not_found:
        ok = not any(s in body for s in not_found)
    else:
        ok = True
    return {"platform": platform["name"], "username": username,
            "status": "found" if ok else "not_found", "url": str(r.url)}


def enumerate_usernames(usernames, cfg, progress=None):
    """Check a list of usernames against all platforms (deduplicated).

    Runs concurrently with a hard overall time budget so a single unreachable
    host can never stall the whole scan.
    """
    usernames = [normalize_username(u) for u in usernames if normalize_username(u)]
    timeout = min(int(cfg.get("http_timeout", 12)), 8)
    max_workers = min(int(cfg.get("max_threads", 24)), 40)
    budget = 40 + 6 * len(usernames)

    jobs = []
    for u in usernames:
        for p in PLATFORMS:
            jobs.append((p, u))

    results = {}
    deadline = _deadline(budget)
    ex = cf.ThreadPoolExecutor(max_workers=max_workers)
    try:
        futs = {ex.submit(_check_one, p, u, timeout): (p["name"], u) for p, u in jobs}
        pending = set(futs)
        done_count = 0
        while pending:
            remaining = deadline - _now()
            if remaining <= 0:
                for f in pending:
                    try:
                        f.cancel()
                    except Exception:  # noqa
                        pass
                    results[futs[f]] = {"platform": futs[f][0], "username": futs[f][1],
                                        "status": "skipped", "note": "overall time budget exceeded"}
                break
            try:
                completed = list(cf.as_completed(pending, timeout=remaining))
            except cf.TimeoutError:
                completed = []
            for f in completed:
                pname, uname = futs[f]
                try:
                    res = f.result()
                except Exception as e:  # noqa
                    res = {"platform": pname, "username": uname, "status": "error", "note": str(e)[:100]}
                results[(pname, uname)] = res
                pending.discard(f)
                done_count += 1
                if progress:
                    progress(done_count, len(jobs))
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    ordered = [results.get((p["name"], u)) for u in usernames for p in PLATFORMS]
    found = [r for r in ordered if r and r["status"] == "found"]
    blocked = [r for r in ordered if r and r["status"] == "blocked"]
    errors = [r for r in ordered if r and r["status"] in ("error", "ratelimited")]
    skipped = [r for r in ordered if r and r["status"] == "skipped"]
    not_found = [r for r in ordered if r and r["status"] == "not_found"]

    return {
        "checked": len(ordered),
        "found": found,
        "blocked": blocked,
        "errors": errors,
        "skipped": skipped,
        "not_found_count": len(not_found),
        "usernames": usernames,
    }


def _deadline(seconds):
    import time
    return time.monotonic() + seconds


def _now():
    import time
    return time.monotonic()
