"""Identity search orchestrator: two-phase scan flow.

Phase 1 (search):  name/username/email/phone -> candidate accounts + AI grouping.
Phase 2 (confirm): user picks the correct person -> deep dive + AI lead
expansion + report.
"""
import json
import re
from pathlib import Path

from .. import config, db
from ..ai import build_engine
from . import email_intel, name_extract, name_search, phone_intel, photo_intel, \
    score, username_enum
from .api_modules import deep_lookup, download_avatar
from .leads import expand_leads
from .linkedin import LINKEDIN_IN_RE, likely_name_match, linkedin_profile, rank_linkedin
from .platforms import PLATFORMS
from .posts import analyze_posts, fetch_account_posts
from .profile import analyze_website, build_profile, collect_website_candidates
from .report import generate_report
from .verify import group_candidates

_ASCII = {"ı": "i", "ş": "s", "ğ": "g", "ü": "u", "ö": "o", "ç": "c",
          "İ": "i", "Ş": "s", "Ğ": "g", "Ü": "u", "Ö": "o", "Ç": "c"}


def _normalize_word(w):
    return "".join(_ASCII.get(ch, ch) for ch in w)


def detect_type(query, forced="auto"):
    q = query.strip()
    if forced and forced != "auto":
        return forced
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", q):
        return "email"
    if re.fullmatch(r"\+?[0-9][0-9\s\-().]{6,}", q):
        return "phone"
    if " " in q:
        return "name"
    return "username"


def name_variants(name, hints=""):
    """Username variants for a person's name: common joins, plus suffix/prefix
    numbers (birth years etc.) pulled from the hint text."""
    parts = [p for p in re.findall(r"[A-Za-z0-9_]+", _normalize_word(name.lower())) if p]
    if not parts:
        return []
    first, last = parts[0], parts[-1] if len(parts) > 1 else ""
    mid = parts[1:-1]
    variants = set()
    for p in parts:
        if len(p) >= 3:
            variants.add(p)
            variants.add(p.capitalize())
    if last:
        for sep in ("", "_", ".", "-"):
            variants.add(first + sep + last)
        variants.add(last + first)
        variants.add(first + last[0] + (last[1] if len(last) > 1 else ""))
        for m in mid:
            variants.add(first + "_" + m + "_" + last)
        variants.add(first[:1] + last)
        variants.add(first + last[:1])
        variants.add(first + "." + last)
    # numbers from hints: years and ages expand the handle space
    nums = []
    for kw in re.split(r"[,;\s]+", str(hints or "")):
        kw = kw.strip()
        if re.fullmatch(r"(?:19|20)\d{2}", kw):
            nums.append(kw)
            nums.append(kw[-2:])
        elif re.fullmatch(r"\d{1,2}", kw) and 12 <= int(kw) <= 99:
            nums.append(kw)
    base = sorted(variants)
    for v in list(base):
        for num in nums[:4]:
            for cand in (v + num, v + "_" + num, num + v):
                if len(cand) >= 3:
                    variants.add(cand)
    return [v for v in sorted(variants) if len(v) >= 3][:26]


def _email_usernames(local, name_cands):
    """Usernames worth enumerating for an email scan: the local part plus the
    full concatenations of the derived names (bounded, no common single words)."""
    us = [username_enum.normalize_username(local)]
    for nc in name_cands[:2]:
        parts = [p for p in re.findall(r"[A-Za-z0-9]+", _normalize_word(nc.lower()))]
        if len(parts) >= 2:
            f, l = parts[0], parts[-1]
            for v in (f + l, l + f):
                if len(v) >= 4 and v not in us:
                    us.append(v)
        if len(us) >= 3:
            break
    return us[:3]


def _photo_file(photo_id):
    """Resolve a photo_id to an absolute upload path (path-safe)."""
    if not photo_id:
        return None
    name = re.sub(r"[^A-Za-z0-9._-]", "", str(photo_id))[:80]
    if not name:
        return None
    base = (config.UPLOAD_DIR / name).resolve()
    if not str(base).startswith(str(config.UPLOAD_DIR)):
        return None
    candidates = [base] + [config.UPLOAD_DIR / f"{name}{ext}" for ext in
                           (".jpg", ".jpeg", ".png", ".webp", ".gif")]
    for p in candidates:
        if p.exists():
            return p
    return None


def _relevance(cand, tokens):
    """Cheap name/username overlap used to order candidates before the
    expensive face-match pass, so real profiles aren't starved by the cap."""
    hay = f"{cand.get('username') or ''} {cand.get('name') or ''} {cand.get('snippet') or ''}".lower()
    return sum(1 for t in tokens if t in hay)


def _score_pass(jid, tasks, results, query, name_cands, hints, photo_id):
    """Attach per-candidate photo similarity + overall match score."""
    cands = results["candidates"]
    photo_scores = {}
    if photo_id:
        path = _photo_file(photo_id)
        if path:
            if name_cands:
                rt = [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word(
                    " ".join(name_cands).lower())) if len(t) >= 4]
            else:
                rt = [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word(query.lower()))
                      if len(t) >= 4]
            ranked_idx = sorted(range(len(cands)),
                                key=lambda i: (_relevance(cands[i], rt),
                                               bool(cands[i].get("avatar"))),
                                reverse=True)
            for new_pos, old_idx in enumerate(ranked_idx):
                cands[old_idx]["_rank"] = new_pos
            tasks.step(jid, "Matching faces against the uploaded photo (LBPH + perceptual hash)...")
            photo_scores = photo_intel.match_candidates(
                cands, path, max_cands=30, prefer=ranked_idx,
                progress=lambda d, t: tasks.emit(jid, {"type": "progress",
                                                       "value": d, "total": t}))
            matched = [i for i, s in photo_scores.items() if s >= 0.72]
            tasks.step(jid, f"Photo match computed for {len(photo_scores)} account(s).")
            if matched:
                names = ", ".join(f"{cands[i].get('platform')}/{cands[i].get('username')}"
                                  for i in sorted(matched)[:6])
                tasks.step(jid, f"**{len(matched)} account(s) share the same face** as the upload: {names}")
        results["photo"] = {"photo_id": photo_id, "matched": len(photo_scores),
                            "same_face": len([s for s in photo_scores.values() if s >= 0.72]),
                            "available": photo_intel.vision.available()}

    if name_cands:
        nt = [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word(
            " ".join(name_cands).lower())) if len(t) >= 3]
    else:
        nt = [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word(query.lower()))
              if len(t) >= 3]
    score.score_candidates(cands, query, hints=hints, name_tokens=nt,
                           photo_scores=photo_scores)
    results["_photo_scores"] = photo_scores
    results["_name_tokens"] = nt
    results["scored"] = True


def _rescore(jid, tasks, results, query, name_cands, hints):
    """Re-apply scoring after verification so confirmed accounts float to the
    top. Cheap: reuses the stored photo similarities (no network)."""
    cands = results["candidates"]
    nt = results.get("_name_tokens")
    if nt is None:
        if name_cands:
            nt = [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word(
                " ".join(name_cands).lower())) if len(t) >= 3]
        else:
            nt = [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word(query.lower()))
                  if len(t) >= 3]
    score.score_candidates(cands, query, hints=hints, name_tokens=nt,
                           photo_scores=results.get("_photo_scores") or {})


def _verify_candidates(jid, tasks, results, name_cands, query):
    """Fetch the top-scoring candidate pages and confirm whether the derived
    name actually appears on them, so the UI can mark accounts as
    verified vs. suggested."""
    cands = results["candidates"]
    top = sorted(cands, key=lambda c: -(c.get("score") or 0))[:10]
    if not top:
        return
    if name_cands:
        vtok = [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word(
            " ".join(name_cands).lower())) if len(t) >= 4]
    else:
        vtok = [t for t in re.findall(r"[A-Za-z0-9_]+", _normalize_word(query.lower()))
                if len(t) >= 4]
    if not vtok:
        return
    tasks.step(jid, "Verifying top accounts (name present on profile page)...")
    verified = 0
    for c in top:
        if c.get("verified") is not None:
            continue
        c["verified"] = False
        url = c.get("url")
        if not url:
            continue
        try:
            html, text = name_search.fetch_page(url, timeout=12)
        except Exception:  # noqa
            html, text = "", ""
        if not html and not text:
            c["verify_note"] = "page unreadable (login wall?)"
            continue
        hay = f"{c.get('username') or ''} {html[:60000]}".lower()
        hits = [t for t in vtok if t in hay]
        c["verified"] = len(hits) >= 2
        if c["verified"]:
            verified += 1
        else:
            c["verify_note"] = f"name not confirmed on page ({len(hits)}/{len(vtok)} tokens)"
    results["verified_count"] = verified
    if verified:
        names = ", ".join(f"{c['platform']}/{c['username']}" for c in top if c.get("verified"))
        tasks.step(jid, f"**{verified} top account(s) confirmed as the person**: {names}")


# ---------------------------------------------------------------- methodology phases
def _hint_keywords(hints, max_kw=5):
    kws = re.split(r"[,;\n]+", str(hints or ""))
    out = []
    for kw in kws:
        kw = kw.strip().strip(".").strip()
        if len(kw) >= 3 and kw.lower() not in out:
            out.append(kw)
    return out[:max_kw]


def _plausible_email(e):
    e = (e or "").lower().strip(".,;")
    if e.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")):
        return False
    if len(e) > 90 or "@" not in e or " " in e:
        return False
    local, _, dom = e.partition("@")
    return len(local) >= 2 and "." in dom


def _extract_phone(text):
    for m in _PHONE_RE.findall(str(text or "")):
        d = re.sub(r"\D", "", m)
        if _plausible_phone(d):
            return d[:15]
    return None


def _add_candidate(results, cand):
    if not cand or not cand.get("username"):
        return
    key = (cand.get("platform") or "", cand.get("username") or "")
    for c in results["candidates"]:
        if (c.get("platform") or "", c.get("username") or "") == key:
            return
    results["candidates"].append(cand)


def _linkedin_hunt(jid, tasks, cfg, query, mode, name_cands, hints, usernames):
    """Methodology phase 1: aggressively hunt the person on LinkedIn.

    Dorks the name / username variants / hints / email / phone against
    linkedin.com, then fetches and parses the public profiles (richest when a
    ``li_at`` session cookie is configured in Settings).
    """
    cookie = cfg.get("linkedin_cookie", "") or ""
    qs = []
    for nc in (name_cands or [])[:3]:
        qs.append(f'"{nc}" linkedin')
        qs.append(f'"{nc}" site:linkedin.com/in/')
    for u in (usernames or [])[:8]:
        qs.append(f'"{u}" linkedin')
        qs.append(f'"{u}" site:linkedin.com/in/')
    for kw in _hint_keywords(hints)[:3]:
        for nc in (name_cands or [])[:2]:
            qs.append(f'"{nc}" "{kw}" linkedin')
    if mode == "email":
        qs.append(f'"{query}" linkedin')
        qs.append(f'"{query}" site:linkedin.com/in/')
    elif mode == "phone":
        qs.append(f'"{query}" linkedin')
    qs = qs[:12]
    tasks.step(jid, "Methodology 1/5 - LinkedIn hunt (dorking candidate profiles, then parsing public pages)...")
    urls = []
    try:
        for r in name_search.search_many(qs, n=5, cap=18):
            for m in LINKEDIN_IN_RE.findall(r["url"] or ""):
                url = m if m.startswith("http") else "https:" + m
                url = url.replace("http://", "https://").rstrip("/")
                url = re.sub(r"[?#].*$", "", url)
                if url and url not in urls:
                    urls.append(url)
    except Exception:  # noqa
        pass
    if not urls:
        tasks.log(jid, "  no LinkedIn profile URLs surfaced.\n")
        return {"found": [], "blocked": 0, "candidates": []}
    found, blocked = [], 0
    for url in urls[:8]:
        slug = url.rstrip("/").split("/")[-1]
        if not slug or not re.fullmatch(r"[A-Za-z0-9\-_.]+", slug):
            continue
        prof = linkedin_profile(slug, cookie=cookie)
        if prof.get("error"):
            if "blocked" in prof.get("error", "") or "anti-bot" in prof.get("error", ""):
                blocked += 1
            continue
        prof.setdefault("platform", "LinkedIn")
        prof.setdefault("username", slug)
        prof.setdefault("url", url)
        prof["from"] = "linkedin_hunt"
        found.append(prof)
    if name_cands:
        found = rank_linkedin(found, name_cands)
    return {"found": found, "blocked": blocked,
            "candidates": [dict(f) for f in found]}


def _email_discovery(jid, tasks, cfg, query, mode, name_cands, hints):
    """Methodology phase 3: discover the person's email(s) passively, then run
    the full email intelligence stack on the best one."""
    emails = []
    if mode == "email":
        emails.append(query.strip().lower())
    qs = []
    for nc in (name_cands or [])[:2]:
        qs.append(f'"{nc}" email')
        qs.append(f'"{nc}" "@gmail.com" OR "@yahoo.com" OR "@outlook.com"')
        qs.append(f'"{nc}" contact')
    for kw in _hint_keywords(hints)[:2]:
        for nc in (name_cands or [])[:1]:
            qs.append(f'"{nc}" "{kw}" email')
    if mode in ("username", "name"):
        qs.append(f'"{query}" email')
    if qs:
        try:
            for r in name_search.search_many(qs[:9], n=5, cap=16):
                for e in _EMAIL_RE.findall((r.get("title") or "") + " " + (r.get("snippet") or "")):
                    if _plausible_email(e) and e.lower() not in emails:
                        emails.append(e.lower())
        except Exception:  # noqa
            pass
    if not emails:
        return {"emails": [], "results": None, "candidates": []}
    best = emails[0]
    tasks.log(jid, f"[*] Email discovery -> {best}\n")
    intel = None
    try:
        intel = email_intel.collect(best, cfg, hints=hints, name_hints=name_cands)
        intel["email"] = best
    except Exception as e:  # noqa
        tasks.log(jid, f"[!] Email intel failed: {e}\n")
    return {"emails": emails, "results": intel,
            "candidates": list(intel.get("accounts", [])) if intel else []}


def _extra_info_match(jid, tasks, cfg, name_cands, hints):
    """Methodology phase 5: use the user's extra clues (city / school / hobbies /
    workplace) as dork keywords to surface the closest matching accounts."""
    if not hints:
        return []
    qs = []
    for nc in (name_cands or [])[:2]:
        for kw in _hint_keywords(hints, max_kw=5)[:4]:
            qs.append(f'"{nc}" "{kw}"')
            qs.append(f'"{nc}" "{kw}" profile')
    if not qs:
        return []
    try:
        res = name_search.search_many(qs[:12], n=4, cap=20)
        return name_search.candidates_from_search(res)
    except Exception:  # noqa
        return []


# ---------------------------------------------------------------- phase 1
def run_identity_scan(jid, job, tasks, query, forced_mode="auto", extra_usernames=None,
                      hints="", photo_id=None):
    cfg = config.get()
    tasks.step(jid, "Parsing query...")
    mode = detect_type(query, forced_mode)
    tasks.step(jid, f"Query classified as: **{mode}**")

    results = {"query": query, "mode": mode, "candidates": [], "groups": [],
               "search": [], "hints": hints, "methodology": []}
    if photo_id:
        results["photo"] = {"photo_id": photo_id}

    # --- derive probable names + username variants up front ---
    name_cands = []
    if mode == "email":
        local = query.split("@")[0]
        name_cands = name_extract.name_candidates(local) if local else []
        if name_cands:
            tasks.step(jid, f"Derived probable name from email local-part: {', '.join(name_cands[:3])}")
    elif mode == "name":
        name_cands = [query]
        results["name"] = query
    results["name_derived"] = name_cands

    usernames = []
    if mode == "username":
        usernames = [username_enum.normalize_username(query)]
    elif mode == "email":
        usernames = _email_usernames(local, name_cands)
    elif mode == "name":
        usernames = name_variants(query, hints)
    for u in (extra_usernames or []):
        n = username_enum.normalize_username(u)
        if n and n not in usernames:
            usernames.append(n)

    # ================= METHODOLOGY (phased, in order) =================
    # Phase 1 - LinkedIn hunt (always first: the strongest identity signal)
    li = _linkedin_hunt(jid, tasks, cfg, query, mode, name_cands, hints, usernames)
    results["linkedin"] = li
    for f in li["found"]:
        _add_candidate(results, f)
        if f.get("username") and f["username"] not in usernames:
            usernames.append(f["username"])
    usernames = usernames[:30]
    results["usernames_searched"] = usernames
    results["methodology"].append({"phase": "LinkedIn hunt", "n": len(li["found"]),
                                   "blocked": li["blocked"],
                                   "status": "found" if li["found"] else "none"})
    if li["found"]:
        li_names = ", ".join((f.get("name") or f.get("username") or "") for f in li["found"][:4])
        tasks.log(jid, f"[+] LinkedIn: {len(li['found'])} readable profile(s): {li_names}"
                       f" ({li['blocked']} blocked by anti-bot).\n")
    else:
        tasks.log(jid, f"[!] LinkedIn: no readable profile ({li['blocked']} blocked). "
                       "Moving on to the other social platforms.\n")
    li_strong = any(f.get("name_overlap", 0) >= 1 for f in li["found"])

    # Phase 2 - other social platforms (username enumeration)
    tasks.step(jid, "Methodology 2/5 - other social platforms "
                    "(enumerating username variants across all platforms)...")
    if usernames:
        def progress(done, total):
            if done % 25 == 0 or done == total:
                tasks.emit(jid, {"type": "progress", "value": done, "total": total})

        enum = username_enum.enumerate_usernames(usernames, cfg, progress=progress)
        results["enum"] = {
            "checked": enum["checked"], "found": enum["found"],
            "blocked": enum["blocked"], "errors": enum["errors"],
            "usernames": enum["usernames"],
        }
        for f in enum["found"]:
            if f["platform"] == "LinkedIn":
                continue
            _add_candidate(results, {"platform": f["platform"], "username": f["username"],
                                     "url": f["url"], "snippet": "", "avatar": "",
                                     "from": "username_enum"})
        tasks.log(jid, f"[+] Social platforms: {len(enum['found'])} account(s) found, "
                       f"{len(enum['blocked'])} blocked by login walls.\n")
        results["methodology"].append({"phase": "Social platforms", "n": len(enum["found"]),
                                       "status": "found" if enum["found"] else "none"})
    else:
        tasks.log(jid, "  no username variants to enumerate.\n")

    # Phase 3 - email search (full email intel when the query IS an email;
    # otherwise passive discovery + intel when LinkedIn didn't identify the person)
    if mode == "email":
        tasks.step(jid, "Methodology 3/5 - email intelligence (full email analysis on the query)...")
        intel = email_intel.collect(query, cfg, hints=hints, name_hints=name_cands)
        results["email"] = intel
        for acc in intel.get("accounts", []):
            _add_candidate(results, acc)
        results["methodology"].append({"phase": "Email intelligence",
                                       "n": len(intel.get("accounts", [])),
                                       "status": "found" if intel.get("accounts") else "none"})
    elif not li_strong or len(results["candidates"]) < 4:
        tasks.step(jid, "Methodology 3/5 - email discovery (hunting the person's email, then running email intelligence)...")
        em = _email_discovery(jid, tasks, cfg, query, mode, name_cands, hints)
        if em["emails"]:
            results["email_discovered"] = em["emails"]
            if em["results"]:
                results["email"] = em["results"]
            for acc in em["candidates"]:
                _add_candidate(results, acc)
            tasks.log(jid, f"[+] Email discovery: {', '.join(em['emails'][:4])}.\n")
        else:
            tasks.log(jid, "  no email discovered for this person.\n")
        results["methodology"].append({"phase": "Email discovery", "n": len(em["emails"]),
                                       "status": "found" if em["emails"] else "none"})

    # Phase 4 - phone intelligence (only when a number is given)
    phone_input = query if mode == "phone" else _extract_phone(hints)
    if mode == "phone" or phone_input:
        tasks.step(jid, "Methodology 4/5 - phone intelligence "
                        "(validating the number + WhatsApp + search)...")
        try:
            intel = phone_intel.collect(phone_input, cfg, hints=hints)
            results["phone"] = intel
            for c in name_search.candidates_from_search(intel.get("search_results", [])):
                _add_candidate(results, c)
            tasks.log(jid, f"[+] Phone intel done "
                           f"({intel.get('analysis', {}).get('country', '')}).\n")
            results["methodology"].append({"phase": "Phone intelligence",
                                           "n": len(intel.get("search_results", [])),
                                           "status": "done"})
        except Exception as e:  # noqa
            tasks.log(jid, f"[!] Phone intel failed: {e}\n")
    else:
        results["methodology"].append({"phase": "Phone intelligence", "n": 0,
                                       "status": "skipped (no number given)"})

    # Phase 5 - extra-clue matching (use the user's info to find the closest accounts)
    if hints:
        tasks.step(jid, "Methodology 5/5 - extra-clue matching "
                        "(using your hints as search dorks)...")
        extra = _extra_info_match(jid, tasks, cfg, name_cands, hints)
        for c in extra:
            _add_candidate(results, c)
        tasks.log(jid, f"[+] Extra-clue matching: {len(extra)} account(s) "
                       "surfaced from your hints.\n")
        results["methodology"].append({"phase": "Extra-clue matching", "n": len(extra),
                                       "status": "found" if extra else "none"})
    else:
        results["methodology"].append({"phase": "Extra-clue matching", "n": 0,
                                       "status": "skipped (no hints given)"})

    # --- general web search (catches anything the phases missed) ---
    tasks.step(jid, "Running general web search (name/username + profile pages)...")
    if mode == "username":
        results["search"] = name_search.search_many(
            [f'"{query}"', f'"{query}" profile', f'"{query}" social'], n=6, cap=14)
    elif mode == "name":
        results["search"] = name_search.search_person(query, hints=hints, n=6)
    elif mode == "email":
        name_search_results = []
        for nc in name_cands[:2]:
            name_search_results += name_search.search_person(nc, hints=hints, n=5)
        seen = {r["url"] for r in results.get("email", {}).get("search_results", [])}
        merged = list(results.get("email", {}).get("search_results", []))
        for r in name_search_results:
            if r["url"] not in seen:
                seen.add(r["url"])
                merged.append(r)
        results["search"] = merged
    elif mode == "phone":
        results["search"] = results.get("phone", {}).get("search_results", [])

    tasks.step(jid, "Merging profiles discovered by web search...")
    search_lists = [results.get("search", [])]
    if mode == "email":
        email = results.get("email", {})
        search_lists.append(email.get("search_results", []))
        for pg in email.get("pages", []):
            search_lists.append([{"url": s.get("url"), "title": s.get("platform"),
                                  "snippet": ""} for s in pg.get("socials", [])])
    for r in search_lists:
        for wc in name_search.candidates_from_search(r):
            if mode == "email" and name_cands and wc["platform"] == "LinkedIn":
                if not likely_name_match(wc, name_cands):
                    continue
            _add_candidate(results, wc)

    # dedupe by (platform, username) keeping the richest entry (avatar/url/snippet)
    merged = {}
    for c in results["candidates"]:
        key = (c.get("platform"), c.get("username"))
        prev = merged.get(key)
        if prev is None:
            merged[key] = c
        else:
            rich = lambda d: sum(bool(d.get(k)) for k in ("url", "avatar", "snippet", "name"))
            if rich(c) > rich(prev):
                merged[key] = c
    if len(merged) != len(results["candidates"]):
        results["candidates"] = list(merged.values())
    tasks.step(jid, f"Total candidates: {len(results['candidates'])}.")

    _score_pass(jid, tasks, results, query, results.get("name_derived") or [],
                hints, photo_id)
    _verify_candidates(jid, tasks, results, results.get("name_derived") or [], query)
    _rescore(jid, tasks, results, query, results.get("name_derived") or [], hints)

    tasks.step(jid, "Running AI identity verification / grouping...")
    engine = build_engine(cfg)
    grouped = group_candidates(results["candidates"], query, engine, hints=hints)
    results["groups"] = grouped.get("groups", [])
    results["ai_available"] = grouped.get("ai_available", False)
    if grouped.get("error"):
        results["ai_error"] = grouped["error"]

    scan_id = db.insert_scan("identity", query, "awaiting_confirmation", results, "")
    tasks.emit(jid, {"type": "candidates", "scan_id": scan_id, "results": results})
    tasks.step(jid, "Candidates ready. Review the accounts, select the target person, then confirm the deep dive.")


# ---------------------------------------------------------------- phase 2
_AGE_PATTERNS = [
    re.compile(r"(\d{1,2})\s*(?:y\b|yo\b|years?\s*old|y\.o\.)", re.I),
    re.compile(r"(?:age|aged)[:\s]*(\d{1,2})(?:\.|,|$)", re.I),
    re.compile(r"born(?: in)?[:\s]*(\d{4})", re.I),
]
_HOBBY_RE = re.compile(r"(?:loves?|likes?|enjoys?|interested in|hobbies?|passion[a-z]*[:\s])(.{3,80})", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# lookbehind avoids matching number segments of usernames/slugs like "-431589198"
_PHONE_RE = re.compile(r"(?<![A-Za-z0-9]\-)(?:\+?\d{1,3}[\s\-\.]?)?(?:\(\d{1,4}\)[\s\-\.]?)?\d{3}[\s\-\.]?\d{3,4}[\s\-\.]?\d{0,4}")
_URL_RE = re.compile(r"https?://\S+")


def _plausible_phone(digits):
    """Reject numbers that are clearly not phone numbers (financial/ID junk
    commonly pulled from PDF text)."""
    if len(digits) < 7 or len(digits) > 15:
        return False
    if len(set(digits)) == 1:
        return False
    if digits.startswith("00") or digits.startswith("0000"):
        return False
    if re.fullmatch(r"1{3,}", digits) or re.fullmatch(r"0{3,}", digits):
        return False
    if len(digits) >= 12 and digits.endswith("0000"):
        return False
    return True


def _mine_attributes(deep, leads, hints):
    """Pull age / emails / phones / hobbies out of confirmed bios + mined pages."""
    attrs = {"age": None, "birth_year": None, "emails": [], "phones": [],
             "hobbies": [], "locations": []}
    texts = []
    for d in deep:
        for k in ("bio", "headline", "summary", "description", "status",
                  "location", "realname", "name"):
            if d.get(k):
                texts.append(f"{k}: {d[k]}")
    for p in (leads or {}).get("pages", []):
        texts.append(" ".join(p.get("emails", []) + p.get("phones", []) +
                              [s["url"] for s in p.get("socials", [])]))
    joined = " ".join(texts)
    for pat in _AGE_PATTERNS:
        m = pat.search(joined)
        if m:
            v = m.group(1)
            if len(v) == 4:
                try:
                    yr = int(v)
                    if 1920 <= yr <= 2015:
                        attrs["birth_year"] = yr
                        attrs["age"] = 2026 - yr
                    break
                except Exception:  # noqa
                    pass
            else:
                attrs["age"] = int(v)
            break
    for e in _EMAIL_RE.findall(joined):
        if e.lower() not in attrs["emails"] and not e.lower().endswith(
                (".png", ".jpg", ".jpeg", ".gif", ".webp")):
            attrs["emails"].append(e.lower())
    for ph in _PHONE_RE.findall(_URL_RE.sub(" ", re.sub(r"\b[a-zA-Z][a-zA-Z0-9_]*-\d{3,}\b", " ", joined))):
        d = re.sub(r"\D", "", ph)
        if _plausible_phone(d) and d[:15] not in attrs["phones"]:
            attrs["phones"].append(d[:15])
    for m in _HOBBY_RE.findall(joined):
        m = re.sub(r"\s+", " ", m).strip(" .,;")
        if 3 <= len(m) <= 60 and m not in attrs["hobbies"]:
            attrs["hobbies"].append(m)
    for loc in re.findall(r"(?:based in|from|located in|location:)\s*([A-Za-z]{2,40})", joined):
        if loc not in attrs["locations"]:
            attrs["locations"].append(loc)
    attrs["emails"] = attrs["emails"][:12]
    attrs["phones"] = attrs["phones"][:6]
    attrs["hobbies"] = attrs["hobbies"][:8]
    return attrs


def _download_gallery(jid, tasks, ev_dir, deep, leads):
    """Collect profile pictures + shared images from confirmed accounts and
    mined pages into the scan's gallery folder."""
    gallery_dir = ev_dir.parent / "gallery"
    gallery_dir.mkdir(parents=True, exist_ok=True)
    grabbed = []
    urls = []
    for d in deep:
        if (d.get("avatar") or d.get("image")) and (d.get("avatar") or d.get("image")) not in urls:
            urls.append(d.get("avatar") or d.get("image"))
    for p in (leads or {}).get("pages", []):
        for u in p.get("images", []):
            if u not in urls:
                urls.append(u)
    import httpx
    from .username_enum import UA
    n = 0
    for u in urls[:14]:
        try:
            r = httpx.get(u, timeout=8, headers={"User-Agent": UA},
                          follow_redirects=True)
            if r.status_code == 200 and r.content and len(r.content) < 3_000_000:
                ext = "png" if "png" in r.headers.get("content-type", "") else "jpg"
                path = gallery_dir / f"img_{n:03d}.{ext}"
                path.write_bytes(r.content)
                grabbed.append(f"evidence/{gallery_dir.name}/{path.name}")
                n += 1
        except Exception:  # noqa
            pass
    tasks.log(jid, f"[+] Gallery: {n} image(s) collected.\n")
    return grabbed


def run_deep_dive(jid, job, tasks, scan_id, selected):
    cfg = config.get()
    scan = db.get_scan(scan_id)
    if not scan:
        tasks.step(jid, "Scan record not found.")
        return
    results = scan["result"]
    query = scan["query"]

    ev_dir = config.EVIDENCE_DIR / str(scan_id) / "avatars"
    ev_dir.mkdir(parents=True, exist_ok=True)

    tasks.step(jid, f"Deep-diving into {len(selected)} confirmed account(s)...")
    deep = []
    for sel in selected:
        platform = sel.get("platform", "")
        username = sel.get("username", "")
        tasks.log(jid, f"[*] Fetching {platform} / {username} ...\n")
        data = deep_lookup(platform, username, cfg)
        avatar_url = data.get("avatar") or data.get("image")
        if avatar_url:
            data["avatar_local"] = download_avatar(avatar_url, ev_dir, f"{_slug(platform)}_{username}")
        posts = data.get("posts") or fetch_account_posts(platform, username, data)
        if posts:
            data["posts"] = posts
            data["posts_analysis"] = analyze_posts(posts)
        deep.append(data)
        n_posts = len(posts or [])
        tasks.log(jid, f"[+] {platform}: {data.get('name') or username}"
                       f" ({n_posts} post(s) fetched)\n")

    results["deep"] = deep
    results["selected"] = selected

    engine = build_engine(cfg)

    tasks.step(jid, "Running AI-driven lead expansion (follow-up dorks + contact mining)...")
    leads = None
    try:
        leads = expand_leads(jid, job, tasks, engine, results)
        if leads:
            results["leads"] = leads
            n_f = len(leads.get("findings", []))
            n_p = len(leads.get("pages", []))
            tasks.log(jid, f"[+] Lead expansion: {n_p} page(s) mined, {n_f} finding(s).\n")
        else:
            tasks.log(jid, "  no additional leads found.\n")
    except Exception as e:  # noqa
        tasks.log(jid, f"[!] Lead expansion failed: {e}\n")

    tasks.step(jid, "Mining confirmed bios for age / contacts / hobbies...")
    results["attributes"] = _mine_attributes(deep, leads, results.get("hints") or "")
    a = results["attributes"]
    bits = []
    if a.get("age"):
        bits.append(f"~{a['age']} years old")
    if a.get("birth_year"):
        bits.append(f"born {a['birth_year']}")
    if a.get("emails"):
        bits.append(f"{len(a['emails'])} email(s)")
    if a.get("phones"):
        bits.append(f"{len(a['phones'])} phone(s)")
    if a.get("hobbies"):
        bits.append(f"{len(a['hobbies'])} hobby/interest clue(s)")
    if a.get("locations"):
        bits.append(f"{len(a['locations'])} location(s)")
    tasks.log(jid, f"[+] Attributes: {', '.join(bits) if bits else 'nothing extra found'}.\n")

    tasks.step(jid, "Analyzing personal websites / blogs...")
    website_analyses = []
    try:
        wcands = collect_website_candidates(
            deep, leads,
            usernames=[d.get("username", "") for d in deep] + [query])
        if wcands:
            tasks.log(jid, f"[*] Found {len(wcands)} personal site candidate(s); analyzing...\n")
            for we in wcands[:3]:
                tasks.log(jid, f"[*] Fetching {we['url']} ...\n")
                res = analyze_website(we)
                if res.get("ok"):
                    website_analyses.append(res)
                    tasks.log(jid, f"[+] {we['url']} - {res.get('title') or 'no title'} "
                                   f"({len(res.get('skills') or [])} skill(s), "
                                   f"{len(res.get('emails') or [])} email(s)).\n")
                else:
                    tasks.log(jid, f"[!] {we['url']} unreachable.\n")
        else:
            tasks.log(jid, "  no personal website/blog found.\n")
    except Exception as e:  # noqa
        tasks.log(jid, f"[!] Website analysis failed: {e}\n")
    results["website_analysis"] = website_analyses

    tasks.step(jid, "Building structured identity profile (AI)...")
    try:
        results["profile"] = build_profile(jid, tasks, engine, results, website_analyses)
    except Exception as e:  # noqa
        tasks.log(jid, f"[!] Profile build failed: {e}\n")

    gallery = _download_gallery(jid, tasks, ev_dir, deep, leads)
    if gallery:
        results["gallery"] = gallery
    tasks.step(jid, "Generating digital footprint report (AI)...")
    report_md = generate_report(query, results, engine)
    report_path = config.REPORT_DIR / f"scan_{scan_id}.md"
    report_path.write_text(report_md, encoding="utf-8")
    results["report_path"] = str(report_path)

    db.update_scan(scan_id, "completed", results, report_md)
    tasks.emit(jid, {"type": "report", "scan_id": scan_id, "report": report_md, "results": results})
    tasks.step(jid, "Deep dive complete. Report saved to Evidence.")


def _slug(name):
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:24]
