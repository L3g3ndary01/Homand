"""Digital footprint report generation (AI-powered, with template fallback)."""
import json
import re

from .posts import render_posts_markdown


def _fmt_ts(ts):
    if isinstance(ts, (int, float)) and ts > 10_000_000_000:
        import datetime
        return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d")
    return ts or ""


_SYSTEM = """You are a professional digital-footprint / OSINT report generator for an authorized cybersecurity-training tool (Homand). You turn raw public-data evidence into a polished, structured Markdown report. Rules:
- Sections (in order): # Digital Footprint Report, ## Target & Classification, ## Accounts & Platforms, ## Account Deep Analysis (one subsection per confirmed account: full description, profile stats, and a summary of their public posts with topics/links found), ## Identities & Names, ## Usernames, ## Contact Details (emails / phones), ## LinkedIn Intelligence, ## Identity Profile (structured), ## Website / Blog Analysis, ## Locations, ## Key Dates, ## Interests, Skills & Signals, ## New Leads Discovered, ## Profile Photos, ## Analyst Notes.
- For every confirmed account include its exact full description/bio, profile picture if available, and 3-6 bullet points summarizing what the person publicly posts about (topics, links, emails, phones, interests).
- Use ONLY the evidence provided. Mark anything uncertain as 'unverified'. Never fabricate.
- In Analyst Notes, summarize confidence: which pieces of evidence confirm the identity, which remain open questions, and the single best next step to collect more.
- Formatting: clean markdown, use tables where helpful, no emojis."""


def _personal_lead(f):
    """Drop leads that are clearly not the person: org/company pages, junk
    phone-like numbers scraped from unrelated PDFs, etc."""
    typ = (f.get("type") or "").lower()
    val = f.get("value") or ""
    if typ == "account":
        low = val.lower()
        if "linkedin.com/company" in low or low.startswith("company:"):
            return False
        for u in re.findall(r"https?://[^\s]+", val):
            if "/company" in u.lower() or "theorg.com" in u.lower():
                return False
            if re.search(r"//(api|collector|avatars?|assets?|raw|static|support|help|status|docs|miro|cdn)\.",
                         u.lower()) or re.search(r"\.(?:png|jpe?g|gif|svg|ico|css|js)(?:[?#]|$)", u.lower()):
                return False
            if any(x in u.lower() for x in ("/features/", "/docs/", "/topics/", "/login", "/pricing",
                                            "/collections", "/settings", "/mcp", "/marketplace",
                                            "/enterprise", "/why-github", "/team", "/solutions",
                                            "/security", "/feed/", "/v2/")):
                return False
    if typ == "phone":
        d = re.sub(r"\D", "", val)
        if len(d) < 7 or len(d) > 15 or len(set(d)) == 1:
            return False
        if d.startswith("00") or (len(d) >= 12 and d.endswith("0000")):
            return False
    return True


def generate_report(query, results, engine):
    deep = results.get("deep", [])
    candidates = results.get("candidates", [])
    email = results.get("email") or {}
    phone = results.get("phone") or {}
    leads = results.get("leads") or {}
    hints = results.get("hints") or ""

    context = {
        "query": query,
        "mode": results.get("mode"),
        "hints": hints,
        "derived_names": results.get("name_derived") or [],
        "confirmed_accounts": deep,
        "candidate_accounts": candidates[:30],
        "attributes": results.get("attributes"),
        "gallery": results.get("gallery"),
        "photo": results.get("photo"),
        "face_matches": [c for c in candidates[:40]
                         if (c.get("photo_sim") or 0) >= 0.72],
        "email_intelligence": {
            k: email.get(k) for k in ("email", "gravatar", "breaches", "reputation",
                                      "microsoft", "summary", "linkedin", "pages",
                                      "search_results")
        },
        "phone_intelligence": phone,
        "web_search": results.get("search", [])[:15],
        "new_leads": leads,
        "profile": results.get("profile"),
        "website_analysis": results.get("website_analysis"),
    }

    ai_md = None
    if engine.available and deep:
        ai_md = engine.generate(
            _SYSTEM,
            "Evidence (JSON):\n%s" % json.dumps(context, ensure_ascii=False, indent=1,
                                                 default=str),
        )

    if ai_md:
        return ai_md

    # ---------------- template fallback ----------------
    mode = results.get("mode") or "auto"
    lines = ["# Digital Footprint Report", ""]
    lines.append(f"**Query:** {query}  ")
    lines.append(f"**Mode:** {mode}")
    lines.append(f"**Classification:** {results.get('classification') or mode}")
    if hints:
        lines.append(f"**Additional clues:** {hints}")
    derived = results.get("name_derived") or []
    if derived:
        if mode == "email":
            lines.append(f"**Name derived from email local-part:** {', '.join(derived[:3])}")
        else:
            lines.append(f"**Name recognized:** {', '.join(derived[:3])}")
    lines.append("_Generated with template fallback (no Gemini key or AI error)._\n")

    lines.append("## Account Deep Analysis")
    lines.append("_Per confirmed account: full description, profile stats and the person's "
                 "public posts, analyzed._\n")
    if deep:
        for i, d in enumerate(deep, 1):
            uname = d.get("username") or ""
            lines.append(f"### {i}. {d.get('platform')} — `{uname}`")
            if d.get("error"):
                lines.append(f"_Lookup error: {d.get('error')}_\n")
                continue
            if d.get("avatar_local"):
                lines.append(f"![profile photo]({d.get('avatar_local')})")
            elif d.get("avatar") or d.get("image"):
                lines.append(f"- Profile photo: {d.get('avatar') or d.get('image')}")
            desc = (d.get("bio") or d.get("description") or d.get("summary")
                    or d.get("headline") or d.get("status"))
            if desc:
                lines.append(f"- **Full description:** {desc}")
            stats = []
            for k, label in (("followers", "followers"), ("followers_count", "followers"),
                             ("following", "following"), ("following_count", "following"),
                             ("public_repos", "public repos"),
                             ("link_karma", "link karma"), ("comment_karma", "comment karma"),
                             ("statuses_count", "posts")):
                if d.get(k) is not None and k not in stats:
                    stats.append(f"{label}={d[k]}")
            if stats:
                lines.append(f"- **Stats:** {', '.join(stats)}")
            for k, label in (("name", "Real name"), ("realname", "Real name"),
                             ("location", "Location"), ("company", "Company"),
                             ("email", "Email"), ("blog", "Website"),
                             ("twitter", "Twitter/X"), ("country", "Country"),
                             ("joined", "Joined"), ("created_at", "Joined"),
                             ("created_utc", "Joined"), ("status", "Status"),
                             ("verified", "Verified"), ("last_online", "Last online"),
                             ("url_overridden", "Shared links")):
                if d.get(k):
                    lines.append(f"- **{label}:** {d[k]}")
            if d.get("proofs"):
                lines.append("- **Proofs:** " + ", ".join(
                    f"{p.get('service')}: {p.get('name')}" for p in d["proofs"][:6]))
            if d.get("educations"):
                lines.append("- **Education:** " + ", ".join(
                    e.get("school", "") for e in d["educations"][:3]))
            if d.get("skills"):
                lines.append(f"- **Skills:** {', '.join(d['skills'][:10])}")
            lines.append(f"- **URL:** {d.get('url') or f'https://{uname}'}\n")
            posts = d.get("posts") or []
            analysis = d.get("posts_analysis")
            lines.append(render_posts_markdown(posts, analysis, indent="  "))
            lines.append("")
    else:
        lines.append("_No accounts deep-dived yet._\n")

    names = set()
    usernames = set()
    locations = set()
    links = set()
    photos = set()
    dates = []
    bios = []
    for d in deep:
        for k in ("name", "display_name", "username", "realname"):
            if d.get(k):
                usernames.add(str(d[k]))
        if d.get("name"):
            names.add(str(d["name"]))
        if d.get("realname") and d["realname"] not in names:
            names.add(str(d["realname"]))
        if d.get("location"):
            locations.add(str(d["location"]))
        if d.get("url"):
            links.add((d.get("platform", ""), str(d["url"])))
        if d.get("avatar") or d.get("image"):
            photos.add(d.get("avatar") or d.get("image"))
        if d.get("avatar_local"):
            photos.add(d["avatar_local"])
        for k in ("created_at", "joined", "last_online", "memberSince"):
            if d.get(k) is not None:
                dates.append((d.get("platform", ""), k, _fmt_ts(d[k])))
        for k in ("bio", "summary", "headline"):
            if d.get(k):
                bios.append((d.get("platform", ""), str(d[k])[:300]))

    lines.append("## Accounts & Platforms")
    if deep:
        for d in deep:
            err = f" (error: {d.get('error')})" if d.get("error") else ""
            lines.append(f"- **{d.get('platform')}** — `{d.get('username')}` — {d.get('url', 'no url')}{err}")
    else:
        verified = [c for c in candidates if c.get("verified")]
        if verified:
            lines.append("_Not deep-dived yet — verified candidate accounts from the scan:_")
            for c in verified[:10]:
                marks = " ✓ name confirmed on profile" if c.get("verified") else ""
                if (c.get("photo_sim") or 0) >= 0.72:
                    marks += " ✓ face match"
                lines.append(f"- **{c.get('platform')}** — `{c.get('username')}` — "
                             f"{c.get('url', '')}{marks}")
        else:
            lines.append("- None confirmed yet.")
    lines.append("")

    lines.append("## Usernames")
    for u in sorted(usernames):
        lines.append(f"- `{u}`")
    lines.append("")

    lines.append("## Names")
    for n in sorted(names):
        lines.append(f"- {n}")
    if derived:
        deriv_lbl = "derived from email" if mode == "email" else "recognized in query"
        for n in derived:
            if n not in names:
                lines.append(f"- {n} _({deriv_lbl})_")
    lines.append("")

    if email:
        li = email.get("linkedin") or []
        li_ok = [p for p in li if not p.get("error")]
        if li_ok:
            lines.append("## LinkedIn Intelligence")
            for p in li_ok:
                lines.append(f"- **{p.get('name') or p.get('username')}** — {p.get('headline') or ''}")
                if p.get("company"):
                    lines.append(f"  - Company: {p.get('company')}")
                if p.get("location"):
                    lines.append(f"  - Location: {p.get('location')}")
                if p.get("educations"):
                    lines.append(f"  - Education: {', '.join(e.get('school', '') for e in p['educations'][:3])}")
                if p.get("skills"):
                    lines.append(f"  - Skills: {', '.join(p['skills'][:10])}")
                if p.get("avatar"):
                    lines.append(f"  - Avatar: {p.get('avatar')}")
                lines.append(f"  - URL: {p.get('url')}")
            lines.append("")

        lines.append("## Email Intelligence")
        lines.append(f"- **Address:** {email.get('email')}")
        g = email.get("gravatar")
        if g:
            lines.append(f"- **Gravatar:** name=`{g.get('display_name') or 'n/a'}` "
                         f"location=`{g.get('location') or 'n/a'}`")
            for u in (g.get("urls") or [])[:5]:
                lines.append(f"  - {u}")
        if email.get("breaches"):
            lines.append("- **Breaches (HIBP):** " + ", ".join(email["breaches"]))
        ms = email.get("microsoft") or {}
        if ms.get("status"):
            lines.append(f"- **Microsoft account:** {ms.get('status')}")
        rep = email.get("reputation") or {}
        if rep:
            lines.append(f"- **Reputation:** {rep.get('reputation')} "
                         f"(references={rep.get('references')})")
        for li in email.get("linkedin", [])[:3]:
            if li.get("error"):
                lines.append(f"- **LinkedIn (blocked/unverified):** {li.get('url')}")
            else:
                lines.append(f"- **LinkedIn:** {li.get('name')} — {li.get('headline')} — {li.get('url')}")
    lines.append("")

    if phone:
        lines.append("## Phone Intelligence")
        a = phone.get("analysis") or {}
        if a:
            lines.append(f"- **Number:** {a.get('international') or phone.get('input')} "
                         f"(country={a.get('country')}, type={a.get('number_type')})")
            lines.append(f"- **Carrier:** {a.get('carrier') or 'n/a'} | "
                         f"**Region:** {a.get('location') or 'n/a'}")
        wa = phone.get("whatsapp")
        if wa:
            lines.append(f"- **WhatsApp:** {'registered — ' + wa.get('url', '') if wa.get('registered') else (wa.get('note') or 'not registered')}")
    lines.append("")

    lines.append("## Locations")
    for l in sorted(locations):
        lines.append(f"- {l}")
    lines.append("")

    lines.append("## Key Dates")
    for p, k, v in dates:
        lines.append(f"- {p} — {k}: {v}")
    lines.append("")

    if bios:
        lines.append("## Interests, Skills & Signals")
        for p, b in bios:
            lines.append(f"- **{p}:** {b}")
        lines.append("")

    attrs = results.get("attributes") or {}
    if any(attrs.get(k) for k in ("age", "birth_year", "emails", "phones", "hobbies", "locations")):
        lines.append("## Mined Attributes (from bios)")
        if attrs.get("age"):
            if attrs.get("birth_year"):
                lines.append(f"- **Age:** ~{attrs['age']} years old (born {attrs['birth_year']})")
            else:
                lines.append(f"- **Age:** ~{attrs['age']} years old")
        for e in attrs.get("emails") or []:
            lines.append(f"- **Email:** `{e}`")
        for ph in attrs.get("phones") or []:
            lines.append(f"- **Phone:** `{ph}`")
        for h in attrs.get("hobbies") or []:
            lines.append(f"- **Hobby/interest:** {h}")
        for loc in attrs.get("locations") or []:
            lines.append(f"- **Location:** {loc}")
        lines.append("")

    prof = results.get("profile") or {}
    if prof and any(v for k, v in prof.items() if k != "contact"):
        lines.append("## Identity Profile (structured)")
        if prof.get("full_name"):
            lines.append(f"- **Full name:** {prof['full_name']}")
        if prof.get("age") is not None:
            if prof.get("birth_year"):
                lines.append(f"- **Age:** ~{prof['age']} years (born {prof['birth_year']})")
            else:
                lines.append(f"- **Age:** ~{prof['age']} years")
        if prof.get("country"):
            lines.append(f"- **Country:** {prof['country']}")
        if prof.get("city"):
            lines.append(f"- **City:** {prof['city']}")
        if prof.get("occupation"):
            lines.append(f"- **Occupation:** {prof['occupation']}")
        if prof.get("employer"):
            lines.append(f"- **Employer:** {prof['employer']}")
        for s in prof.get("education") or []:
            lines.append(f"- **Education:** {s}")
        if prof.get("skills"):
            lines.append(f"- **Skills:** {', '.join(prof['skills'])}")
        if prof.get("interests"):
            lines.append(f"- **Interests / hobbies:** {', '.join(prof['interests'])}")
        if prof.get("languages"):
            lines.append(f"- **Languages:** {', '.join(prof['languages'])}")
        if prof.get("websites"):
            for w in prof["websites"]:
                lines.append(f"- **Website:** {w}")
        c = prof.get("contact") or {}
        for e in c.get("emails") or []:
            lines.append(f"- **Contact email:** `{e}`")
        for ph in c.get("phones") or []:
            lines.append(f"- **Contact phone:** `{ph}`")
        if prof.get("summary"):
            lines.append(f"- **Summary:** {prof['summary']}")
        conf = prof.get("confidence")
        if conf:
            lines.append(f"- **Confidence:** {conf}")
        lines.append("")

    wsa = results.get("website_analysis") or []
    if wsa:
        lines.append("## Website / Blog Analysis")
        for w in wsa:
            if not w.get("ok"):
                continue
            lines.append(f"- **{w.get('url')}** _(source: {w.get('source') or 'n/a'})_")
            if w.get("title"):
                lines.append(f"  - Title: {w['title']}")
            if w.get("description"):
                lines.append(f"  - Description: {w['description']}")
            if w.get("text"):
                lines.append(f"  - Excerpt: {w['text'][:220]}")
            if w.get("skills"):
                lines.append(f"  - Skills found: {', '.join(w['skills'])}")
            for e in w.get("emails") or []:
                lines.append(f"  - Email: `{e}`")
            for s in w.get("socials") or []:
                lines.append(f"  - Social: {s.get('platform')} — {s.get('url')}")
        lines.append("")

    photo = results.get("photo") or {}
    face_matches = [c for c in candidates[:40] if (c.get("photo_sim") or 0) >= 0.72]
    if face_matches:
        lines.append("## Face Match (uploaded photo)")
        lines.append(f"- **{len(face_matches)} account(s) share the same face as the uploaded photo:**")
        for c in face_matches:
            lines.append(f"  - {c.get('platform')} — `{c.get('username')}` — {round((c.get('photo_sim') or 0) * 100)}% match — {c.get('url', '')}")
        lines.append("")

    personal = [f for f in (leads.get("findings") or []) if _personal_lead(f)]
    if personal:
        lines.append("## New Leads Discovered")
        for f in personal[:20]:
            lines.append(f"- **{f.get('type')}:** `{f.get('value')}` (source: {f.get('source')})")
        if len(personal) > len(leads.get("findings", []) or []):
            dropped = len(leads["findings"]) - len(personal)
            lines.append(f"")
            lines.append(f"_(filtered {dropped} non-personal / org-page finding(s))_")
        lines.append("")

    lines.append("## Links")
    for p, u in links:
        lines.append(f"- [{p}] {u}")
    lines.append("")

    lines.append("## Profile Photos")
    for ph in photos:
        lines.append(f"- {ph}")
    lines.append("")

    lines.append("## Candidate Accounts (pre-confirmation)")
    for c in sorted(candidates[:30], key=lambda x: -(x.get("score") or 0)):
        marks = ""
        if c.get("verified"):
            marks += " ✓ name confirmed"
        if (c.get("photo_sim") or 0) >= 0.72:
            marks += " ✓ same face as upload"
        score = f" (score {c.get('score')}/100)" if c.get("score") is not None else ""
        lines.append(f"- {c.get('platform')} — `{c.get('username')}` — {c.get('url', '')}{score}{marks}")
    lines.append("")

    lines.append("## Analyst Notes")
    lines.append("- This report was generated from publicly available data for authorized security training.")
    lines.append("- Cross-check findings before acting; public data can be outdated or impersonated.")
    lines.append("- Accounts behind login walls (LinkedIn, Google) are reported as unverified when the public profile is not readable.")
    return "\n".join(lines)
