"""AI-based candidate verification / grouping."""
import json

from ..ai import build_engine

_SYSTEM = """You are the identity-verification module of an authorized cybersecurity education OSINT tool. You help decide whether public social-media accounts belong to the same person. Rules:
1. Only use the data provided. Never invent facts.
2. Group accounts that plausibly belong to one individual based on shared usernames, names, bios, links, locations, avatars and cross-references.
3. Every account must appear in exactly one group.
4. Output STRICT JSON only, of this shape:
{"groups": [{"label": "short description", "confidence": 0-100, "reasoning": "one short sentence", "accounts": [{"platform": "...", "username": "..."}]}]}
5. If evidence is thin, keep confidence low. Do not force accounts together."""


def group_candidates(candidates, query, engine, hints=""):
    if not engine.available:
        return {"ai_available": False,
                "groups": [{"label": "All candidate accounts (AI off)",
                            "confidence": None, "reasoning": "No Gemini API key configured.",
                            "accounts": [{"platform": c["platform"], "username": c["username"]} for c in candidates]}]}
    compact = []
    for c in candidates:
        compact.append({
            "platform": c.get("platform"),
            "username": c.get("username"),
            "snippet": (c.get("snippet") or "")[:200],
            "url": c.get("url"),
        })
    user = (
        f"Target query: {query}\n"
        + (f"Additional clues about the target (verify accounts against these): {hints}\n" if hints else "")
        + "\nCandidate accounts:\n"
        + json.dumps(compact, ensure_ascii=False, indent=1)
        + "\n\nGroup these accounts by likely owner and rank confidence. "
          "Prefer a single tight group when usernames/names match; split otherwise."
    )
    data = engine.generate_json(_SYSTEM, user)
    if not data:
        why = getattr(engine, "error", "") or "Gemini was temporarily unavailable."
        return {"ai_available": True,
                "error": f"AI unavailable: {why[:300]}",
                "groups": [{"label": "All candidate accounts (AI fallback)",
                            "confidence": None, "reasoning": "Gemini could not produce a grouping.",
                            "accounts": [{"platform": c["platform"], "username": c["username"]} for c in candidates]}]}
    groups = data.get("groups", data if isinstance(data, list) else [])
    for g in groups:
        g.setdefault("accounts", [])
    covered = set()
    for g in groups:
        for a in g["accounts"]:
            covered.add((a.get("platform"), a.get("username")))
    leftover = [
        {"platform": c["platform"], "username": c["username"]}
        for c in candidates
        if (c.get("platform"), c.get("username")) not in covered
    ]
    if leftover:
        groups.append({"label": "Unassigned accounts", "confidence": None,
                       "reasoning": "Not claimed by any AI group.",
                       "accounts": leftover})
    return {"ai_available": True, "groups": groups}


def analyze_found_accounts(query, results, engine):
    """Optional: one-liner intelligence summary from the whole raw collection."""
    if not engine.available:
        return None
    summary = {
        "query": query,
        "found_accounts": [
            {"platform": c.get("platform"), "username": c.get("username"),
             "snippet": (c.get("snippet") or "")[:150]} for c in results.get("candidates", [])
        ],
        "search_results": [
            {"title": s.get("title"), "url": s.get("url")} for s in results.get("search", [])
        ][:10],
    }
    user = (
        "Summarize in 2-3 sentences who this person likely is based ONLY on the data, "
        "and list any high-value leads (confirmed identities, locations, emails). "
        + json.dumps(summary, ensure_ascii=False)
    )
    return engine.generate(
        "You are an OSINT analyst for an authorized training tool. Be concise and factual.",
        user,
    )
