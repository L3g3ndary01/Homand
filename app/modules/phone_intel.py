"""Phone intelligence: validation, carrier/geolocation, WhatsApp presence, search."""
import re

import httpx

from .name_search import search_many

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"


def _phonenumbers(number, region):
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone
    except Exception:  # noqa
        return None
    try:
        n = phonenumbers.parse(number, region)
    except Exception:
        return None
    if not phonenumbers.is_valid_number(n):
        return {"valid": False, "note": "Invalid / not a real phone number"}
    info = {
        "valid": True,
        "e164": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.NATIONAL),
        "country": phonenumbers.region_code_for_number(n),
        "number_type": phonenumbers.number_type(n).name,
    }
    try:
        info["carrier"] = carrier.name_for_number(n, "en") or ""
    except Exception:  # noqa
        info["carrier"] = ""
    try:
        info["location"] = geocoder.description_for_number(n, "en") or ""
    except Exception:  # noqa
        info["location"] = ""
    try:
        tz = timezone.time_zones_for_number(n)
        info["timezones"] = list(tz) if tz else []
    except Exception:  # noqa
        info["timezones"] = []
    return info


def _whatsapp(e164):
    try:
        r = httpx.get(f"https://api.whatsapp.com/send?phone={e164}", timeout=12,
                      follow_redirects=True, headers={"User-Agent": UA})
        if "not on WhatsApp" in r.text or "is not a WhatsApp" in r.text:
            return {"registered": False}
        if r.status_code == 200:
            return {"registered": True, "url": f"https://wa.me/{e164}"}
    except Exception:  # noqa
        pass
    return {"registered": None, "note": "WhatsApp check inconclusive (rate-limited or unreachable)"}


def collect(number, cfg, hints=None):
    region = cfg.get("phone_default_country", "QA")
    out = {"input": number, "region": region}
    info = _phonenumbers(number, region)
    if info:
        out["analysis"] = info
        if info.get("e164"):
            out["whatsapp"] = _whatsapp(info["e164"])
            try:
                queries = [f'"{info["e164"]}" OR "{info["national"]}"']
                for kw in _hint_keywords(hints):
                    queries.append(f'"{info["e164"]}" "{kw}"')
                sr = search_many(queries, n=6, cap=10)
                if sr:
                    out["search_results"] = sr
            except Exception:  # noqa
                pass
    return out


def _hint_keywords(hints):
    if not hints:
        return []
    import re
    out = []
    for kw in re.split(r"[,;\n]+", str(hints)):
        kw = kw.strip().strip(".")
        if len(kw) >= 3 and kw not in out:
            out.append(kw)
    return out[:4]
