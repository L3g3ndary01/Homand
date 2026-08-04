"""Passive recon: whois, DNS, crt.sh subdomain discovery, HTTP fingerprint."""
import json
import re

import httpx


def _clean_domain(target):
    d = (target or "").strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split(":")[0]
    d = d.strip(".")
    return d


def available():
    return True


def run(jid, job, tasks, params):
    domain = _clean_domain(params.get("domain", ""))
    if not domain or not re.match(r"^[a-z0-9.\-]+$", domain):
        tasks.log(jid, "[!] Invalid domain.\n")
        return
    report = {"domain": domain, "whois": None, "dns": {}, "subdomains": [], "http": []}

    # ---- whois ----
    tasks.log(jid, f"[*] Whois lookup: {domain}\n")
    try:
        import whois as whois_lib
        w = whois_lib.whois(domain)
        report["whois"] = {
            "registrar": str(w.registrar or ""),
            "registrant_org": str(w.org or ""),
            "registrant_country": str(w.country or ""),
            "created": str(w.creation_date or ""),
            "expires": str(w.expiration_date or ""),
            "updated": str(w.updated_date or ""),
            "name_servers": [str(n) for n in (w.name_servers or [])][:8],
            "emails": [str(e) for e in (w.emails or [])][:8],
        }
        tasks.log(jid, f"  registrar={report['whois']['registrar']} created={report['whois']['created']}\n")
    except Exception as e:  # noqa
        tasks.log(jid, f"  whois failed: {str(e)[:120]}\n")

    # ---- DNS ----
    tasks.log(jid, f"[*] DNS records: {domain}\n")
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5
        for rtype in ("A", "AAAA", "NS", "MX", "TXT", "CNAME", "SOA"):
            try:
                ans = resolver.resolve(domain, rtype)
                vals = [str(rr) for rr in ans][:10]
                if vals:
                    report["dns"][rtype] = vals
                    tasks.log(jid, f"  {rtype}: {', '.join(vals[:3])}\n")
            except Exception:  # noqa
                pass
    except Exception as e:  # noqa
        tasks.log(jid, f"  dns failed: {str(e)[:120]}\n")

    # ---- crt.sh passive subdomains ----
    tasks.log(jid, f"[*] crt.sh passive subdomain enumeration: {domain}\n")
    try:
        r = httpx.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=20,
                      headers={"User-Agent": "Mozilla/5.0"})
        if r.status_code == 200:
            names = set()
            for row in r.json():
                for n in row.get("name_value", "").splitlines():
                    n = n.strip().lower().lstrip("*.")
                    if n.endswith(domain):
                        names.add(n)
            report["subdomains"] = sorted(names)[:200]
            tasks.log(jid, f"  found {len(names)} subdomains\n")
        else:
            tasks.log(jid, f"  crt.sh HTTP {r.status_code}\n")
    except Exception as e:  # noqa
        tasks.log(jid, f"  crt.sh failed: {str(e)[:120]}\n")

    # ---- HTTP fingerprint ----
    tasks.log(jid, f"[*] HTTP fingerprint: {domain}\n")
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            r = httpx.get(url, timeout=12, follow_redirects=True,
                          headers={"User-Agent": "Mozilla/5.0"})
            report["http"].append({
                "url": str(r.url),
                "status": r.status_code,
                "server": r.headers.get("server", ""),
                "powered_by": r.headers.get("x-powered-by", ""),
                "title": (re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S).group(1).strip()[:120]
                          if re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S) else ""),
                "headers": {k: v for k, v in list(r.headers.items())[:20]},
            })
            tasks.log(jid, f"  {str(r.url)} -> {r.status_code} server={r.headers.get('server','')}\n")
            break
        except Exception as e:  # noqa
            tasks.log(jid, f"  {scheme} failed: {str(e)[:100]}\n")

    tasks.log(jid, "\n[+] Recon complete.\n" + json.dumps(report, ensure_ascii=False, indent=2) + "\n")
