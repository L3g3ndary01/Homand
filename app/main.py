"""Homand - AI-powered OSINT & recon platform. FastAPI entrypoint."""
import asyncio
import json
import re
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import agent as agent_mod
from . import assistant as assistant_mod
from . import config, db
from .catalog import tool_meta
from .tools import appscan_tool, webhunt_tool
from .tasks import set_loop, tasks as tm
from .modules import identity as identity_mod
from .tools import (cracker_tool, cupp_gen, crunch_gen, ddos_tool, ffuf_tool,
                    hydra_tool, masscan_tool, nikto_tool, nmap_tool, pc_tool, recon_tool,
                    searchsploit_tool, shellgen_tool, sqlmap_tool, vulnscan_tool,
                    webfetch_tool, websearch_tool,
                    webtest_tool, wpa_tool, wpscan_tool)
from .tools import formsel
from .tools import installer
from .ai import build_engine
from .ai import last_error as ai_last_error
from .ai import last_used as ai_last_used
from .ai import normalize_opencode_model
from .ai import opencode_info
from .ai import probe_local as ai_probe_local

AI_SETTING_KEYS = ("ai_provider", "opencode_model", "opencode_path",
                   "gemini_api_key", "gemini_model",
                   "groq_api_key", "groq_model", "openrouter_api_key",
                   "openrouter_model", "deepseek_api_key", "deepseek_model",
                   "ollama_base_url", "ollama_model", "ollama_api_key",
                   "hibp_api_key", "linkedin_cookie", "phone_default_country")

STATIC = Path(__file__).resolve().parent / "static"

TOOLS = {
    "nmap": {"label": "Nmap", "desc": "Network / port scanner", "mod": nmap_tool,
             "fields": ["target", "preset", "custom_args"]},
    "sqlmap": {"label": "SQLMap", "desc": "Automated SQL injection detection & exploitation", "mod": sqlmap_tool,
               "fields": ["url", "level", "risk", "threads", "tamper", "dump", "forms", "crawl", "custom_args"]},
    "ffuf": {"label": "Ffuf", "desc": "Web fuzzing / subdomain & directory discovery", "mod": ffuf_tool,
              "fields": ["url", "wordlist_path", "wordlist_id", "extensions", "threads", "mc", "recursion", "custom_args"]},
    "cupp": {"label": "Cupp", "desc": "Personalized wordlist generator from victim profile", "mod": cupp_gen,
             "fields": ["firstname", "surname", "nickname", "birthdate", "partner", "kid1", "pet",
                        "company", "phone", "email", "username", "keywords"]},
    "crunch": {"label": "Crunch", "desc": "Wordlist generator from charset + length range", "mod": crunch_gen,
               "fields": ["charset", "minlen", "maxlen", "cap"]},
    "recon": {"label": "Passive Recon", "desc": "Whois, DNS, crt.sh subdomains, HTTP fingerprint", "mod": recon_tool,
              "fields": ["domain"]},
    "websearch": {"label": "Web Search", "desc": "Search the public web in real time (CVEs, advisories, docs, technologies, domains, people): multi-engine with fallback, no API key needed", "mod": websearch_tool,
                  "fields": ["query", "count"]},
    "webfetch": {"label": "Web Fetch / Read Page", "desc": "Fetch one URL and read it like a researcher: status, headers, title, text, links, scripts, forms and HTML comments (docs, CVEs, robots.txt, JS files, API pages, target pages)", "mod": webfetch_tool,
                 "fields": ["url", "max_chars"]},
    "pc": {"label": "PC Control", "desc": "Carefully control this computer: open apps, files, folders and links, inspect the local system and run guarded local commands (safety block-list, timeout, audit log) - toggle in Settings", "mod": pc_tool,
           "fields": ["action", "target", "cwd", "timeout"]},
    "webhunt": {"label": "Web Vulnerability Hunter", "desc": "Authorized website hunt with live findings: headers, TLS, cookies, exposed files (.git/.env/backups), JS secrets, forms, reflected XSS, SQLi, open redirect, CORS, methods - and finds + downloads + analyzes the .apk/.exe apps on the site", "mod": webhunt_tool,
                "fields": ["url", "depth", "download_apps"]},
    "appscan": {"label": "App Binary Analyzer", "desc": "Download or open an app (.apk, .exe, .msi, .elf, ...) and analyze it: Android manifest misconfigurations, exported components, dangerous permissions, hardcoded secrets, weak crypto, PE/ELF hardening, suspicious APIs, embedded commands", "mod": appscan_tool,
                 "fields": ["url", "file"]},
    "vulnscan": {"label": "Web Vuln Scanner", "desc": "Professional non-destructive web scan with live findings: fingerprinting, path/file discovery, admin panel + default-creds, XSS/SQLi/SSTI/cmdi/traversal/IDOR probes, open redirect, CORS, CSRF, methods + AI analysis", "mod": vulnscan_tool,
                 "fields": ["url", "depth", "admin_brute", "idor_scan"]},
    "webtest": {"label": "Web Load Tester", "desc": "Professional HTTP stress / DoS tester for sites you own - with rate-limit bypass testing + website verdict", "mod": webtest_tool,
                "fields": ["url", "method", "post_data", "requests", "duration", "concurrency", "ua_mode", "ua_custom", "spoof_ip", "proxy_list", "jitter", "timeout"]},
    "hydra": {"label": "Hydra", "desc": "Online password brute-forcer (SSH, FTP, HTTP login...) - with visual HTTP login-form picker", "mod": hydra_tool,
              "fields": ["target", "service", "login", "userlist_id", "wordlist_id", "form", "port", "threads", "custom_args"]},
    "nikto": {"label": "Nikto", "desc": "Web server scanner (outdated software, risky files, misconfig)", "mod": nikto_tool,
              "fields": ["url", "tuning", "custom_args"]},
    "wpscan": {"label": "WPScan", "desc": "WordPress security scanner (plugins, users, vulnerabilities)", "mod": wpscan_tool,
               "fields": ["url", "enum", "custom_args"]},
    "masscan": {"label": "Masscan", "desc": "Ultra-fast TCP port scanner (needs root)", "mod": masscan_tool,
                "fields": ["target", "ports", "rate", "custom_args"]},
    "searchsploit": {"label": "SearchSploit", "desc": "Search the local Exploit-DB for known exploits", "mod": searchsploit_tool,
                     "fields": ["term", "custom_args"]},
    "shellgen": {"label": "Reverse Shell Generator", "desc": "One-liner reverse shell payloads (bash, python, php, nc, powershell...)", "mod": shellgen_tool,
                 "fields": ["host", "port"]},
    "cracker": {"label": "Hash Cracker", "desc": "Wordlist hash cracker (md5, sha1/2/3, blake2, bcrypt)", "mod": cracker_tool,
                "fields": ["hash", "hashtype", "wordlist_id"]},
    "ddos": {"label": "DoS/DDoS", "desc": "Educational DoS/DDoS attack tool (MAX-POWER HTTP flood, Slowloris, TCP/UDP/SYN/ICMP, mixed, up to 64 terminals) with latency + downtime monitor - authorized targets only", "mod": ddos_tool,
             "fields": ["target", "port", "atk_type", "duration", "concurrency", "rate", "method", "ua_mode", "spoof_ip", "spoof_src", "proxy_list"]},
    "wpa": {"label": "WiFi Handshake Cracker", "desc": "Crack WPA/WPA2-PSK WiFi passwords from an uploaded .cap/.pcap 4-way handshake (wordlist or brute-force) - authorized training only", "mod": wpa_tool,
            "fields": ["handshake_id", "ssid", "mode", "wordlist_id", "cs_lower", "cs_upper", "cs_digits", "cs_symbols", "cs_custom", "min_len", "max_len", "cap", "show_attempts", "workers"]},
}

VALID_TOOL_ARGS = {
    "target": r"[A-Za-z0-9._:/\- ,%+\[\]]",
    "url": r"[A-Za-z0-9._:/\-?=&%+,{}\[\]@~!]",
    "failure_texts": r"[A-Za-z0-9._:/\-?=&%+'@~! #,;\n\r()]",
    "preset": r"[a-z_]+",
    "custom_args": r"[A-Za-z0-9._:/\- =,\"']",
    "wordlist_id": r"[0-9]+",
    "wordlist_path": r"[A-Za-z0-9._:/\- ]+",
    "extensions": r"[A-Za-z0-9,._]+",
    "mc": r"[0-9, ]+",
    "tamper": r"[A-Za-z0-9.,_]+",
    "domain": r"[a-z0-9.\-]+",
    "query": r"[A-Za-z0-9._:/?=&%+\- ,'\"()\[\]{}|!@#$*~^;<>]",
    "count": r"[0-9]+",
    "max_chars": r"[0-9]+",
    "charset": r"[A-Za-z0-9!@#$%^&*()_+=\-{}\[\]\\|;:'\",.<>/?~`]",
    "requests": r"[0-9]+",
    "concurrency": r"[0-9]+",
    "duration": r"[0-9]+",
    "jitter": r"[0-9]+",
    "timeout": r"[0-9]+",
    "method": r"[A-Za-z]+",
    "post_data": r"[A-Za-z0-9._:/\-?=&%+{},;@!~\[\] \t]",
    "ua_mode": r"[A-Za-z_]+",
    "ua_custom": r"[A-Za-z0-9._()/:;=,\- ]",
    "proxy_list": r"[A-Za-z0-9._:/\-@, \t\n]",
    "host": r"[A-Za-z0-9.\-]+",
    "port": r"[0-9]+",
    "shell": r"[a-z]+",
    "hash": r"[A-Za-z0-9$./:]+",
    "hashtype": r"[A-Za-z0-9_]+",
    "depth": r"[a-z]+",
    "download_apps": r"(?i)true|false|on|off|1|0",
    "action": r"[a-z_]+",
    "target": r"[A-Za-z0-9._:/\- =?&%+,@~!\[\]'\"(){}<>|*#$;^]",
    "cwd": r"[A-Za-z0-9._:/\-~ ]+",
    "file": r"[A-Za-z0-9._\-]+",
    "admin_brute": r"(?i)true|false|on|off|1|0",
    "idor_scan": r"(?i)true|false|on|off|1|0",
    "service": r"[a-z0-9\-_]+",
    "login": r"[A-Za-z0-9._\-@+!%$&=~#]",
    "pw_mode": r"[a-z]+",
    "min_len": r"[0-9]+",
    "max_len": r"[0-9]+",
    "cap": r"[0-9]+",
    "cs_custom": r"[A-Za-z0-9!@#$%^&*()_+=\-{}\[\]\\|;:'\",.<>?/~` ]",
    "userlist_id": r"[0-9]+",
    "form": r"[A-Za-z0-9._:/?=&%+^~\- ,@\[\]]",
    "term": r"[A-Za-z0-9 .\-_+/]+",
    "tuning": r"[A-Za-z0-9,]+",
    "enum": r"[a-z0-9_,]+",
    "rate": r"[0-9]+",
    "ports": r"[0-9,\-]+",
    "atk_type": r"[a-z_]+",
    "mode": r"[a-z]+",
    "ssid": r"[A-Za-z0-9._\- ]{1,32}",
    "handshake_id": r"[A-Za-z0-9_.-]+",
    "show_attempts": r"(?i)true|false|on|off|1|0",
    "workers": r"[0-9]+",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    set_loop(asyncio.get_event_loop())

    def _probe_ai():
        try:
            c = config.get()
            engine = build_engine(c)
            if not engine.available:
                return
            pref = str(c.get("ai_provider") or "auto").lower()
            if pref in ("auto", "opencode") and opencode_info(c.get("opencode_path", "")).get("found"):
                # OpenCode runs locally: do not spend a free Big Pickle request on startup.
                return
            if not (engine.api_key or engine.groq_key or engine.openrouter_key or engine.deepseek_key):
                if not ai_probe_local(engine.ollama_base, engine.ollama_key).get("up"):
                    return
            engine.generate_json("Reply with STRICT JSON only.", '{"ok": true}')
        except Exception:  # noqa
            pass

    try:
        await asyncio.to_thread(_probe_ai)
    except Exception:  # noqa
        pass
    yield


app = FastAPI(title="Homand OSINT", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


def _require_consent():
    if not config.get().get("consent_accepted"):
        raise HTTPException(
            403,
            "Authorized-use consent not accepted. You must confirm that you only scan "
            "targets you are authorized to test (your own assets / permitted targets).",
        )


def _sanitize(params: dict) -> dict:
    out = {}
    for k, v in params.items():
        if v is None:
            continue
        if isinstance(v, bool):
            out[k] = v
        elif isinstance(v, (int, float)):
            out[k] = v
        else:
            allowed = VALID_TOOL_ARGS.get(k, r"[A-Za-z0-9._:/\- ,%+\[\]]")
            if allowed.startswith("[") and "]" in allowed:
                allowed = allowed[1:allowed.rindex("]")]
            out[k] = re.sub(f"[^{allowed}]", "", str(v))[:500]
    return out


def _get_engine():
    return build_engine(config.get())


# ---------------------------------------------------------------- pages & static
@app.get("/")
def index():
    return FileResponse(str(STATIC / "index.html"))


# ---------------------------------------------------------------- consent / settings
@app.get("/api/consent")
def get_consent():
    c = config.get()
    return {"accepted": c.get("consent_accepted", False), "legal_name": c.get("legal_name", "")}


@app.post("/api/consent")
def post_consent(body: dict):
    accepted = bool(body.get("accepted"))
    legal_name = str(body.get("legal_name") or "")[:100]
    cfg = config.get()
    cfg["consent_accepted"] = accepted
    cfg["legal_name"] = legal_name
    config.save_config(cfg)
    return {"ok": True, "accepted": accepted}


@app.get("/api/settings")
def get_settings(refresh: bool = False):
    c = config.get()
    out = {k: c[k] for k in (*AI_SETTING_KEYS, "http_timeout", "max_threads")}
    out["ai_error"] = ai_last_error()
    out["ai_used"] = ai_last_used()
    out["pc_control_enabled"] = bool(c.get("pc_control_enabled", True))
    out["local_ai"] = ai_probe_local(c.get("ollama_base_url"), c.get("ollama_api_key", ""))
    oc = opencode_info(c.get("opencode_path", ""), refresh=refresh)
    out["opencode"] = {
        "found": bool(oc.get("found")),
        "path": oc.get("path", ""),
        "version": oc.get("version", ""),
        "major": int(oc.get("major") or 0),
        "error": oc.get("error", ""),
        "model": normalize_opencode_model(c.get("opencode_model")),
    }
    return out


@app.post("/api/ai/test")
def ai_test():
    """Make one real AI call so the user can check the engine from Settings."""
    engine = _get_engine()
    if not engine.available:
        raise HTTPException(502, "No AI provider is ready. Install OpenCode or set a provider in Settings.")
    text = engine.generate(
        "You are a connection test. Reply with exactly one word: OK",
        "Reply with exactly: OK",
        timeout=60,
    )
    if not text:
        return {"ok": False, "provider": "", "model": "", "reply": "",
                "error": (engine.error or "AI provider did not answer")[:300]}
    return {"ok": True, "provider": engine.last_provider, "model": engine.last_model,
            "reply": str(text).strip()[:200], "error": ""}


@app.post("/api/settings")
def post_settings(body: dict):
    _require_consent()
    cfg = config.get()
    for k in AI_SETTING_KEYS:
        if k in body:
            cfg[k] = str(body[k])[:300]
    for k in ("http_timeout", "max_threads"):
        if k in body:
            try:
                cfg[k] = max(1, min(120, int(body[k])))
            except Exception:  # noqa
                pass
    if "pc_control_enabled" in body:
        v = body["pc_control_enabled"]
        cfg["pc_control_enabled"] = v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")
    config.save_config(cfg)
    return {"ok": True, "model_available": _get_engine().available}


# ---------------------------------------------------------------- dashboard / evidence
@app.get("/api/dashboard")
def dashboard():
    return {"stats": db.stats(), "jobs": tm.list_jobs()[:20]}


@app.get("/api/scans")
def list_scans(limit: int = 60):
    rows = db.list_scans(limit)
    out = []
    for r in rows:
        out.append({
            "id": r["id"], "kind": r["kind"], "query": r["query"],
            "status": r["status"], "created_at": r["created_at"],
            "account_count": len(r["result"].get("deep") or r["result"].get("candidates") or []),
        })
    return out


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int):
    db.delete_scan(scan_id)
    return {"ok": True}


@app.delete("/api/scans")
def clear_scans():
    db.clear_scans()
    return {"ok": True, "cleared": True}


@app.get("/api/scans/{scan_id}/report")
def scan_report(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return PlainTextResponse(scan["report"] or "No report yet.")


@app.get("/api/scans/{scan_id}/report/download")
def scan_report_download(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    path = config.REPORT_DIR / f"scan_{scan_id}.md"
    if not path.exists():
        path.write_text(scan["report"] or "", encoding="utf-8")
    return FileResponse(path, filename=f"homand_report_{scan_id}.md",
                        media_type="text/markdown")


@app.get("/api/evidence/{scan_id}/avatars/{fname}")
def avatar(scan_id: int, fname: str):
    p = (config.EVIDENCE_DIR / str(scan_id) / "avatars" / fname).resolve()
    if not str(p).startswith(str(config.EVIDENCE_DIR)):
        raise HTTPException(400, "Bad path")
    if p.exists():
        return FileResponse(str(p))
    raise HTTPException(404, "Not found")


@app.get("/api/evidence/{scan_id}/gallery/{fname}")
def gallery_image(scan_id: int, fname: str):
    p = (config.EVIDENCE_DIR / str(scan_id) / "gallery" / fname).resolve()
    if not str(p).startswith(str(config.EVIDENCE_DIR)):
        raise HTTPException(400, "Bad path")
    if p.exists():
        return FileResponse(str(p))
    raise HTTPException(404, "Not found")


# ---------------------------------------------------------------- photo upload
@app.post("/api/photo")
def upload_photo(file: UploadFile = File(...)):
    _require_consent()
    data = file.file.read(8_000_000)
    if not data:
        raise HTTPException(400, "Empty file")
    from .modules import vision
    if not vision.available():
        raise HTTPException(400, "Photo analysis unavailable (missing cv2/Pillow)")
    bgr = vision.load_rgb(data)
    if bgr is None:
        raise HTTPException(400, "Not a valid image (JPEG/PNG)")
    import hashlib
    import time
    digest = hashlib.sha256(data).hexdigest()[:16]
    photo_id = f"{digest}_{int(time.time())}"
    ext = ".png" if (file.filename or "").lower().endswith(".png") else ".jpg"
    path = config.UPLOAD_DIR / f"{photo_id}{ext}"
    path.write_bytes(data)
    face = vision.detect_face(bgr)
    return {
        "photo_id": f"{photo_id}{ext}",
        "url": f"/api/photo/{photo_id}{ext}",
        "has_face": face is not None,
    }


@app.get("/api/photo/{fname}")
def get_photo(fname: str):
    name = re.sub(r"[^A-Za-z0-9._-]", "", fname)[:80]
    p = (config.UPLOAD_DIR / name).resolve()
    if not str(p).startswith(str(config.UPLOAD_DIR)) or not p.exists():
        raise HTTPException(404, "Not found")
    return FileResponse(str(p))


# ---------------------------------------------------------------- identity scan flow
@app.post("/api/scan/identity")
def start_identity(body: dict):
    _require_consent()
    query = str(body.get("query") or "").strip()
    if not query:
        raise HTTPException(400, "Empty query")
    mode = str(body.get("mode") or "auto")[:16]
    extra = body.get("extra_usernames") or []
    hints = str(body.get("hints") or "")[:500]
    photo_id = str(body.get("photo_id") or "")[:80]
    jid, job = tm.create_job("identity", f"Identity scan: {query[:60]}", query)
    tm.submit(jid, lambda j, _j: identity_mod.run_identity_scan(
        j, _j, tm, query, mode, extra, hints, photo_id))
    return {"job_id": jid}


@app.post("/api/scan/confirm")
def confirm_target(body: dict):
    _require_consent()
    try:
        scan_id = int(body.get("scan_id"))
    except (TypeError, ValueError):
        raise HTTPException(400, "Invalid scan_id")
    selected = body.get("selected") or []
    if not selected:
        raise HTTPException(400, "Select at least one account")
    cleaned = []
    for s in selected[:12]:
        platform = str(s.get("platform") or "")[:40]
        username = str(s.get("username") or "")[:64]
        if platform and username:
            cleaned.append({"platform": platform, "username": username})
    if not cleaned:
        raise HTTPException(400, "No valid accounts selected")
    jid, job = tm.create_job("deep_dive", f"Deep dive: {scan_id}", f"scan:{scan_id}")
    tm.submit(jid, lambda j, _j: identity_mod.run_deep_dive(j, _j, tm, scan_id, cleaned))
    return {"job_id": jid}


# ---------------------------------------------------------------- tools
@app.get("/api/tools")
def list_tools():
    out = []
    for name, meta in TOOLS.items():
        try:
            avail = bool(meta["mod"].available())
        except Exception:  # noqa
            avail = False
        guide = tool_meta(name)
        out.append({"name": name, "label": meta["label"], "desc": meta["desc"],
                    "available": avail, "fields": meta["fields"],
                    "phase": guide["phase"], "risk": guide["risk"],
                    "native": name in installer.NATIVE_TOOLS,
                    "needs_install": installer.needs_install(name),
                    "missing_deps": installer.missing_pip_packages(name),
                    "install_hint": installer.package_hint(name)})
    return out


@app.post("/api/tools/hydra/formscan")
def hydra_formscan(body: dict):
    _require_consent()
    url = re.sub(r"[^A-Za-z0-9._:/?=&%+~#\-@!]", "", str((body or {}).get("url") or ""))[:500]
    if not url.lower().startswith(("http://", "https://")):
        raise HTTPException(400, "URL must start with http:// or https://")
    try:
        html, forms, final_url = formsel.analyze(url)
    except Exception as e:  # noqa
        raise HTTPException(502, f"Could not load page: {e}")
    return {"ok": True, "url": final_url, "forms": forms, "html": html}


def _tool_job_body(tool: str, params: dict, jid: str, _j: dict):
    """Run one registered tool synchronously inside a job and save the evidence."""
    try:
        result_path, count = None, None
        if tool == "cupp":
            result_path, count = cupp_gen.generate(jid, _j, tm, params)
            if result_path:
                db.insert_wordlist(Path(result_path).name, result_path, count, "cupp")
        elif tool == "crunch":
            result_path, count = crunch_gen.generate(jid, _j, tm, params)
            if result_path:
                db.insert_wordlist(Path(result_path).name, result_path, count, "crunch")
        elif tool == "recon":
            recon_tool.run(jid, _j, tm, params)
        elif tool == "websearch":
            websearch_tool.run(jid, _j, tm, params)
        elif tool == "webfetch":
            webfetch_tool.run(jid, _j, tm, params)
        elif tool == "nmap":
            nmap_tool.run(jid, _j, tm, params)
        elif tool == "sqlmap":
            sqlmap_tool.run(jid, _j, tm, params)
        elif tool == "ffuf":
            ffuf_tool.run(jid, _j, tm, params)
        elif tool == "pc":
            pc_tool.run(jid, _j, tm, params)
        elif tool == "webhunt":
            webhunt_tool.run(jid, _j, tm, params)
        elif tool == "appscan":
            appscan_tool.run(jid, _j, tm, params)
        elif tool == "vulnscan":
            vulnscan_tool.run(jid, _j, tm, params)
        elif tool == "webtest":
            webtest_tool.run(jid, _j, tm, params)
        elif tool == "hydra":
            hydra_tool.run(jid, _j, tm, params)
        elif tool == "nikto":
            nikto_tool.run(jid, _j, tm, params)
        elif tool == "wpscan":
            wpscan_tool.run(jid, _j, tm, params)
        elif tool == "masscan":
            masscan_tool.run(jid, _j, tm, params)
        elif tool == "searchsploit":
            searchsploit_tool.run(jid, _j, tm, params)
        elif tool == "shellgen":
            shellgen_tool.run(jid, _j, tm, params)
        elif tool == "cracker":
            cracker_tool.run(jid, _j, tm, params)
        elif tool == "ddos":
            ddos_tool.run(jid, _j, tm, params)
        elif tool == "wpa":
            wpa_tool.run(jid, _j, tm, params)
        log_snapshot = "".join(_j.get("log", [])[-2000:])
        db.insert_scan(f"tool:{tool}", json.dumps(params, ensure_ascii=False)[:400],
                       "cancelled" if _j.get("cancel") else "completed",
                       {"params": params, "output": log_snapshot},
                       log_snapshot)
    except Exception as e:  # noqa
        tm.log(jid, f"\n[!] Tool error: {e}\n")
        log_snapshot = "".join(_j.get("log", [])[-2000:])
        db.insert_scan(f"tool:{tool}", json.dumps(params, ensure_ascii=False)[:400],
                       "error", {"params": params, "output": log_snapshot}, log_snapshot)
        raise


def _run_tool_now(tool: str, params: dict, parent_job: dict) -> dict:
    """Run a tool synchronously for Autopilot. Returns status and full output."""
    if tool not in TOOLS:
        return {"job_id": "", "status": "failed", "output": f"Unknown tool: {tool}"}
    safe = _sanitize(dict(params or {}))
    jid, job = tm.create_job(f"tool:{tool}", f"{TOOLS[tool]['label']}",
                             json.dumps(safe, ensure_ascii=False)[:120])
    if isinstance(parent_job, dict):
        parent_job.setdefault("children", []).append(jid)
        job["_parent"] = parent_job.get("id")
        if parent_job.get("session_id") is not None:
            job["session_id"] = parent_job.get("session_id")
        if parent_job.get("cancel"):
            tm.cancel(jid)
    try:
        _tool_job_body(tool, safe, jid, job)
        job["status"] = "cancelled" if job.get("cancel") else "completed"
    except Exception as e:  # noqa
        job["status"] = "failed"
        job["error"] = str(e)
    job["finished_at"] = datetime.utcnow().isoformat() + "Z"
    tm.emit(jid, {"type": "status", "status": job["status"], "error": job.get("error")})
    tm.emit("global", {"type": "job_list"})
    return {"job_id": jid, "status": job["status"],
            "output": "".join(job.get("log", []))}


@app.post("/api/tools/{tool}/run")
def run_tool(tool: str, body: dict):
    _require_consent()
    if tool not in TOOLS:
        raise HTTPException(404, "Unknown tool")
    meta = TOOLS[tool]
    raw = body.get("params") or {}
    sudo_password = str(raw.pop("sudo_password", "") or "").strip()
    params = _sanitize(raw)
    jid, job = tm.create_job(f"tool:{tool}", f"{meta['label']}", json.dumps(params, ensure_ascii=False)[:120])
    if sudo_password:
        job["_sudo"] = sudo_password
    tm.submit(jid, lambda j, _j: _tool_job_body(tool, params, j, _j))
    return {"job_id": jid}


@app.post("/api/tools/{tool}/install")
def install_tool(tool: str, body: dict = None):
    _require_consent()
    if tool not in TOOLS:
        raise HTTPException(404, "Unknown tool")
    sudo_password = str((body or {}).get("sudo_password") or "").strip()
    jid, job = tm.create_job(f"install:{tool}", f"Install {TOOLS[tool]['label']}", tool)
    if sudo_password:
        job["_sudo"] = sudo_password
    tm.submit(jid, lambda j, _j: installer.run_install(j, _j, tm, tool))
    return {"job_id": jid}


# ---------------------------------------------------------------- jobs / websockets
@app.get("/api/jobs")
def list_jobs():
    return tm.list_jobs()[:60]


@app.get("/api/jobs/{jid}")
def get_job(jid: str):
    job = tm.get_job(jid)
    if not job:
        raise HTTPException(404, "Job not found")
    return job


@app.post("/api/jobs/{jid}/cancel")
def cancel_job(jid: str):
    tm.cancel(jid)
    return {"ok": True}


@app.websocket("/ws/jobs/{jid}")
async def ws_job(websocket: WebSocket, jid: str):
    await websocket.accept()
    tm.subscribe(jid, websocket)
    job = tm.get_job(jid)
    if job:
        await websocket.send_json({"type": "status", "status": job["status"]})
        for ev in job.get("events", []):
            if ev.get("type") in ("step", "log"):
                continue
            await websocket.send_json(ev)
        for step in job.get("steps", []):
            await websocket.send_json({"type": "step", "text": step})
        for line in job.get("log", []):
            await websocket.send_json({"type": "log", "text": line})
    try:
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    finally:
        tm.unsubscribe(jid, websocket)


@app.websocket("/ws/events")
async def ws_events(websocket: WebSocket):
    await websocket.accept()
    tm.subscribe("global", websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        tm.unsubscribe("global", websocket)


# ---------------------------------------------------------------- AI assistant
@app.get("/api/assistant/sessions")
def assistant_sessions():
    return db.list_chat_sessions()


@app.post("/api/assistant/sessions")
def assistant_new_session(body: dict = None):
    title = str((body or {}).get("title") or "New chat").strip()[:80] or "New chat"
    sid = db.create_chat_session(title)
    return {"id": sid, "title": title}


@app.get("/api/assistant/sessions/{sid}")
def assistant_get_session(sid: int):
    session = db.get_chat_session(sid)
    if not session:
        raise HTTPException(404, "Chat session not found")
    for m in session.get("messages") or []:
        if m.get("role") == "user":
            continue
        raw = str(m.get("content") or "")
        clean = assistant_mod.visible_reply(raw)
        if clean:
            m["content"] = clean
        elif raw.strip().startswith(("{", "```")):
            m["content"] = "_This old reply was an internal AI plan and was cleaned up. Please ask again._"
    return session


@app.delete("/api/assistant/sessions/{sid}")
def assistant_delete_session(sid: int):
    db.delete_chat_session(sid)
    return {"ok": True}


@app.post("/api/assistant/chat")
def assistant_chat(body: dict):
    message = str(body.get("message") or "").strip()[:40000]
    if not message:
        raise HTTPException(400, "Empty message")
    session_id = body.get("session_id")
    try:
        session_id = int(session_id) if session_id else None
    except (TypeError, ValueError):
        session_id = None
    session = db.get_chat_session(session_id) if session_id else None
    if session_id and session is None:
        session_id = None
    history = session["messages"][-30:] if session else []

    tool_context = body.get("tool_context")
    if isinstance(tool_context, dict):
        params_in = tool_context.get("params")
        tool_context = {
            "tool": str(tool_context.get("tool") or "")[:40],
            "params": params_in if isinstance(params_in, dict) else {},
            "output": str(tool_context.get("output") or "")[:40000],
        }
    else:
        tool_context = None

    if session_id is None:
        title = " ".join(message.split())[:70] or "New chat"
        session_id = db.create_chat_session(title)
    db.insert_chat_message(session_id, "user", message)

    result = assistant_mod.chat(config.get(), history, message, tool_context, set(TOOLS))
    actions = result.get("actions") or []
    db.insert_chat_message(session_id, "assistant", result.get("reply", ""), actions)
    return {
        "session_id": session_id,
        "reply": result.get("reply", ""),
        "actions": actions,
        "ai_available": result.get("ai_available", False),
        "provider": result.get("provider", ""),
        "model": result.get("model", ""),
        "error": result.get("error", ""),
    }


@app.post("/api/assistant/chat/start")
def assistant_chat_start(body: dict):
    """Start a streaming chat reply. Events: chat_delta (text), chat_final (result)."""
    message = str(body.get("message") or "").strip()[:40000]
    if not message:
        raise HTTPException(400, "Empty message")
    session_id = body.get("session_id")
    try:
        session_id = int(session_id) if session_id else None
    except (TypeError, ValueError):
        session_id = None
    session = db.get_chat_session(session_id) if session_id else None
    if session_id and session is None:
        session_id = None
    history = session["messages"][-30:] if session else []
    tool_context = body.get("tool_context")
    if isinstance(tool_context, dict):
        params_in = tool_context.get("params")
        tool_context = {
            "tool": str(tool_context.get("tool") or "")[:40],
            "params": params_in if isinstance(params_in, dict) else {},
            "output": str(tool_context.get("output") or "")[:40000],
        }
    else:
        tool_context = None
    if session_id is None:
        title = " ".join(message.split())[:70] or "New chat"
        session_id = db.create_chat_session(title)
    db.insert_chat_message(session_id, "user", message)
    jid, job = tm.create_job("chat", "HOMAND Copilot", message[:120])
    job["session_id"] = session_id
    cfg = config.get()

    def run(job_id, job):
        pending = []

        def flush():
            if pending:
                tm.emit(job_id, {"type": "chat_delta", "text": "".join(pending)})
                pending.clear()

        def on_delta(piece):
            if job.get("cancel"):
                return
            piece = str(piece or "")
            if not piece:
                return
            pending.append(piece)
            if sum(len(x) for x in pending) >= 24 or "\n" in piece:
                flush()

        result = assistant_mod.chat(cfg, history, message, tool_context, set(TOOLS),
                                    on_delta=on_delta)
        flush()
        actions = result.get("actions") or []
        db.insert_chat_message(session_id, "assistant", result.get("reply", ""), actions)
        tm.emit(job_id, {
            "type": "chat_final", "session_id": session_id,
            "reply": result.get("reply", ""), "actions": actions,
            "ai_available": result.get("ai_available", False),
            "provider": result.get("provider", ""), "model": result.get("model", ""),
            "error": result.get("error", ""),
        })

    tm.submit(jid, lambda j, _j: run(j, _j))
    return {"job_id": jid, "session_id": session_id}


@app.post("/api/assistant/autopilot")
def assistant_autopilot(body: dict):
    """Start the autonomous agent: it plans, runs tools, observes and repeats."""
    _require_consent()
    goal = str(body.get("goal") or body.get("message") or "").strip()[:40000]
    if not goal:
        raise HTTPException(400, "Empty goal")
    session_id = body.get("session_id")
    try:
        session_id = int(session_id) if session_id else None
    except (TypeError, ValueError):
        session_id = None
    session = db.get_chat_session(session_id) if session_id else None
    if session_id and session is None:
        session_id = None
    history = session["messages"][-30:] if session else []
    raw_steps = body.get("max_steps")
    if raw_steps in (None, ""):
        max_steps = agent_mod.DEFAULT_STEPS
    else:
        try:
            max_steps = int(raw_steps)
        except (TypeError, ValueError):
            max_steps = agent_mod.DEFAULT_STEPS
    # 0 = no step limit; explicit limits are respected up to the safety ceiling.
    max_steps = max(0, min(agent_mod.MAX_STEPS, max_steps))
    if session_id is None:
        title = " ".join(goal.split())[:70] or "Autopilot"
        session_id = db.create_chat_session(title)
    db.insert_chat_message(session_id, "user", goal)
    jid, job = tm.create_job("agent", f"Autopilot: {' '.join(goal.split())[:60]}", goal[:200])
    job["session_id"] = session_id
    cfg = config.get()
    tm.submit(jid, lambda j, _j: agent_mod.run_agent(
        j, _j, cfg, session_id, history, goal, set(TOOLS),
        lambda tool, params, parent: _run_tool_now(tool, params, parent), max_steps))
    return {"job_id": jid, "session_id": session_id, "max_steps": max_steps}


# ---------------------------------------------------------------- findings
@app.get("/api/findings")
def api_list_findings(session_id: str = None, limit: int = 200):
    sid = None
    if session_id not in (None, ""):
        if str(session_id) == "none":
            sid = "none"
        else:
            try:
                sid = int(session_id)
            except (TypeError, ValueError):
                raise HTTPException(400, "Invalid session_id")
    return db.list_findings(sid, limit)


@app.get("/api/findings/{fid}")
def api_get_finding(fid: int):
    f = db.get_finding(fid)
    if not f:
        raise HTTPException(404, "Finding not found")
    return f


@app.delete("/api/findings/{fid}")
def api_delete_finding(fid: int):
    db.delete_finding(fid)
    return {"ok": True}


@app.post("/api/findings/{fid}/explain")
def api_explain_finding(fid: int):
    """Ask the AI for a deeper, target-specific explanation of one finding."""
    _require_consent()
    f = db.get_finding(fid)
    if not f:
        raise HTTPException(404, "Finding not found")
    engine = build_engine(config.get())
    if not engine.available:
        raise HTTPException(503, "No AI provider configured. Install OpenCode (Big Pickle) or add a local/cloud AI provider in Settings.")
    system = (
        "You are HOMAND Copilot, a senior penetration tester and mentor. Explain ONE confirmed security finding "
        "to the owner of the tested asset in clear, professional English. Use markdown with these sections: "
        "## What is it, ## Why it matters here, ## How to verify it (numbered steps with exact commands or requests), "
        "## What an attacker can do with it (2-3 concrete scenarios), ## How to fix it (step by step), ## References. "
        "Use only the finding data given. Do not invent extra vulnerabilities. Keep it practical and concise."
    )
    prompt = (
        "FINDING DATA:\n" + json.dumps({
            k: f.get(k) for k in ("title", "severity", "category", "target", "location", "cwe", "cvss",
                                   "description", "evidence", "how_to_use", "impact", "remediation", "tool")
        }, ensure_ascii=False, indent=1)[:9000]
    )
    text = engine.generate(system, prompt, timeout=120)
    if not text:
        raise HTTPException(502, f"AI provider did not answer: {engine.error or 'unknown error'}"[:300])
    f["ai_explain"] = (assistant_mod.visible_reply(text) or text.strip())[:14000]
    db.update_finding_data(fid, f)
    return {"id": fid, "explain": f["ai_explain"],
            "provider": getattr(engine, "last_provider", ""), "model": getattr(engine, "last_model", "")}


# ---------------------------------------------------------------- wordlists
@app.get("/api/wordlists")
def list_wordlists():
    rows = db.list_wordlists()
    builtin = [{"name": "subdomains (built-in)", "source": "builtin",
                "rows": None, "path": str(config.BUILTIN_WORDLIST_DIR / "subdomains.txt")}]
    return builtin + [
        {"id": r["id"], "name": r["name"], "rows": r["rows"], "source": r["source"],
         "path": r["path"], "created_at": r["created_at"]} for r in rows
    ]


@app.get("/api/wordlists/builtin/preview")
def preview_builtin():
    path = config.BUILTIN_WORDLIST_DIR / "subdomains.txt"
    with open(path, encoding="utf-8", errors="replace") as fh:
        head = [next(fh).rstrip("\n") for _ in range(25)]
    return {"preview": head, "path": str(path)}


@app.get("/api/wordlists/{wid}/preview")
def preview_wordlist(wid: int, lines: int = 25):
    rows = db.list_wordlists()
    path = None
    for r in rows:
        if r["id"] == wid:
            path = r["path"]
    if not path or not Path(path).exists():
        raise HTTPException(404, "Wordlist not found")
    with open(path, encoding="utf-8", errors="replace") as fh:
        head = [next(fh).rstrip("\n") for _ in range(lines)]
    return {"preview": head, "path": path}


@app.get("/api/wordlists/{wid}/download")
def download_wordlist(wid: int):
    rows = db.list_wordlists()
    for r in rows:
        if r["id"] == wid and Path(r["path"]).exists():
            return FileResponse(r["path"], filename=r["name"], media_type="text/plain")
    raise HTTPException(404, "Wordlist not found")


@app.delete("/api/wordlists/{wid}")
def delete_wordlist(wid: int):
    db.delete_wordlist(wid)
    return {"ok": True}


@app.post("/api/wordlists/upload")
async def upload_wordlist(file: UploadFile = File(...)):
    _require_consent()
    content = (await file.read())[:20_000_000]
    name = file.filename.replace("/", "_").replace("\\", "_")
    path = config.WORDLIST_DIR / f"upload_{name}"
    path.write_bytes(content)
    try:
        rows = content.decode("utf-8", errors="replace").count("\n")
    except Exception:  # noqa
        rows = 0
    db.insert_wordlist(f"upload_{name}", str(path), rows, "upload")
    return {"ok": True, "rows": rows}


@app.post("/api/tools/wpa/handshake")
async def upload_handshake(file: UploadFile = File(...)):
    _require_consent()
    content = (await file.read())[:50_000_000]
    if not content:
        raise HTTPException(400, "Empty file")
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", file.filename)[:80] or "capture"
    path = config.UPLOAD_DIR / f"hs_{name}"
    path.write_bytes(content)
    try:
        info = wpa_tool.inspect(str(path))
    except Exception as e:  # noqa
        raise HTTPException(500, f"Could not parse capture: {e}")
    info.pop("ctxs", None)
    info["handshake_id"] = path.name
    return info
