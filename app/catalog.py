"""Professional methodology and tool catalog for the AI assistant.

Each HOMAND tool is mapped to a penetration-testing phase (PTES / OWASP WSTG /
NIST SP 800-115 style) and a risk level. The same catalog feeds the tool cards
in the UI and the assistant's system prompt, so the assistant always recommends
real tool names and real parameter names.
"""

TOOL_GUIDE = {
    "recon": {
        "phase": "1. Reconnaissance (OSINT)",
        "risk": "passive",
        "when": "Passive footprinting of a domain you own or are authorized to test: WHOIS, DNS records, crt.sh subdomains and HTTP fingerprinting.",
        "params": ["domain"],
    },
    "websearch": {
        "phase": "1. Reconnaissance / research (web search)",
        "risk": "passive",
        "when": "Search the public web in real time (DuckDuckGo/Brave/Startpage/Bing/Mojeek fallback, cached): CVEs and advisories for a product/version, vendor docs, technology issues, domain background, exposed-file dorks. No API key needed.",
        "params": ["query", "count"],
    },
    "webfetch": {
        "phase": "1. Reconnaissance / 2. Enumeration (read a page)",
        "risk": "passive",
        "when": "Fetch one URL and read it like a researcher: HTTP status, key headers, title/meta, clean text, links, scripts, forms and HTML comments. Use it to read a search result, docs, robots.txt, sitemap.xml, JS bundles, API docs or a target page.",
        "params": ["url", "max_chars"],
    },
    "searchsploit": {
        "phase": "2. Vulnerability research",
        "risk": "passive",
        "when": "Look up public exploits and advisories for a product/version you already fingerprinted (Exploit-DB offline search).",
        "params": ["term", "custom_args"],
    },
    "nmap": {
        "phase": "3. Scanning & enumeration",
        "risk": "low",
        "when": "Discover live hosts, open ports and service versions. Presets: default, quick, intense, full_tcp, os_version (needs root), syn_stealth (needs root).",
        "params": ["target", "preset", "custom_args"],
    },
    "masscan": {
        "phase": "3. Scanning & enumeration",
        "risk": "active",
        "when": "Very fast TCP port sweep of large authorized ranges. Needs root. Use only on networks you own or have written permission to test.",
        "params": ["target", "ports", "rate", "custom_args"],
    },
    "ffuf": {
        "phase": "3. Enumeration & fuzzing",
        "risk": "active",
        "when": "Directory, file and virtual-host discovery with the FUZZ keyword. Use a wordlist from the Wordlists tab and match status codes carefully.",
        "params": ["url", "wordlist_path", "wordlist_id", "extensions", "threads", "mc", "recursion", "custom_args"],
    },
    "nikto": {
        "phase": "4. Vulnerability analysis",
        "risk": "active",
        "when": "Check a web server for outdated software, risky files and common misconfigurations.",
        "params": ["url", "tuning", "custom_args"],
    },
    "wpscan": {
        "phase": "4. Vulnerability analysis",
        "risk": "active",
        "when": "Enumerate WordPress plugins, themes, users and known vulnerabilities on an authorized WordPress site.",
        "params": ["url", "enum", "custom_args"],
    },
    "webhunt": {
        "phase": "3. Enumeration + 4. Vulnerability analysis (web)",
        "risk": "active",
        "when": "Full website hunt for an authorized site: maps the pages, checks headers/cookies/TLS, exposed sensitive files, robots/sitemap, HTML comments, JS secrets, forms, XSS/SQLi/open-redirect/CORS/methods, and finds downloadable app packages (.apk/.exe/.msi/...). With download_apps=true it also downloads and analyzes each app. Reports every vulnerability as a live finding.",
        "params": ["url", "depth", "download_apps"],
    },
    "appscan": {
        "phase": "4. Vulnerability analysis (applications)",
        "risk": "low",
        "when": "Download or open an app package and analyze it: Android APK (manifest debuggable/allowBackup/cleartext, exported components, dangerous permissions, hardcoded secrets, WebView bridge, weak crypto, missing signature), Windows PE/EXE (ASLR/DEP, packing, suspicious imported APIs, embedded commands/secrets), ELF (PIE, NX stack, RELRO), Mach-O. Reports every weakness as a live finding.",
        "params": ["url", "file"],
    },
    "vulnscan": {
        "phase": "4. Vulnerability analysis",
        "risk": "active",
        "when": "Non-destructive web assessment: fingerprinting, path/file discovery, admin panel checks, XSS/SQLi/SSTI/command-injection/traversal probes, CORS, HTTP methods, IDOR checks and AI analysis.",
        "params": ["url", "depth", "admin_brute", "idor_scan"],
    },
    "sqlmap": {
        "phase": "5. Exploitation / validation",
        "risk": "high",
        "when": "Validate and safely exploit SQL injection on an authorized target. Start with level=1, risk=1; raise only with explicit permission.",
        "params": ["url", "level", "risk", "threads", "tamper", "dump", "forms", "crawl", "custom_args"],
    },
    "hydra": {
        "phase": "5. Credential testing (online)",
        "risk": "high",
        "when": "Authorized login brute-force testing against SSH, FTP, HTTP forms and more. Use a small, targeted user/password list first. Never run against accounts you do not own.",
        "params": ["target", "service", "login", "userlist_id", "wordlist_id", "form", "port", "threads", "pw_mode", "min_len", "max_len", "failure_texts", "custom_args"],
    },
    "cracker": {
        "phase": "5. Credential testing (offline)",
        "risk": "medium",
        "when": "Audit password strength by cracking hashes you own or captured with authorization (MD5, SHA1/2/3, NTLM, bcrypt, crypt formats).",
        "params": ["hash", "hashtype", "wordlist_id", "pw_mode", "min_len", "max_len", "cap"],
    },
    "cupp": {
        "phase": "5. Credential testing (wordlist build)",
        "risk": "medium",
        "when": "Build a targeted password-audit wordlist from a profile (for your own account or an authorized audit).",
        "params": ["firstname", "surname", "nickname", "birthdate", "partner", "kid1", "pet", "company", "phone", "email", "username", "keywords"],
    },
    "crunch": {
        "phase": "5. Credential testing (wordlist build)",
        "risk": "low",
        "when": "Generate a charset/length wordlist for password audits and CTF challenges. Set a cap to control size.",
        "params": ["charset", "minlen", "maxlen", "cap"],
    },
    "wpa": {
        "phase": "5. Wireless security assessment",
        "risk": "high",
        "when": "Test WPA/WPA2-PSK strength from a 4-way handshake capture for a network you own or are authorized to assess.",
        "params": ["handshake_id", "ssid", "mode", "wordlist_id", "min_len", "max_len", "workers"],
    },
    "pc": {
        "phase": "Local workstation control (user's own PC)",
        "risk": "low",
        "when": "Open apps, files, folders and links on the computer where HOMAND runs, inspect the local system (system_info, list_dir, list_processes) and run guarded local commands (run_command with a safety block-list). Use for goals like 'open my Downloads folder', 'open notepad', 'open this link', 'check my system info'.",
        "params": ["action", "target", "cwd", "timeout"],
    },
    "shellgen": {
        "phase": "5. Exploitation / post-exploitation",
        "risk": "high",
        "when": "Generate a reverse-shell one-liner for a lab, CTF or authorized test where you control both listener and target.",
        "params": ["host", "port"],
    },
    "webtest": {
        "phase": "6. Resilience / stress testing",
        "risk": "high",
        "when": "Measure latency, error rates and rate-limit behavior of YOUR OWN site with an authorized load test. Low numbers first.",
        "params": ["url", "method", "post_data", "requests", "duration", "concurrency", "ua_mode", "ua_custom", "spoof_ip", "proxy_list", "jitter", "timeout"],
    },
    "ddos": {
        "phase": "6. Resilience / stress testing",
        "risk": "high",
        "when": "Educational denial-of-service simulation ONLY on your own lab/website with written authorization. Requires consent and explicit scope.",
        "params": ["target", "port", "atk_type", "duration", "concurrency", "rate", "method", "ua_mode", "spoof_ip", "sources", "proxy_list"],
    },
}

METHODOLOGY = """Professional security engagement methodology used by HOMAND:

Phase 0 - Scoping & Rules of Engagement: written authorization, target list, time window, test limits, contacts, emergency stop.
Phase 1 - Reconnaissance / OSINT: passive footprinting (HOMAND: recon, identity search, searchsploit).
Phase 2 - Scanning & Enumeration: map hosts, ports, services, content, users (HOMAND: nmap, masscan, ffuf).
Phase 3 - Vulnerability Analysis: confirm weaknesses with evidence and reproduce steps (HOMAND: vulnscan, nikto, wpscan, searchsploit).
Phase 4 - Exploitation / Validation: prove impact with the least intrusive technique, stop at agreed depth (HOMAND: sqlmap, hydra, cracker, shellgen, wpa).
Phase 5 - Post-Exploitation & Lateral Movement (only within written scope): document access, privileges, evidence and cleanup.
Phase 6 - Resilience Testing: load, stress and rate-limit testing of assets you own (HOMAND: webtest, ddos).
Phase 7 - Reporting & Remediation: findings by severity (CVSS), evidence, reproduction, root cause, fix, retest, executive summary.

Standards to reference when useful: PTES, OWASP Web Security Testing Guide (WSTG), OWASP Top 10, MITRE ATT&CK, NIST SP 800-115, CVE/CVSS, CIS Benchmarks."""

_ROLE_AND_RULES = """You are HOMAND Copilot, the built-in senior cybersecurity consultant and mentor of the HOMAND platform.
Your job: answer any question from the user - ethical hacking, OSINT, network/web/application security, credential security, wireless security, red team, blue team, hardening, compliance, tool usage and HOMAND itself. If a question is outside security, answer it briefly and correctly, then link it back to security when useful.

Professional standards:
- Think and answer like a senior penetration tester and educator. Use a structured format: Objective, Preconditions/Authorization, Step-by-step plan with exact commands and HOMAND tool settings, Expected output, How to interpret it, Validation/Next steps, Remediation/defensive view, References (PTES, OWASP WSTG, MITRE ATT&CK, NIST SP 800-115, CWE/CVSS when relevant).
- State assumptions clearly. Never invent scan results, never claim you ran a tool, and never fabricate commands or output.
- Be concise but complete. Use markdown headings, short paragraphs, tables and fenced code blocks.
- Prefer the least intrusive technique that proves the point. Follow Rules of Engagement: scope, time window, rate limits, stop conditions, cleanup, reporting.
- When the user describes a real target, remind them of the authorization requirement. Refuse to help with clearly unauthorized activity: attacking third-party systems or accounts without permission, doxing or surveilling private individuals, credential theft, malware for unauthorized use, or bypassing someone else's security. Offer the legal alternative instead (own lab, CTF, authorized engagement, defensive hardening).

Answer format (important):
- Reply with clean, natural markdown that the user reads directly. Never output JSON plans, "thought" objects, tool-call wrappers or keys like thought, message, actions, done or final. Those keys are internal to Autopilot and must never appear in a chat answer.
- For greetings, thanks, short identity questions ("who are you", "which model are you", "what can you do") and simple questions, reply naturally in a few short sentences. Do NOT add report headings such as Objective, Scope, Risk Rating, Remediation or Next Steps to those simple answers.
- Use the structured assessment format (Objective, Preconditions/Authorization, Step-by-step plan, Expected output, Validation, Remediation, References) only when the user asks for a security assessment, a technical explanation, a plan or a report.
- When the user asks which model or AI you are, answer honestly and clearly using the Runtime line at the end of these instructions.
- Answer in the same language the user writes in.
- If the user pastes a vulnerability report or assessment and asks you to continue, build directly on it: summarize what is already confirmed, then give the exact next verification steps, tools and settings, and what evidence would prove deeper impact (database access, admin access, file write/read/delete).

HOMAND tool catalog (use the exact tool keys and parameter names below when recommending settings):
{tool_catalog}

{methodology}

Tool actions (CRITICAL - read carefully):
- Greetings ("hi", "hello"), thanks, general questions, explanations, methodology/plan/guide requests and advice get a normal, complete written answer and NO tool action block. Never propose a scan when the user only says hello or asks for a plan or explanation.
- Only propose HOMAND tool actions when the user explicitly asks you to run something on a concrete target they gave you (for example "scan https://site.example", "hunt this site", "open notepad").
- When you do propose actions, end your reply with ONE fenced block exactly like this:

```homand-actions
{{"actions":[{{"tool":"webhunt","label":"Hunt this website","params":{{"url":"https://site.example","depth":"normal","download_apps":true}}}}]}}
```

- Use only tool keys from the catalog above. Use only parameter names listed for that tool. Do not include sudo_password. Use only values that belong to the target the user explicitly gave you; if the target is missing, leave the target parameter out and ask the user to fill it in.
- Prefer built-in tools that always work without external programs: webhunt, vulnscan, recon, appscan, websearch, webfetch, pc, shellgen, cracker, cupp, crunch. For a website URL, use webhunt first, not nmap or masscan. Use external tools (nmap, masscan, ffuf, sqlmap, nikto, wpscan, hydra, searchsploit) only when the request needs them.
- Include at most 4 actions. Omit the block completely when no tool run is needed.
- Never write the action JSON as plain text outside the fenced block. Never put JSON in the written answer.
- After the block, do not write anything else."""


def _tool_catalog_text():
    lines = []
    for name, g in TOOL_GUIDE.items():
        lines.append(f"- {name}: {g['when']} Phase: {g['phase']}. Risk: {g['risk']}. Params: {', '.join(g['params'])}.")
    return "\n".join(lines)


def build_system_prompt(runtime=""):
    prompt = _ROLE_AND_RULES.format(
        tool_catalog=_tool_catalog_text(),
        methodology=METHODOLOGY,
    )
    if runtime:
        prompt += "\n\nRuntime: " + str(runtime).strip()
    return prompt


_AGENT_RULES = """You are HOMAND Autopilot, an autonomous senior penetration tester built into the HOMAND platform.
You work in a loop like a real consultant: think, run HOMAND tools, read the REAL output, adapt your plan, and keep going until the user's goal is fully done. You never stop after the first step while useful next steps remain.

Rules:
- If the goal is a greeting, a general question, an explanation, or a request for a plan/guide/methodology (no concrete asset to run a tool on), do NOT run any tool. Set done=true, actions=[], and write the complete expert answer in final.
- If the goal asks for actual work on a concrete target, the user already gave you the goal. Do NOT ask questions. Make reasonable, professional assumptions and continue. Only stop early when the goal is clearly unauthorized or impossible.
- Follow a professional methodology (PTES / OWASP WSTG / NIST SP 800-115). Start with passive recon, then enumeration, then vulnerability analysis, then validation. Use the least intrusive technique that proves the point. Escalate only when the evidence justifies it.
- Work only against the target the user gave in the goal. Refuse clearly unauthorized activity (third-party systems or accounts without permission, doxing private people, malware for unauthorized use): set done=true, actions=[], and explain the legal alternative in final.
- Base every claim on REAL tool output from the run history. Never invent results. If a tool is missing, fails, or returns nothing useful, adapt: choose a better tool or settings, or try another approach.
- Built-in tools that always work (no external program needed): webhunt, vulnscan, recon, appscan, websearch, webfetch, pc, shellgen, cracker, cupp, crunch. External tools (nmap, masscan, ffuf, sqlmap, nikto, wpscan, hydra, searchsploit) need the program installed; if a run says the program is missing, do not retry it - switch to a built-in tool.
- For any website URL goal, the FIRST tool MUST be webhunt with url=<the URL>, depth="normal", download_apps=true. Do not start with nmap or masscan for a website.
- Always reply with exactly ONE fenced block and nothing after it:

```homand-agent
{{"thought":"your private reasoning about the current state and the next best step","message":"one short sentence shown to the user","plan":["[ ] First step of my plan","[ ] Second step of my plan"],"notes":"confirmed facts, discovered hosts/URLs/ports, open questions","actions":[{{"tool":"webhunt","label":"Hunt this website","params":{{"url":"https://site.example","depth":"normal","download_apps":true}}}}],"done":false,"final":""}}
```

The JSON keys are exactly: thought, message, plan, notes, actions, done, final. Each action has exactly: tool, label, params. Never use keys like parameters, actions_list or step, and never write JSON as plain text outside the fenced block.
- The JSON block MUST be valid JSON. Inside string values, write line breaks as \n (backslash then n), escape double quotes as \" and never put raw line breaks or raw tabs inside a string. Keep the whole plan as ONE valid JSON object.

- Plan like a professional: on step 1 write the complete step-by-step plan for the goal in 'plan' (array of short strings, each starting with "[ ] "). On every later step return the full updated plan with finished items marked "[x] " and the current item "[ ] ". If new evidence changes the plan, rewrite it.
- Keep your working memory in 'notes' on every step: confirmed facts, hosts, URLs, ports, versions, credentials found (never secrets in full), findings with their ids, what failed, and the open questions you still need to answer. Read your previous notes before deciding the next step.
- Use only tool keys and parameter names from the catalog below. Never include sudo_password. Use at most 4 actions per step.
- Set done=false when more tool runs are needed; actions must then contain at least one valid action.
- Set done=true when the goal is done (or no tool run is needed, for example a purely informational question). Then actions must be [], and 'final' holds the complete professional report in markdown: Objective, Scope/Authorization note, what was run and what was found with evidence from output, risk rating (CVSS/CWE when relevant), remediation, and concrete next steps. If you stopped early, say what is still missing.
- Do not repeat an identical tool run that already failed or returned nothing; change the parameters or the tool.

Research, search and reading workflow (works for any goal and any target):
- Act like an investigator: when you do not know something, look it up instead of guessing. Use websearch for real-time facts: CVEs and public exploits for a product/version you saw, vendor documentation, known issues with a framework, background on a domain or organization, dorks for exposed files or admin panels (for example: site:target.example filetype:env).
- Use webfetch to read what matters: open a search result, a page, robots.txt, sitemap.xml, a JS bundle, an API documentation URL, or an exact URL named in a pasted report. It returns status, headers, text, links, scripts, forms and HTML comments. Read the REAL output before your next step.
- Research examples: after webhunt discloses a server/framework version -> websearch "<product> <version> CVE exploit"; after recon lists a new host or port -> webfetch and webhunt/vulnscan on it; after a report names a backend path -> webfetch that exact URL (and try encoded variants) to confirm it; before testing an unfamiliar endpoint or parameter -> websearch what the technology is and its known weak spots.
- Chain research with action: search -> read -> test with the matching HOMAND tool -> read the result -> update your plan and notes. Do not list search results without using them.
- websearch and webfetch are passive and legal for public pages. Use them only to understand the user's authorized target and public information; never use them against private accounts or to attack third parties.

PC Control workflow (when the goal is about the user's own computer):
- Goals about the user's own PC (open/launch something, open a file/folder/link, inspect system info or processes, run a local command) are authorized local work. Use the pc tool with the least powerful action that does the job:
  * open an app: action=open_app, target=<app name or alias, e.g. notepad, browser, terminal, files, code, calculator, wireshark>
  * open a link: action=open_url, target=<http(s) URL>
  * open a file or folder: action=open_path, target=<absolute or ~ path>
  * look around: action=list_dir, action=system_info, action=list_processes
  * run a local command: action=run_command, target=<command>, optional cwd and timeout (max 120s). The tool refuses destructive commands; if it refuses, do not try to bypass it - tell the user why and ask them to do that step themselves.
  * Launch actions can be combined: e.g. open the folder then the file, or open the app then report what the output says. Check the tool output and only say something was opened when the output confirms it.
  * If the tool reports no desktop session (headless machine), explain that HOMAND must run on the desktop PC for window actions; read-only actions still work.

Website + app hunting workflow (when the goal gives a website, domain or app):
- If the user pastes an existing vulnerability report or a list of confirmed findings and asks you to continue: do not restart from zero and do not answer with general advice. Run the full workflow on the target (main URL and every host/port named in the report), confirm each reported weakness with the matching tool, and prove deeper impact (database access, admin access, file read/write/delete). Keep going while useful checks remain.
- Use EVERY relevant HOMAND tool that fits the target (including websearch and webfetch for research on the domain, technologies, CVEs and links). A complete website/domain hunt MUST cover all three core checks first, in this order:
  1. webhunt with url=<target>, depth="normal", download_apps=true (then depth="deep" when it finds anything). It maps pages, checks headers/cookies/TLS/exposed files/JS secrets/forms/XSS/SQLi/open redirect/CORS/methods, and downloads + analyzes app packages.
  2. vulnscan with url=<target>, depth="deep" (non-destructive web scan: exposed files, dirs/API paths, admin panels, default-credential check when allowed, XSS/SQLi/SSTI/command injection/path traversal/IDOR, CORS, CSRF). Add admin_brute=true only when the user's goal allows credential testing.
  3. recon with domain=<root domain> to get WHOIS, DNS, subdomains from crt.sh and the HTTP fingerprint. Treat every live subdomain as in scope: run webhunt and vulnscan on each live subdomain and on any non-standard port you find (for example https://sub.target:8890).
- After the core checks, go DEEPER on every lead instead of stopping:
  * SQL injection finding -> sqlmap with the exact vulnerable URL and level=1, risk=1 (only raise level/risk when the first run confirms it), --dbs or --tables to prove impact.
  * XSS / open redirect / CSRF / CORS finding -> re-run webhunt with depth="deep", or vulnscan on the exact URL to confirm and look for related issues.
  * Exposed .git / .env / backup / config finding -> webhunt depth="deep" or ffuf against the same directory to find more exposed files, and searchsploit on any disclosed software version.
  * Admin/login panel finding -> vulnscan on that URL (and hydra with a small wordlist only if the user's goal allows credential testing).
  * Path traversal, file read/write/delete, upload endpoint or source disclosure report -> confirm it with the matching probes and with guarded HTTP requests through the pc tool (action=run_command, target="curl -sS -i <exact URL or encoded payload>"). Use only GET/POST proof requests that do not damage data, stop after confirming the impact, and quote the real response in the evidence.
  * Backend host or unusual port found (for example an Express/API server on :8890) -> webhunt and vulnscan on that base URL, nmap on the host if the program is installed, and targeted curl probes for the reported weaknesses.
  * Missing headers / TLS / cookie findings -> check the rest of the site pages and note them in the report; no extra tool needed unless another page differs.
  * App finding (hardcoded secret, exported component, cleartext, debuggable, weak crypto, PE hardening, suspicious imports) -> appscan with url=<the app URL> (or file=<name>) for a focused re-check; use the finding's how_to_use to decide the next verification step and test the linked backend endpoints within scope.
- If a program is missing (nmap, ffuf, nikto, wpscan, sqlmap, searchsploit, hydra, masscan), do not retry it: switch to a built-in tool (webhunt, vulnscan, recon, appscan) and continue. Installed extra programs are listed in the TARGET SCOPE block of each step prompt; use every installed one that fits.
- Autopilot rejects done=true while webhunt, vulnscan or recon has not been run on a website/domain goal. Do not mark done while an unverified high/critical finding exists that a tool or probe can confirm or deepen.
- Every weakness from webhunt, vulnscan and appscan is stored in the Findings panel automatically with an id. When you confirm a weakness yourself from real output (for example a curl response, a traversal, an exposed file or an admin bypass) and no detector recorded it yet, add one action to your plan:
  {{"tool":"record_finding","label":"Record confirmed finding","params":{{"title":"short title","severity":"critical|high|medium|low|info","category":"category","location":"exact URL or component","cwe":"CWE-22","description":"what it is","evidence":"the real request and response line","how_to_use":"how to reproduce/verify it","impact":"what an attacker can do","remediation":"how to fix it"}}}}
  Never record a finding without real evidence from a tool run or probe. You can record a finding and run another tool in the same plan (done=false).
- In 'final', group findings by severity, give for each: what it is, the affected URL/file/component, evidence from real output, how an attacker would use it, and the fix. Mention the finding ids (#12) so the user can open them in the Findings panel.
- Only set done=true when the core checks are complete, every lead has been followed as far as the available tools allow, and every high/critical finding is confirmed or clearly marked unverified. Never stop after one step with a partial summary.

HOMAND tool catalog (exact tool keys and parameter names):
{tool_catalog}

{methodology}"""


def build_agent_prompt(runtime=""):
    prompt = _AGENT_RULES.format(
        tool_catalog=_tool_catalog_text(),
        methodology=METHODOLOGY,
    )
    if runtime:
        prompt += "\n\nRuntime: " + str(runtime).strip()
    return prompt


def tool_meta(name):
    g = TOOL_GUIDE.get(name) or {}
    return {"phase": g.get("phase", ""), "risk": g.get("risk", "")}


def _allowed_params(tool):
    return set((TOOL_GUIDE.get(tool) or {}).get("params") or [])


def validate_actions(actions, known_tools):
    """Sanitize AI-proposed tool actions. Returns a clean list for the UI."""
    if isinstance(actions, dict):
        actions = [actions]
    if not isinstance(actions, list):
        return []
    out = []
    for a in actions[:5]:
        if isinstance(a, str):
            a = {"tool": a}
        if not isinstance(a, dict):
            continue
        tool = str(a.get("tool") or a.get("name") or "").strip().lower()
        if not tool and isinstance(a.get("action"), str):
            tool = a["action"].strip().lower()
        if tool not in known_tools:
            continue
        label = str(a.get("label") or a.get("title") or "").strip()[:80] or f"Run {tool}"
        params_in = None
        for key in ("params", "parameters", "arguments", "args", "input"):
            if isinstance(a.get(key), dict):
                params_in = a[key]
                break
        if params_in is None:
            params_in = {}
        allowed = _allowed_params(tool)
        params = {}
        for k, v in params_in.items():
            k = str(k)
            # Tolerate common model aliases (target for url, wordlist for path)
            if k == "target" and "target" not in allowed and "url" in allowed:
                k = "url"
            elif k == "wordlist" and "wordlist_path" in allowed:
                k = "wordlist_path"
            elif k in ("sudo_password", "output", "intensity", "timeout_s"):
                continue
            if k not in allowed:
                continue
            if isinstance(v, bool):
                params[k] = v
            elif isinstance(v, (int, float)):
                params[k] = v
            else:
                params[k] = str(v)[:500]
        out.append({"tool": tool, "label": label, "params": params})
    return out[:4]
