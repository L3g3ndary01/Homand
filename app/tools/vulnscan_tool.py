"""Professional web vulnerability scanner (non-destructive, authorized targets only).

Multi-stage scan pipeline:

  1. Baseline request + security-header / cookie / TLS audit
  2. Technology fingerprinting (CMS / framework / server)
  3. Discovery: robots.txt + sitemap.xml parsing, exposed-file probing,
     common path/dir brute force, API endpoint probing
  4. Admin panel discovery + optional default-credential login check
  5. Parameter testing (GET + POST forms): reflected XSS, error / boolean /
     time-based SQLi, SSTI, command injection, path traversal, IDOR /
     broken access control
  6. HTTP method / TRACE check, open redirect, CORS, form CSRF audit
  7. AI (Gemini) professional assessment with a template fallback

Findings are non-destructive: nothing modifies or damages data. Findings are
classified by category (Injection, Access Control, Information Disclosure,
Security Configuration, Authentication, Information) - not by risk rating.
"""
import json
import re
import socket
import ssl
import time
from datetime import datetime
from urllib.parse import urlparse, parse_qsl, urlencode

import httpx

from .. import config, findings as findings_mod
from ..ai import build_engine

UA = "Homand-VulnScan/1.0 (authorized security training)"
DEFAULT_TIMEOUT = 10

# ------------------------------------------------------------------ fingerprints
TECH_FINGERPRINTS = [
    # (name, [tests]); each test: (regex, location) location: header|cookie|body|generator
    ("WordPress", [(r"wordpress", "generator"), (r"wp-content", "body"),
                   (r"/wp-login.php", "body"), (r"wordpress_", "cookie")]),
    ("Drupal", [(r"drupal", "generator"), (r"drupal", "header"),
                (r"sites/default/files", "body")]),
    ("Joomla", [(r"joomla", "generator"), (r"/media/system/js", "body"),
                (r"Joomla!", "body")]),
    ("Laravel", [(r"laravel", "header"), (r"laravel_session", "cookie")]),
    ("Django", [(r"django", "generator"), (r"csrftoken", "cookie")]),
    ("Ruby on Rails", [(r"rails", "header"), (r"_rails_session", "cookie"),
                       (r"csrf-token", "meta")]),
    ("ASP.NET", [(r"asp\.net", "header"), (r"__viewstate", "body"),
                 (r".aspx", "body"), (r"aspnetsessionid", "cookie")]),
    ("PHP", [(r"x-powered-by:\s*php", "header"), (r"\.php", "body"),
             (r"PHPSESSID", "cookie")]),
    ("Nginx", [(r"nginx", "header")]),
    ("Apache", [(r"apache", "header")]),
    ("IIS", [(r"iis", "header")]),
    ("Node.js / Express", [(r"express", "header"), (r"x-powered-by:\s*express", "header")]),
    ("ShinyStat / analytics", [(r"statcounter", "body")]),
    ("Google Analytics", [(r"google-analytics", "body")]),
    ("jQuery < 3", [(r"jquery[.-]([0-1]\.\d|2\.\d)", "body")]),
]

EXPOSED_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/.well-known/",
    "/.git/config", "/.git/HEAD", "/.gitignore", "/.env", "/.env.local",
    "/.env.production", "/.htaccess", "/.htpasswd", "/.DS_Store", "/.svn/entries",
    "/config.php.bak", "/config.old", "/config.bak", "/wp-config.php.bak",
    "/wp-config.php.save", "/backup.zip", "/backup.sql", "/backup.tar.gz",
    "/db.sql", "/database.sql", "/dump.sql", "/phpinfo.php", "/info.php",
    "/test.php", "/admin/", "/admin/login", "/server-status", "/server-info",
    "/web.config", "/web.xml", "/crossdomain.xml", "/package.json",
    "/composer.json", "/README.md", "/readme.txt", "/INSTALL.txt", "/CHANGELOG.md",
    "/.aws/credentials", "/.docker/config.json", "/id_rsa", "/id_rsa.pub",
    "/.npmrc", "/.pypirc", "/.ssh/id_rsa", "/application.yml",
    "/api-docs", "/swagger.json", "/swagger.yaml", "/openapi.json",
    "/graphql", "/actuator", "/actuator/env", "/actuator/health",
    "/.log", "/error.log", "/access.log", "/debug.log", "/tmp/", "/logs/",
    "/.vscode/settings.json", "/.idea/workspace.xml", "/.eslintrc.json",
    "/Dockerfile", "/docker-compose.yml", "/.github/workflows/",
]

COMMON_DIRS = [
    "/admin", "/administrator", "/adminpanel", "/login", "/wp-admin", "/wp-login.php",
    "/user", "/users", "/account", "/dashboard", "/control", "/panel", "/backend",
    "/console", "/cms", "/manage", "/manager", "/staff", "/portal", "/system",
    "/app", "/apps", "/api", "/api/v1", "/api/v2", "/v1", "/v2", "/graphql",
    "/static", "/assets", "/images", "/img", "/css", "/js", "/fonts", "/media",
    "/uploads", "/files", "/download", "/docs", "/documentation", "/help",
    "/search", "/auth", "/oauth", "/token", "/session", "/signin", "/signup",
    "/register", "/forgot", "/reset", "/password", "/settings", "/config",
    "/config.php", "/index.php", "/index.html", "/index.asp", "/home", "/about",
    "/contact", "/blog", "/news", "/forum", "/shop", "/cart", "/checkout",
    "/products", "/product", "/category", "/profile", "/profile/edit",
    "/health", "/healthz", "/status", "/version", "/info", "/.well-known/security.txt",
]

API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/status", "/api/health", "/api/users",
    "/api/user", "/api/admin", "/api/login", "/api/auth", "/api/config",
    "/api/version", "/api/token", "/api/search", "/api/items", "/api/products",
    "/graphql", "/rest", "/json", "/rpc", "/soap",
]

ADMIN_PATHS = [
    "/admin", "/admin/", "/admin/login", "/admin/index.php", "/administrator",
    "/administrator/", "/adminpanel", "/admin-panel", "/admin/login.html",
    "/wp-admin", "/wp-login.php", "/login", "/login.php", "/signin", "/user/login",
    "/account/login", "/cms/admin", "/manage", "/manager", "/panel", "/controlpanel",
    "/console", "/backend", "/backoffice", "/dashboard", "/admin/login.php",
    "/admin/index.html", "/administrator/login.php", "/wp-admin/login",
    "/control", "/portal", "/staff", "/system", "/cpanel",
]

DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "123456"),
    ("admin", "1234"), ("admin", "admin123"), ("admin", "root"),
    ("admin", "toor"), ("root", "root"), ("root", "toor"), ("root", "password"),
    ("admin", "letmein"), ("admin", "welcome"), ("administrator", "admin"),
    ("administrator", "password"), ("admin", "changeme"), ("admin", "12345"),
    ("test", "test"), ("guest", "guest"), ("user", "user"), ("admin", "123"),
]

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    '"><svg/onload=alert(1)>',
    '<iframe src=x onerror=alert(1)>',
    "';alert(1)//",
    "javascript:alert(1)",
]

SQLI_ERROR_PAYLOADS = [
    "'", '""', "1'", "1' OR '1'='1", "1' AND '1'='1", "' OR 1=1-- -",
    "' OR 'a'='a", "' UNION SELECT NULL-- -", "1' ORDER BY 5-- -",
    "\" OR 1=1-- -", "') OR ('1'='1", "' UNION SELECT @@version-- -",
    "' AND 1=1-- -", "' AND 1=2-- -", "1 AND SLEEP(0)", "%27",
]

SQLI_ERROR_RE = re.compile(
    r"SQL|sql|syntax error|MySQL|PostgreSQL|Oracle|SQLite|MariaDB|JDBC|ODBC|"
    r"Unclosed quotation|OLE DB|psql|pg_|MYSQL_|mysqli|sqlite_|"
    r"Warning[: ]*\w+|Fatal error|supplied argument|query failed|"
    r"Data too long|out of range|division by zero",
    re.I)

TIME_PAYLOADS = [
    ("MySQL", "SLEEP(5)"),
    ("PostgreSQL", "pg_sleep(5)"),
    ("SQL Server", "WAITFOR DELAY '0:0:5'"),
    ("Oracle", "DBMS_LOCK.SLEEP(5)"),
    ("Generic", "pg_sleep(5)"),
]

SSTI_PAYLOADS = [
    ("{{7*7}}", "49"),
    ("${7*7}", "49"),
    ("#{7*7}", "49"),
    ("${7*7}", "49"),
    ("{{7*'7'}}", "7777777"),
    ("<%= 7*7 %>", "49"),
]

CMDI_PAYLOADS = [
    (";sleep 4 #", 3.5),
    ("|sleep 4 #", 3.5),
    ("$(sleep 4)", 3.5),
    ("`sleep 4`", 3.5),
    ("&& sleep 4", 3.5),
    ("; ping -c 1 127.0.0.1", None),
]

TRAVERSAL_PAYLOADS = [
    "../../../../../../../../etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2fetc/passwd",
    "....//....//....//etc/passwd",
    "%2e%2e/%2e%2e/%2e%2e/etc/passwd",
]

# Parameter names that reference objects (id, uid, order, file...) - tested for
# IDOR / broken object-level authorization.
IDOR_FIELD_RE = re.compile(
    r"(^|[_\-.])(id|uid|pid|user|user_id|userid|account|account_id|order|order_id|"
    r"invoice|invoice_id|doc|doc_id|file|file_id|item|item_id|product|product_id|"
    r"post|post_id|comment|comment_id|member|member_id|profile|profile_id|ref|"
    r"reference|object|object_id|record|record_id|key)([_\-.]|$)",
    re.I)

HEADER_AUDIT = {
    "Strict-Transport-Security": ("Strict-Transport-Security header is missing", "Security Configuration"),
    "Content-Security-Policy": ("Content-Security-Policy header is missing", "Security Configuration"),
    "X-Frame-Options": ("X-Frame-Options header is missing (no clickjacking protection)", "Security Configuration"),
    "X-Content-Type-Options": ("X-Content-Type-Options header is missing", "Security Configuration"),
    "Referrer-Policy": ("Referrer-Policy header is missing", "Security Configuration"),
    "Permissions-Policy": ("Permissions-Policy header is missing", "Information"),
}

GOOD_HEADERS = {
    "X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security",
    "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
}

CATEGORY_ORDER = ["Injection", "Access Control", "Information Disclosure",
                  "Security Configuration", "Authentication", "Information"]


def available():
    return True


def _norm_url(raw):
    raw = (raw or "").strip()
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    try:
        p = urlparse(raw)
        if not p.hostname:
            return ""
        if p.scheme not in ("http", "https"):
            return ""
    except Exception:  # noqa
        return ""
    return raw.rstrip("/")


def _add(findings, category, title, detail, url=""):
    findings.append({"category": category, "title": title,
                     "detail": (detail or "")[:400], "url": url})


# Findings that are only scan notes (not weaknesses) stay in the log only.
_PANEL_SKIP_RE = re.compile(
    r"^(Technology detected|HTTP \d{3}$|TLS TLSv|TLS check unavailable|"
    r"\d+ form\(s\) discovered|HTTP methods allowed|robots\.txt exposes|"
    r"README\.md exposed|Protected path responds)", re.I)

# (title regex, severity, cwe, how_to_use, impact, remediation)
_META_RULES = [
    (r"weak/default credentials", "critical", "CWE-1392",
     "Open the login form from the evidence and sign in with the confirmed default username/password. Then check what the account can reach (settings, user list, upload or delete actions).",
     "An attacker logs in as a privileged user without any cracking and takes over the admin area and its data.",
     "Remove all default accounts, force a strong unique password, add MFA, rate limiting and account lockout."),
    (r"command injection", "critical", "CWE-78",
     "Send the same parameter value again and look for the command output or timing delay in the response. On the authorized host, use only harmless commands to confirm the executed user.",
     "An attacker runs operating-system commands on the server, reads files and can take over the host.",
     "Never pass user input to a shell; use parameterized APIs, allow-lists and strict input validation."),
    (r"path traversal|arbitrary file read", "high", "CWE-22",
     "Repeat the request with the traversal payload from the evidence (also try URL-encoded ..%2f) and confirm the returned file content. Try reading application config files to judge impact.",
     "An attacker reads arbitrary files on the server: source code, configuration, credentials and private data.",
     "Resolve the requested path against a fixed base directory, reject .. segments and encoded variants, and serve only allowed files."),
    (r"reflected cross-site scripting|xss", "high", "CWE-79",
     "Open the exact URL from the evidence in an authorized browser and confirm the script runs (for example alert(document.domain)). Then check whether session cookies are HttpOnly.",
     "An attacker runs JavaScript in a victim's session: steals cookies or tokens, reads private pages and performs actions as the user.",
     "Encode output for its context, validate input, use framework auto-escaping and add a strict Content-Security-Policy."),
    (r"sql injection|sqli", "high", "CWE-89",
     "Confirm with HOMAND sqlmap: sqlmap -u \"{url}\" --batch --level 1 --risk 1 --dbs. Raise level/risk only with explicit permission, then prove impact with --tables.",
     "An attacker reads or changes the database (password hashes, personal data), often bypasses login and sometimes runs commands on the database server.",
     "Use parameterized queries everywhere, restrict database user rights and validate input."),
    (r"server-side template injection|ssti", "high", "CWE-1336",
     "Send the template expression from the evidence again and confirm the evaluated result. Then test a harmless expression that only reads a value.",
     "An attacker runs code in the template engine, which often leads to full server compromise.",
     "Do not build templates from user input; use logic-less templates or sandbox the engine."),
    (r"\.git repository", "high", "CWE-527",
     "Fetch the exposed git files from the evidence and list them. Check history, config remotes, tokens and source code. Use searchsploit on any version you read.",
     "An attacker downloads the source code and git history, finds secrets and uses them to reach the backend.",
     "Block /.git on the web server, deploy from a clean export and rotate every secret ever committed."),
    (r"environment file|credentials file", "high", "CWE-538",
     "Open the exposed file from the evidence and note which keys, passwords or tokens it holds. Report the path and key names, never the secret values.",
     "An attacker reads API keys, database passwords or tokens and uses them to access the backend directly.",
     "Remove the file from the web root, block dotfiles and rotate every exposed secret."),
    (r"dangerous cors", "high", "CWE-942",
     "Send a request with Origin: https://evil.example and check that the response reflects that origin with Access-Control-Allow-Credentials: true.",
     "An attacker's website reads authenticated responses from the target and steals user data.",
     "Allow only a fixed list of trusted origins and never combine a reflected origin with credentials."),
    (r"permissive cors", "medium", "CWE-942",
     "Send a request with an Origin header from another site and check whether the response allows it.",
     "Third-party sites can read some responses from the target.",
     "Restrict Access-Control-Allow-Origin to trusted origins."),
    (r"potential idor|broken object-level", "high", "CWE-639",
     "Open the URLs from the evidence with two different object references (for example 1 and 999999999999) and compare the returned objects.",
     "An attacker changes an object id and reads or changes other users' records.",
     "Check authorization on the server for every object reference; use unguessable ids."),
    (r"enumerable object references", "medium", "CWE-639",
     "Send the same request with different object ids and compare the responses to confirm enumeration.",
     "An attacker walks through object ids and learns how many records exist and their data.",
     "Enforce object-level authorization and avoid sequential public ids."),
    (r"backup file", "medium", "CWE-530",
     "Download the backup from the evidence and inspect it for source code, database dumps or secrets.",
     "An attacker reads old source or data and finds credentials or known vulnerable code.",
     "Remove backups from the web root and restrict them by IP or authentication."),
    (r"directory listing", "medium", "CWE-548",
     "Open the directory URL from the evidence and list the visible files. Request the interesting files to confirm they are served.",
     "An attacker lists and downloads files that were meant to be hidden.",
     "Disable auto-indexing on the web server (Options -Indexes / autoindex off)."),
    (r"open redirect", "medium", "CWE-601",
     "Open the URL from the evidence in a browser and confirm that it lands on the external domain. Test a redirect_uri or next parameter for token theft.",
     "Attackers make phishing links that start with the trusted domain, and sometimes steal OAuth tokens.",
     "Allow only relative paths or a fixed allow-list of destinations."),
    (r"without a csrf token", "medium", "CWE-352",
     "Check that the form has no anti-CSRF token and that a cross-site POST is accepted in an authorized test account.",
     "An attacker tricks a logged-in user into submitting actions they did not intend.",
     "Add a per-session CSRF token validated on POST and set SameSite=Lax/Strict cookies."),
    (r"cookie without (secure|httponly) flag", "medium", "CWE-614",
     "Read the Set-Cookie header from the evidence. Check whether the cookie is reachable from JavaScript (document.cookie) or sent over plain HTTP.",
     "An attacker steals the session cookie through XSS or network sniffing and takes over the session.",
     "Set cookies with Secure; HttpOnly; SameSite=Lax (or Strict)."),
    (r"header is missing", "medium", "CWE-693",
     "Confirm with curl -sI {url} and check the missing header. Test the impact: framing for clickjacking, script injection without CSP, or HTTP downgrade without HSTS.",
     "Missing security headers make browser attacks (clickjacking, script injection, downgrade) easier.",
     "Add the missing headers in the web server or framework configuration."),
    (r"trace method enabled", "low", "CWE-693",
     "Send an OPTIONS/TRACE request to the target and check whether TRACE is enabled.",
     "Cross-site tracing can help an attacker read cookies and headers.",
     "Disable the TRACE method on the web server."),
    (r"tls certificate expired|legacy tls protocol|verification failed", "medium", "CWE-326",
     "Run openssl s_client -connect <host>:443 -servername <host> and confirm the certificate or protocol problem from the evidence.",
     "Users can be intercepted or shown certificate warnings, so traffic can be downgraded or read.",
     "Renew the certificate, remove TLS 1.0/1.1 and keep a valid certificate chain."),
    (r"tls certificate expiring soon|tls handshake error", "low", "CWE-326",
     "Check the certificate expiry and handshake with openssl s_client -connect <host>:443.",
     "An expired or weak TLS setup breaks trust and can expose traffic.",
     "Renew certificates early and use modern TLS versions and ciphers."),
    (r"exposed sensitive page|spring actuator|api documentation exposed|graphql endpoint exposed", "medium", "CWE-200",
     "Open the URL from the evidence and check what information or actions it exposes. Test whether it needs authentication.",
     "An attacker reads internal data or uses exposed API/management endpoints to reach deeper functions.",
     "Protect these endpoints with authentication and IP allow-lists, or remove them from the public server."),
    (r"admin/login panel found", "low", "CWE-200",
     "Open {loc} and check the software, version and login form. Test only authorized credentials or default credentials when the goal allows it.",
     "An attacker targets the panel with weak passwords or known bugs for that software.",
     "Restrict the panel by IP/VPN, enable MFA and rate limiting, and keep the software patched."),
    (r"cms version disclosed|server technology disclosed", "low", "CWE-200",
     "Read the headers or page source from the evidence to see the exact product and version. Look up public exploits with searchsploit '<product> <version>'.",
     "An attacker matches the version with public CVEs and targets the known weakness.",
     "Hide version banners and keep the software patched."),
    (r"crossdomain\.xml", "low", "CWE-942",
     "Open /crossdomain.xml and check which domains are allowed.",
     "A permissive policy lets other sites read responses.",
     "Restrict the allowed domains list or remove the file."),
]

_CATEGORY_FALLBACK = {
    "Injection": ("high", "CWE-74",
                  "Reproduce the request from the evidence and confirm the response marker or timing difference.",
                  "An attacker changes how the server processes input and can reach data or code.",
                  "Validate and encode input on the server, use safe APIs and least-privilege settings."),
    "Access Control": ("medium", "CWE-284",
                       "Repeat the request from the evidence with another session or object reference to confirm the missing check.",
                       "An attacker reaches functions or data that should need higher permission.",
                       "Enforce authorization on the server for every request and deny by default."),
    "Information Disclosure": ("low", "CWE-200",
                               "Open the URL from the evidence and check what the response reveals without authentication.",
                               "An attacker uses the leaked information to plan a deeper attack.",
                               "Remove the public exposure and require authentication."),
    "Security Configuration": ("low", "CWE-693",
                               "Confirm the settings from the evidence and test the impact on an authorized test account.",
                               "Weak configuration gives an attacker extra options.",
                               "Apply the security hardening setting from the evidence and re-test."),
    "Authentication": ("medium", "CWE-287",
                       "Repeat the login step from the evidence and confirm the weak behavior.",
                       "An attacker can get into an account without valid credentials.",
                       "Add strong authentication, MFA, rate limiting and lockout."),
    "Information": ("info", "",
                    "Review the evidence in the tool log.",
                    "This is an observation from the scan.",
                    "Review and harden if it exposes more than intended."),
}


def _meta_for(category, title, url, location):
    """Severity, CWE and readable explanation for one vulnscan finding."""
    for rx, sev, cwe, how, impact, fix in _META_RULES:
        if re.search(rx, title or "", re.I):
            return (sev, cwe,
                    how.replace("{url}", url).replace("{loc}", location),
                    impact, fix)
    sev, cwe, how, impact, fix = _CATEGORY_FALLBACK.get(
        category, _CATEGORY_FALLBACK["Information"])
    return sev, cwe, how.replace("{url}", url).replace("{loc}", location), impact, fix


def _emit_panel_findings(jid, job, tasks, url, findings):
    """Store every detected weakness in the Findings panel (live event + DB)."""
    count = 0
    for f in findings:
        title = str(f.get("title") or "").strip()
        if not title or _PANEL_SKIP_RE.search(title):
            continue
        category = str(f.get("category") or "Information")
        detail = str(f.get("detail") or "").strip()
        location = str(f.get("url") or url)
        sev, cwe, how, impact, fix = _meta_for(category, title, url, location)
        payload = {
            "title": title, "severity": sev, "category": category,
            "target": url, "location": location, "cwe": cwe,
            "description": detail or title, "evidence": detail or title,
            "how_to_use": how, "impact": impact, "remediation": fix,
        }
        stored = findings_mod.emit_finding(jid, job, tasks, payload, target=url, tool="vulnscan")
        if stored:
            f["id"] = stored.get("id")
            count += 1
    if count:
        tasks.log(jid, f"\n[+] {count} finding(s) recorded in the Findings panel.\n")
    return count


def _log(tasks, jid, msg):
    tasks.log(jid, msg + "\n")


# ------------------------------------------------------------------ request helper
def _request(client, method, url, k=None, payload=None, timeout=DEFAULT_TIMEOUT):
    """GET or POST a parameter test. For GET the payload goes into the query
    string, for POST into the request body."""
    if method == "POST":
        data = {k: payload} if k is not None else {}
        return client.post(url, data=data, timeout=timeout, follow_redirects=False)
    u = url if k is None else _build_q(url, k, payload)
    return client.get(u, timeout=timeout, follow_redirects=False)


def _body_sim(r1, r2):
    t1 = re.sub(r"\s+", " ", r1.text or "")
    t2 = re.sub(r"\s+", " ", r2.text or "")
    if not t1 or not t2:
        return 0.0
    from difflib import SequenceMatcher
    return SequenceMatcher(None, t1[:4000], t2[:4000]).ratio()


# ------------------------------------------------------------------ TLS
def _check_tls(hostname, findings, port=443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                proto = tls.version()
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z")
        now = datetime.utcnow()
        _add(findings, "Information", f"TLS {proto}",
             f"Valid {not_before} -> {not_after} (expires in {(not_after - now).days} days). "
             f"Issuer: {cert.get('issuer', [()])[-1] if cert.get('issuer') else 'n/a'}.")
        if not_after < now:
            _add(findings, "Security Configuration", "TLS certificate EXPIRED",
                 f"Cert expired {not_after.isoformat()}.", f"https://{hostname}/")
        elif (not_after - now).days < 14:
            _add(findings, "Security Configuration", "TLS certificate expiring soon",
                 f"Expires {not_after.isoformat()} ({ (not_after - now).days} days).",
                 f"https://{hostname}/")
        if proto and proto < "1.2":
            _add(findings, "Security Configuration", f"Legacy TLS protocol {proto}",
                 "Upgrade to TLS 1.2+.")
    except ssl.SSLCertVerificationError as e:
        _add(findings, "Security Configuration", "TLS certificate verification failed",
             str(e)[:200], f"https://{hostname}/")
    except ssl.SSLError as e:
        _add(findings, "Security Configuration", "TLS handshake error", str(e)[:200])
    except Exception as e:  # noqa
        _add(findings, "Information", "TLS check unavailable", str(e)[:120])


# ------------------------------------------------------------------ fingerprint
def _fingerprint(client, base, base_headers, base_text, findings, tasks, jid):
    """Identify web server / framework / CMS from headers + page content."""
    lower_hdrs = {k.lower(): (v or "") for k, v in (base_headers or {}).items()}
    lower_text = (base_text or "").lower()
    found = []
    for name, tests in TECH_FINGERPRINTS:
        for pat, loc in tests:
            match = False
            if loc == "header" and re.search(pat, lower_hdrs.get("server", "") + " " + lower_hdrs.get("x-powered-by", ""), re.I):
                match = True
            elif loc == "cookie" and any(re.search(pat, c, re.I) for c in (base_headers or {}).get_list("set-cookie")):
                match = True
            elif loc == "generator":
                m = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)', base_text or "", re.I)
                if m and re.search(pat, m.group(1), re.I):
                    match = True
            elif loc == "body" and re.search(pat, lower_text):
                match = True
            elif loc == "meta":
                if re.search(pat, base_text or "", re.I):
                    match = True
            if match:
                found.append(name)
                break
    if found:
        uniq = list(dict.fromkeys(found))
        _log(tasks, jid, f"  Tech fingerprint: {', '.join(uniq)}")
        _add(findings, "Information", f"Technology detected: {', '.join(uniq)}",
             "Combination of headers, cookies and page markers.", url=str(base.url))
        m = re.search(r'<meta[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)', base_text or "", re.I)
        if m:
            _add(findings, "Information Disclosure", "CMS version disclosed",
                 f"Generator meta: {m.group(1)[:80]}", str(base.url))
    server = lower_hdrs.get("server") or lower_hdrs.get("x-powered-by")
    if server:
        _add(findings, "Information Disclosure", "Server technology disclosed",
             f"Server: {lower_hdrs.get('server', '')} | "
             f"X-Powered-By: {lower_hdrs.get('x-powered-by', '')}", str(base.url))


# ------------------------------------------------------------------ discovery
def _probe(client, url, path, timeout=DEFAULT_TIMEOUT, follow=False):
    try:
        return client.get(url + path, timeout=timeout, follow_redirects=follow)
    except Exception:  # noqa
        return None


def _parse_robots(client, base_url, findings, tasks, jid):
    """Read robots.txt and extract disallowed + sitemap paths."""
    paths = []
    r = _probe(client, base_url, "/robots.txt", follow=True)
    if r is None or r.status_code != 200:
        return paths
    text = (r.text or "")
    if "disallow" not in text.lower():
        return paths
    _add(findings, "Information Disclosure", "robots.txt exposes crawl rules",
         "Review Disallow entries for sensitive paths.", str(r.url))
    for m in re.finditer(r"^(?:Disallow|Allow)\s*:\s*(.+)$", text, re.M | re.I):
        p = m.group(1).strip()
        if p and p != "/" and not p.startswith("#"):
            if p.startswith("/"):
                paths.append(p)
    sm = re.search(r"^Sitemap\s*:\s*(\S+)", text, re.M | re.I)
    if sm:
        try:
            sm_r = client.get(sm.group(1), timeout=DEFAULT_TIMEOUT, follow_redirects=True)
            for m in re.finditer(r"<loc>\s*([^<]+?)\s*</loc>", sm_r.text or "", re.I):
                p = m.group(1).strip()
                if p:
                    paths.append(p)
        except Exception:  # noqa
            pass
    return paths


def _parse_sitemap(client, base_url):
    """Extract URLs from sitemap.xml."""
    paths = []
    r = _probe(client, base_url, "/sitemap.xml", follow=True)
    if r is None or r.status_code != 200:
        return paths
    for m in re.finditer(r"<loc>\s*([^<]+?)\s*</loc>", r.text or "", re.I):
        paths.append(m.group(1).strip())
    return paths


def _same_host(url, target_host):
    try:
        return urlparse(url).hostname == target_host
    except Exception:  # noqa
        return False


def _crawl(client, base_url, findings, tasks, jid, max_pages=10):
    """Crawl same-host pages starting at the base URL; collect forms + params."""
    parsed = urlparse(base_url)
    target = parsed.hostname or ""
    visited = []
    queue = [base_url]
    form_endpoints = []
    seen = set()
    while queue and len(visited) < max_pages:
        u = queue.pop(0)
        if u in seen:
            continue
        seen.add(u)
        try:
            r = client.get(u, timeout=DEFAULT_TIMEOUT, follow_redirects=True)
        except Exception:  # noqa
            continue
        if r is None or r.status_code >= 400:
            continue
        visited.append(str(r.url))
        text = r.text or ""
        for fm in re.finditer(r"<form\b[^>]*>", text, re.I):
            fm_tag = fm.group(0)
            action = re.search(r'action=["\']([^"\']+)', fm_tag, re.I)
            method = re.search(r'method=["\']([^"\']+)', fm_tag, re.I)
            act = action.group(1) if action else (u if r.url else "/")
            if not act.startswith("http"):
                act = urljoin_r(str(r.url), act)
            if act and _same_host(act, target):
                page_tail = text[fm.end():]
                fields = re.findall(r'name=["\']([^"\']+)', page_tail[:2000], re.I)
                form_endpoints.append({"url": act,
                                       "method": (method.group(1).upper() if method else "GET"),
                                       "source": u,
                                       "fields": fields})
        for m in re.finditer(r'<a[^>]*href=["\']([^"\']+)', text, re.I):
            href = m.group(1)
            if href.startswith(("mailto:", "tel:", "javascript:", "#")):
                continue
            if not href.startswith("http"):
                href = urljoin_r(str(r.url), href)
            if _same_host(href, target) and "?" in href and urlparse(href).hostname:
                if href not in [f["url"] for f in form_endpoints]:
                    form_endpoints.append({"url": href, "method": "GET",
                                           "source": u, "fields": []})
            if _same_host(href, target) and "?" not in href:
                if href not in seen and len(queue) < max_pages:
                    queue.append(href)
    if visited:
        _log(tasks, jid, f"  Crawled {len(visited)} page(s) same-host: {', '.join(visited[:6])}"
             + (" ..." if len(visited) > 6 else ""))
    if form_endpoints:
        uniq = []
        for fe in form_endpoints:
            if fe not in uniq:
                uniq.append(fe)
        _log(tasks, jid, f"  Found {len(uniq)} form(s) across crawled pages.")
        _add(findings, "Information", f"{len(uniq)} form(s) discovered",
             "Form endpoints collected for parameter testing.", url=base_url)
    return form_endpoints


def urljoin_r(base, url):
    from urllib.parse import urljoin
    return urljoin(base, url)


def _probe_paths(client, base_url, paths, findings, tasks, jid, title="paths"):
    """Probe a list of paths; report interesting responses."""
    parsed = urlparse(base_url)
    hits = []
    for p in paths:
        if not p:
            continue
        p = str(p)
        if "://" in p:
            pp = urlparse(p)
            p = pp.path + (("?" + pp.query) if pp.query else "")
            if not p:
                continue
        r = _probe(client, base_url, p if p.startswith("/") else "/" + p, follow=False)
        if r is None:
            continue
        code = r.status_code
        body = (r.text or "")[:300]
        lower_body = body.lower()
        ct = (r.headers.get("content-type") or "").lower()
        interesting = False
        if code == 200 and p == "/robots.txt" and "disallow" in lower_body:
            interesting = True
        elif p in ("/.git/config", "/.git/HEAD") and code in (200, 403) and ("[core]" in body or "ref:" in body):
            _add(findings, "Information Disclosure", f"Exposed .git repository ({p})",
                 f"HTTP {code} - git metadata is publicly readable.", str(r.url))
            interesting = True
        elif p.startswith("/.env") and code == 200 and "=" in body and "APP" in body.upper():
            _add(findings, "Information Disclosure", f"Exposed environment file {p}",
                 f"HTTP {code} - secrets publicly readable.", str(r.url))
            interesting = True
        elif p in ("/phpinfo.php", "/server-status", "/server-info", "/info.php", "/test.php"):
            if code == 200 and ("phpinfo" in lower_body or "server" in lower_body or "php version" in lower_body):
                _add(findings, "Information Disclosure", f"Exposed sensitive page {p}",
                     f"HTTP {code} - runtime info is public.", str(r.url))
                interesting = True
        elif p.endswith((".zip", ".sql", ".bak", ".tar.gz", ".gz", ".old", ".save")) and code == 200 and len(r.content) > 500:
            _add(findings, "Information Disclosure", f"Suspicious backup file: {p}",
                 f"HTTP {code} with {len(r.content)} bytes - review for secrets.", str(r.url))
            interesting = True
        elif p in ("/.ssh/id_rsa", "/.aws/credentials", "/.npmrc", "/.pypirc", "/.docker/config.json"):
            if code == 200 and len(r.content) > 20 and not ct.startswith("text/html"):
                _add(findings, "Information Disclosure", f"Exposed credentials file {p}",
                     f"HTTP {code} - sensitive keys publicly readable.", str(r.url))
                interesting = True
        elif p in ("/swagger.json", "/swagger.yaml", "/openapi.json", "/api-docs"):
            if code == 200 and (ct.startswith("application/json") or "swagger" in lower_body or "openapi" in lower_body):
                _add(findings, "Information Disclosure", f"API documentation exposed {p}",
                     f"HTTP {code} - may reveal endpoints.", str(r.url))
                interesting = True
        elif p == "/graphql" and code == 200 and ("graphql" in lower_body or ct.startswith("application/json")):
            _add(findings, "Information Disclosure", "GraphQL endpoint exposed", f"HTTP {code}.", str(r.url))
            interesting = True
        elif p.startswith("/actuator") and code == 200:
            _add(findings, "Information Disclosure", f"Spring Actuator exposed {p}",
                 f"HTTP {code} - sensitive management endpoints public.", str(r.url))
            interesting = True
        elif p == "/crossdomain.xml" and code == 200 and "<cross-domain-policy>" in body:
            _add(findings, "Security Configuration", "crossdomain.xml present",
                 "May allow unsafe cross-domain access.", str(r.url))
            interesting = True
        elif p == "/README.md" and code == 200 and "readme" in lower_body:
            _add(findings, "Information", "README.md exposed", "May reveal project info.", str(r.url))
            interesting = True
        if (p.endswith("/") or str(r.url).endswith("/")) and code == 200 and "index of" in lower_body:
            _add(findings, "Information Disclosure", f"Directory listing enabled: {p}", str(r.url))
            interesting = True
        if code in (200, 401, 403) and p in ("/admin/", "/wp-config.php.bak", "/web.config", "/.htaccess", "/.htpasswd"):
            if not interesting:
                _add(findings, "Information", f"Protected path responds: {p}",
                     f"HTTP {code} - review manually.", str(r.url))
                interesting = True
        if interesting:
            hits.append((p, code))
    return hits


def _admin_probe(client, base_url, findings, tasks, jid, do_creds, admin_results):
    """Locate admin/login panels; optionally test default credentials."""
    found = []
    for p in ADMIN_PATHS:
        r = _probe(client, base_url, p, follow=False)
        if r is None:
            continue
        code = r.status_code
        body = (r.text or "").lower()
        is_login = bool(re.search(r'<form|password|login|signin|user(?:name)?\b|token',
                                  body, re.I)) and "404" not in body
        is_admin = bool(re.search(r"admin|control|dashboard|manage", body, re.I)) or \
            re.search(r"(admin|dashboard|control)", p, re.I)
        if code in (200, 301, 302, 401, 403) and (is_login or is_admin or code in (401, 403)):
            found.append({"path": p, "code": code, "url": str(r.url)})
            _add(findings,
                 "Access Control" if code == 200 and is_login else "Information",
                 f"Admin/login panel found: {p}",
                 f"HTTP {code} - login surface exposed." + (
                     " Protect with MFA + rate limiting." if code == 200 and is_login else ""),
                 str(r.url))
    if found and do_creds:
        login = found[0]
        r = _probe(client, base_url, login["path"], follow=False)
        if r is not None:
            text = r.text or ""
            inputs = re.findall(r'<input\b[^>]*>', text, re.I)
            user_field = "username"
            pass_field = "password"
            for tag in inputs:
                nm = re.search(r'name=["\']([^"\']*)["\']', tag, re.I)
                tp = re.search(r'type=["\']([^"\']*)["\']', tag, re.I)
                if not nm:
                    continue
                name = nm.group(1).lower()
                typ = (tp.group(1).lower() if tp else "")
                if typ == "password" or "pass" in name:
                    if pass_field == "password":
                        pass_field = nm.group(1)
                elif typ in ("text", "email", "") or "user" in name or "login" in name or "email" in name:
                    if user_field == "username":
                        user_field = nm.group(1)
            action = re.search(r'<form[^>]*action=["\']([^"\']+)', text, re.I)
            target = login["url"]
            if action:
                act = action.group(1)
                target = urljoin_r(target, act) if not act.startswith("http") else act
            hidden = re.findall(r'<input[^>]*type=["\']hidden["\'][^>]*>', text, re.I)
            _log(tasks, jid, "  Login form fields: "
                 f"user='{user_field}', pass='{pass_field}' -> POST {target}")
            if hidden:
                _log(tasks, jid, f"  Form also carries {len(hidden)} hidden field(s); "
                                 "credential check may be inconclusive.")
            try:
                base_r = client.post(target, data={user_field: "homand__no__such__user",
                                                   pass_field: "homand__no__such__pass"},
                                     timeout=DEFAULT_TIMEOUT, follow_redirects=False)
            except Exception:  # noqa
                base_r = None
            baseline = _login_baseline(base_r) if base_r is not None else None
            ok = []
            for u, p in DEFAULT_CREDS[:10]:
                try:
                    resp = client.post(target, data={user_field: u, pass_field: p},
                                       timeout=DEFAULT_TIMEOUT, follow_redirects=False)
                    if baseline and _creds_succeeded(resp, baseline):
                        ok.append((u, p))
                except Exception:  # noqa
                    pass
                time.sleep(0.25)
            if ok:
                _add(findings, "Access Control", "Weak/default credentials accepted on login form",
                     f"Logins confirmed: {', '.join(f'{u}/{p}' for u, p in ok[:3])}.",
                     target)
                admin_results["creds"] = ok
                _log(tasks, jid, "  Default-credential check: confirmed logins: "
                     f"{', '.join(f'{u}/{p}' for u, p in ok[:5])}.")
            else:
                admin_results["creds"] = []
                _log(tasks, jid, "  Default-credential check: no weak/default logins confirmed "
                                 "(response pattern matched the failure baseline).")


def _login_baseline(resp):
    """Snapshot of a known-bad login response, used to reject false positives."""
    body = (resp.text or "").lower()
    loc = resp.headers.get("location") or ""
    markers = [m for m in ("invalid", "incorrect", "failed", "failure", "error",
                           "wrong", "denied", "locked", "not found", "try again",
                           "does not exist", "unauthorized", "bad password",
                           "invalid password", "invalid username") if m in body]
    return {
        "code": resp.status_code,
        "loc": loc.lower(),
        "markers": markers,
        "len": len(body),
        "has_form": "<form" in body and 'type="password"' in body.replace("'", '"'),
    }


def _creds_succeeded(resp, base):
    """Return True only when the login response clearly differs from the failure
    baseline in a direction that indicates a successful authentication."""
    body = (resp.text or "").lower()
    code = resp.status_code
    loc = (resp.headers.get("location") or "").lower()
    success = any(m in body for m in ("logout", "sign out", "dashboard", "welcome",
                                      "my account", "logged in", "account overview",
                                      "you are now logged"))
    new_form = "<form" in body and 'type="password"' in body.replace("'", '"')
    loc_away = bool(loc and not any(k in loc for k in ("login", "signin", "auth", "logon")))

    if code in (301, 302, 303, 307, 308):
        if base["code"] in (301, 302, 303, 307, 308):
            diff = bool(loc and loc != base["loc"])
            return bool((diff and loc_away) or (diff and success))
        return bool(loc_away or (loc and success))

    if code == 200:
        if base["markers"]:
            if any(m in body for m in base["markers"]):
                return False
            return bool(success and not new_form) or (len(body) - base["len"]) > 800
        return bool(success and not new_form)

    return False


def _http_methods(client, base_url, findings, tasks, jid):
    """OPTIONS + TRACE check."""
    try:
        r = client.request("OPTIONS", base_url, timeout=DEFAULT_TIMEOUT)
        allow = (r.headers.get("allow") or r.headers.get("access-control-allow-methods") or "")
        if allow:
            methods = [m.strip().upper() for m in allow.split(",")]
            _add(findings, "Information", f"HTTP methods allowed: {', '.join(methods)}",
                 f"Server advertises: {allow}", base_url)
            if "TRACE" in methods:
                _add(findings, "Security Configuration", "TRACE method enabled (XST risk)",
                     "Cross-Site Tracing possible; disable TRACE.", base_url)
            if "PUT" in methods or "DELETE" in methods:
                _add(findings, "Security Configuration",
                     f"Risky HTTP method enabled: {'/'.join(m for m in methods if m in ('PUT','DELETE','PATCH','OPTIONS'))}",
                     "Check access controls on state-changing methods.", base_url)
    except Exception:  # noqa
        pass


# ------------------------------------------------------------------ parameter tests
def _extract_params(url):
    parsed = urlparse(url)
    params = parse_qsl(parsed.query, keep_blank_values=True)
    out = []
    seen = set()
    for k, v in params:
        if k not in seen:
            out.append(k)
            seen.add(k)
    return out


def _build_q(url, k, payload):
    parsed = urlparse(url)
    pairs = [(p[0], p[1]) for p in parse_qsl(parsed.query, keep_blank_values=True) if p[0] != k]
    pairs.append((k, payload))
    q = urlencode(pairs)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{q}"


def _test_xss(client, method, url, k, findings, tasks, jid):
    """Reflected XSS - only reports when the literal payload survives unencoded."""
    for payload in XSS_PAYLOADS:
        try:
            r = _request(client, method, url, k, payload)
            body = r.text or ""
            if payload in body and r.status_code < 500:
                ctx = "attribute/context" if payload.startswith(('"', "'")) else "HTML"
                _add(findings, "Injection", "Reflected Cross-Site Scripting (XSS)",
                     f"Parameter `{k}` reflects `{payload[:40]}` unencoded into an "
                     f"{ctx} in the response - a browser would execute it. "
                     "Manual confirmation required.", str(r.url))
                return True
        except Exception:  # noqa
            break
    return False


def _test_sqli(client, method, url, k, findings, tasks, jid):
    """Error / boolean / time-based SQLi detection."""
    # error-based
    for payload in SQLI_ERROR_PAYLOADS:
        try:
            r = _request(client, method, url, k, payload)
            if r.status_code == 500 or SQLI_ERROR_RE.search(r.text or ""):
                _add(findings, "Injection", "Possible error-based SQL injection",
                     f"Parameter `{k}` with `{payload}` triggers an error / SQL message. "
                     "Manual confirmation required.", str(r.url))
                return "error"
        except Exception:  # noqa
            break
    # boolean-based: require TWO consistent true/false pairs to cut false positives
    try:
        pairs = [
            ("1' AND '1'='1", "1' AND '1'='2"),
            ("1 AND 1=1-- -", "1 AND 1=2-- -"),
        ]
        diffs = []
        for true_p, false_p in pairs:
            r1 = _request(client, method, url, k, true_p)
            r2 = _request(client, method, url, k, false_p)
            diffs.append(r1.status_code != r2.status_code or
                         abs(len(r1.text or "") - len(r2.text or "")) > 40)
        if all(diffs):
            _add(findings, "Injection", "Possible boolean-based blind SQLi",
                 f"Parameter `{k}`: true/false conditions consistently produce "
                 "different responses. Manual confirmation required.", url)
            return "boolean"
    except Exception:  # noqa
        pass
    # time-based
    base_t = None
    try:
        r0 = _request(client, method, url, k, None)
        base_t = r0.elapsed.total_seconds()
    except Exception:  # noqa
        base_t = None
    for db, payload in TIME_PAYLOADS:
        try:
            t0 = time.time()
            _request(client, method, url, k, f"' AND {payload}-- -", timeout=12)
            dt = time.time() - t0
            if base_t is not None and dt > max(4.0, base_t + 3.0):
                _add(findings, "Injection", f"Possible time-based blind SQLi ({db})",
                     f"Parameter `{k}` with `{payload}` delayed response by {dt:.1f}s "
                     f"(baseline {base_t:.1f}s). Manual confirmation required.", url)
                return "time"
        except Exception:  # noqa
            pass
    return None


def _test_idor(client, method, url, k, findings, tasks, jid):
    """Broken access control / IDOR: fetch the same object-reference parameter with
    different values and compare responses."""
    if not IDOR_FIELD_RE.search(k):
        return
    alt_high = "999999999999"
    alt_low = "1"
    try:
        base_r = _request(client, method, url, k, None)
        hi_r = _request(client, method, url, k, alt_high)
        lo_r = _request(client, method, url, k, alt_low)
    except Exception:  # noqa
        return
    if not (base_r and hi_r and lo_r):
        return
    if base_r.status_code == 200 and hi_r.status_code == 200:
        sim = _body_sim(hi_r, lo_r)
        if sim > 0.9:
            _add(findings, "Access Control", "Potential IDOR / broken object-level authorization",
                 f"Parameter `{k}` returns HTTP 200 with nearly identical content for "
                 f"different object references (`{alt_high}` vs `{alt_low}`, similarity "
                 f"{sim:.2f}) - object access does not appear to be authorized per reference. "
                 "Manual confirmation required.", str(hi_r.url))
        elif 0.45 < sim <= 0.9:
            _add(findings, "Access Control", "Enumerable object references (possible IDOR)",
                 f"Parameter `{k}` returns different HTTP 200 pages for different object "
                 f"references, allowing enumeration by ID. Manual confirmation required.",
                 str(hi_r.url))


def _test_ssti(client, method, url, k, findings):
    for payload, expected in SSTI_PAYLOADS:
        try:
            r = _request(client, method, url, k, payload)
            if r.status_code < 500 and expected in (r.text or ""):
                _add(findings, "Injection", "Server-side template injection (SSTI)",
                     f"Parameter `{k}` evaluated `{payload}` -> `{expected}` in response. "
                     "Manual confirmation required.", str(r.url))
                return True
        except Exception:  # noqa
            break
    return False


def _test_cmdi(client, method, url, k, findings):
    for payload, min_delay in CMDI_PAYLOADS:
        try:
            t0 = time.time()
            r = _request(client, method, url, k, payload, timeout=12)
            dt = time.time() - t0
            if min_delay and dt >= min_delay:
                _add(findings, "Injection", "Possible command injection (time-based)",
                     f"Parameter `{k}` with `{payload}` delayed response by {dt:.1f}s. "
                     "Manual confirmation required.", str(r.url))
                return True
            if "uid=" in (r.text or "") and "root" in (r.text or ""):
                _add(findings, "Injection", "Command injection (output visible)",
                     f"Parameter `{k}` executed a command and returned its output.", str(r.url))
                return True
        except Exception:  # noqa
            break
    return False


def _test_traversal(client, method, url, k, findings):
    for payload in TRAVERSAL_PAYLOADS:
        try:
            r = _request(client, method, url, k, payload)
            body = r.text or ""
            if ("root:" in body and ("/bin/bash" in body or "nologin" in body or "/usr/bin" in body)) or \
               ("root:x:0:0" in body) or \
               (r.status_code == 200 and "etc/passwd" in str(r.url) and ("root:" in body)):
                _add(findings, "Injection", "Path traversal / arbitrary file read",
                     f"Parameter `{k}` with `{payload}` returned /etc/passwd contents.",
                     str(r.url))
                return True
        except Exception:  # noqa
            break
    return False


def _test_open_redirect(client, url, findings):
    parsed = urlparse(url)
    redirect_to = "https://example.com/"
    for k in ("next", "redirect", "url", "return", "returnTo", "r", "goto", "target", "dest", "u"):
        u = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{k}={redirect_to}"
        try:
            r = client.get(u, timeout=DEFAULT_TIMEOUT, follow_redirects=False)
            loc = (r.headers.get("location") or "").lower()
            if r.status_code in (301, 302, 303, 307, 308) and "example.com" in loc:
                _add(findings, "Access Control", "Open redirect",
                     f"Parameter `{k}` redirects to an external host.", u)
                return
        except Exception:  # noqa
            return


def _test_cors(client, url, findings):
    try:
        r = client.get(url, headers={"Origin": "https://evil.example"}, timeout=DEFAULT_TIMEOUT)
        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" or "evil.example" in acao:
            if acac == "true":
                _add(findings, "Access Control", "Dangerous CORS: arbitrary origin + credentials",
                     f"Access-Control-Allow-Origin: {acao} echoes any origin with credentials.", url)
            else:
                _add(findings, "Security Configuration", "Permissive CORS configuration",
                     f"Access-Control-Allow-Origin: {acao} echoes arbitrary origins.", url)
    except Exception:  # noqa
        pass


def _test_forms_csrf(client, base, findings, url):
    if base is None:
        return
    text = base.text or ""
    form_n = len(re.findall(r"<form\b", text, re.I))
    if form_n:
        csrf_hits = re.findall(r'name=["\']?(csrf|_token|authenticity_token)["\']?',
                               text, re.I)
        if form_n and not csrf_hits:
            _add(findings, "Security Configuration", f"{form_n} form(s) without a CSRF token",
                 "State-changing forms should include an anti-CSRF token.", url)


def _analyse(findings, url, tasks, jid):
    tasks.log(jid, "\n[*] AI analysis of findings...\n")
    system = (
        "You are a professional web application security analyst for an authorized "
        "penetration test. Given the scan findings for a target, write a concise, "
        "professional assessment in plain text: group issues by category (Injection, "
        "Access Control, Information Disclosure, Security Configuration, "
        "Authentication, Information), state the 3 most important issues with a "
        "one-line fix each, and list what needs manual confirmation. Do NOT assign "
        "risk ratings (high/medium/low/critical) and do not use markdown tables or "
        "code blocks - focus on technical facts and concrete remediation."
    )
    summary = None
    try:
        engine = build_engine(config.get())
        if engine.available:
            summary = engine.generate(
                system,
                f"Target: {url}\nFindings:\n"
                + json.dumps(findings, ensure_ascii=False, indent=1))
    except Exception as e:  # noqa
        tasks.log(jid, f"  AI unavailable ({str(e)[:80]}). Using template analysis.\n")
    if not summary:
        cats = {}
        for f in findings:
            cats[f["category"]] = cats.get(f["category"], 0) + 1
        order = "".join(f"\n- {c}: {n} finding(s)" for c, n in
                        sorted(cats.items(), key=lambda kv: -kv[1]))
        summary = ("Professional assessment (template - AI was unavailable):\n"
                   f"Categories of findings:{order or '\n- none'}\n"
                   "Every finding requires manual confirmation before action. Run the "
                   "tool only against targets you are authorized to test. Fixes should "
                   "follow the category-specific guidance above.")
    return summary


# ------------------------------------------------------------------ main
def run(jid, job, tasks, params):
    url = _norm_url(params.get("url", ""))
    if not url:
        tasks.log(jid, "[!] Invalid URL.\n")
        return
    depth = str(params.get("depth") or "full").lower()
    do_creds = str(params.get("admin_brute", "false")).lower() == "true"
    do_idor = str(params.get("idor_scan", "true")).lower() != "false"
    findings = []
    parsed = urlparse(url)
    host = parsed.hostname or ""
    admin_results = {"creds": None}

    tasks.log(jid, f"[*] Web vulnerability scan: {url}\n")
    tasks.log(jid, f"[*] Depth: {depth} | default-credential check: "
                   f"{'ON' if do_creds else 'OFF'} | IDOR check: {'ON' if do_idor else 'OFF'}\n")
    tasks.log(jid, "[*] Non-destructive checks only - no payloads that modify or damage data.\n")
    try:
        client = httpx.Client(headers={"User-Agent": UA}, timeout=12,
                              follow_redirects=True, verify=False, http2=True)
    except Exception:  # h2 package missing: run over HTTP/1.1
        client = httpx.Client(headers={"User-Agent": UA}, timeout=12,
                              follow_redirects=True, verify=False)

    # --- 1. baseline request + header audit ---
    base = None
    try:
        base = client.get(url, follow_redirects=True)
        _add(findings, "Information", f"HTTP {base.status_code}",
             f"Final URL: {base.url} | Server: {base.headers.get('server', 'n/a')} | "
             f"Power: {base.headers.get('x-powered-by', 'n/a')}",
             str(base.url))
        tasks.log(jid, f"  {str(base.url)} -> {base.status_code} "
                       f"server={base.headers.get('server','')}\n")
        for hdr, (msg, sev) in HEADER_AUDIT.items():
            if hdr not in base.headers:
                _add(findings, sev, msg, f"`{hdr}` not sent by the server.", str(base.url))
        cookies = base.headers.get_list("set-cookie")
        for ck in cookies:
            if "secure" not in ck.lower():
                _add(findings, "Security Configuration", "Cookie without Secure flag",
                     ck.split(";")[0])
            if "httponly" not in ck.lower():
                _add(findings, "Security Configuration", "Cookie without HttpOnly flag",
                     ck.split(";")[0])
    except Exception as e:  # noqa
        _add(findings, "Information", "Unreachable target", str(e)[:200], url)
        tasks.log(jid, f"[!] Base request failed: {str(e)[:120]}\n")

    # --- 2. TLS ---
    if parsed.scheme == "https":
        tasks.log(jid, f"[*] TLS audit: {host}\n")
        _check_tls(host, findings)

    if base is not None:
        # --- 3. fingerprint ---
        tasks.log(jid, "[*] Technology fingerprinting...\n")
        _fingerprint(client, base, base.headers, base.text or "", findings, tasks, jid)

        # --- 4. discovery ---
        tasks.log(jid, f"[*] Probing {len(EXPOSED_PATHS)} sensitive paths...\n")
        hits = _probe_paths(client, url, EXPOSED_PATHS, findings, tasks, jid)
        if hits:
            _log(tasks, jid, f"  Interesting responses: {', '.join(f'{p} ({c})' for p, c in hits[:10])}")
        else:
            _log(tasks, jid, "  No exposed sensitive files found on common paths.")

        extra = []
        extra += _parse_robots(client, url, findings, tasks, jid)
        extra += _parse_sitemap(client, url)
        if extra:
            _log(tasks, jid, f"  robots.txt/sitemap revealed {len(extra)} additional path(s).")
            _probe_paths(client, url, extra, findings, tasks, jid)

        if depth in ("full", "deep", "brute"):
            tasks.log(jid, f"[*] Brute-forcing {len(COMMON_DIRS)} common directories/api paths...\n")
            _probe_paths(client, url, COMMON_DIRS, findings, tasks, jid)
            tasks.log(jid, f"[*] Probing {len(API_PATHS)} API endpoints...\n")
            _probe_paths(client, url, API_PATHS, findings, tasks, jid)
        else:
            tasks.log(jid, "[*] Quick mode: skipping directory/API brute force.\n")

        # --- 5. admin panel ---
        tasks.log(jid, "[*] Admin panel discovery...\n")
        _admin_probe(client, url, findings, tasks, jid, do_creds, admin_results)

        # --- 6. http methods ---
        _http_methods(client, url, findings, tasks, jid)

        # --- 7. crawl + form discovery ---
        tasks.log(jid, "[*] Crawling same-host pages for forms + parameters...\n")
        form_endpoints = _crawl(client, url, findings, tasks, jid, max_pages=10)

        # --- 8. parameter testing ---
        targets = []
        for k in _extract_params(url):
            targets.append(("GET", url, k))
        for fe in form_endpoints:
            u = fe["url"]
            for k in _extract_params(u):
                targets.append((fe["method"], u, k))
            if fe["method"] in ("GET", "POST"):
                fields = fe.get("fields") or re.findall(r'name=["\']([^"\']+)', (base.text or ""), re.I)
                for k in fields:
                    if k and len(targets) < 60:
                        targets.append((fe["method"], u, k))
        uniq_t = []
        seen_t = set()
        for t in targets:
            key = (t[0], t[1], t[2])
            if key not in seen_t:
                seen_t.add(key)
                uniq_t.append(t)
        targets = uniq_t[:50]

        if targets:
            tasks.log(jid, f"[*] Testing {len(targets)} parameter(s) for injection flaws...\n")
            for method, turl, k in targets:
                if job.get("cancel"):
                    break
                _test_xss(client, method, turl, k, findings, tasks, jid)
                _test_ssti(client, method, turl, k, findings)
                _test_cmdi(client, method, turl, k, findings)
                _test_traversal(client, method, turl, k, findings)
                _test_sqli(client, method, turl, k, findings, tasks, jid)
                if do_idor:
                    _test_idor(client, method, turl, k, findings, tasks, jid)
        else:
            tasks.log(jid, "  No query parameters or forms found to test.\n")

        # --- 9. misc passive checks on base ---
        _test_open_redirect(client, url, findings)
        _test_cors(client, url, findings)
        _test_forms_csrf(client, base, findings, url)

    # --- store findings in the Findings panel (live + saved) ---
    _emit_panel_findings(jid, job, tasks, url, findings)

    # --- AI analysis ---
    summary = _analyse(findings, url, tasks, jid)

    # --- report ---
    def cat_sort(f):
        try:
            return CATEGORY_ORDER.index(f["category"])
        except ValueError:
            return len(CATEGORY_ORDER)
    findings.sort(key=cat_sort)
    lines = ["\n", "=" * 64, f"WEB VULNERABILITY SCAN — {url}", "=" * 64]
    if not findings:
        lines.append("No findings recorded.")
    else:
        seen_cats = []
        for f in findings:
            if f["category"] not in seen_cats:
                seen_cats.append(f["category"])
                lines.append(f"\n--- {f['category'].upper()} ---")
            lines.append(f"* {f['title']}" + (f" [#{f['id']}]" if f.get("id") else ""))
            if f.get("url"):
                lines.append(f"  URL: {f['url']}")
            if f.get("detail"):
                lines.append(f"  Detail: {f['detail']}")
    lines.append("\n" + "=" * 64 + "\nPROFESSIONAL ASSESSMENT\n" + "=" * 64)
    lines.append(summary or "No analysis.")
    lines.append("\n[!] Authorized use only. Findings require manual confirmation before action.\n")
    tasks.log(jid, "\n".join(lines) + "\n")
    tasks.step(jid, "Vuln scan complete.")
