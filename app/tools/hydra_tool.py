"""Hydra online password brute-forcer wrapper (authorized use only).

The target may be given as a bare host, ``host:port``, or a full URL such as
``https://site.com/login.php``. When a full URL is supplied the host/port/scheme
are extracted automatically and, for ``http-post-form``/``http-form-post``, the
URL path is merged into the login form string if one was not provided.
"""
import os
import re
import tempfile
from urllib.parse import urlparse

from .. import config
from ..db import list_wordlists
from . import formsel
from .base import (best_password_wordlist, build_charset, check_binary, parse_custom,
                   safe_int, safe_target, stream_subprocess)

SERVICES = ["ssh", "ftp", "http-get", "http-post-form", "http-form-post", "rdp",
            "smb", "mysql", "postgres", "telnet", "vnc", "pop3", "imap",
            "smtp", "snmp", "ldap2", "mssql", "oracle-listener"]

FORM_SERVICES = {"http-post-form", "http-form-post"}
HTTP_SERVICES = {"http-post-form", "http-form-post", "http-get"}

# map of hydra module overrides for https targets
_HTTPS_MODULE = {"http-post-form": "https-post-form",
                 "http-form-post": "https-form-post",
                 "http-get": "https-get"}


def available():
    from .base import which
    return which("hydra")


def _wordlist_path(wl_id=None):
    path = best_password_wordlist(wl_id)
    if path:
        return path
    # No stored wordlist chosen - prefer a real password list over subdomains.
    for cand in ("rockyou.txt", "password.txt", "common.txt", "demo_passwords.txt"):
        p = config.WORDLIST_DIR / cand
        if p.exists():
            return str(p)
    p = config.BUILTIN_WORDLIST_DIR / "demo_passwords.txt"
    if p.exists():
        return str(p)
    return str(config.BUILTIN_WORDLIST_DIR / "subdomains.txt")


def _parse_target(raw):
    """Split a target into (scheme, host, port, path).

    Accepts ``host``, ``host:port``, or a full URL. Returns the port only when it
    differs from the scheme default, and the path only when a full URL was given.
    """
    raw = str(raw or "").strip()
    scheme, host, port, path = "http", raw, "", ""
    if "://" in raw:
        try:
            u = urlparse(raw)
            scheme = (u.scheme or "http").lower()
            host = u.hostname or ""
            port = u.port if u.port else ""
            path = u.path or ""
        except Exception:  # noqa
            host = raw
    else:
        if ":" in raw and raw.count(":") == 1:
            host, _, p = raw.rpartition(":")
            if p.isdigit():
                port = p
    if scheme not in ("http", "https"):
        scheme = "http"
    return scheme, host, str(port or ""), path


def _form_path_merge(form, url_path):
    """If a login form string exists but has no path, graft the URL path on.

    The form string looks like ``/login.php:user=^USER^&pass=^PASS^:F=bad``.
    """
    if not form:
        return form
    if url_path and url_path.strip("/") and not form.startswith("/"):
        return url_path + ":" + form
    return form


def _append_failures(form, failures):
    """Append several ``:F=`` failure-marker conditions to a hydra form string.

    Hydra treats a login as failed when *any* of the ``F=`` markers appears in
    the response, so multiple error texts make detection far more robust:
    ``/login.php:user=^USER^&pass=^PASS^:F=Invalid:F=Login failed``.
    """
    conds = [f.strip() for f in re.split(r"[\n;,]+", str(failures or "")) if f.strip()]
    if not conds or not form:
        return form
    segs = form.split(":")
    data_idx = None
    for i, s in enumerate(segs):
        if "^USER^" in s or "^PASS^" in s:
            data_idx = i
            break
    existing = set()
    if data_idx is not None:
        for c in segs[data_idx + 1:]:
            if c[:2] in ("F=", "S="):
                existing.add(c[2:])
    add = [f for f in conds if f not in existing]
    if not add:
        return form
    if data_idx is None:
        return form + "".join(f":F={f}" for f in add)
    body = segs[:data_idx + 1]
    tail = segs[data_idx + 1:]
    return ":".join(body + tail + [f"F={f}" for f in add])


def _auto_form(url):
    """Best-effort: build a http-post-form string from the login page itself."""
    try:
        html, forms, final = formsel.analyze(url, timeout=12)
    except Exception as e:  # noqa
        return None, f"auto-detection failed: {e}"
    if not forms:
        return None, "no <form> found on the page"
    for f in forms:
        inputs = f.get("inputs") or []
        pass_field = next((i["name"] for i in inputs
                           if i["type"] == "password" and i["name"]), None)
        user_field = next((i["name"] for i in inputs
                           if i["type"] in ("text", "email", "") and i["name"]), None)
        if not pass_field or not user_field:
            continue
        action = f.get("action") or ""
        path = action
        if action and action.startswith("http"):
            path = urlparse(action).path or "/"
        elif not action:
            path = urlparse(url).path or "/"
        return f"{path}:{user_field}=^USER^&{pass_field}=^PASS^", None
    return None, "login form not recognised (use the visual picker)"


_CSRF_FIELDS = ("csrfmiddlewaretoken", "_token", "csrf_token", "csrf",
                "authenticity_token", "__requestverificationtoken", "xsrf-token",
                "xsrf_token", "token")


def _extract_csrf(page):
    """Best-effort CSRF token extraction from a login page. Returns (name, value)."""
    for tag in re.findall(r"<input[^>]+>", page or "", re.I):
        nm = re.search(r'name=["\']([^"\']+)["\']', tag)
        if not nm:
            continue
        name = nm.group(1).lower()
        if "csrf" in name or name in _CSRF_FIELDS or "token" in name:
            val = re.search(r'value=["\']([^"\']*)["\']', tag)
            return nm.group(1), (val.group(1) if val else "")
    return None, None


def _probe_failure_text(url, form):
    """Confirm hydra's F= marker against a real failed login.

    Uses a cookie-keeping session: warms up with a GET (collects session cookie +
    CSRF token), then POSTs a deliberately bad login, FOLLOWS redirects (many apps
    redirect back to the login page on failure) and searches for the marker in
    every response body along the way.

    Returns (marker, warning_or_None, confirmed).
    """
    import httpx
    from ..modules.name_search import UA

    segs = form.split(":")
    fields = None
    for s in segs:
        if "^USER^" in s and "^PASS^" in s:
            m = re.match(r"^([^=]+)=[^&]*\^USER\^&([^=]+)=[^&]*\^PASS\^", s)
            if m:
                fields = (m.group(1), m.group(2))
    if not fields:
        return None, "form does not contain ^USER^/^PASS^ fields - cannot verify the failure marker", False

    if form.startswith("/"):
        path = segs[0].split("?")[0]
        u = urlparse(url)
        endpoint = f"{u.scheme}://{u.netloc}{path}"
    else:
        endpoint = url

    data = {fields[0]: "__hydra_probe_invalid_user__", fields[1]: "__hydra_probe_invalid_pass__"}
    bodies = []
    redirects = False
    try:
        with httpx.Client(headers={"User-Agent": UA}, timeout=12,
                          follow_redirects=True) as client:
            # warm up: fetch the login page to grab session cookie + CSRF token
            try:
                warm = client.get(endpoint)
                csrf_name, csrf_val = _extract_csrf(warm.text)
                if csrf_name:
                    data[csrf_name] = csrf_val
            except Exception:  # noqa
                pass
            resp = client.post(endpoint, data=data)
            redirects = bool(resp.history)
            bodies = [r.text or "" for r in resp.history] + [resp.text or ""]
    except Exception as e:  # noqa
        return None, f"could not probe the login endpoint: {e}", False, False

    redirect_note = (" This app redirects after login attempts, so a successful login "
                     "probably responds with a 3xx redirect too. Hydra only counts those "
                     "as success when the form has a `2=` option - add `:2=` before the "
                     "F= marker if you expect to see correct passwords." if redirects else "")
    full = "\n".join(bodies)

    def _find(marker):
        return any(marker in b for b in bodies)

    for c in segs[2:]:
        if c.startswith("F="):
            marker = c[2:].strip()
            if _find(marker):
                return marker, None, True, redirect_note
            return marker, (f"configured failure marker '{marker}' was NOT found in a "
                            "failed login response - hydra may report false positives. "
                            "Add the real error text via 'failure texts'."), False, redirects

    # Auto-derive a marker that is a contiguous substring of the RAW response body
    # (that is exactly what hydra searches). A phrase built from tag-stripped text
    # often spans HTML tags and can never match, so we also fall back to a single
    # distinctive keyword that provably occurs in the raw body.
    text = re.sub(r"<script.*?</script>", " ", full, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    for kw in ("invalid username or password", "invalid password", "invalid username",
               "incorrect password", "incorrect username", "login failed", "login error",
               "authentication failed", "access denied", "invalid", "incorrect", "failed",
               "wrong", "denied", "forbidden", "not found", "no such", "try again",
               "unknown user", "error"):
        if kw in text.lower():
            idx = text.lower().find(kw)
            start = max(0, idx - 15)
            seg = text[start:idx + len(kw) + 20].strip()
            if seg and ":" not in seg and "\n" not in seg and seg in full:
                return seg, None, True, redirect_note
            bi = full.lower().find(kw)
            if bi >= 0:
                return full[bi:bi + len(kw)], None, True, redirect_note
    return None, ("could not auto-detect the failure message. Supply it via the "
                  "'failure texts' field so hydra does not report false positives."), False, redirects


_FOUND_RE = re.compile(
    r"\[(\d+)\]\[([a-z0-9_\-]+)\]\s+host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(\S+)")


def _parse_hydra_out(path):
    """Parse hydra ``-o`` output for ``login: X password: Y`` pairs."""
    found = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = _FOUND_RE.search(line)
                if m:
                    found.append((m.group(4), m.group(5)))
    except Exception:  # noqa
        pass
    return found


def _text_sim(a, b):
    """Rough HTML text similarity (0..1) ignoring whitespace/case."""
    wa = set(re.findall(r"[a-z0-9]{4,}", (a or "").lower() or " "))
    wb = set(re.findall(r"[a-z0-9]{4,}", (b or "").lower() or " "))
    if not wa and not wb:
        return 1.0
    return len(wa & wb) / max(1, len(wa | wb))


def _verify_creds(url, form, user, password):
    """Re-test a hydra-found (user, password) against the real login endpoint.

    Uses a cookie-keeping, CSRF-aware session and compares the response to a
    guaranteed-bad login, so client-side-only logins (which answer identically
    for every password) are exposed as false positives. Returns:
      (True, note)   - the server clearly authenticated the pair
      (False, note)  - the server answered the same as for a wrong password
      (None, note)   - could not be verified (network / parse errors)
    """
    import httpx
    from ..modules.name_search import UA

    segs = form.split(":")
    fields = None
    for s in segs:
        if "^USER^" in s and "^PASS^" in s:
            m = re.match(r"^([^=]+)=[^&]*\^USER\^&([^=]+)=[^&]*\^PASS\^", s)
            if m:
                fields = (m.group(1), m.group(2))
    if not fields:
        return None, "form string lacks ^USER^/^PASS^ fields"
    if form.startswith("/"):
        path = segs[0].split("?")[0]
        u = urlparse(url)
        endpoint = f"{u.scheme}://{u.netloc}{path}"
    else:
        endpoint = url
    markers = [c[2:] for c in segs[2:] if c.startswith("F=")]

    def attempt(usr, pwd):
        data = {fields[0]: usr, fields[1]: pwd}
        with httpx.Client(headers={"User-Agent": UA}, timeout=15,
                          follow_redirects=True) as client:
            try:
                warm = client.get(endpoint)
                csrf_name, csrf_val = _extract_csrf(warm.text)
                if csrf_name:
                    data[csrf_name] = csrf_val
            except Exception:  # noqa
                pass
            resp = client.post(endpoint, data=data)
            text = "\n".join(r.text or "" for r in resp.history) + "\n" + (resp.text or "")
            return resp.status_code, resp.url.path, text

    try:
        bad_st, bad_path, bad_text = attempt("__homand_bad_user__", "__homand_bad_pw__")
        bad_st2, bad_path2, bad_text2 = attempt("__homand_bad_user2__", "__homand_bad_pw2__")
    except Exception as e:  # noqa
        return None, f"could not establish a failed-login baseline: {e}"
    try:
        st, path, text = attempt(user, password)
    except Exception as e:  # noqa
        return None, f"could not probe the login endpoint: {e}"

    for m in markers:
        if m and m in text:
            return False, f"response still shows the failure marker '{m}'"
    if path != bad_path:
        return True, f"redirects to '{path}' (a failed login redirects to '{bad_path}')"
    if st != bad_st and st != bad_st2:
        return True, f"HTTP {bad_st}/{bad_st2} on failed login vs HTTP {st} for this pair"
    if any(w in text.lower() for w in ("welcome", "success", "dashboard", "logged in",
                                       "logout", "profile", "signed in")):
        return True, "response contains a success indicator"
    # Only reject when the server answered (essentially) the failed-login page.
    # Two independent bad baselines capture per-request noise (CSRF tokens,
    # timestamps), so a real login differs from both and is confirmed.
    baselines = [b for b in (bad_text, bad_text2) if b]
    if baselines and all(_text_sim(text, b) >= 0.95 for b in baselines):
        return False, ("the server answered the same page as for a wrong password - "
                       "the login looks client-side only (no server-side check)")
    return True, "the response differs from a failed login (confirmed)"


def _report_found(jid, tasks, out_path, service, form, url):
    """Log hydra's found pairs, then verify them for form logins.

    Protocol services (ssh/ftp/mysql/...) are accepted as-is - hydra only reports
    those after a real authentication handshake. Form logins are re-tested against
    the real endpoint because a client-side-only page makes hydra report the very
    first password as "found".
    """
    found = _parse_hydra_out(out_path)
    if not found:
        return
    for user, pwd in found:
        tasks.log(jid, f"[+] Hydra reports: {user} : {pwd}\n")
    if service not in FORM_SERVICES or not url or not form:
        return
    tasks.log(jid, "\n[*] Verifying reported logins against the real endpoint...\n")
    for user, pwd in found:
        ok, note = _verify_creds(url, form, user, pwd)
        if ok:
            tasks.log(jid, f"[+] VERIFIED login: {user} : {pwd}  ({note})\n")
        elif ok is None:
            tasks.log(jid, f"[?] Could not verify {user} : {pwd} - {note}\n")
        else:
            tasks.log(jid, f"[-] REJECTED false positive: {user} : {pwd} - {note}\n")
    tasks.log(jid, "[*] Only VERIFIED pairs are real logins. A rejected pair is usually caused by "
                   "a client-side-only login page or a wrong F= marker.\n")


def run(jid, job, tasks, params):
    binary = check_binary("hydra", jid, tasks)
    if not binary:
        return
    scheme, host, port, url_path = _parse_target(params.get("target", ""))
    host = safe_target(host, r"[A-Za-z0-9.:\-\[\]]")
    if not host:
        tasks.log(jid, "[!] Missing target host (IP or hostname).\n")
        return
    service = safe_target(params.get("service", "ssh"), r"[a-z0-9\-_]+")
    raw_target = str(params.get("target") or "").strip()
    if service not in FORM_SERVICES and raw_target.startswith(("http://", "https://")):
        tasks.log(jid, f"[*] Target is a web URL but service was '{service}' - "
                       "switching to http-post-form automatically.\n")
        service = "http-post-form"
    login = safe_target(params.get("login", ""), r"[A-Za-z0-9._\-@+!%$&=]")
    wl = _wordlist_path(params.get("wordlist_id"))
    userlist = _wordlist_path(params.get("userlist_id")) if params.get("userlist_id") else None
    form = params.get("form") or ""
    threads = safe_int(params.get("threads"), 8, 1, 64)

    pw_mode = params.get("pw_mode") or "wordlist"
    brute = pw_mode == "brute"
    charset = build_charset(params) if brute else ""
    if brute:
        if not charset:
            tasks.log(jid, "[!] Brute-force mode needs at least one character group selected "
                           "(lowercase, uppercase, digits, symbols or custom characters).\n")
            return
        min_len = safe_int(params.get("min_len"), 4, 1, 32)
        max_len = safe_int(params.get("max_len"), 8, 1, 32)
        if max_len < min_len:
            max_len = min_len

    if service in FORM_SERVICES and not form:
        base = f"{scheme}://{host}"
        if port and int(port) not in (80, 443):
            base += f":{port}"
        base += url_path or "/"
        form, err = _auto_form(base)
        if form:
            marker, warn, confirmed, note = _probe_failure_text(base, form)
            if confirmed:
                if ":F=" not in form and not params.get("failure_texts"):
                    form += f":F={marker}"
                tasks.log(jid, f"[*] Auto-detected login form with failure marker '{marker}'.\n")
                if note:
                    tasks.log(jid, f"[!]{note}\n")
            else:
                tasks.log(jid, f"[!] Auto-detection warning: {warn}\n")
                return
        else:
            tasks.log(jid, f"[!] Could not auto-build the login form string ({err}). "
                           "Use the visual login-form picker, or pass the form string "
                           "explicitly (e.g. /login.php:user=^USER^&pass=^PASS^:F=bad).\n")
            return
    form = safe_target(form, r"[A-Za-z0-9._:/?=&%+^~\- ,@\[\]]")

    # pick the module: https targets use the https-* variants
    module = service
    if scheme == "https" and service in _HTTPS_MODULE:
        module = _HTTPS_MODULE[service]

    tasks.log(jid, f"[*] Hydra brute-force: {host} (service {module})\n")
    tasks.log(jid, "[*] AUTHORIZED USE ONLY - only attack login portals you own or have permission to test.\n")
    if brute:
        total_combos = sum(len(charset) ** n for n in range(min_len, max_len + 1))
        tasks.log(jid, f"[*] Password generation: brute-force charset '{charset}' "
                       f"(length {min_len}-{max_len}, {total_combos:,} total passwords)\n")
    else:
        tasks.log(jid, f"[*] Password wordlist: {wl}\n")

    if service in FORM_SERVICES:
        if not form:
            tasks.log(jid, "[!] http-post-form needs the login form string "
                           "e.g. /login.php:username=^USER^&password=^PASS^:F=Invalid. "
                           "Use the visual login-form picker to generate it.\n")
            return
        form = _append_failures(form, params.get("failure_texts"))
        form = safe_target(form, r"[A-Za-z0-9._:/?=&%+^~\- ,@\[\]\"']")
        tasks.log(jid, f"[*] Login form: {form}\n")
        probe_url = f"{scheme}://{host}"
        if port and int(port) not in (80, 443):
            probe_url += f":{port}"
        probe_url += url_path or "/"
        marker, warn, confirmed, note = _probe_failure_text(probe_url, form)
        explicit = bool(params.get("failure_texts")) or ":F=" in form
        if not confirmed:
            if explicit and not params.get("skip_marker_check"):
                tasks.log(jid, f"[!] Failure-marker check: {warn}\n"
                               f"    You provided the marker explicitly, so continuing anyway.\n"
                               f"    If hydra still reports false-positive passwords, fix the "
                               f"marker text to match the real error message.\n")
            elif params.get("skip_marker_check"):
                tasks.log(jid, "[*] Failure-marker check skipped (per your request).\n")
            else:
                tasks.log(jid, f"[!] Failure-marker check: {warn}\n"
                               "    Cancelling to avoid false-positive passwords.\n")
                return
        elif note:
            tasks.log(jid, f"[!]{note}\n")
        if confirmed and ":F=" not in form and not params.get("failure_texts"):
            form += f":F={marker}"
            tasks.log(jid, f"[*] Auto-applied failure marker '{marker}'.\n")
            tasks.log(jid, f"[*] Login form: {form}\n")

    cmd = [binary, "-t", str(threads), "-f", "-I"]
    if params.get("show_attempts"):
        tasks.log(jid, "[*] Showing every password attempt (may flood the log on large spaces).\n")
        cmd += ["-V"]
    if params.get("custom_args"):
        cmd += parse_custom(params.get("custom_args"))
    if userlist:
        tasks.log(jid, f"[*] Username wordlist: {userlist}\n")
        cmd += ["-L", userlist]
    elif login:
        cmd += ["-l", login]
    else:
        tasks.log(jid, "[!] No username or user wordlist given - using -l root.\n")
        cmd += ["-l", "root"]
    if brute:
        cmd += ["-x", f"{min_len}:{max_len}:{charset}", "-y"]
    else:
        cmd += ["-P", wl]
    if port and int(port) not in (80, 443):
        cmd += ["-s", port]
    cmd += [host, module]
    if service in FORM_SERVICES:
        cmd.append(_form_path_merge(form, url_path))

    out_fd, out_path = tempfile.mkstemp(prefix="homand_hydra_", suffix=".txt")
    os.close(out_fd)
    try:
        cmd += ["-o", out_path]
        tasks.log(jid, "[*] Running: " + " ".join(cmd) + "\n")
        stream_subprocess(jid, job, tasks, cmd)
        _report_found(jid, tasks, out_path, service, form,
                      probe_url if service in FORM_SERVICES else None)
    finally:
        try:
            os.unlink(out_path)
        except OSError:  # noqa
            pass
    tasks.log(jid, "\n[!] Authorized use only.\n")
    tasks.step(jid, "Hydra finished.")
