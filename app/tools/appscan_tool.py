"""App binary analyzer: APK, Windows EXE/DLL (PE), ELF, Mach-O and generic files.

Runs fully in Python (no external tools needed) and reports real weaknesses as
findings: Android manifest misconfigurations, exported components, hardcoded
secrets, cleartext URLs, weak crypto, WebView bridges, missing PE hardening
(ASLR/DEP), packing, suspicious imported APIs, missing ELF mitigations and
embedded command strings.

Params:
    url  - download URL of the app file (for example a .apk or .exe found on a site)
    file - name of an already downloaded / uploaded file in data/downloads or data/uploads
"""
import hashlib
import math
import re
import struct
import subprocess
import zipfile
from pathlib import Path
from urllib.parse import unquote, urlparse

import httpx

from .. import config, findings as findings_mod
from . import base, secrets

UA = "Mozilla/5.0 (compatible; Homand-AppScan/1.0; authorized security testing)"
DOWNLOAD_DIR = config.DATA_DIR / "downloads"
DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR = config.UPLOAD_DIR
MAX_DOWNLOAD_MB = 80

DANGEROUS_PERMS = {
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG", "android.permission.CALL_PHONE", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO", "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_PHONE_STATE", "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.PACKAGE_USAGE_STATS", "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.READ_CALENDAR",
    "android.permission.BODY_SENSORS", "android.permission.GET_ACCOUNTS",
}

SUSPICIOUS_APIS = [
    ("Process injection APIs", ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                                 "QueueUserAPC", "NtUnmapViewOfSection", "SetThreadContext"], "high", "CWE-653",
     "The executable imports Windows APIs commonly used to inject code into another process (allocate memory in a remote process, write code and start a remote thread).",
     "Malware and red-team loaders use these APIs to run code inside trusted processes (evasion, persistence, credential theft)."),
    ("Keylogging / hooking APIs", ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState"], "high", "CWE-200",
     "The executable imports keyboard hooking APIs that can record keystrokes or intercept input in other programs.",
     "An attacker can capture passwords and sensitive input typed by the user."),
    ("Downloader / network APIs", ["URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
                                    "InternetReadFile", "WinHttpOpen", "WinHttpConnect"], "medium", "CWE-494",
     "The executable imports APIs that download files from the Internet at runtime.",
     "An attacker can deliver a second-stage payload or fetch instructions after the program is installed."),
    ("Registry persistence APIs", ["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW"], "low", "CWE-506",
     "The executable can write to the Windows registry (common way to persist after reboot).",
     "An attacker can keep code running after reboot and survive cleanup attempts."),
    ("Cryptographic APIs", ["CryptEncrypt", "CryptGenKey", "CryptAcquireContextA", "CryptAcquireContextW"], "low", "CWE-311",
     "The executable uses Windows crypto APIs to encrypt data.",
     "In ransomware or info-stealers this is used to lock or hide stolen data; in legitimate apps it protects data."),
    ("Anti-debugging APIs", ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"], "low", "CWE-693",
     "The executable checks whether a debugger is attached.",
     "Malware uses this to hide its behaviour from analysts; legitimate software rarely needs it."),
    ("Command execution APIs", ["CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "WinExec"], "low", "CWE-114",
     "The executable can start other programs or shell commands.",
     "An attacker can run system commands with the privileges of the user."),
]

CMD_LINE_RE = re.compile(
    r"(?i)(powershell(?:\.exe)?\s+(?:-\w+\s+)*-e(?:nc(?:odedcommand)?)?\b|cmd(?:\.exe)?\s+/c\b|"
    r"wscript(?:\.exe)?\b|cscript(?:\.exe)?\b|bitsadmin\b|certutil(?:\.exe)?\s+-urlcache|"
    r"schtasks(?:\.exe)?\s+/create|reg\s+add\b|vssadmin\s+delete|net\s+user\s+\S+\s+\S+\s+/add)")

EICAR = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


def available():
    return True


def _truthy(v):
    if isinstance(v, bool):
        return v
    return str(v or "").strip().lower() in ("1", "true", "yes", "on")


def safe_filename(name, default="download.bin"):
    name = Path(str(name or "")).name
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._") or default
    return name[:120]


# ------------------------------------------------------------------ download
def download(jid, job, tasks, url, max_mb=MAX_DOWNLOAD_MB):
    """Download a file to data/downloads with a size cap. Returns (path, error)."""
    url = str(url or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        return None, "not an http(s) URL"
    try:
        parsed = urlparse(url)
        name = safe_filename(unquote(Path(parsed.path).name) or parsed.netloc + "_download.bin")
    except Exception:  # noqa
        name = "download.bin"
    path = DOWNLOAD_DIR / name
    tasks.log(jid, f"[*] Downloading {url}\n")
    try:
        with httpx.Client(follow_redirects=True, timeout=30, verify=False, headers={"User-Agent": UA}) as client:
            with client.stream("GET", url) as r:
                if r.status_code != 200:
                    return None, f"HTTP {r.status_code}"
                cd = r.headers.get("content-disposition", "")
                m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', cd)
                if m:
                    name = safe_filename(unquote(m.group(1)))
                    path = DOWNLOAD_DIR / name
                tmp = path.with_suffix(path.suffix + ".part")
                total = 0
                cap = max_mb * 1024 * 1024
                with open(tmp, "wb") as fh:
                    for chunk in r.iter_bytes(65536):
                        if job.get("cancel"):
                            fh.close()
                            tmp.unlink(missing_ok=True)
                            return None, "cancelled"
                        total += len(chunk)
                        if total > cap:
                            fh.close()
                            tmp.unlink(missing_ok=True)
                            return None, f"file is larger than the {max_mb} MB limit"
                        fh.write(chunk)
                tmp.replace(path)
        tasks.log(jid, f"[+] Downloaded {total / 1024 / 1024:.2f} MB -> data/downloads/{path.name}\n")
        return path, ""
    except Exception as e:  # noqa
        return None, str(e)


# ------------------------------------------------------------------ helpers
def _entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def extract_strings(data, minlen=5, limit=40000):
    out, seen = [], set()
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
        s = m.group().decode("latin-1", "ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                return out
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen, data):
        s = m.group().decode("utf-16le", "ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                return out
    return out


def _mask(v):
    v = str(v)
    return v[:10] + "..." + v[-4:] if len(v) > 14 else v[:4] + "..."


def _is_true(v):
    return v is True or str(v).strip().lower() == "true"


def _fmt_ts(ts):
    try:
        from datetime import datetime, timezone
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:  # noqa
        return "unknown"


# ------------------------------------------------------------------ PE parser
def parse_pe(data):
    try:
        if data[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        machine, nsec, ts, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        is64 = magic == 0x20B
        dll_chars = struct.unpack_from("<H", data, opt + 70)[0]
        subsystem = struct.unpack_from("<H", data, opt + 68)[0]
        dd_off = opt + (112 if is64 else 96)
        dd_count = struct.unpack_from("<I", data, dd_off - 4)[0]
        sec_off = opt + opt_size
        sections = []
        for i in range(min(nsec, 96)):
            b = sec_off + i * 40
            if b + 40 > len(data):
                break
            name = data[b:b + 8].rstrip(b"\x00").decode("latin-1", "ignore")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, b + 8)
            sections.append((name, vsize, vaddr, rawsize, rawptr))

        def r2o(rva):
            for _n, vsize, vaddr, rawsize, rawptr in sections:
                if vaddr <= rva < vaddr + max(vsize, rawsize):
                    off = rawptr + (rva - vaddr)
                    return off if 0 <= off < len(data) else None
            return None

        imports = {}
        try:
            if dd_count > 1:
                imp_rva, _imp_size = struct.unpack_from("<II", data, dd_off + 8)
                off = r2o(imp_rva) if imp_rva else None
                count = 0
                while off and off + 20 <= len(data) and count < 200:
                    ilt, _ts, _fwd, name_rva, iat = struct.unpack_from("<IIIII", data, off)
                    if not (ilt or name_rva or iat):
                        break
                    noff = r2o(name_rva) if name_rva else None
                    dll = data[noff:noff + 64].split(b"\x00")[0].decode("latin-1", "ignore") if noff else "?"
                    funcs = []
                    thunk = r2o(ilt or iat) if (ilt or iat) else None
                    step = 8 if is64 else 4
                    n = 0
                    while thunk and thunk + step <= len(data) and n < 1200:
                        val = struct.unpack_from("<Q" if is64 else "<I", data, thunk)[0]
                        if val == 0:
                            break
                        hi = (1 << 63) if is64 else (1 << 31)
                        if not (val & hi):
                            foff = r2o(val & (hi - 1))
                            if foff and foff + 2 < len(data):
                                fn = data[foff + 2:foff + 80].split(b"\x00")[0].decode("latin-1", "ignore")
                                if fn:
                                    funcs.append(fn)
                        thunk += step
                        n += 1
                    if funcs:
                        imports.setdefault(dll, []).extend(funcs)
                    off += 20
                    count += 1
        except Exception:  # noqa
            pass
        return {"machine": machine, "timestamp": ts, "is64": is64, "dll_chars": dll_chars,
                "subsystem": subsystem, "sections": sections, "imports": imports}
    except Exception:  # noqa
        return None


# ------------------------------------------------------------------ Android binary XML parser
def _len8(buf, pos):
    b = buf[pos]
    pos += 1
    if b & 0x80:
        b2 = buf[pos]
        pos += 1
        return ((b & 0x7F) << 8) | b2, pos
    return b, pos


def _len16(buf, pos):
    v = struct.unpack_from("<H", buf, pos)[0]
    pos += 2
    if v & 0x8000:
        v2 = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
        return ((v & 0x7FFF) << 16) | v2, pos
    return v, pos


def parse_axml(data):
    """Parse Android binary XML (AndroidManifest.xml). Returns (strings, elements) or (None, [])."""
    try:
        if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
            return None, []
        hsize = struct.unpack_from("<H", data, 2)[0]
        pos = hsize
        strings, elements, stack = [], [], []
        while pos + 8 <= len(data):
            ctype, chsize, csize = struct.unpack_from("<HHI", data, pos)
            if csize < 8 or pos + csize > len(data):
                break
            if ctype == 0x0001 and chsize >= 28:
                count, style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, pos + 8)
                utf8 = bool(flags & (1 << 8))
                strings = []
                if count < 200000 and pos + 28 + 4 * count <= len(data):
                    offs = struct.unpack_from("<%dI" % count, data, pos + 28)
                    for off in offs:
                        p = pos + strings_start + off
                        try:
                            if utf8:
                                _n, p = _len8(data, p)
                                blen, p = _len8(data, p)
                                s = data[p:p + blen].decode("utf-8", "replace")
                            else:
                                n, p = _len16(data, p)
                                s = data[p:p + 2 * n].decode("utf-16le", "replace")
                        except Exception:  # noqa
                            s = ""
                        strings.append(s)
            elif ctype == 0x0102 and chsize >= 16:
                ext = pos + chsize
                if ext + 20 > len(data):
                    break
                _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, ext)
                tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
                attrs = {}
                apos = ext + attr_start
                for i in range(min(attr_count, 64)):
                    ap = apos + i * (attr_size or 20)
                    if ap + 20 > len(data):
                        break
                    _ans, aname, araw, _vsize, _res0, dtype, dval = struct.unpack_from("<IIIHBBI", data, ap)
                    key = strings[aname] if 0 <= aname < len(strings) else ""
                    if araw != 0xFFFFFFFF and 0 <= araw < len(strings):
                        val = strings[araw]
                    elif dtype == 0x03 and 0 <= dval < len(strings):
                        val = strings[dval]
                    elif dtype in (0x10, 0x11):
                        val = dval
                    elif dtype == 0x12:
                        val = bool(dval)
                    elif dtype == 0x04:
                        val = struct.unpack("<f", struct.pack("<I", dval))[0]
                    else:
                        val = dval
                    if key:
                        attrs[key] = val
                el = {"tag": tag, "attrs": attrs, "children": []}
                if stack:
                    stack[-1]["children"].append(el)
                elements.append(el)
                stack.append(el)
            elif ctype == 0x0103:
                if stack:
                    stack.pop()
            pos += csize
        if not strings:
            return None, []
        return strings, elements
    except Exception:  # noqa
        return None, []


def download_dir():
    return DOWNLOAD_DIR


# ------------------------------------------------------------------ analyzers
def analyze_apk(jid, job, tasks, path, data, target, add, log):
    try:
        zf = zipfile.ZipFile(path)
    except Exception as e:  # noqa
        log(f"[!] Not a readable ZIP/APK archive: {e}\n")
        return
    names = zf.namelist()
    total_size = sum(i.file_size for i in zf.infolist())
    abis = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) > 2})
    log(f"[*] APK archive: {len(names)} entries, {total_size / 1024 / 1024:.2f} MB unpacked"
        + (f", native ABIs: {', '.join(abis)}" if abis else ", no native libraries") + "\n")

    # --- signature scheme
    v1 = [n for n in names if re.match(r"META-INF/.*\.(RSA|DSA|EC)$", n, re.I)]
    has_sig_block = b"APK Sig Block 42" in data[-2 * 1024 * 1024:]
    if not v1 and not has_sig_block:
        add(title="APK is not digitally signed", severity="high", category="App Packaging", cwe="CWE-345",
            location=path.name,
            description="The APK has no v1 (JAR) or v2/v3 APK Signature Scheme block. Android will refuse to install it on normal devices, and there is no integrity or origin guarantee, so anyone can repackage it.",
            evidence="No META-INF/*.RSA|DSA|EC entry and no 'APK Sig Block 42' block found.",
            how_to_use="Unzip the APK (unzip app.apk -d out) and list META-INF/. Check signatures with: apksigner verify --verbose --print-certs app.apk. Then modify a resource, re-zip, sign with a test key (apksigner sign --ks test.jks app.apk) and confirm the modified app installs: this proves the app can be repackaged.",
            impact="An attacker can modify the app (add malware, change the update URL, inject ads) and trick users into installing the tampered build.",
            remediation="Always sign release APKs with a protected keystore and enable APK Signature Scheme v2/v3 (apksigner sign). Distribute only through verified channels and enable Play Integrity checks.")
    elif v1 and not has_sig_block:
        add(title="APK uses only the legacy v1 signature scheme", severity="low", category="App Packaging", cwe="CWE-345",
            location=path.name,
            description="The APK is signed with the old JAR signing (v1) only. The v1 scheme does not protect the whole APK file (zip metadata can be altered: Janus-style attacks).",
            evidence=f"v1 signature files: {', '.join(v1[:4])}; no v2/v3 APK Sig Block.",
            how_to_use="Run: apksigner verify --verbose app.apk. On Android 7+ prefer v2/v3. Test tampering by changing zip metadata and re-verifying with jarsigner.",
            impact="An attacker may alter the APK structure without breaking the v1 signature and distribute a modified app.",
            remediation="Sign with apksigner and enable v2/v3 signing (default on modern build tools).")
    else:
        log(f"[+] Signature: v1={bool(v1)}, v2/v3 block={'yes' if has_sig_block else 'no'}\n")

    # --- sensitive files bundled
    for n in names:
        if re.search(r"\.(jks|keystore|p12|pfx|pem|key)$", n, re.I):
            add(title="Signing keystore or private key bundled in the APK", severity="critical", category="Hardcoded Secrets",
                cwe="CWE-321", location=n,
                description=f"The APK contains key material ({n}). If this is the app signing or an API private key, anyone who downloads the APK owns it.",
                evidence=f"Archive entry: {n}",
                how_to_use=f"Extract it: unzip {path.name} '{n}'. If it is a keystore (.jks/.keystore) try the app's package name or common passwords with keytool -list -v -keystore <file>; use the key to sign a tampered copy of the app (apksigner sign --ks <file>).",
                impact="An attacker can sign malicious updates as the legitimate developer (update hijacking) or decrypt/sign API traffic.",
                remediation="Remove keystores and private keys from the APK. Keep the signing key in a secure hardware/CI vault and rotate the leaked key.")
        elif n.lower().endswith("google-services.json"):
            add(title="Firebase configuration bundled (google-services.json)", severity="info", category="Information Disclosure",
                cwe="CWE-200", location=n,
                description="The Firebase project configuration is readable inside the APK. It exposes the project ID, API key and storage bucket, which are needed to test the Firebase backend for open rules.",
                evidence=f"Archive entry: {n}",
                how_to_use=f"Extract it: unzip {path.name} {n}. Read the 'mobilesdk_app_id' and 'current_key'. Use the Firebase project ID to test the Realtime Database (<project>.firebaseio.com/.json) and Firestore REST API for missing authentication rules (authorized test only).",
                impact="If the Firebase rules are weak, an attacker can read or overwrite user data without authentication.",
                remediation="Restrict the API key to the app package/SHA-1, enforce Firebase security rules and never store privileged Firebase credentials in the app.")
        elif re.search(r"\.(sqlite|sqlite3|db)$", n, re.I) and n.lower().startswith(("assets/", "res/")):
            add(title="Database file bundled inside the APK", severity="low", category="Information Disclosure",
                cwe="CWE-538", location=n,
                description="A database file is shipped inside the APK. It may contain pre-seeded users, hashes, tokens or configuration values.",
                evidence=f"Archive entry: {n}",
                how_to_use=f"Extract it: unzip {path.name} {n} && sqlite3 <file> '.tables' '.dump'. Look for password hashes, API keys or admin accounts.",
                impact="An attacker gets offline data (hashes, user records, internal config) without touching the backend.",
                remediation="Do not ship databases with sensitive data. If it is sample data, keep it non-sensitive.")

    # --- manifest
    app_attrs = {}
    pkg = ""
    target_sdk = None
    perms = []
    components = []
    manifest_blob = b""
    try:
        if "AndroidManifest.xml" in names:
            manifest_blob = zf.read("AndroidManifest.xml")[:8 * 1024 * 1024]
    except Exception:  # noqa
        manifest_blob = b""
    strings, elements = (None, [])
    if manifest_blob:
        strings, elements = parse_axml(manifest_blob)
    if elements:
        for el in elements:
            tag = el["tag"]
            a = el["attrs"]
            if tag == "manifest":
                pkg = str(a.get("package") or pkg)
                if not pkg and a.get("compileSdkVersion"):
                    pass
            elif tag == "uses-sdk":
                target_sdk = a.get("targetSdkVersion")
            elif tag == "application":
                app_attrs = a
            elif tag == "uses-permission":
                nm = str(a.get("name") or "")
                if nm:
                    perms.append(nm)
            elif tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                has_if = any(c["tag"] == "intent-filter" for c in el["children"])
                components.append({"tag": tag, "attrs": a, "has_if": has_if})
        log(f"[*] Manifest parsed: package={pkg or '?'}, targetSdk={target_sdk if target_sdk is not None else '?'}, "
            f"components={len(components)}, permissions={len(perms)}\n")

        def resolve(nm):
            nm = str(nm or "")
            if not nm:
                return ""
            if nm.startswith("."):
                return (pkg or "") + nm
            if "." not in nm and pkg:
                return pkg + "." + nm
            return nm

        if _is_true(app_attrs.get("debuggable")):
            add(title="Application is debuggable (android:debuggable=true)", severity="high", category="Mobile Configuration",
                cwe="CWE-489", location=f"{pkg}/AndroidManifest.xml",
                description="The release build allows a debugger to attach to the app process. Any user can attach with adb, inspect memory and run code inside the app UID.",
                evidence="AndroidManifest <application android:debuggable=\"true\">",
                how_to_use=f"Connect a test device/emulator, install the APK (adb install {path.name}) and run: adb shell run-as {pkg or '<package>'} id. Then attach with: adb jdwp / jdb or use Frida (frida -U -f {pkg or '<package>'}). You can read private app files (shared_prefs, databases) and call internal methods.",
                impact="An attacker with physical access or ADB over USB can read app data (tokens, databases), bypass paywalls/root checks and run arbitrary code in the app context.",
                remediation="Set android:debuggable=\"false\" (or omit it) in release builds; use build variants and R8/proguard; add a root/debugger check only as defense in depth.")
        if _is_true(app_attrs.get("allowBackup")):
            add(title="Application data can be backed up (android:allowBackup=true)", severity="medium", category="Mobile Configuration",
                cwe="CWE-921", location=f"{pkg}/AndroidManifest.xml",
                description="The app allows Android Backup. On devices with USB debugging enabled, an attacker can pull the app's private data with adb backup.",
                evidence="AndroidManifest <application android:allowBackup=\"true\">",
                how_to_use=f"On a test device with debugging on: adb backup -f app.ab -apk {pkg or '<package>'} then unpack the .ab file (abe / python abe or 7-zip) and read shared_prefs/, databases/, files/ for tokens, cookies, passwords and keys.",
                impact="An attacker can copy saved sessions/tokens and private user data from a device backup and reuse them on another device.",
                remediation="Set android:allowBackup=\"false\" (and android:fullBackupContent / dataExtractionRules to exclude secrets), or encrypt sensitive files with the Android Keystore.")
        if _is_true(app_attrs.get("usesCleartextTraffic")):
            add(title="Cleartext HTTP traffic is allowed (usesCleartextTraffic=true)", severity="medium", category="Network Security",
                cwe="CWE-319", location=f"{pkg}/AndroidManifest.xml",
                description="The app permits plain HTTP connections. Traffic can be read and modified by anyone on the same network.",
                evidence="AndroidManifest <application android:usesCleartextTraffic=\"true\">",
                how_to_use=f"Put a test device on a Wi-Fi you control, set a proxy (mitmproxy -p 8080) and configure the device proxy to it. Watch the app's HTTP requests and try changing responses (for example a login response or a price). Use frida-multiple-unpinning or a debuggable build if HTTPS uses pinning.",
                impact="An attacker on public Wi-Fi can steal session tokens and credentials or inject content (malicious updates, fake screens).",
                remediation="Set usesCleartextTraffic=\"false\", use HTTPS everywhere and add a network_security_config.xml that blocks cleartext.")
        # exported components
        exported_shown = 0
        for comp in components:
            a = comp["attrs"]
            exp = a.get("exported")
            exported = _is_true(exp) if exp not in (None, "") else (comp["has_if"] and (target_sdk is None or int(target_sdk if isinstance(target_sdk, int) else 31) < 31))
            if not exported:
                continue
            perm = str(a.get("permission") or "").strip()
            if perm:
                continue  # protected by a permission
            cname = resolve(a.get("name"))
            tag = comp["tag"]
            if exported_shown >= 8:
                break
            exported_shown += 1
            if tag == "provider":
                uri = str(a.get("authorities") or cname)
                how = f"On a test device: adb shell content query --uri content://{uri} ; adb shell content call --uri content://{uri} --method <method> ... (try reading each URI exposed by the provider, then try injection in the query selection)."
                impact = "Any app on the device can query or modify the content provider's data (files, tokens, databases) without permission."
            elif tag == "receiver":
                how = f"On a test device: adb shell am broadcast -n {pkg}/{cname} (add extras with --es key value). Also try from another app with an implicit intent matching the exported filter."
                impact = "Any app on the device can trigger this receiver's logic (state change, notification, background action) without permission."
            elif tag == "service":
                how = f"On a test device: adb shell am startservice -n {pkg}/{cname} or am start-foreground-service -n {pkg}/{cname}. Watch logcat (adb logcat) for the effect."
                impact = "Any app on the device can start this service and trigger privileged background behaviour."
            else:
                how = f"On a test device: adb shell am start -n {pkg}/{cname} (add extras with --es/--ez). For a login screen, check what loads before authentication; use drozer (run app.activity.start --component {pkg} {cname}) for deeper checks."
                impact = "Any app on the device can open this screen directly, potentially bypassing login (auth bypass), reading private data or triggering privileged actions."
            add(title=f"Exported Android {tag} without permission protection: {cname or '(unnamed)'}", severity="medium",
                category="Android Components", cwe="CWE-926", location=cname or (pkg + "/AndroidManifest.xml"),
                description=f"The {tag} is reachable by any application on the device (android:exported=true or has an intent-filter) and is not protected by a permission.",
                evidence=f"<{tag} android:name=\"{cname}\"" + (f" android:authorities=\"{a.get('authorities')}\"" if tag == "provider" else "") + " android:exported=\"true\">",
                how_to_use=how, impact=impact,
                remediation="Set android:exported=\"false\" for components that are not meant for other apps, require a signature-level permission (android:protectionLevel=\"signature\") or validate the caller / intent data.")
        # permissions
        dangerous = [p for p in perms if p in DANGEROUS_PERMS]
        if dangerous:
            add(title=f"App requests {len(dangerous)} dangerous permission(s)", severity="low", category="Privacy / Permissions",
                cwe="CWE-250", location=f"{pkg}/AndroidManifest.xml",
                description="Dangerous (runtime) permissions let the app access private user data and device features. Each one widens the impact if the app is malicious or compromised.",
                evidence=", ".join(dangerous[:16]),
                how_to_use=f"Check which permissions the app really needs by testing with: adb shell dumpsys package {pkg or '<package>'} | grep granted=true. On a test device revoke them one by one (adb shell pm revoke {pkg or '<package>'} <permission>) and watch what breaks. Combine with the exported components and hardcoded secret findings to see what data an attacker can reach.",
                impact="If abused, the app can read SMS, contacts, location, record audio or install other apps — high privacy impact for users.",
                remediation="Request only the minimum permissions, request them at runtime with a clear explanation, and drop anything the feature does not need.")
    elif manifest_blob:
        log("[!] Could not parse binary AndroidManifest.xml; using string heuristics.\n")
        txt = manifest_blob.decode("utf-16le", "ignore") + "\n" + manifest_blob.decode("latin-1", "ignore")
        perms = sorted(set(re.findall(r"android\.permission\.[A-Z_]+", txt)))
        dangerous = [p for p in perms if p in DANGEROUS_PERMS]
        if dangerous:
            add(title=f"App requests {len(dangerous)} dangerous permission(s)", severity="low", category="Privacy / Permissions",
                cwe="CWE-250", location="AndroidManifest.xml",
                description="Dangerous (runtime) permissions let the app access private user data and device features.",
                evidence=", ".join(dangerous[:16]),
                how_to_use=f"Check granted permissions: adb shell dumpsys package <package> | grep granted=true. Revoke them one by one on a test device and watch what breaks.",
                impact="If abused, the app can read SMS, contacts, location or record audio.",
                remediation="Request the minimum permissions at runtime.")

    # --- code strings (dex + assets/resources text)
    dex_text_parts = []
    dex_names = [n for n in names if re.match(r"classes\d*\.dex$", n)]
    for n in dex_names[:8]:
        try:
            info = zf.getinfo(n)
            if info.file_size > 60 * 1024 * 1024:
                continue
            raw = zf.read(n)
            parts = extract_strings(raw, minlen=5, limit=30000)
            dex_text_parts.append("\n".join(parts))
            log(f"[*] DEX {n}: {info.file_size / 1024:.0f} KB, {len(parts)} strings\n")
        except Exception:  # noqa
            continue
    dex_text = "\n".join(dex_text_parts)

    res_parts = []
    scanned = 0
    for n in names:
        if scanned >= 40:
            break
        if not (n.startswith(("res/raw/", "assets/")) or n.endswith((".xml", ".json", ".properties", ".cfg", ".ini", ".txt", ".html", ".js"))):
            continue
        try:
            info = zf.getinfo(n)
            if info.file_size == 0 or info.file_size > 2 * 1024 * 1024:
                continue
            raw = zf.read(n)
            if n.endswith(".xml") and raw[:2] == b"\x03\x00":
                continue  # compiled binary xml
            res_parts.append(f"\n# {n}\n" + raw.decode("utf-8", "ignore"))
            scanned += 1
        except Exception:  # noqa
            continue
    res_text = "\n".join(res_parts)
    all_text = dex_text + "\n" + res_text

    _analyze_text(jid, job, tasks, all_text, target, "APK", add, log, source=path.name)
    # webview / weak crypto
    if "addJavascriptInterface" in all_text:
        add(title="WebView JavaScript bridge exposed (addJavascriptInterface)", severity="medium", category="Mobile Code",
            cwe="CWE-749", location=path.name,
            description="The app registers a Java object into a WebView so JavaScript can call native methods. If the WebView can load attacker-controlled content (deep link, MITM, injected iframe), that JavaScript can call those methods.",
            evidence="String 'addJavascriptInterface' found in classes.dex",
            how_to_use=f"Decompile with jadx (jadx-gui {path.name}) and search for addJavascriptInterface / setJavaScriptEnabled / loadUrl. Find a URL the app loads in the WebView (deep link, intent extra, remote config). Host a test page on a server you control, make the test device load it, and from JavaScript call the exposed object's methods (for example window.AndroidBridge.getToken()).",
            impact="An attacker can call native functions from a web page, which can lead to private data theft (tokens, files) and in old apps remote code execution.",
            remediation="Do not expose @JavascriptInterface methods on WebViews that load untrusted content; restrict loaded URLs (allow-list), use androidx.webkit WebViewAssetLoader and API 17+ @JavascriptInterface only.")
    if "AES/ECB" in all_text or "AES/ECB/PKCS5Padding" in all_text or "AES/ECB/PKCS7Padding" in all_text:
        add(title="Weak encryption mode AES/ECB used in the app", severity="low", category="Cryptography",
            cwe="CWE-327", location=path.name,
            description="The app uses AES in ECB mode (electronic codebook). ECB encrypts identical plaintext blocks to identical ciphertext blocks, which leaks data patterns.",
            evidence="String 'AES/ECB' found in classes.dex",
            how_to_use=f"Decompile the APK (jadx-gui {path.name}) and search for Cipher.getInstance(\"AES/ECB/PKCS5Padding\"). Find where the key comes from (hardcoded, password-derived, Android Keystore). Encrypt two known blocks of your own data in a test build and confirm identical ciphertext blocks; if the key is hardcoded, an attacker can decrypt stored data.",
            impact="Data encrypted with ECB (tokens, user records, payment data) leaks structure and allows block-level manipulation and replay.",
            remediation="Use AES/GCM/NoPadding with a random IV/nonce and a key stored in the Android Keystore (or derive it with a proper KDF).")
    # manifest-level cleartext in network security config
    if "cleartextTrafficPermitted=\"true\"" in res_text or "cleartextTrafficPermitted='true'" in res_text:
        if not _is_true(app_attrs.get("usesCleartextTraffic")):
            add(title="Network security config permits cleartext HTTP traffic", severity="medium", category="Network Security",
                cwe="CWE-319", location="res/xml/network_security_config.xml",
                description="The network security configuration explicitly allows plain HTTP connections for some domains.",
                evidence="cleartextTrafficPermitted=\"true\" found in resources",
                how_to_use="Extract res/xml/network_security_config.xml (apktool d app.apk) and read the <domain-config> entries. For each allowed domain, intercept traffic with mitmproxy on a test device and try modifying responses.",
                impact="On the same network an attacker can read or change data sent to the whitelisted domains (credentials, session tokens).",
                remediation="Remove cleartext exceptions, use HTTPS for all domains and add certificate pinning for sensitive endpoints.")


def _analyze_text(jid, job, tasks, text, target, label, add, log, source=""):
    """Shared secret/URL/command analysis over extracted strings."""
    if not text:
        return
    for s in secrets.scan_secrets(text):
        add(title=f"Hardcoded {s['title']} ({label})", severity=s["severity"], category="Hardcoded Secrets",
            cwe=s["cwe"], location=source or label,
            description=s["description"], evidence="Values (masked): " + ", ".join(s["samples"]),
            how_to_use=f"Extract the strings: strings -n 6 {source or '<file>'} (for APKs: unzip {source or 'app.apk'} -d out && grep -ra '<value>' out/classes*.dex). Confirm the key scope against the service in your authorized test (for example AWS: aws sts get-caller-identity with the key).",
            impact="Anyone who gets the file can extract this value. Depending on its scope an attacker can access cloud resources, read user data or impersonate the app.",
            remediation=s["remediation"])
    urls = secrets.find_urls(text)
    http_urls = secrets.insecure_http_urls(urls)
    if http_urls:
        add(title=f"Cleartext HTTP endpoints referenced ({label})", severity="medium", category="Information Disclosure",
            cwe="CWE-319", location=source or label,
            description=f"The file references {len(http_urls)} plain-HTTP URL(s). Data sent to these endpoints is not encrypted.",
            evidence="\n".join(http_urls[:8]),
            how_to_use="Run a proxy (mitmproxy or Burp) on a test device/VM and trigger the feature that calls each URL. Read the request/response and test whether the server accepts modified data (for example a changed price or user ID).",
            impact="An attacker on the same network can read or alter traffic to these endpoints (session tokens, personal data, update files).",
            remediation="Move all endpoints to HTTPS, enable cleartextTrafficTraffic blocking and use TLS verification / pinning.")
    if label in ("EXE", "ELF", "Mach-O", "FILE") and urls:
        add(title=f"Embedded URLs / domains in {label}", severity="info", category="Information Disclosure",
            cwe="CWE-200", location=source or label,
            description="The file contains hardcoded URLs. They reveal backend APIs, staging hosts and third-party services used by the program.",
            evidence="\n".join(urls[:12]),
            how_to_use="Review each URL. For hosts in your authorized scope, request them directly (curl -i) and check for exposed endpoints, default pages or missing authentication. Never test hosts outside the agreed scope.",
            impact="An attacker learns the application's backend and staging infrastructure, which makes targeted attacks easier.",
            remediation="Remove debug/staging URLs from release builds, keep endpoints in configuration and require authentication on all API hosts.")


def analyze_pe(jid, job, tasks, path, data, target, add, log):
    info = parse_pe(data)
    if not info:
        log("[!] MZ header found but the PE header could not be parsed.\n")
        return
    bits = "64-bit" if info["is64"] else "32-bit"
    subsys = {2: "Windows GUI", 3: "Windows console", 1: "native", 9: "Windows CE"}.get(info["subsystem"], str(info["subsystem"]))
    log(f"[*] PE header: {bits}, machine=0x{info['machine']:04x}, subsystem={subsys}, compiled={_fmt_ts(info['timestamp'])}, sections={len(info['sections'])}\n")
    for name, _vsize, _vaddr, rawsize, rawptr in info["sections"]:
        if rawsize and rawptr + rawsize <= len(data):
            ent = _entropy(data[rawptr:rawptr + min(rawsize, 4 * 1024 * 1024)])
            log(f"    section {name or '?'}: {rawsize} bytes, entropy {ent:.2f}\n")
    dc = info["dll_chars"]
    aslr = bool(dc & 0x0040)
    nx = bool(dc & 0x0100)
    cfg = bool(dc & 0x4000)
    log(f"[*] Hardening flags: ASLR={'on' if aslr else 'OFF'}, DEP/NX={'on' if nx else 'OFF'}, CFG={'on' if cfg else 'off'}\n")
    if not aslr:
        add(title="Executable built without ASLR (DYNAMIC_BASE missing)", severity="medium", category="Binary Hardening",
            cwe="CWE-693", location=path.name,
            description="The PE header does not set the DYNAMIC_BASE flag, so Windows loads the executable at a fixed base address. That makes memory-corruption exploits (ROP, return-to-libc) much more reliable.",
            evidence="Optional Header DllCharacteristics has no IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (0x0040).",
            how_to_use=f"Confirm with a PE viewer (CFF Explorer / PE-bear / objdump -p {path.name} | grep DllCharacteristics) or in WinDbg: !dh <module>. Then look for memory corruption with a fuzzer or manual review; because the base is fixed, an attacker can hardcode gadget addresses in an exploit.",
            impact="An attacker who finds a memory bug (buffer overflow, use-after-free) can build a reliable exploit that runs code without guessing addresses.",
            remediation="Rebuild with the linker flag /DYNAMICBASE (enabled by default in modern Visual Studio for /GS builds) and /HIGHENTROPYVA on 64-bit.")
    if not nx:
        add(title="Executable built without DEP/NX (NX_COMPAT missing)", severity="medium", category="Binary Hardening",
            cwe="CWE-693", location=path.name,
            description="The PE header does not set NX_COMPAT, so the executable does not opt in to Data Execution Prevention. Data pages (stack, heap) may be executable, which makes shellcode injection easier.",
            evidence="Optional Header DllCharacteristics has no IMAGE_DLLCHARACTERISTICS_NX_COMPAT (0x0100).",
            how_to_use=f"Inspect with objdump -p {path.name} | grep DllCharacteristics or PE-bear. Use a debugger (x64dbg) to check the stack/heap permissions (View -> Memory map) while the program runs.",
            impact="An attacker can place shellcode in data memory and jump to it, turning a simple overflow into code execution.",
            remediation="Rebuild with /NXCOMPAT (default on modern Visual Studio) and /GS stack protection.")

    # packing / entropy
    upx = any(n.upper().startswith("UPX") for n, *_ in info["sections"])
    high_ent = []
    for name, _vsize, _vaddr, rawsize, rawptr in info["sections"]:
        if rawsize > 8192 and rawptr + rawsize <= len(data):
            ent = _entropy(data[rawptr:rawptr + min(rawsize, 2 * 1024 * 1024)])
            if ent > 7.25:
                high_ent.append(f"{name or '?'} (entropy {ent:.2f})")
    if upx or high_ent:
        add(title="Packed or obfuscated executable" + (" (UPX)" if upx else ""), severity="low", category="Binary Hardening",
            cwe="CWE-656", location=path.name,
            description="The executable appears packed (compressed or encrypted). UPX sections or sections with entropy above 7.25 indicate that the real code is unpacked at runtime. Packers hide imports and strings from static analysis.",
            evidence=("UPX section names present. " if upx else "") + ("High-entropy sections: " + ", ".join(high_ent[:6]) if high_ent else ""),
            how_to_use=("Unpack with: upx -d app.exe -o unpacked.exe (if UPX). " if upx else "") + "For other packers run the binary in an isolated analysis VM, set a breakpoint on VirtualAlloc/LoadLibrary/GetProcAddress in x64dbg and dump the unpacked image after the unpacking stub finishes (or use pe-sieve / unipacker). Then re-run the analyzer on the dumped file.",
            impact="Attackers use packing to hide malicious logic and bypass antivirus. You cannot trust static strings or imports until the sample is unpacked.",
            remediation="Verify the origin and signature of the binary. If it is your own product, ship unpacked builds or sign them and document the packer for AV vendors.")

    # suspicious imports
    all_funcs = {}
    for dll, funcs in info["imports"].items():
        for fn in funcs:
            all_funcs.setdefault(fn, dll)
    log(f"[*] Imports: {len(info['imports'])} DLL(s), {sum(len(v) for v in info['imports'].values())} function(s)\n")
    found_any = False
    for title, apis, sev, cwe, desc, impact in SUSPICIOUS_APIS:
        hits = [f"{all_funcs[a]}!{a}" for a in apis if a in all_funcs]
        if not hits:
            continue
        found_any = True
        add(title=f"Suspicious API imports: {title}", severity=sev, category="Binary Behaviour", cwe=cwe,
            location=path.name, description=desc + f" Matched imports: {', '.join(hits)}.",
            evidence="\n".join(hits[:10]),
            how_to_use=f"Open the binary in x64dbg on an isolated analysis VM (FLARE VM / REMnux, no network or fake network). Set breakpoints on the matched imports (for example bp {hits[0].split('!')[-1]}) and read the arguments when they hit. Use Process Monitor / Wireshark to record file, registry and network activity.",
            impact=impact,
            remediation="If this is legitimate software, document why the API is needed, sign the binary and enable exploit mitigations. If it is untrusted, keep it offline and report it to your threat-intel team.")

    # strings: commands, secrets, urls
    scan = data[:16 * 1024 * 1024]
    strs = extract_strings(scan, minlen=6, limit=30000)
    text = "\n".join(strs)
    cmds = sorted(set(m.group(0).strip()[:160] for m in CMD_LINE_RE.finditer(text)))
    if cmds:
        add(title="Embedded command-execution / LOLBin strings", severity="medium", category="Binary Behaviour",
            cwe="CWE-114", location=path.name,
            description="The executable contains command lines that run the shell or built-in Windows tools (LOLBins). This is common in droppers, loaders and post-exploitation tools.",
            evidence="\n".join(cmds[:8]),
            how_to_use="Find where these strings are referenced (x64dbg: search for the string in the Strings tab, follow the reference, set a breakpoint). Run in an isolated VM with a fake network (INetSim) and record the commands that are actually executed.",
            impact="An attacker can run arbitrary system commands with the user's rights, download more payloads or persist on the machine.",
            remediation="If it is your binary, remove shell calls and use direct APIs. Treat unknown binaries with such strings as suspicious.")
    _analyze_text(jid, job, tasks, text, target, "EXE", add, log, source=path.name)


def analyze_elf(jid, job, tasks, path, data, target, add, log):
    is64 = len(data) > 5 and data[4] == 2
    endian = "<" if (len(data) > 5 and data[5] == 1) else ">"
    e_type = struct.unpack_from(endian + "H", data, 16)[0] if len(data) > 18 else 0
    e_machine = struct.unpack_from(endian + "H", data, 18)[0] if len(data) > 20 else 0
    tname = {2: "EXEC (no PIE)", 3: "DYN (PIE/shared object)"}.get(e_type, str(e_type))
    mname = {0x3E: "x86-64", 0x03: "x86", 0xB7: "AArch64", 0x28: "ARM"}.get(e_machine, hex(e_machine))
    log(f"[*] ELF header: {'64-bit' if is64 else '32-bit'} {mname}, type={tname}\n")
    readelf = base.which("readelf")
    flags = ""
    if readelf:
        try:
            r = subprocess.run([readelf, "-h", "-l", "-W", "--dyn-syms" if False else "-d", path],
                               capture_output=True, text=True, timeout=15)
            flags = (r.stdout or "")[:200000]
        except Exception:  # noqa
            flags = ""
    if e_type == 2:
        add(title="ELF binary built without PIE", severity="low", category="Binary Hardening",
            cwe="CWE-693", location=path.name,
            description="The ELF file is a fixed-address executable (ET_EXEC). It is not position-independent, so code and gadget addresses are predictable.",
            evidence="ELF header e_type = ET_EXEC (2).",
            how_to_use=f"Confirm with: readelf -h {path.name} (Type: EXEC). Use checksec --file={path.name} if available. In gdb, 'info proc mappings' shows fixed load addresses; with memory corruption (for example a stack overflow in a test build) an attacker can jump to known addresses.",
            impact="Memory-corruption exploits become more reliable because addresses are fixed (no ASLR for the main binary).",
            remediation="Recompile with -fPIE -pie and -Wl,-z,relro,-z,now.")
    if flags:
        gnu_stack = [ln for ln in flags.splitlines() if "GNU_STACK" in ln]
        if any("RWE" in ln for ln in gnu_stack):
            add(title="Executable stack (GNU_STACK RWX)", severity="medium", category="Binary Hardening",
                cwe="CWE-693", location=path.name,
                description="The program requests an executable stack segment (RWE), so injected stack data (shellcode) can run.",
                evidence="\n".join(gnu_stack[:2]),
                how_to_use=f"Confirm with: readelf -l {path.name} | grep GNU_STACK. Test with a controlled stack overflow in a test build (or gdb: run with a cyclic pattern) and check whether EIP/RIP control leads to shellcode execution on the stack.",
                impact="An attacker can run shellcode placed on the stack, turning a buffer overflow into code execution.",
                remediation="Compile without nested functions / trampolines that require an executable stack, and link with -Wl,-z,noexecstack.")
        if "BIND_NOW" not in flags and "NOW" not in (flags.split("FLAGS")[-1] if "FLAGS" in flags else ""):
            add(title="Partial RELRO (BIND_NOW not set)", severity="low", category="Binary Hardening",
                cwe="CWE-693", location=path.name,
                description="The binary does not bind all symbols at load time (lazy binding), so the GOT stays writable. An attacker with an arbitrary write can overwrite a GOT entry to redirect execution.",
                evidence="No BIND_NOW / FLAGS_1 NOW in dynamic section.",
                how_to_use=f"Confirm with: readelf -d {path.name} | grep -E 'BIND_NOW|FLAGS'. Use checksec --file={path.name}. With a test build that has a format-string or write primitive, show that a GOT entry can be overwritten (for example in gdb: set {got_addr} = <win>).",
                impact="A single write primitive can be turned into control-flow hijack (GOT overwrite).",
                remediation="Link with -Wl,-z,relro,-z,now (full RELRO).")
    _analyze_text(jid, job, tasks, "\n".join(extract_strings(data[:16 * 1024 * 1024], 6, 30000)),
                  target, "ELF", add, log, source=path.name)


def analyze_macho(jid, job, tasks, path, data, target, add, log):
    log("[*] Mach-O (Apple) binary detected. Running string analysis.\n")
    _analyze_text(jid, job, tasks, "\n".join(extract_strings(data[:16 * 1024 * 1024], 6, 30000)),
                  target, "Mach-O", add, log, source=path.name)


def detect_kind(data, path=None, names=None):
    if data[:4] == b"PK\x03\x04" or data[:2] == b"PK":
        if names is None:
            try:
                with zipfile.ZipFile(path) as zf:
                    names = zf.namelist()
            except Exception:  # noqa
                names = []
        if "AndroidManifest.xml" in (names or []):
            return "apk"
        return "archive"
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return "macho"
    return "generic"


KIND_LABEL = {
    "apk": "Android application package (APK)",
    "pe": "Windows PE executable (EXE/DLL)",
    "elf": "Linux ELF binary",
    "macho": "Apple Mach-O binary",
    "archive": "ZIP archive (not an Android APK)",
    "generic": "unknown binary",
}


def analyze_file(jid, job, tasks, path, target="", tool="appscan"):
    """Analyze one file and emit findings. Returns a summary dict."""
    path = Path(path)
    data = path.read_bytes()
    size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    entry = getattr(tasks, "log", None)
    log = lambda t: tasks.log(jid, t)  # noqa: E731
    target = target or path.name
    created = []
    count = {"n": 0}

    def add(**kw):
        kw.setdefault("target", target)
        kw.setdefault("tool", tool)
        kw.setdefault("category", "Application Security")
        f = findings_mod.emit_finding(jid, job, tasks, kw, target=target, tool=tool)
        if f:
            created.append(f)
            count["n"] += 1

    log(f"\n[*] Analyzing file: {path.name} ({size / 1024:.1f} KB)\n")
    log(f"    SHA256: {sha256}\n    MD5:    {md5}\n")
    kind = detect_kind(data, path)
    log(f"[*] Format: {KIND_LABEL.get(kind, kind)}\n")

    # generic malware test signature
    if EICAR in data:
        add(title="EICAR antivirus test string detected", severity="critical", category="Malware Indicator",
            cwe="CWE-506", location=path.name,
            description="The file contains the EICAR antivirus test string. EICAR is a harmless test file used to verify antivirus detection; in a real sample, a malware signature like this means the file is malicious.",
            evidence="String 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE' found in the file.",
            how_to_use="This string is harmless. To observe the detection: run the file in an isolated Windows VM with Defender enabled (or submit the hash/string to a sandbox like any.run / Hybrid Analysis) and watch the antivirus alert. In a real malware case, do not run it outside an isolated sandbox.",
            impact="If this were real malware code, running it could compromise the host (data theft, ransomware, remote control).",
            remediation="Delete or quarantine the file. If it came from your own website, check how it was uploaded and restrict uploads.")

    try:
        if kind == "apk":
            analyze_apk(jid, job, tasks, path, data, target, add, log)
        elif kind == "pe":
            analyze_pe(jid, job, tasks, path, data, target, add, log)
        elif kind == "elf":
            analyze_elf(jid, job, tasks, path, data, target, add, log)
        elif kind == "macho":
            analyze_macho(jid, job, tasks, path, data, target, add, log)
        else:
            if size > 0:
                _analyze_text(jid, job, tasks,
                              "\n".join(extract_strings(data[:16 * 1024 * 1024], 6, 30000)),
                              target, "FILE", add, log, source=path.name)
            else:
                log("[!] File is empty.\n")
    except Exception as e:  # noqa
        log(f"[!] Analysis error: {e}\n")

    log(f"[+] App analysis complete: {path.name} -> {count['n']} finding(s)\n")
    return {"file": path.name, "kind": kind, "size": size, "sha256": sha256, "findings": count["n"]}


def run(jid, job, tasks, params):
    target_url = str(params.get("url") or "").strip()
    fname = str(params.get("file") or "").strip()
    log = lambda t: tasks.log(jid, t)  # noqa: E731
    path = None
    if fname:
        safe = safe_filename(fname, default="")
        if not safe:
            log("[!] Invalid file name.\n")
            return
        for d in (DOWNLOAD_DIR, UPLOAD_DIR):
            p = d / safe
            if p.exists() and p.is_file():
                path = p
                break
        if path is None:
            log(f"[!] File '{safe}' was not found in data/downloads or data/uploads. "
                "Download it first with webhunt (download_apps=true) or appscan with a url.\n")
            return
    if path is None and target_url:
        path, err = download(jid, job, tasks, target_url)
        if path is None:
            log(f"[!] Download failed: {err}\n")
            return
    if path is None:
        log("[!] Nothing to analyze. Set 'url' (download link of an .apk/.exe/...) or 'file' (already downloaded file name).\n")
        return
    log(f"[*] Target: {target_url or path.name}\n")
    summarize_findings(jid, job, tasks)
    analyze_file(jid, job, tasks, path, target=target_url or path.name, tool="appscan")
    summarize_findings(jid, job, tasks)


def summarize_findings(jid, job, tasks):
    """Log a severity summary of every finding collected on this job chain."""
    items = []
    seen = set()
    if isinstance(job, dict):
        for f in job.get("_findings", []) or []:
            fid = f.get("id")
            if fid in seen:
                continue
            seen.add(fid)
            items.append(f)
    if not items:
        return
    tasks.log(jid, f"\n[*] Findings summary so far ({len(items)}):\n")
    for f in items:
        tasks.log(jid, f"    [{f.get('severity', 'info').upper():8}] #{f.get('id')} {f.get('title')}"
                       + (f" @ {f.get('location')}" if f.get("location") else "") + "\n")
