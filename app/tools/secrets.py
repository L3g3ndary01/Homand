"""Secret / indicator patterns shared by the web hunt and app analysis tools."""
import re

# (title, regex, severity, cwe, description, remediation)
SECRET_PATTERNS = [
    ("AWS access key ID", r"\bAKIA[0-9A-Z]{16}\b", "high", "CWE-798",
     "A hardcoded Amazon Web Services access key ID is embedded in the target. With a matching secret key it gives programmatic access to AWS resources.",
     "Remove the key from source, revoke it in AWS IAM, rotate credentials and use short-lived role credentials or environment secrets."),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "medium", "CWE-798",
     "A Google API key is hardcoded in the target. If the key is unrestricted it can be abused to call billable Google APIs.",
     "Restrict the key (HTTP referrer / package / API scope) in Google Cloud Console, rotate it and move it server-side."),
    ("Stripe secret key", r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b", "high", "CWE-798",
     "A Stripe secret API key is embedded in the client. It can read and modify payments and customer data.",
     "Revoke and rotate the key in the Stripe dashboard immediately, keep secret keys on the server only and use restricted keys."),
    ("Private key material", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", "critical", "CWE-321",
     "A private key (RSA/EC/OpenSSH) is embedded in the target. Anyone with it can impersonate the owner, decrypt captured traffic or sign artifacts.",
     "Treat the key as compromised: revoke it, generate a new key pair, store it in a secret manager / keystore and never ship it in client code."),
    ("Slack token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b", "high", "CWE-798",
     "A Slack API token is hardcoded in the target and may allow reading messages or posting as the workspace app.",
     "Revoke the token in Slack, rotate it, and keep it on the server side."),
    ("GitHub token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b", "high", "CWE-798",
     "A GitHub personal access token is embedded in the target and may allow access to source code repositories.",
     "Revoke the token on GitHub, rotate it and use short-lived GitHub App tokens."),
    ("JSON Web Token", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b", "medium", "CWE-522",
     "A JSON Web Token (JWT) is hardcoded in the target. If it is still valid it can be replayed to impersonate a user or service.",
     "Remove hardcoded JWTs, shorten token lifetime, rotate signing keys and validate tokens server-side."),
    ("Firebase database URL", r"https://[a-z0-9\-]+\.firebaseio\.com", "low", "CWE-284",
     "A Firebase Realtime Database endpoint is exposed. If the database rules are public, anyone can read or write data at <url>/.json.",
     "Review Firebase security rules (deny by default), restrict reads/writes per authenticated user and re-test the /.json endpoint."),
]


def _mask(value):
    value = str(value)
    if len(value) <= 12:
        return value[:4] + "..."
    return value[:10] + "..." + value[-4:]


def compile_patterns():
    out = []
    for title, rx, sev, cwe, desc, fix in SECRET_PATTERNS:
        out.append((title, re.compile(rx), sev, cwe, desc, fix))
    return out


_COMPILED = compile_patterns()


def scan_secrets(text, per_type=4):
    """Return list of dicts {title, severity, cwe, description, remediation, samples}."""
    if not text:
        return []
    found = []
    for title, rx, sev, cwe, desc, fix in _COMPILED:
        samples = []
        for m in rx.finditer(text):
            s = m.group(0)
            if s not in samples:
                samples.append(s)
            if len(samples) >= per_type:
                break
        if samples:
            found.append({"title": title, "severity": sev, "cwe": cwe,
                          "description": desc, "remediation": fix,
                          "samples": [_mask(s) for s in samples]})
    return found


URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
_HTTP_SKIP = ("w3.org", "schemas.android.com", "xmlpull.org", "apache.org/licenses",
              "xml.org", "ns.adobe.com", "purl.org", "example.com", "localhost",
              "127.0.0.1", "0.0.0.0", "json-schema.org", "schemas.microsoft.com",
              "mozilla.org", "creativecommons.org", "openxmlformats.org")


def find_urls(text):
    """Unique URLs that are not XML namespaces / boilerplate."""
    out = []
    seen = set()
    for m in URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,);\"'")
        low = u.lower()
        if any(s in low for s in _HTTP_SKIP):
            continue
        if u not in seen:
            seen.add(u)
            out.append(u)
        if len(out) >= 60:
            break
    return out


def insecure_http_urls(urls):
    return [u for u in urls if u.lower().startswith("http://")]
