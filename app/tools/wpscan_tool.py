"""WPScan WordPress security scanner wrapper (authorized use only)."""
from .base import check_binary, parse_custom, safe_target, stream_subprocess


def available():
    from .base import which
    return which("wpscan")


def run(jid, job, tasks, params):
    binary = check_binary("wpscan", jid, tasks)
    if not binary:
        return
    url = safe_target(params.get("url", ""), r"[A-Za-z0-9._:/\-]")
    if not url:
        tasks.log(jid, "[!] Missing target URL (must be a WordPress site).\n")
        return
    enum = safe_target(params.get("enum", "none"), r"[a-z0-9_,]+")
    tasks.log(jid, f"[*] WPScan: {url} (enum mode: {enum})\n")
    tasks.log(jid, "[*] AUTHORIZED USE ONLY.\n")
    cmd = [binary, "--url", url, "--disable-tls-checks",
           "--no-banner", "--format", "cli-no-colour"]
    if enum and enum != "none":
        cmd += ["--enumerate", enum]
    if params.get("custom_args"):
        cmd += parse_custom(params.get("custom_args"))
    tasks.log(jid, "[*] Running: " + " ".join(cmd) + "\n")
    stream_subprocess(jid, job, tasks, cmd)
    tasks.log(jid, "\n[!] Authorized use only.\n")
    tasks.step(jid, "WPScan finished.")
