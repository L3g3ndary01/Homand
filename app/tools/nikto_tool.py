"""Nikto web server scanner wrapper (authorized use only)."""
from .base import check_binary, parse_custom, safe_target, stream_subprocess


def available():
    from .base import which
    return which("nikto")


def run(jid, job, tasks, params):
    binary = check_binary("nikto", jid, tasks)
    if not binary:
        return
    url = safe_target(params.get("url", ""), r"[A-Za-z0-9._:/\-]")
    if not url:
        tasks.log(jid, "[!] Missing target URL.\n")
        return
    tuning = params.get("tuning", "default")
    tasks.log(jid, f"[*] Nikto scan: {url}\n")
    tasks.log(jid, "[*] AUTHORIZED USE ONLY.\n")
    cmd = [binary, "-h", url, "-nointeractive", "-Tuning", tuning]
    if params.get("custom_args"):
        cmd += parse_custom(params.get("custom_args"))
    tasks.log(jid, "[*] Running: " + " ".join(cmd) + "\n")
    stream_subprocess(jid, job, tasks, cmd)
    tasks.log(jid, "\n[!] Authorized use only.\n")
    tasks.step(jid, "Nikto finished.")
