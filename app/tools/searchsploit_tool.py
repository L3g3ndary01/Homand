"""Searchsploit (Exploit-DB) local search wrapper."""
from .base import check_binary, parse_custom, safe_target, stream_subprocess


def available():
    from .base import which
    return which("searchsploit")


def run(jid, job, tasks, params):
    binary = check_binary("searchsploit", jid, tasks)
    if not binary:
        return
    term = safe_target(params.get("term", ""), r"[A-Za-z0-9 .\-_+/]+")
    if not term:
        tasks.log(jid, "[!] Missing search term (e.g. 'Apache 2.4.49').\n")
        return
    tasks.log(jid, f"[*] Searchsploit: '{term}'\n")
    cmd = [binary, "--colour", "never", "-w", term]
    if params.get("custom_args"):
        cmd += parse_custom(params.get("custom_args"))
    tasks.log(jid, "[*] Running: " + " ".join(cmd) + "\n")
    stream_subprocess(jid, job, tasks, cmd)
    tasks.log(jid, "\n[!] Exploits are for authorized testing only.\n")
    tasks.step(jid, "Searchsploit finished.")
