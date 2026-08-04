"""Masscan ultra-fast TCP port scanner wrapper (authorized use only).

masscan needs root. When the app runs as a normal user the tool asks for the
sudo password in the run window and transparently executes through
``sudo -S`` (the password is sent to sudo's stdin, never logged).
"""
from .base import (check_binary, is_root, parse_custom, safe_int,
                   safe_target, stream_subprocess)


def available():
    from .base import which
    return which("masscan")


def run(jid, job, tasks, params):
    binary = check_binary("masscan", jid, tasks)
    if not binary:
        return
    target = safe_target(params.get("target", ""), r"[A-Za-z0-9./\-]")
    if not target:
        tasks.log(jid, "[!] Missing target (IP or CIDR range, e.g. 10.0.0.0/24).\n")
        return
    ports = safe_target(params.get("ports", "1-1000"), r"[0-9,\-]+")
    rate = safe_int(params.get("rate"), 1000, 1, 500000)
    sudo_password = job.get("_sudo") if not is_root() else None

    tasks.log(jid, f"[*] Masscan: {target} ports {ports} @ {rate} pps\n")
    tasks.log(jid, "[*] AUTHORIZED USE ONLY - masscan is very noisy.\n")
    if sudo_password:
        tasks.log(jid, "[*] Elevating to root via sudo (password already supplied).\n")
    elif not is_root():
        tasks.log(jid, "[!] masscan needs root. Enter your sudo password when prompted "
                       "or run: sudo masscan " + target + f" -p{ports} --rate {rate}\n")

    cmd = [binary, target, "-p", ports, "--rate", str(rate), "--wait", "2"]
    if params.get("custom_args"):
        cmd += parse_custom(params.get("custom_args"))
    tasks.log(jid, "[*] Running: " + " ".join(cmd) + "\n")
    stream_subprocess(jid, job, tasks, cmd, sudo_password=sudo_password)
    tasks.log(jid, "\n[!] Authorized use only.\n")
    tasks.step(jid, "Masscan finished.")
