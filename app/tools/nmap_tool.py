"""Nmap network scanner wrapper.

SYN-stealth (-sS) and OS detection (-O) presets need root; when the app is not
running as root the tool transparently elevates through ``sudo -S`` using the
sudo password supplied in the run form (never logged).
"""
from .base import (check_binary, is_root, parse_custom, safe_target,
                   stream_subprocess)

PRESETS = {
    "quick": ["-T4", "-F"],
    "intense": ["-A", "-T4"],
    "os_version": ["-O", "-sV"],
    "full_tcp": ["-p-"],
    "syn_stealth": ["-sS", "-T4"],
    "default": [],
}

_ROOT_PRESETS = {"syn_stealth", "os_version"}


def available():
    from .base import which
    return which("nmap")


def run(jid, job, tasks, params):
    binary = check_binary("nmap", jid, tasks)
    if not binary:
        return
    target = safe_target(params.get("target", ""))
    if not target:
        tasks.log(jid, "[!] No target provided.\n")
        return
    preset_name = params.get("preset", "default")
    preset = PRESETS.get(preset_name, [])
    sudo_password = None
    if preset_name in _ROOT_PRESETS and not is_root():
        sudo_password = job.get("_sudo")
        if not sudo_password:
            tasks.log(jid, f"[!] Preset '{preset_name}' needs root (raw packets). "
                           "Enter your sudo password in the run form to elevate, "
                           "or pick a preset that does not need root.\n")
            return
        tasks.log(jid, "[*] Elevating to root via sudo for this scan.\n")
    cmd = [binary] + preset
    custom = parse_custom(params.get("custom_args", ""))
    if custom:
        cmd += custom
    cmd += [target]
    tasks.log(jid, f"[*] nmap {' '.join(cmd)}\n{'='*60}\n")
    stream_subprocess(jid, job, tasks, cmd, sudo_password=sudo_password)
