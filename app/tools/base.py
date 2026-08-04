"""Shared helpers for the security tools."""
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

LOCAL_BIN = Path(__file__).resolve().parents[2] / "bin"


def which(name):
    """Resolve a binary, preferring the project-local bin/ dir (lets a working
    copy of a tool shadow a broken system wrapper, e.g. /usr/bin/sqlmap)."""
    local = LOCAL_BIN / name
    if local.exists() and os.access(str(local), os.X_OK):
        return str(local)
    return shutil.which(name)


def stream_subprocess(jid, job, tasks, cmd, cwd=None, env=None, sudo_password=None):
    """Run a binary and stream stdout/stderr lines to the job channel.

    When `sudo_password` is given the command runs through ``sudo -S`` (used by
    root-only tools like masscan / raw-socket DDoS). The password is written to
    sudo's stdin, never logged, and any line containing it is redacted.
    """
    env = env or None
    redact = None
    if sudo_password:
        cmd = ["sudo", "-S", "-p", "sudo password: ", *cmd]
        redact = sudo_password
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE if sudo_password else None,
            text=True, bufsize=1, cwd=cwd, env=env,
        )
    except Exception as e:  # noqa
        tasks.log(jid, f"\n[!] Failed to start: {e}\n")
        return 1
    if sudo_password:
        try:
            proc.stdin.write(sudo_password + "\n")
            proc.stdin.flush()
        except Exception:  # noqa
            pass
    try:
        for line in proc.stdout:
            if redact and redact in line:
                line = line.replace(redact, "********")
            tasks.log(jid, _strip_ansi(line))
            if job.get("cancel"):
                proc.terminate()
                tasks.log(jid, "\n[!] Terminated by user.\n")
                break
    except Exception as e:  # noqa
        tasks.log(jid, f"\n[!] Read error: {e}\n")
    try:
        if proc.stdin:
            try:
                proc.stdin.close()
            except Exception:  # noqa
                pass
        proc.wait(timeout=5)
    except Exception:  # noqa
        proc.kill()
    return proc.returncode


def safe_target(value, allowed=r"[A-Za-z0-9._:/\- ,%+\[\]]"):
    v = str(value or "").strip()
    if allowed.startswith("[") and allowed.endswith("]"):
        allowed = allowed[1:-1]
    return re.sub(f"[^{allowed}]", "", v)


_SYMBOLS = "!@#$%^&*()-_=+[]{};:.,<>?/~"


def build_charset(params):
    """Assemble a literal brute-force character set from tool params.

    ``cs_lower``/``cs_upper``/``cs_digits``/``cs_symbols`` are booleans,
    ``cs_custom`` is a free-text string of extra characters. Returns the full
    expanded charset (e.g. ``abcdefghijklmnopqrstuvwxyz!@#$``) or ``""`` when
    nothing was selected.
    """
    chars = ""
    if params.get("cs_lower"):
        chars += "abcdefghijklmnopqrstuvwxyz"
    if params.get("cs_upper"):
        chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if params.get("cs_digits"):
        chars += "0123456789"
    if params.get("cs_symbols"):
        chars += _SYMBOLS
    custom = str(params.get("cs_custom") or "")
    chars += "".join(dict.fromkeys(custom))
    return "".join(dict.fromkeys(chars))


def safe_int(value, default=0, lo=None, hi=None):
    """Robust integer parsing: never raises, clamps to [lo, hi] when given."""
    try:
        n = int(float(str(value or "").strip()))
    except (TypeError, ValueError):
        n = default
    if lo is not None:
        n = max(lo, n)
    if hi is not None:
        n = min(hi, n)
    return n


def is_root():
    try:
        return os.geteuid() == 0
    except Exception:  # noqa
        return False


def _strip_ansi(text):
    """Remove ANSI escape sequences and bare carriage returns from tool output."""
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
    text = text.replace("\r", "")
    return text


def parse_custom(raw):
    """Turn a custom-args string into a safe arg list (no shell)."""
    if not raw:
        return []
    return shlex.split(raw)


def check_binary(name, jid, tasks):
    path = which(name)
    if not path:
        tasks.log(jid, f"\n[!] '{name}' is not installed or not on PATH. "
                       f"Install it (e.g. `sudo apt install {name}`) and retry.\n")
        return None
    return path


def best_password_wordlist(wl_id=None):
    """Pick the best available password wordlist for cracking/brute-forcing.

    Prefers an explicit id, then rockyou, then any pw*/password list, and falls
    back to the built-in common passwords (None = use embedded list only).
    """
    from ..db import list_wordlists

    wls = list_wordlists()
    if wl_id:
        for w in wls:
            if str(w["id"]) == str(wl_id):
                return w["path"]
    for w in wls:
        if "rockyou" in (w.get("name") or "").lower():
            return w["path"]
    for w in wls:
        name = (w.get("name") or "").lower()
        if name.startswith("pw") or "password" in name:
            return w["path"]
    return None
