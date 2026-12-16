"""PC Control: carefully open apps, files, folders, links and run local commands.

This tool acts on the computer where HOMAND runs (the user's own workstation).
It is built to be careful:

  * open_app  - only launches a known app name / alias from PATH, never a
                destructive system binary and never a raw shell string.
  * open_url  - only http:// and https:// links, opened with the desktop's
                default browser.
  * open_path - only existing files/folders, opened with the default program.
  * list_dir / system_info / list_processes - read-only inspection.
  * run_command - runs a local command in a timeout with output capture and a
                block-list that refuses destructive operations (recursive
                deletes of system/home paths, disk formatting, shutdown,
                privilege elevation, registry deletion, piping downloads into
                a shell, encoded PowerShell, forced git resets, ...).

Every action is logged to the job output (visible live in Autopilot) and can be
switched off in Settings (pc_control_enabled).
"""
import getpass
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
from pathlib import Path

from .. import config
from . import base

ACTIONS = ("open_app", "open_url", "open_path", "list_dir", "system_info", "list_processes", "run_command")

_APP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,59}$")

# alias -> candidate executable names (first one found on this PC wins)
APP_ALIASES = {
    "browser": ["firefox", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
                "brave-browser", "microsoft-edge", "msedge", "chrome"],
    "chrome": ["google-chrome", "google-chrome-stable", "chrome", "chromium", "chromium-browser"],
    "google chrome": ["google-chrome", "google-chrome-stable", "chrome", "chromium"],
    "firefox": ["firefox"],
    "edge": ["microsoft-edge", "msedge", "microsoft-edge-stable"],
    "microsoft edge": ["microsoft-edge", "msedge", "microsoft-edge-stable"],
    "terminal": ["gnome-terminal", "konsole", "xfce4-terminal", "xterm", "wt", "cmd", "powershell"],
    "files": ["nautilus", "dolphin", "thunar", "explorer"],
    "file manager": ["nautilus", "dolphin", "thunar", "explorer"],
    "explorer": ["explorer", "nautilus", "dolphin", "thunar"],
    "notepad": ["notepad", "gedit", "kate", "mousepad", "leafpad"],
    "editor": ["code", "gedit", "kate", "notepad"],
    "text editor": ["code", "gedit", "kate", "notepad"],
    "vscode": ["code", "code-insiders", "codium"],
    "vs code": ["code", "code-insiders", "codium"],
    "code": ["code", "code-insiders", "codium"],
    "calculator": ["gnome-calculator", "kcalc", "galculator", "calc", "calculator"],
    "wireshark": ["wireshark"],
    "vlc": ["vlc"],
    "libreoffice": ["libreoffice", "soffice"],
    "cmd": ["cmd", "cmd.exe"],
    "command prompt": ["cmd", "cmd.exe"],
    "powershell": ["powershell", "pwsh"],
    "settings": ["gnome-control-center", "systemsettings", "control"],
    "paint": ["mspaint", "krita", "gimp"],
}

# Executables that open_app must never start.
APP_BLOCKLIST = {"shutdown", "reboot", "poweroff", "halt", "init", "telinit", "rm", "dd", "mkfs",
                 "fdisk", "parted", "wipefs", "format", "diskpart", "bcdedit", "reg", "taskkill",
                 "pkill", "kill", "killall", "sudo", "su", "doas", "passwd", "userdel", "useradd",
                 "visudo", "chmod", "chown", "cipher", "vssadmin"}

BLOCKED_COMMANDS = [
    (r"(?i)\brm\s+[^\n;|&]*-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\s+(?:/|~|\$HOME|\$\{HOME\}|\.|\*)(?:\s|$|/)",
     "recursive delete of a system, home, current or wildcard path"),
    (r"(?i)\brm\s+-[a-z]*r[a-z]*\s+(?:/|~|\$HOME|\$\{HOME\}|\.|\*)(?:\s|$|/)",
     "recursive delete of a system, home, current or wildcard path"),
    (r"(?i)\b(?:mkfs(?:\.[a-z0-9]+)?|fdisk|parted|wipefs|sgdisk|cfdisk)\b", "disk formatting or partitioning"),
    (r"(?i)\bdd\b[^\n;|&]*\bof=/dev/", "raw write to a device"),
    (r"(?i)>\s*/dev/(?:sd|nvme|hd|mmcblk|disk|vd)", "overwrite a disk device"),
    (r"(?i)\b(?:shutdown|reboot|poweroff|halt)\b", "power off or reboot"),
    (r"(?i)\b(?:init|telinit)\s+[06]\b", "power off or reboot"),
    (r"(?i)\bchmod\s+-R\s+[0-7]{3,4}\s+/(?:\s|$)", "recursive chmod on /"),
    (r"(?i)\bchown\s+-R\s+\S+\s+/(?:\s|$)", "recursive chown on /"),
    (r"(?i)\bformat\s+[a-z]:", "format a drive"),
    (r"(?i)\b(?:del|erase)\s+[^\n;|&]*/[sq]", "recursive or quiet delete"),
    (r"(?i)\b(?:rd|rmdir)\s+[^\n;|&]*/s\b", "recursive directory delete"),
    (r"(?i)\b(?:bcdedit|diskpart|cipher\s+/w|vssadmin\s+delete)\b", "boot/shadow copy destruction"),
    (r"(?i)\breg\s+delete\s+(?:hklm|hkcr|hkcu\\software\\microsoft\\windows\\currentversion\\run)",
     "registry deletion"),
    (r"(?i)\b(?:taskkill\s+[^\n]*/im\s+\*|kill\s+-9\s+-1|killall5?)\b", "kill all processes"),
    (r"(?i)\b(?:sudo|doas)\b", "privilege elevation"),
    (r"(?i)\b(?:passwd|userdel|useradd|groupdel|visudo)\b", "account management"),
    (r"(?i)(?:curl|wget)[^\n|]*\|\s*(?:ba|z|da|k)?sh\b", "piping a download into a shell"),
    (r"(?i)(?:invoke-expression|\biex)\s*\(", "PowerShell Invoke-Expression"),
    (r"(?i)powershell[^\n]*-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", "encoded PowerShell command"),
    (r"(?i)\bgit\s+(?:push\s+[^\n]*--force|reset\s+--hard|clean\s+-[a-z]*f)", "destructive git command"),
    (r":\(\)\s*\{[^}]*\}\s*;?\s*:", "fork bomb"),
]


def available():
    return True


def _enabled():
    try:
        return bool(config.get().get("pc_control_enabled", True))
    except Exception:  # noqa
        return True


def _desktop_error():
    if sys.platform.startswith("win") or sys.platform == "darwin":
        return ""
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return ""
    return ("No desktop session on this machine (DISPLAY / WAYLAND_DISPLAY is not set). "
            "This looks like a headless server or container - PC Control can open windows only "
            "when HOMAND runs on the desktop PC itself. Read-only actions (system_info, list_dir, "
            "list_processes, run_command) still work.")


def _home():
    try:
        return str(Path.home())
    except Exception:  # noqa
        return os.path.expanduser("~")


def _spawn_detached(cmd, cwd=None):
    kwargs = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if sys.platform.startswith("win"):
        kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, cwd=cwd, **kwargs)


def _default_open(target):
    """Open a path or URL with the desktop's default program."""
    if sys.platform.startswith("win"):
        os.startfile(target)  # type: ignore[attr-defined]  # noqa
        return
    if sys.platform == "darwin":
        _spawn_detached(["open", target])
        return
    opener = base.which("xdg-open")
    if opener:
        _spawn_detached([opener, target])
        return
    gio = base.which("gio")
    if gio:
        _spawn_detached([gio, "open", target])
        return
    raise RuntimeError("No system opener found (xdg-open or gio). Install xdg-utils.")


def _resolve_app(name):
    """Return (executable_path, reason_if_none)."""
    key = re.sub(r"^(?:open|launch|start|run)\s+", "", str(name or "").strip().lower())
    key = key.strip(" \"'")
    if not key:
        return None, "No application name given."
    candidates = APP_ALIASES.get(key, [key])
    for cand in candidates:
        if not cand or not _APP_NAME_RE.match(cand):
            continue
        low = cand.lower().removesuffix(".exe")
        if low in APP_BLOCKLIST:
            return None, f"'{cand}' is a destructive system tool and is blocked for open_app."
        path = base.which(cand)
        if path:
            return path, ""
    return None, (f"Application '{name}' was not found on this PC. Known names: browser, chrome, firefox, "
                  "edge, terminal, files, notepad, editor, code, calculator, wireshark, vlc, libreoffice, "
                  "cmd, powershell, settings, paint - or use open_path for a full path.")


# ------------------------------------------------------------------ actions
def _act_open_app(log, target):
    exe, err = _resolve_app(target)
    if not exe:
        return False, err
    desktop = _desktop_error()
    if desktop and not sys.platform.startswith("win"):
        return False, desktop
    try:
        _spawn_detached([exe], cwd=_home())
        log(f"[+] Opened application: {Path(exe).name} ({exe})\n")
        return True, f"Opened {Path(exe).name}."
    except Exception as e:  # noqa
        return False, f"Could not start {exe}: {e}"


def _act_open_url(log, target):
    url = str(target or "").strip()
    if not re.match(r"(?i)^https?://[^\s]+$", url) or len(url) > 500:
        return False, "open_url needs a full http:// or https:// link."
    desktop = _desktop_error()
    if desktop and not sys.platform.startswith("win"):
        return False, desktop
    try:
        _default_open(url)
        log(f"[+] Opened link in the default browser: {url}\n")
        return True, f"Opened {url} in the default browser."
    except Exception as e:  # noqa
        return False, f"Could not open the link: {e}"


def _act_open_path(log, target):
    raw = str(target or "").strip()
    if not raw:
        return False, "open_path needs a file or folder path."
    p = Path(os.path.expanduser(raw))
    if not p.exists():
        return False, f"Path does not exist: {p}"
    if sys.platform != "win":
        resolved = str(p.resolve())
        if resolved.startswith(("/proc", "/sys", "/dev")):
            return False, f"Refused: {resolved} is a special system path (not a normal file or folder)."
    desktop = _desktop_error()
    if desktop and not sys.platform.startswith("win"):
        return False, desktop
    try:
        _default_open(str(p))
        kind = "folder" if p.is_dir() else "file"
        log(f"[+] Opened {kind}: {p}\n")
        return True, f"Opened the {kind} {p} with the default program."
    except Exception as e:  # noqa
        return False, f"Could not open {p}: {e}"


def _act_list_dir(log, target):
    raw = str(target or "").strip() or _home()
    p = Path(os.path.expanduser(raw))
    if not p.exists():
        return False, f"Folder does not exist: {p}"
    if not p.is_dir():
        return False, f"Not a folder: {p}"
    try:
        entries = sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
    except PermissionError:
        return False, f"Permission denied: {p}"
    lines = [f"[*] Folder: {p} ({len(entries)} entries)"]
    for e in entries[:200]:
        try:
            if e.is_dir():
                lines.append(f"  [DIR ] {e.name}/")
            else:
                lines.append(f"  [FILE] {e.name}  ({e.stat().st_size} bytes)")
        except OSError:
            lines.append(f"  [????] {e.name}")
    if len(entries) > 200:
        lines.append(f"  ... and {len(entries) - 200} more")
    out = "\n".join(lines)
    log(out + "\n")
    return True, out


def _act_system_info(log):
    info = [
        ("System", platform.platform()),
        ("Machine", platform.machine()),
        ("Hostname", socket.gethostname()),
        ("User", getpass.getuser()),
        ("Home", _home()),
        ("Python", platform.python_version()),
        ("CPU cores", str(os.cpu_count() or "unknown")),
        ("Desktop session", "yes" if not _desktop_error() else "no (headless)"),
    ]
    try:
        for line in open("/proc/meminfo", encoding="utf-8", errors="ignore"):
            if line.startswith("MemTotal:"):
                info.append(("Memory total", line.split(":", 1)[1].strip()))
            elif line.startswith("MemAvailable:"):
                info.append(("Memory available", line.split(":", 1)[1].strip()))
    except OSError:
        pass
    try:
        du = shutil.disk_usage(_home())
        info.append(("Home disk", f"{du.used / 1e9:.1f} GB used of {du.total / 1e9:.1f} GB"))
    except OSError:
        pass
    out = "\n".join(f"  {k}: {v}" for k, v in info)
    log("[*] System information:\n" + out + "\n")
    return True, out


def _act_list_processes(log):
    try:
        if sys.platform.startswith("win"):
            r = subprocess.run(["tasklist", "/FO", "CSV"], capture_output=True, text=True, timeout=10)
            lines = (r.stdout or "").splitlines()[:30]
            out = "\n".join(lines)
        else:
            cmd = ["ps", "-eo", "pid,comm,pcpu,pmem,args", "--sort=-pcpu"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            lines = (r.stdout or "").splitlines()[:32]
            out = "\n".join(lines)
        if not out.strip():
            return False, "Could not list processes."
        log("[*] Top processes:\n" + out + "\n")
        return True, out
    except Exception as e:  # noqa
        return False, f"Could not list processes: {e}"


def _act_run_command(log, target, cwd, timeout):
    cmd = str(target or "").strip()
    if not cmd:
        return False, "run_command needs a command in 'target'."
    if len(cmd) > 600:
        return False, "Command is too long (max 600 characters)."
    for rx, reason in BLOCKED_COMMANDS:
        if re.search(rx, cmd):
            return False, f"Refused by the PC Control safety guard ({reason}). This command was not run. Ask the user to do it themselves if it is really needed."
    try:
        timeout = max(1, min(120, int(timeout or 30)))
    except (TypeError, ValueError):
        timeout = 30
    workdir = os.path.expanduser(str(cwd or "").strip() or _home())
    if not Path(workdir).is_dir():
        return False, f"Working folder does not exist: {workdir}"
    log(f"[*] Running local command (timeout {timeout}s) in {workdir}: {cmd}\n")
    try:
        r = subprocess.run(cmd, shell=True, cwd=workdir, capture_output=True, text=True,
                           timeout=timeout, errors="replace")
        out = ((r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")).strip()
        out = out[:8000] if len(out) > 8000 else out
        msg = f"exit code {r.returncode}\n{out}" if out else f"exit code {r.returncode} (no output)"
        log(f"[+] Command finished: exit code {r.returncode}\n" + (out + "\n" if out else ""))
        return r.returncode == 0, msg
    except subprocess.TimeoutExpired:
        return False, f"Command timed out after {timeout}s and was stopped."
    except Exception as e:  # noqa
        return False, f"Could not run the command: {e}"


def run(jid, job, tasks, params):
    log = lambda t: tasks.log(jid, t)  # noqa: E731
    if not _enabled():
        log("[!] PC Control is turned off in Settings (Allow PC control). Enable it to open apps or run local commands.\n")
        return
    action = str(params.get("action") or "").strip().lower()
    target = str(params.get("target") or "").strip()
    if not action:
        log("[!] No action given. Use one of: " + ", ".join(ACTIONS) + "\n")
        return
    if action not in ACTIONS:
        log(f"[!] Unknown PC Control action '{action}'. Use one of: " + ", ".join(ACTIONS) + "\n")
        return
    log(f"[*] PC Control: action={action}" + (f" target={target[:160]}" if target else "") + "\n")
    if job is not None and job.get("cancel"):
        log("[!] Cancelled before the action started.\n")
        return
    if action == "open_app":
        ok, msg = _act_open_app(log, target)
    elif action == "open_url":
        ok, msg = _act_open_url(log, target)
    elif action == "open_path":
        ok, msg = _act_open_path(log, target)
    elif action == "list_dir":
        ok, msg = _act_list_dir(log, target)
    elif action == "system_info":
        ok, msg = _act_system_info(log)
    elif action == "list_processes":
        ok, msg = _act_list_processes(log)
    else:
        ok, msg = _act_run_command(log, target, params.get("cwd"), params.get("timeout"))
    if ok:
        log(f"[+] PC Control done: {msg.splitlines()[0] if msg else action}\n")
    else:
        log(f"[!] PC Control could not do it: {msg}\n")
