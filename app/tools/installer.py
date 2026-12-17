"""Auto-install missing tool binaries or Python libraries with OS / package
manager detection."""
import importlib.util
import os
import shutil

from . import base

TOOL_PACKAGES = {
    "nmap": "nmap",
    "sqlmap": "sqlmap",
    "ffuf": "ffuf",
    "crunch": "crunch",
    "hydra": "hydra",
    "nikto": "nikto",
    "wpscan": "wpscan",
    "masscan": "masscan",
    "searchsploit": "exploitdb",
    "hashcat": "hashcat",
    "john": "john",
}

# Import name -> pip package name for the tools' Python libraries.
PYTHON_DEPS = {
    "recon": [("whois", "python-whois"), ("dns", "dnspython")],
    "nmap": [("httpx", "httpx")],
    "sqlmap": [("httpx", "httpx")],
    "ffuf": [("httpx", "httpx")],
    "vulnscan": [("httpx", "httpx")],
    "webtest": [("httpx", "httpx")],
    "webhunt": [("httpx", "httpx"), ("bs4", "beautifulsoup4")],
    "websearch": [("httpx", "httpx"), ("bs4", "beautifulsoup4")],
    "webfetch": [("httpx", "httpx"), ("bs4", "beautifulsoup4")],
    "appscan": [("httpx", "httpx")],
}

NATIVE_TOOLS = {"cupp", "recon", "vulnscan", "webtest", "shellgen", "cracker", "ddos", "wpa", "webhunt", "appscan", "pc", "websearch", "webfetch"}


def detect_pkg_manager():
    """Return (package_manager, distro_id)."""
    distro = ""
    try:
        with open("/etc/os-release", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("ID="):
                    distro = line.split("=", 1)[1].strip().strip('"').lower()
                    break
    except Exception:  # noqa
        pass
    for pm in ("apt-get", "dnf", "yum", "pacman", "apk", "brew", "pkg"):
        if shutil.which(pm):
            return pm, distro
    return None, distro


def install_command(pm, distro, packages):
    if pm == "apt-get":
        return ["apt-get", "install", "-y", *packages]
    if pm == "dnf":
        return ["dnf", "install", "-y", *packages]
    if pm == "yum":
        return ["yum", "install", "-y", *packages]
    if pm == "pacman":
        return ["pacman", "-S", "--noconfirm", "--needed", *packages]
    if pm == "apk":
        return ["apk", "add", *packages]
    if pm == "brew":
        return ["brew", "install", *packages]
    if pm == "pkg":
        return ["pkg", "install", "-y", *packages]
    return None


def missing_py_deps(tool):
    """Import names for a tool's Python libraries that are not installed."""
    missing = []
    for mod, _pkg in PYTHON_DEPS.get(tool, []):
        if importlib.util.find_spec(mod) is None:
            missing.append(mod)
    return missing


def missing_pip_packages(tool):
    """Pip package names for the tool's missing Python libraries."""
    pkgs = []
    for mod, pkg in PYTHON_DEPS.get(tool, []):
        if importlib.util.find_spec(mod) is None:
            pkgs.append(pkg)
    return pkgs


def needs_install(tool):
    """True if the tool needs a system binary or a Python library installed."""
    if tool in TOOL_PACKAGES and not base.which(tool):
        return True
    if missing_py_deps(tool):
        return True
    return False


def package_hint(tool):
    pm, distro = detect_pkg_manager()
    pkg = TOOL_PACKAGES.get(tool)
    if not pm or not pkg:
        return ""
    cmd = install_command(pm, distro, [pkg])
    if not cmd:
        return ""
    return " ".join(cmd)


def _run_pip(jid, job, tasks, packages):
    cmd = ["python3", "-m", "pip", "install", "--user", *packages]
    tasks.log(jid, f"[*] Installing Python libraries: {' '.join(packages)}\n")
    tasks.log(jid, f"[*] Running: {' '.join(cmd)}\n")
    return base.stream_subprocess(jid, job, tasks, cmd)


def run_install(jid, job, tasks, tool):
    pip_pkgs = missing_pip_packages(tool)
    if pip_pkgs:
        code = _run_pip(jid, job, tasks, pip_pkgs)
        if code == 0:
            tasks.log(jid, f"[+] Python libraries installed: {', '.join(pip_pkgs)}.\n")
        else:
            tasks.log(jid,
                      f"\n[!] pip install exited with code {code}. "
                      "Try manually:\n    python3 -m pip install --user "
                      + " ".join(pip_pkgs) + "\n")

    if tool in NATIVE_TOOLS and tool not in TOOL_PACKAGES:
        if not missing_py_deps(tool):
            tasks.log(jid, f"[*] '{tool}' runs natively in Python - nothing else to install.\n")
        return

    pkg = TOOL_PACKAGES.get(tool)
    if not pkg:
        if not pip_pkgs:
            tasks.log(jid, f"[!] Unknown tool '{tool}'.\n")
        return
    existing = base.which(tool)
    if existing:
        tasks.log(jid, f"[*] '{tool}' is already available at {existing}.\n")
        return

    pm, distro = detect_pkg_manager()
    if not pm:
        tasks.log(jid, "[!] Could not detect a supported package manager "
                       "(apt-get/dnf/yum/pacman/apk/brew). Install manually.\n")
        return
    cmd = install_command(pm, distro, [pkg])
    if not cmd:
        tasks.log(jid, f"[!] No install command known for package manager '{pm}'.\n")
        return
    tasks.log(jid, f"[*] Detected OS: {distro or 'unknown'} | package manager: {pm}\n")
    tasks.log(jid, f"[*] Installing: {' '.join(cmd)}\n")

    if base.is_root():
        elevated, elev_pw = cmd, None
        tasks.log(jid, "[*] Running as root.\n")
    else:
        sudo = shutil.which("sudo")
        if not sudo:
            tasks.log(jid, "[!] 'sudo' not found and we are not root. Run manually:\n"
                           f"    {' '.join(cmd)}\n")
            return
        sudo_password = job.get("_sudo")
        if sudo_password:
            elevated, elev_pw = cmd, sudo_password
            tasks.log(jid, "[*] Using the sudo password you provided.\n")
        else:
            elevated, elev_pw = [sudo, "-n", *cmd], None
            tasks.log(jid, "[*] Trying non-interactive sudo (no password prompt).\n")

    code = base.stream_subprocess(jid, job, tasks, elevated, sudo_password=elev_pw)
    if code == 0:
        tasks.log(jid, f"\n[+] '{tool}' installed successfully.\n")
    else:
        if elev_pw:
            tasks.log(jid,
                      f"\n[!] Install exited with code {code} even with the sudo "
                      f"password. Check the message above or run manually:\n"
                      f"    {' '.join(cmd)}\n")
        else:
            tasks.log(jid,
                      f"\n[!] Install exited with code {code}. If sudo needs a password, "
                      f"run the install again and enter the sudo password when asked.\n"
                      f"    Manual fallback: {' '.join(cmd)}\n")
