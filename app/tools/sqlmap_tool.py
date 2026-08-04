"""SQLMap wrapper for automated SQL injection testing."""
from pathlib import Path

from .. import config
from .base import check_binary, parse_custom, safe_target, stream_subprocess


def available():
    from .base import which
    return which("sqlmap")


def run(jid, job, tasks, params):
    binary = check_binary("sqlmap", jid, tasks)
    if not binary:
        return
    url = safe_target(params.get("url", ""))
    if not url:
        tasks.log(jid, "[!] No URL provided.\n")
        return
    out_dir = config.DATA_DIR / "sqlmap_out"
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [binary, "-u", url, "--batch", f"--output-dir={out_dir}"]
    if params.get("level"):
        cmd += ["--level", str(params.get("level"))]
    if params.get("risk"):
        cmd += ["--risk", str(params.get("risk"))]
    if params.get("threads"):
        cmd += ["--threads", str(params.get("threads"))]
    if params.get("dump"):
        cmd += ["--dump"]
    if params.get("forms"):
        cmd += ["--forms"]
    if params.get("crawl"):
        cmd += ["--crawl", str(params.get("crawl"))]
    if params.get("tamper"):
        cmd += ["--tamper", safe_target(params.get("tamper"), r"[A-Za-z0-9.,_]")]
    custom = parse_custom(params.get("custom_args", ""))
    if custom:
        cmd += custom
    tasks.log(jid, f"[*] sqlmap -u {url} --batch (options hidden)\n{'='*60}\n")
    stream_subprocess(jid, job, tasks, cmd)
