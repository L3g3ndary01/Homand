"""Finding records + live emission.

Every detector in HOMAND (web hunt, app analysis, etc.) calls
``emit_finding``. The finding is stored in SQLite (so it survives reloads and
can be listed per chat session) and emitted as a ``finding`` job event on the
tool job and on every parent job (for example the Autopilot job), so the UI
can show new vulnerabilities in real time.
"""
from datetime import datetime

from . import db

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}

FIELDS = ("title", "severity", "category", "target", "location", "cwe", "cvss",
          "description", "evidence", "how_to_use", "impact", "remediation",
          "tool", "extra")


def severity_rank(sev):
    return _RANK.get(str(sev or "info").lower(), len(SEVERITIES))


def normalize(finding, default_target="", default_tool=""):
    sev = str(finding.get("severity") or "info").lower()
    if sev not in _RANK:
        sev = "info"
    out = {}
    for k in FIELDS:
        v = finding.get(k)
        if k == "extra":
            out[k] = v if isinstance(v, dict) else {}
        else:
            out[k] = str(v or "").strip()
    if out["severity"] not in _RANK:
        out["severity"] = sev
    out["severity"] = sev
    out["title"] = (out["title"] or "Unnamed finding")[:160]
    out["target"] = (out["target"] or default_target)[:300]
    out["location"] = out["location"][:500]
    out["tool"] = (out["tool"] or default_tool)[:40]
    out["evidence"] = out["evidence"][:4000]
    out["description"] = out["description"][:4000]
    out["how_to_use"] = out["how_to_use"][:4000]
    out["impact"] = out["impact"][:3000]
    out["remediation"] = out["remediation"][:3000]
    return out


def _job_chain(tm, jid):
    """Return [jid, parent, grandparent, ...] that exist in the job manager."""
    chain = []
    seen = set()
    cur = jid
    while cur and cur not in seen:
        seen.add(cur)
        job = tm.jobs.get(cur)
        if job is None:
            break
        chain.append(cur)
        cur = job.get("_parent")
    return chain


def emit_finding(jid, job, tm, finding, target="", tool=""):
    """Store one finding and push it live to this job and its parent jobs."""
    f = normalize(finding, default_target=target or (str(job.get("target") or "") if job else ""), default_tool=tool)
    chain = _job_chain(tm, jid) if jid else []
    # De-duplicate across the tool job and every ancestor (autopilot steps can
    # re-run the same tool; the same weakness must not be reported twice).
    key = (f["title"].lower(), f["location"].lower(), f["target"].lower())
    for cid in chain:
        seen_keys = tm.jobs[cid].setdefault("_finding_keys", set())
        if key in seen_keys:
            return None
    fid = db.insert_finding(jid, (job or {}).get("session_id"), f)
    f["id"] = fid
    f["job_id"] = jid
    f["session_id"] = (job or {}).get("session_id")
    f["created_at"] = datetime.utcnow().isoformat() + "Z"
    ev = {"type": "finding", "finding": f}
    for cid in chain:
        cjob = tm.jobs[cid]
        cjob.setdefault("_finding_keys", set()).add(key)
        cjob.setdefault("_findings", []).append(f)
        if cid != jid:
            tm.emit(cid, ev)
    if jid:
        tm.emit(jid, ev)
        tm.log(jid, f"\n[+] {f['severity'].upper()} FINDING: {f['title']}"
                     + (f" ({f['location']})" if f["location"] else "") + f"  [#{fid}]\n")
    return f
