"""HOMAND Autopilot: autonomous plan -> run tool -> observe -> repeat loop.

The agent receives a goal from the user and, step by step, asks the AI engine
for a plan in a JSON block. Every proposed tool action is validated (same
allow-list as the normal chat) and executed with the same tool code as the
manual run form. The real tool output is fed back to the AI, which adapts and
continues until it marks the goal as done, the step limit is reached, or the
user presses Stop.

The plan parser is tolerant: models sometimes skip the code fence, use
``parameters`` instead of ``params``, or use ``actions_list``. Those plans are
still executed, and raw plan JSON is never shown to the user as the answer.

All progress is streamed as job events so the UI can show every step live.
"""
import json
import re
from datetime import datetime

from . import db, findings as findings_mod
from .ai import build_engine
from .assistant import (_extract_actions, _offline_reply, _find_plan, _looks_like_plan_text,
                         _strip_plan_residue, _DeltaFilter, runtime_note, visible_reply)
from .catalog import build_agent_prompt, build_system_prompt, validate_actions
from .tasks import tasks as tm
from .tools import installer

_PLAN_KEYS = {"actions", "actions_list", "done", "final", "thought", "message",
              "tool", "tool_name", "parameters"}
_SMALLTALK_RE = re.compile(
    r"^\s*(hi|hello|hey|yo|salam|salam\s+alaikum|assalamu\s+alaikum|"
    r"good\s+(morning|afternoon|evening)|thanks?|thank\s+you|ok|okay|test)"
    r"[\s!.,?]*$", re.I)
_URL_RE = re.compile(
    r"https?://|\bwww\.|\b[a-z0-9][a-z0-9-]{0,62}\."
    r"(?:com|net|org|io|live|dev|app|co|me|info|xyz|online|site|tech|ai|"
    r"uk|de|fr|us|ru|tv|cc|gg|local|lan|internal|example)\b", re.I)
_ADVISORY_RE = re.compile(
    r"\b(step[- ]by[- ]step|testing plan|test plan|methodology|decision guide|"
    r"rules of engagement|harden(?:ing)?|best practices?|how (?:do|can|should|to)|"
    r"what is|what are|why\b|explain|which homand tool|guide|checklist|"
    r"compare|difference between|which (?:ai |llm )?model|what (?:ai |llm )?model|"
    r"which (?:ai|llm|provider)|what (?:ai|llm|provider)|who are you|what are you|"
    r"your name|what can you do|what do you do|your capabilities|"
    r"are you (?:an? )?(?:ai|bot|human|real|chatgpt|claude|gpt)|"
    r"introduce yourself|tell me about yourself|how do you work)\b", re.I)

DEFAULT_STEPS = 0          # 0 = no step limit: run until the AI marks the goal done
MAX_STEPS = 500            # safety ceiling used only when steps run away
_HARD_STEP_CAP = 500       # stop an unlimited run after this many steps
_STEP_OUTPUT_CHARS = 20000
_PROMPT_OUTPUT_BUDGET = 80000
_HISTORY_MESSAGES = 20
_HISTORY_CHARS = 8000
_FINDINGS_IN_PROMPT = 100

_NO_BLOCK_NOTE = (
    "Your previous reply had no valid JSON plan. You MUST reply with exactly one "
    "```homand-agent``` JSON block using the keys thought, message, actions, done, "
    "final (each action: tool, label, params) and nothing after it. The block must be "
    "valid JSON: write line breaks inside strings as \\n, never as raw line breaks."
)
_EMPTY_PLAN_NOTE = (
    "Your previous plan had no valid HOMAND tool action and done=false. Add at least "
    "one valid action from the catalog, or set done=true with the full answer in final."
)
_TARGET_RE = re.compile(
    r"\b(?:https?://)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|live|dev|app|co|me|info|xyz|online|site|tech|ai|uk|de|fr|us|ru|tv|cc|gg|"
    r"local|lan|internal|example|shop|store|pro|cloud|blog|link|top|club|pw|ws|biz|edu|gov|mil|int|"
    r"ca|au|in|eu|nl|it|es|ch|se|no|pl|br|tr|ir|sa|ae|pk|id|my|sg|hk|ro|cz|gr|pt|be|at|dk|fi|"
    r"ie|nz|za|mx|ar|cl|kr|jp|cn|tw)\b(?::\d{1,5})?", re.I)
_PC_LINK_RE = re.compile(
    r"\b(?:open|launch|visit|browse|go\s+to)\b[^\n]{0,60}"
    r"\b(?:link|url|browser|chrome|edge|firefox|website|web\s?page)\b", re.I)
_SCAN_INTENT_RE = re.compile(
    r"\b(?:scan|hunt|test\w*|assess\w*|vuln\w*|pentest|penetration|audit\w*|exploit\w*|attack\w*|"
    r"hack\w*|breach\w*|finding\w*|report\w*|recon\w*|enumerat\w*|fuzz\w*|secur\w*|target|backend|"
    r"server\w*|subdomain\w*|port\w*|inject\w*|traversal|xss|sqli|upload\w*|admin|credential\w*|"
    r"authori[sz]\w*|continue|everything|deep\w*)\b", re.I)
_CORE_SCAN_CHECKS = (
    ("webhunt", "webhunt on the main URL (start with depth=normal, then run depth=deep when it finds anything)"),
    ("vulnscan", "vulnscan on the main URL with depth=deep (headers, files, admin panels, XSS/SQLi/SSTI/cmdi/traversal/IDOR, CORS)"),
    ("recon", "recon on the root domain (WHOIS, DNS, crt.sh subdomains, HTTP fingerprint) to find all hosts in scope"),
)
_EXTRA_SCAN_TOOLS = ("nmap", "ffuf", "nikto", "wpscan", "sqlmap", "searchsploit", "hydra", "masscan")
_FINDING_FIELDS = ("title", "severity", "category", "location", "cwe", "cvss", "description",
                   "evidence", "how_to_use", "impact", "remediation", "target")


def _clip(text, limit):
    text = str(text or "").strip()
    if len(text) <= limit:
        return text
    head = max(200, limit // 2)
    tail = max(200, limit - head)
    return text[:head] + "\n... [output shortened] ...\n" + text[-tail:]


def _looks_like_json(text):
    s = str(text or "").strip()
    if not s:
        return False
    if _looks_like_plan_text(s):
        return True
    inner = s
    if inner.startswith("```"):
        inner = re.sub(r"^```[^\n]*\n?", "", inner)
        if inner.rstrip().endswith("```"):
            inner = inner.rstrip()[:-3]
        inner = inner.strip()
    return bool(inner) and inner[0] in "{[" and inner[-1] in "}]"


def _loads_plan_array(text):
    t = (text or "").strip()
    if not t.startswith("["):
        return None
    from .assistant import _loads_lenient
    arr = _loads_lenient(t)
    if isinstance(arr, list) and arr and all(isinstance(x, dict) and ("tool" in x or "name" in x) for x in arr):
        return arr
    return None


def _find_plan_json(text):
    """Return (dict, start, end) for the first plan-like JSON object in text."""
    decoder = json.JSONDecoder()
    idx = 0
    while idx < len(text):
        pos = text.find("{", idx)
        if pos < 0:
            return None, 0, 0
        try:
            data, end = decoder.raw_decode(text, pos)
        except Exception:  # noqa
            idx = pos + 1
            continue
        if isinstance(data, dict) and (set(data) & _PLAN_KEYS):
            return data, pos, end
        idx = end
    return None, 0, 0


def extract_plan(text):
    """Return (plan_dict_or_None, clean_text) from one AI reply.

    Accepts fenced blocks (homand-agent / homand-plan / json), bare JSON and
    slightly broken JSON (raw line breaks, trailing commas, cut-off text).
    """
    text = text or ""
    data, start, end = _find_plan(text)
    if isinstance(data, dict):
        clean = (text[:start] + text[end:]).strip()
        clean = _strip_plan_residue(clean)
        if _looks_like_plan_text(clean):
            clean = ""
        return data, clean
    arr = _loads_plan_array(text)
    if arr is not None:
        return {"actions": arr}, ""
    return None, visible_reply(text)


def _stringify_final(val, depth=0):
    """Turn any AI 'final' value into readable markdown (never raw JSON)."""
    if val is None:
        return ""
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, bool):
        return "Yes" if val else "No"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, dict):
        if not val:
            return ""
        for k in ("report", "summary", "answer", "message", "text", "content", "result"):
            v = val.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        lines = []
        for k, v in val.items():
            s = _stringify_final(v, depth + 1)
            if not s:
                continue
            key = str(k).replace("_", " ").strip().capitalize()
            if "\n" in s:
                lines.append(f"**{key}:**\n{s}")
            else:
                lines.append(f"- **{key}:** {s}")
        return "\n".join(lines)
    if isinstance(val, list):
        lines = []
        for item in val[:40]:
            s = _stringify_final(item, depth + 1)
            if s:
                lines.append("- " + s.replace("\n", "\n  "))
        return "\n".join(lines)
    return str(val).strip()


def _split_record_actions(raw_actions):
    """Split Autopilot record_finding actions from real tool actions."""
    if isinstance(raw_actions, dict):
        raw_actions = [raw_actions]
    if not isinstance(raw_actions, list):
        return [], []
    records, rest = [], []
    for a in raw_actions:
        if not isinstance(a, dict):
            rest.append(a)
            continue
        name = str(a.get("tool") or a.get("name") or "").strip().lower()
        if name != "record_finding":
            rest.append(a)
            continue
        p = {}
        for key in ("params", "parameters", "arguments", "args", "input"):
            if isinstance(a.get(key), dict):
                p = dict(a[key])
                break
        for k in _FINDING_FIELDS:
            if k not in p and a.get(k) not in (None, ""):
                p[k] = a[k]
        rec = {k: str(p[k])[:4000] for k in _FINDING_FIELDS if p.get(k) not in (None, "")}
        if rec.get("title") and (rec.get("evidence") or rec.get("description")):
            records.append(rec)
    return records, rest


def _clean_plan_items(raw):
    """Normalize an AI checklist into ['[x] done item', '[ ] open item'] entries."""
    if isinstance(raw, str):
        raw = [x for x in re.split(r"\n+", raw) if x.strip()]
    if not isinstance(raw, list):
        return []
    items = []
    for entry in raw[:16]:
        done = False
        if isinstance(entry, dict):
            text = str(entry.get("step") or entry.get("item") or entry.get("title") or entry.get("text") or "").strip()
            status = str(entry.get("status") or entry.get("done") or "").strip().lower()
            done = status in ("true", "1", "done", "complete", "completed", "finished", "[x]")
        else:
            text = str(entry or "").strip()
        if not text:
            continue
        m = re.match(r"^\[\s*([xX✓]|done|yes)?\s*\]\s*(.*)$", text)
        if m:
            done = bool(m.group(1)) or done
            text = m.group(2).strip()
        else:
            m2 = re.match(r"^(?:done|completed|finished)\s*[:\-]\s*(.*)$", text, re.I)
            if m2:
                done, text = True, m2.group(1).strip()
            else:
                m3 = re.match(r"^(?:todo|to do|pending|doing|in progress|next)\s*[:\-]\s*(.*)$", text, re.I)
                if m3:
                    text = m3.group(1).strip()
                else:
                    text = re.sub(r"^(?:[-*•]|\d+[.)])\s+", "", text).strip()
        text = re.sub(r"\s+", " ", text)[:220]
        if text:
            items.append(f"[{'x' if done else ' '}] {text}")
    return items


def normalize_plan(plan, known_tools, clean=""):
    plan = plan if isinstance(plan, dict) else {}
    thought = str(plan.get("thought") or "").strip()[:4000]
    message = str(plan.get("message") or plan.get("summary") or "").strip()[:4000]
    raw_plan = plan.get("plan")
    if raw_plan is None:
        raw_plan = plan.get("todo")
    agent_plan = _clean_plan_items(raw_plan)
    notes = str(plan.get("notes") or plan.get("memory") or "").strip()[:6000]
    raw_actions = plan.get("actions")
    if raw_actions is None:
        raw_actions = plan.get("actions_list")
    if raw_actions is None and ("tool" in plan or "name" in plan or "parameters" in plan):
        raw_actions = [plan]
    record, tool_raw = _split_record_actions(raw_actions or [])
    actions = validate_actions(tool_raw, known_tools)
    final = _stringify_final(plan.get("final"))
    if not final:
        for key in ("answer", "report", "response", "result"):
            final = _stringify_final(plan.get(key))
            if final:
                break
    if final and _looks_like_plan_text(final):
        final = visible_reply(final)
    final = visible_reply(final)[:60000] if final else ""
    if "done" in plan:
        done = bool(plan.get("done"))
    else:
        done = bool(final) and not actions and not record
    if done and not final:
        candidate = clean.strip() if clean and not _looks_like_json(clean) else ""
        final = candidate or message
    return {"thought": thought, "message": message, "plan": agent_plan, "notes": notes,
            "actions": actions, "record": record, "done": done, "final": final}


def _history_block(history):
    if not history:
        return ""
    lines = ["Earlier conversation (oldest first):"]
    for m in history[-_HISTORY_MESSAGES:]:
        role = "User" if (m.get("role") == "user") else "Assistant"
        content = str(m.get("content") or "").strip()
        if role != "User":
            content = visible_reply(content) or content
        content = content[:_HISTORY_CHARS]
        if content:
            lines.append(f"{role}: {content}")
    return "\n".join(lines)


def _format_runs(runs):
    if not runs:
        return "No tool runs yet."
    blocks = []
    budget = _PROMPT_OUTPUT_BUDGET
    remaining = len(runs)
    for r in runs:
        per = min(_STEP_OUTPUT_CHARS, max(700, budget // max(1, remaining)))
        out = _clip(r.get("output") or "", per)
        budget = max(0, budget - len(out))
        remaining -= 1
        try:
            params = json.dumps(r.get("params") or {}, ensure_ascii=False)[:400]
        except Exception:  # noqa
            params = "{}"
        blocks.append(
            f"Step {r['step']} - tool {r['tool']} ({r.get('label') or r['tool']})\n"
            f"Parameters: {params}\n"
            f"Status: {r.get('status', 'completed')}\n"
            "Output:\n```text\n" + out + "\n```"
        )
    return "\n\n".join(blocks)


def _findings_block(findings):
    if not findings:
        return "FINDINGS FOUND SO FAR: none yet (real weaknesses detected by the tools appear here with an id, severity and location)."
    lines = [f"FINDINGS FOUND SO FAR ({len(findings)} real finding(s), stored in the Findings panel):"]
    for f in findings[-_FINDINGS_IN_PROMPT:]:
        lines.append(
            f"- #{f.get('id')} [{str(f.get('severity') or 'info').upper()}] {f.get('title')}"
            + (f" | {f.get('cwe')}" if f.get('cwe') else "")
            + f" | location: {f.get('location') or f.get('target') or '-'}"
            + (f"\n  what: {_clip(f.get('description') or '', 220)}" if f.get('description') else "")
        )
    return "\n".join(lines)


def _append_findings(reply, findings):
    if not findings or "Findings recorded" in (reply or ""):
        return reply
    seen, rows = set(), []
    for f in findings:
        key = (f.get("title"), f.get("location"))
        if key in seen:
            continue
        seen.add(key)
        rows.append(f)
    if not rows:
        return reply
    lines = ["", "", "## Findings recorded by HOMAND detectors", "",
             "| # | Severity | Finding | Location | CWE |", "|---|---|---|---|---|"]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(rows, key=lambda x: order.get(str(x.get("severity")).lower(), 5)):
        loc = str(f.get("location") or f.get("target") or "").replace("|", "/")[:90]
        title = str(f.get("title") or "").replace("|", "/")[:120]
        lines.append(f"| #{f.get('id')} | {str(f.get('severity') or 'info').upper()} | {title} | {loc} | {f.get('cwe') or '-'} |")
    lines.append("")
    lines.append("Open any finding in the Findings panel to see what it is, how to use it, what an attacker can do with it and how to fix it.")
    return (reply or "").rstrip() + "\n" + "\n".join(lines)


def _goal_target(goal):
    g = str(goal or "")
    m = re.search(r"https?://[^\s<>\"'`)\]]+", g, re.I)
    if m:
        return m.group(0).rstrip(".,;:")
    m = _TARGET_RE.search(g)
    if m:
        return m.group(0)
    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b", g)
    return m.group(0) if m else ""


def _is_scan_goal(goal):
    """True when the user gave a real target to assess (not a PC 'open link' request)."""
    g = str(goal or "").strip()
    if not g or _is_smalltalk(g) or _is_advisory(g):
        return False
    if not _goal_target(g):
        return False
    if _PC_LINK_RE.search(g) and not _SCAN_INTENT_RE.search(g):
        return False
    if _SCAN_INTENT_RE.search(g):
        return True
    rest = _TARGET_RE.sub(" ", re.sub(r"https?://\S+", " ", g))
    return len(re.findall(r"[A-Za-z0-9]+", rest)) <= 6


def _missing_core_checks(goal, runs):
    if not _is_scan_goal(goal):
        return []
    done = {str(r.get("tool") or "") for r in runs}
    return [(tool, desc) for tool, desc in _CORE_SCAN_CHECKS if tool not in done]


def _installed_extra_tools():
    out = []
    for tool in _EXTRA_SCAN_TOOLS:
        try:
            if not installer.needs_install(tool):
                out.append(tool)
        except Exception:  # noqa
            pass
    return out


def _coverage_block(goal, runs):
    """Prompt block that keeps Autopilot on the user's target until it is fully tested."""
    if not _is_scan_goal(goal):
        return []
    target = _goal_target(goal)
    parts = [f"TARGET SCOPE: {target} (given by the user; the whole host/domain and its subdomains are in scope)."]
    missing = _missing_core_checks(goal, runs)
    if missing:
        parts.append("REQUIRED COVERAGE STILL MISSING (Autopilot rejects done=true until each one has run):")
        parts += [f"- {tool}: {desc}" for tool, desc in missing]
    else:
        parts.append("REQUIRED CORE COVERAGE: done. Now go deeper on every lead (subdomains, backend hosts, "
                     "non-standard ports, admin panels, upload/file endpoints, exposed files, app packages). "
                     "Prove impact with the matching tools and record every confirmed weakness.")
    extra = _installed_extra_tools()
    if extra:
        parts.append("Installed extra tool programs on this PC: " + ", ".join(extra)
                     + ". Use every one that fits the target and the findings.")
    return parts + [""]


def _step_prompt(goal, history_block, runs, findings, step, max_steps, last_note="",
                 plan=None, notes=""):
    parts = [f"USER GOAL:\n{goal}", ""]
    parts += _coverage_block(goal, runs)
    if plan:
        parts += ["YOUR CURRENT PLAN (update it every step: mark finished items [x]):",
                  *[f"- {item}" for item in plan], ""]
    else:
        parts += ["YOUR PLAN: none yet. On this first step write the full step-by-step plan for the goal "
                  "in 'plan' (array of strings, each starting with '[ ] ').", ""]
    if notes:
        parts += ["YOUR WORKING NOTES (your memory from earlier steps - keep what matters, "
                  "correct wrong facts, add new facts):", notes, ""]
    if history_block:
        parts += [history_block, ""]
    parts += [_findings_block(findings), ""]
    parts += [f"AUTOPILOT RUN SO FAR ({len(runs)} tool run(s)):", _format_runs(runs), ""]
    if last_note:
        parts += [f"IMPORTANT: {last_note}", ""]
    where = (f"You are on step {step} of {max_steps}." if max_steps
             else f"You are on step {step}. There is no step limit - keep going until the goal is complete.")
    parts.append(
        f"{where} Decide the next action and reply with "
        "exactly one valid ```homand-agent``` JSON block (write line breaks inside strings as \\n, "
        "never as raw line breaks). Include the updated 'plan' (mark finished items [x]) and updated "
        "'notes' (your working memory: confirmed facts, hosts/URLs/ports, technologies, open questions). "
        "To save a weakness you confirmed yourself from real output (for example a curl response) that is not yet "
        "in FINDINGS FOUND SO FAR, add one action with tool record_finding and params title, severity, category, "
        "location, cwe, description, evidence, how_to_use, impact, remediation. "
        "If the goal is complete, set done=true with the full report in final and an empty actions list."
    )
    return "\n".join(parts)


def _runs_summary(runs):
    if not runs:
        return "No HOMAND tool was run."
    lines = ["", "", "Tool runs completed in this session:"]
    for r in runs:
        lines.append(f"- Step {r['step']}: {r['tool']} ({r.get('status', 'completed')})")
    lines.append("Outputs are saved in the Evidence tab.")
    return "\n".join(lines)


def _is_smalltalk(goal):
    return bool(_SMALLTALK_RE.match(goal or ""))


def _is_advisory(goal):
    """Questions, explanations and plan requests that need an answer, not tool runs."""
    goal = goal or ""
    if _is_smalltalk(goal):
        return True
    if _URL_RE.search(goal):
        return False
    if _ADVISORY_RE.search(goal):
        return True
    words = goal.split()
    if len(words) <= 18 and goal.strip().endswith("?"):
        return True
    return False


def _fallback_report(goal, runs, findings, note="", max_steps=0):
    lines = ["## Summary", "", note or "Autopilot finished.", ""]
    lines += ["## Goal", "", goal.strip(), ""]
    if runs:
        lines += ["## Tool runs", ""]
        for r in runs:
            lines.append(f"- Step {r['step']}: **{r['tool']}** ({r.get('label') or r['tool']}) - {r.get('status', 'completed')}")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    if findings:
        lines += ["", "## Findings", "", "| # | Severity | Finding | Location |", "|---|---|---|---|"]
        for f in sorted(findings, key=lambda x: order.get(str(x.get("severity")).lower(), 5)):
            loc = str(f.get("location") or f.get("target") or "").replace("|", "/")[:90]
            title = str(f.get("title") or "").replace("|", "/")[:120]
            lines.append(f"| #{f.get('id')} | {str(f.get('severity') or 'info').upper()} | {title} | {loc} |")
    else:
        lines += ["", "No confirmed findings were recorded by the detectors in this run."]
    return "\n".join(lines).strip()


def _synthesize_report(engine, goal, runs, findings, emit):
    """Ask the AI to write the final professional report from the REAL run output."""
    system = (
        "You are HOMAND Copilot, a senior penetration tester writing the final report of an "
        "authorized assessment. Use ONLY the real tool output and findings given. Never invent "
        "results or vulnerabilities. Write clean markdown with: ## Objective, ## What was "
        "tested and authorization note, ## Tools run and what they returned, ## Findings "
        "(grouped by severity, each with evidence, impact and fix, include finding ids like #12), "
        "## Next steps. Be concise, specific and professional. Do not output JSON or code "
        "fences around the whole answer."
    )
    prompt = (
        f"GOAL:\n{goal}\n\n"
        f"{_findings_block(findings)}\n\n"
        f"REAL TOOL RUNS:\n{_format_runs(runs)}\n"
    )
    if emit:
        emit({"type": "agent_delta", "text": "", "slot": "report", "reset": True})
    flt = _DeltaFilter((lambda piece: emit({"type": "agent_delta", "text": piece, "slot": "report"})) if emit else None)
    text = engine.stream(system, prompt, flt.feed, timeout=300)
    flt.finish()
    text = (text or "").strip()
    if not text:
        text = engine.generate(system, prompt, timeout=300)
    if text:
        text = visible_reply(str(text))
        if not text or _looks_like_json(text):
            return ""
        return text
    return ""


def _direct_answer(engine, goal, history_block, emit):
    """Answer a greeting / question / plan request in chat style, with live tokens."""
    prompt = (history_block + "\n\n" if history_block else "") + goal
    system = build_system_prompt(runtime_note(engine))
    flt = _DeltaFilter((lambda piece: emit({"type": "agent_delta", "text": piece, "slot": "report"})) if emit else None)
    text = engine.stream(system, prompt, flt.feed, timeout=300)
    flt.finish()
    if not text:
        return ""
    return visible_reply(text) or ""


def run_agent(job_id, job, cfg, session_id, history, goal, known_tools, run_tool,
              max_steps=DEFAULT_STEPS):
    """Run the autonomous loop inside an existing agent job (background thread)."""
    try:
        want = int(max_steps)
    except (TypeError, ValueError):
        want = DEFAULT_STEPS
    if want < 0:
        want = 0
    # 0 means no step limit: keep going until the AI marks the goal done or the user stops.
    max_steps = min(MAX_STEPS, want) if want else 0

    def emit(ev):
        tm.emit(job_id, ev)

    def log(text):
        tm.log(job_id, text)

    def finish(reply, status="completed", provider="", model=""):
        reply = visible_reply(reply or "")
        if not reply or _looks_like_json(reply):
            reply = _fallback_report(goal, runs, list(job.get("_findings") or []),
                                     "The AI returned an unreadable answer.")
        reply = _append_findings(reply, list(job.get("_findings") or []))
        emit({"type": "agent_final", "reply": reply, "status": status,
              "provider": provider, "model": model})
        log("\n[+] Autopilot finished.\n")
        db.insert_chat_message(session_id, "assistant", reply, [])
        if status == "cancelled":
            job["cancel"] = True
        job["finished_at"] = datetime.utcnow().isoformat() + "Z"

    runs = []
    agent_plan = []
    agent_notes = ""
    history_block = _history_block(history)
    final_reply = ""
    status = "completed"
    provider = ""
    model = ""

    engine = build_engine(cfg)
    if not engine.available:
        finish(_offline_reply("no AI provider configured"))
        return

    try:
        # Greetings, questions and plan/methodology requests get a direct answer.
        if _is_advisory(goal):
            emit({"type": "agent_thinking", "step": 1})
            log("[*] Answering your question directly (no tool run needed)...\n")
            reply = _direct_answer(engine, goal, history_block, emit)
            if not reply:
                err = getattr(engine, "error", "") or ""
                if err:
                    reply = _offline_reply(err)
                    status = "failed"
                else:
                    reply = "I could not read the AI answer cleanly. Please send your question again."
            finish(reply, status, getattr(engine, "last_provider", ""), getattr(engine, "last_model", ""))
            return

        system = build_agent_prompt(runtime_note(engine))
        last_plan_note = ""
        done_rejections = 0

        step = 0
        while True:
            step += 1
            if job.get("cancel"):
                status = "cancelled"
                final_reply = "Stopped by user before the goal was finished." + _runs_summary(runs)
                break

            plan = None
            plain_text = ""
            ai_error = ""
            last_note = last_plan_note
            last_plan_note = ""

            for _attempt in range(3):
                if job.get("cancel"):
                    break
                emit({"type": "agent_thinking", "step": step})
                prompt = _step_prompt(goal, history_block, runs, list(job.get("_findings") or []),
                                      step, max_steps, last_note, plan=agent_plan, notes=agent_notes)
                text = engine.generate(system, prompt, timeout=300)
                if not text:
                    ai_error = getattr(engine, "error", "") or "AI provider did not answer"
                    last_note = ""
                    continue
                ai_error = ""
                raw_plan, clean = extract_plan(text)
                if raw_plan is None:
                    plain_text = clean
                    last_note = _NO_BLOCK_NOTE
                    continue
                plan = normalize_plan(raw_plan, known_tools, clean)
                if not plan["done"] and not plan["actions"] and not plan.get("record"):
                    if clean and not _looks_like_json(clean):
                        plain_text = clean
                    elif plan["message"] and not _looks_like_json(plan["message"]):
                        plain_text = plan["message"]
                    plan = None
                    last_note = _EMPTY_PLAN_NOTE
                    continue
                break

            if job.get("cancel"):
                status = "cancelled"
                final_reply = "Stopped by user before the goal was finished." + _runs_summary(runs)
                break

            if plan is None:
                plain_clean = visible_reply(plain_text) if plain_text else ""
                if plain_clean:
                    final_reply = plain_clean
                elif runs:
                    note = ""
                    if ai_error:
                        note = f"The AI provider did not answer on the next step ({ai_error[:200]})."
                    synth = _synthesize_report(engine, goal, runs, list(job.get("_findings") or []), emit)
                    final_reply = synth or _fallback_report(goal, runs, list(job.get("_findings") or []), note)
                else:
                    final_reply = (_offline_reply(ai_error) if ai_error else
                                   "Autopilot could not build a valid plan from the AI reply. "
                                   "Please send the goal again.")
                    if ai_error:
                        status = "failed"
                break

            provider = getattr(engine, "last_provider", "") or provider
            model = getattr(engine, "last_model", "") or model

            if plan["message"]:
                log(f"[*] Step {step}: {plan['message']}\n")
            emit({"type": "agent_step", "step": step, "thought": plan["thought"],
                  "message": plan["message"]})

            if plan.get("plan") and plan["plan"] != agent_plan:
                agent_plan = plan["plan"]
                emit({"type": "agent_plan", "step": step, "plan": agent_plan})
                log("[*] Plan:\n" + "".join(f"    {item}\n" for item in agent_plan))
            if plan.get("notes") and plan["notes"] != agent_notes:
                agent_notes = plan["notes"]
                emit({"type": "agent_notes", "step": step, "notes": agent_notes})

            if plan["done"]:
                missing = _missing_core_checks(goal, runs)
                if missing and done_rejections < 3:
                    done_rejections += 1
                    names = ", ".join(t for t, _ in missing)
                    target = _goal_target(goal) or "the target URL"
                    last_plan_note = (
                        f"You cannot mark the goal done yet: required checks have not been run ({names}). "
                        "Reply with done=false and actions that run the missing checks now. Use the exact tool "
                        f"keys and params, for example webhunt {{url:'{target}', depth:'deep', download_apps:true}}, "
                        f"vulnscan {{url:'{target}', depth:'deep', admin_brute:false, idor_scan:true}}, "
                        f"recon {{domain:'{target.replace('https://', '').replace('http://', '').split('/')[0].split(':')[0]}'}}. "
                        "Then keep going on every lead until the whole target is covered."
                    )
                    log(f"[*] Autopilot is not done yet: required checks {names} have not been run.\n")
                    emit({"type": "agent_step", "step": step, "thought": "",
                          "message": f"Continuing: required checks still missing ({names})."})
                    continue
                final_reply = plan["final"] or plan["message"] or ""
                if runs and (not final_reply or _looks_like_json(final_reply)
                             or len(final_reply.strip()) < 60):
                    synth = _synthesize_report(engine, goal, runs, list(job.get("_findings") or []), emit)
                    if synth:
                        final_reply = synth
                if not final_reply or _looks_like_json(final_reply):
                    final_reply = _fallback_report(goal, runs, list(job.get("_findings") or []),
                                                   "Autopilot completed the goal.")
                break

            for act in plan["actions"]:
                if job.get("cancel"):
                    break
                tool = act["tool"]
                params = act.get("params") or {}
                label = act.get("label") or tool
                tool_phase = f"Step {step}: {label}"
                tm.step(job_id, tool_phase)
                emit({"type": "agent_action_start", "step": step, "tool": tool,
                      "label": label, "params": params})
                try:
                    params_txt = json.dumps(params, ensure_ascii=False)[:300]
                except Exception:  # noqa
                    params_txt = "{}"
                log(f"[*] Running {tool} {params_txt}\n")
                try:
                    res = run_tool(tool, params, job)
                except Exception as e:  # noqa
                    res = {"status": "failed", "output": f"Tool failed to start: {e}", "job_id": ""}
                out = str((res or {}).get("output") or "")
                run_status = str((res or {}).get("status") or "completed")
                runs.append({"step": step, "tool": tool, "label": label, "params": params,
                             "status": run_status, "output": out})
                emit({"type": "agent_action_end", "step": step, "tool": tool,
                      "label": label, "status": run_status,
                      "output": _clip(out, _STEP_OUTPUT_CHARS)})
                log(f"[#] {tool} {run_status} ({len(out)} chars of output)\n")

            for rec in plan.get("record") or []:
                if job.get("cancel"):
                    break
                target = rec.get("target") or _goal_target(goal)
                if not target and runs:
                    target = str((runs[-1].get("params") or {}).get("url") or "")
                rec["target"] = target
                f = findings_mod.emit_finding(job_id, job, tm, rec, target=target, tool="autopilot")
                if f:
                    log(f"\n[+] FINDING RECORDED: #{f['id']} [{f['severity'].upper()}] {f['title']}"
                        + (f" ({f['location']})" if f.get("location") else "") + "\n")
                    runs.append({
                        "step": step, "tool": "record_finding", "label": "Record confirmed finding",
                        "params": {"title": rec.get("title", "")}, "status": "completed",
                        "output": f"Finding #{f['id']} [{f['severity']}] {f['title']} at {f.get('location') or target} recorded in the Findings panel.",
                    })
                    emit({"type": "agent_step", "step": step, "thought": "",
                          "message": f"Recorded finding #{f['id']}: {f['title']} ({f['severity']})."})
                else:
                    log("[*] That finding already exists in the Findings panel (duplicate skipped).\n")

            if job.get("cancel"):
                status = "cancelled"
                final_reply = "Stopped by user before the goal was finished." + _runs_summary(runs)
                break
            if max_steps and step >= max_steps:
                synth = _synthesize_report(engine, goal, runs, list(job.get("_findings") or []), emit)
                final_reply = synth or _fallback_report(
                    goal, runs, list(job.get("_findings") or []),
                    f"Autopilot reached the step limit ({max_steps} steps) before the AI marked the goal done.")
                break
            if not max_steps and step >= _HARD_STEP_CAP:
                synth = _synthesize_report(engine, goal, runs, list(job.get("_findings") or []), emit)
                final_reply = synth or _fallback_report(
                    goal, runs, list(job.get("_findings") or []),
                    f"Autopilot stopped after {step} steps before the AI marked the goal done.")
                break
    except Exception as e:  # noqa
        status = "failed"
        final_reply = f"Autopilot stopped because of an internal error: {e}" + _runs_summary(runs)

    finish(final_reply, status, provider, model)
