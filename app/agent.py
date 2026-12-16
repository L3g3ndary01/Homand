"""HOMAND Autopilot: autonomous plan -> run tool -> observe -> repeat loop.

The agent receives a goal from the user and, step by step, asks the AI engine
for a plan in a fenced ``homand-agent`` JSON block. Every proposed tool action
is validated (same allow-list as the normal chat) and executed with the same
tool code as the manual run form. The real tool output is fed back to the AI,
which adapts and continues until it marks the goal as done, the step limit is
reached, or the user presses Stop.

All progress is streamed as job events so the UI can show every step live.
"""
import json
import re
from datetime import datetime

from . import db
from .ai import build_engine
from .assistant import _offline_reply
from .catalog import build_agent_prompt, validate_actions
from .tasks import tasks as tm

_PLAN_RE = re.compile(r"```\s*homand[_-]?(?:agent|plan)\s*([\s\S]*?)```", re.I)

DEFAULT_STEPS = 8
MAX_STEPS = 16
_STEP_OUTPUT_CHARS = 4500
_PROMPT_OUTPUT_BUDGET = 16000
_HISTORY_MESSAGES = 8
_HISTORY_CHARS = 1500
_FINDINGS_IN_PROMPT = 40

_NO_BLOCK_NOTE = (
    "Your previous reply had no ```homand-agent``` JSON block. You MUST reply with "
    "exactly one fenced ```homand-agent``` JSON block and nothing after it."
)
_EMPTY_PLAN_NOTE = (
    "Your previous plan had no valid HOMAND tool action and done=false. Add at least "
    "one valid action from the catalog, or set done=true with the full answer in final."
)


def _clip(text, limit):
    text = str(text or "").strip()
    if len(text) <= limit:
        return text
    head = max(200, limit // 2)
    tail = max(200, limit - head)
    return text[:head] + "\n... [output shortened] ...\n" + text[-tail:]


def extract_plan(text):
    """Return (plan_dict_or_None, clean_text) from one AI reply."""
    text = text or ""
    match = _PLAN_RE.search(text)
    if not match:
        return None, text.strip()
    raw = match.group(1).strip()
    data = None
    try:
        data = json.loads(raw)
    except Exception:  # noqa
        m = re.search(r"\{[\s\S]*\}", raw)
        if m:
            try:
                data = json.loads(m.group(0))
            except Exception:  # noqa
                data = None
    clean = (text[:match.start()] + text[match.end():]).strip()
    if not isinstance(data, dict):
        return None, clean or text.strip()
    return data, clean


def normalize_plan(plan, known_tools, clean=""):
    thought = str(plan.get("thought") or "").strip()[:1500]
    message = str(plan.get("message") or "").strip()[:1200]
    done = bool(plan.get("done"))
    final = str(plan.get("final") or "").strip()[:12000]
    if done and not final:
        final = clean or message
    actions = validate_actions(plan.get("actions") or [], known_tools)
    return {"thought": thought, "message": message, "actions": actions,
            "done": done, "final": final}


def _history_block(history):
    if not history:
        return ""
    lines = ["Earlier conversation (oldest first):"]
    for m in history[-_HISTORY_MESSAGES:]:
        role = "User" if m.get("role") == "user" else "Assistant"
        content = str(m.get("content") or "").strip()[:_HISTORY_CHARS]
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


def _step_prompt(goal, history_block, runs, findings, step, max_steps, last_note=""):
    parts = [f"USER GOAL:\n{goal}", ""]
    if history_block:
        parts += [history_block, ""]
    parts += [_findings_block(findings), ""]
    parts += [f"AUTOPILOT RUN SO FAR ({len(runs)} tool run(s)):", _format_runs(runs), ""]
    if last_note:
        parts += [f"IMPORTANT: {last_note}", ""]
    parts.append(
        f"You are on step {step} of {max_steps}. Decide the next action and reply with "
        "exactly one ```homand-agent``` JSON block. If the goal is complete, set done=true "
        "with the full report in final and an empty actions list."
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


def run_agent(job_id, job, cfg, session_id, history, goal, known_tools, run_tool,
              max_steps=DEFAULT_STEPS):
    """Run the autonomous loop inside an existing agent job (background thread)."""
    max_steps = max(1, min(MAX_STEPS, int(max_steps or DEFAULT_STEPS)))

    def emit(ev):
        tm.emit(job_id, ev)

    def log(text):
        tm.log(job_id, text)

    def finish(reply, status="completed", provider="", model=""):
        reply = (reply or "Autopilot finished without a report.").strip()
        reply = _append_findings(reply, list(job.get("_findings") or []))
        emit({"type": "agent_final", "reply": reply, "status": status,
              "provider": provider, "model": model})
        log("\n[+] Autopilot finished.\n")
        db.insert_chat_message(session_id, "assistant", reply, [])
        if status == "cancelled":
            job["cancel"] = True
        job["finished_at"] = datetime.utcnow().isoformat() + "Z"

    engine = build_engine(cfg)
    if not engine.available:
        finish(_offline_reply("no AI provider configured"))
        return

    system = build_agent_prompt()
    runs = []
    history_block = _history_block(history)
    final_reply = ""
    status = "completed"
    provider = ""
    model = ""

    try:
        for step in range(1, max_steps + 1):
            if job.get("cancel"):
                status = "cancelled"
                final_reply = "Stopped by user before the goal was finished." + _runs_summary(runs)
                break

            plan = None
            plain_text = ""
            ai_error = ""
            last_note = ""

            for _attempt in range(2):
                prompt = _step_prompt(goal, history_block, runs, list(job.get("_findings") or []),
                                      step, max_steps, last_note)
                text = engine.generate(system, prompt, timeout=150)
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
                if not plan["done"] and not plan["actions"]:
                    plan = None
                    last_note = _EMPTY_PLAN_NOTE
                    continue
                break

            if plan is None:
                if plain_text:
                    final_reply = plain_text
                elif runs:
                    final_reply = (
                        "Autopilot stopped because the AI provider did not answer"
                        + (f" ({ai_error[:200]})" if ai_error else "")
                        + "." + _runs_summary(runs)
                    )
                else:
                    final_reply = _offline_reply(ai_error)
                break

            provider = getattr(engine, "last_provider", "") or provider
            model = getattr(engine, "last_model", "") or model

            if plan["message"]:
                log(f"[*] Step {step}: {plan['message']}\n")
            emit({"type": "agent_step", "step": step, "thought": plan["thought"],
                  "message": plan["message"]})

            if plan["done"]:
                final_reply = plan["final"] or plan["message"] or "Goal completed."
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

            if job.get("cancel"):
                status = "cancelled"
                final_reply = "Stopped by user before the goal was finished." + _runs_summary(runs)
                break
        else:
            final_reply = (
                f"Autopilot reached the step limit ({max_steps} steps) before the AI marked the goal done."
                + _runs_summary(runs)
            )
    except Exception as e:  # noqa
        status = "failed"
        final_reply = f"Autopilot stopped because of an internal error: {e}" + _runs_summary(runs)

    finish(final_reply, status, provider, model)
