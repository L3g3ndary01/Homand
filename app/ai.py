"""AI analysis engine with automatic provider fallback.

Providers:
  - OpenCode Big Pickle (free, uses the ``opencode`` program installed on the PC;
    runs in a locked-down text-only agent with no tools, no shell and no edits)
  - Ollama / local OpenAI-compatible server (free, private, runs on your machine)
  - Gemini  (google.genai SDK, AI Studio key)
  - Groq    (OpenAI-compatible REST, free tier, Llama/Qwen models)
  - OpenRouter (OpenAI-compatible REST, ``:free`` community models)
  - DeepSeek (OpenAI-compatible REST)

``ai_provider`` in config selects the preferred provider; ``auto`` tries
OpenCode Big Pickle first, then the local Ollama server, then the free cloud
providers in order, until one succeeds. A quota-exhausted or offline provider
never breaks a request.
"""
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

try:
    from google import genai as _genai
    from google.genai import types as _types
    _HAVE_SDK = True
except Exception:  # noqa
    _genai = None
    _types = None
    _HAVE_SDK = False

_RETRYABLE = {429, 500, 503}

# Hard wall-clock budget for one cloud AI call (SDK / REST alike). A slow network
# must never stall a whole deep-dive scan.
_AI_CALL_TIMEOUT = 25
# Local models can take longer on CPU, so they get their own budget.
_LOCAL_TIMEOUT = 150
_executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)

_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
_OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
_DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
DEFAULT_LOCAL_URL = "http://127.0.0.1:11434"


def _normalize_base(url):
    base = str(url or DEFAULT_LOCAL_URL).strip() or DEFAULT_LOCAL_URL
    if not base.startswith(("http://", "https://")):
        base = "http://" + base
    return base.rstrip("/")


def local_chat_url(base_url):
    """OpenAI-compatible chat endpoint for Ollama / LM Studio / llama.cpp."""
    base = _normalize_base(base_url)
    if base.endswith("/v1"):
        return base + "/chat/completions"
    return base + "/v1/chat/completions"


def probe_local(base_url, api_key="", timeout=1.5):
    """Check whether a local Ollama-compatible server is reachable.

    Returns {"up": bool, "models": [names], "error": str}. Never raises.
    """
    import httpx

    base = _normalize_base(base_url)
    if base.endswith("/v1"):
        base = base[:-3]
    out = {"up": False, "models": [], "error": ""}
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    try:
        resp = httpx.get(base + "/api/tags", headers=headers, timeout=timeout)
        if resp.status_code >= 400:
            out["error"] = f"HTTP {resp.status_code}"
            return out
        data = resp.json()
        out["models"] = [str(m.get("name") or "") for m in data.get("models", []) if m.get("name")]
        out["up"] = True
    except Exception as e:  # noqa
        out["error"] = str(e)[:160]
    return out


def _call_gemini(client, model_name, contents, gen_config, timeout=_AI_CALL_TIMEOUT):
    """Run the SDK call in a worker thread so a hung network can't block the scan."""
    fut = _executor.submit(
        client.models.generate_content, model=model_name, contents=contents, config=gen_config
    )
    try:
        return fut.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
        raise TimeoutError(
            f"Gemini call did not respond within {timeout}s (network blocked or too slow)"
        )


def _call_openai_compat(url, api_key, model, system, user, json_mode, timeout):
    """Call any OpenAI-compatible endpoint (Ollama / Groq / OpenRouter / DeepSeek)."""
    import httpx

    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": user})
    payload = {"model": model, "messages": messages, "temperature": 0.2}
    if json_mode:
        payload["response_format"] = {"type": "json_object"}
    try:
        resp = httpx.post(
            url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload,
            timeout=timeout,
        )
    except Exception as e:  # noqa
        raise TimeoutError(f"provider unreachable: {e}")
    if resp.status_code >= 400:
        raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")
    try:
        data = resp.json()
        return data["choices"][0]["message"]["content"]
    except Exception:  # noqa
        raise RuntimeError("unexpected provider response: " + resp.text[:200])


def _stream_openai_compat(url, api_key, model, system, user, on_delta, timeout):
    """Stream tokens from an OpenAI-compatible endpoint (SSE). Returns full text."""
    import httpx

    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": user})
    payload = {"model": model, "messages": messages, "temperature": 0.2, "stream": True}
    parts = []
    try:
        with httpx.stream(
            "POST", url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json=payload, timeout=httpx.Timeout(timeout, connect=10.0),
        ) as resp:
            if resp.status_code >= 400:
                body = resp.read().decode("utf-8", "replace")
                raise RuntimeError(f"HTTP {resp.status_code}: {body[:200]}")
            for raw in resp.iter_lines():
                line = raw.decode("utf-8", "replace").strip() if isinstance(raw, bytes) else str(raw).strip()
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    obj = json.loads(data)
                    choice = (obj.get("choices") or [{}])[0]
                    piece = (choice.get("delta") or {}).get("content") or choice.get("message", {}).get("content") or ""
                except Exception:  # noqa
                    continue
                if piece:
                    parts.append(piece)
                    if on_delta:
                        try:
                            on_delta(piece)
                        except Exception:  # noqa
                            pass
    except RuntimeError:
        raise
    except Exception as e:  # noqa
        raise TimeoutError(f"provider unreachable: {e}")
    return "".join(parts)


# ---------------------------------------------------------------- OpenCode Big Pickle
_OPENCODE_DIR = Path(__file__).resolve().parent.parent / "data" / "opencode_sandbox"
_OPENCODE_DEFAULT_MODEL = "opencode/big-pickle"
_OPENCODE_AGENT = "homand"
_OPENCODE_TIMEOUT = 600
_OPENCODE_AGENT_SYSTEM = (
    "You are the AI assistant built into the HOMAND desktop app. "
    "Answer the user's message directly, completely and professionally in plain text or Markdown. "
    "The message may include HOMAND instructions and context; follow them and return only the requested answer. "
    "You cannot use tools: never call tools, run commands, read or write files, or browse the web."
)
_OPENCODE_DENY = ("shell", "edit", "webfetch", "websearch", "task", "subagent",
                  "glob", "grep", "todowrite", "skill", "lsp")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_OPENCODE_CACHE = {}
_OPENCODE_FREE_CACHE = {}
_OPENCODE_RETRY_DELAYS = (2, 6)
_OPENCODE_QUOTA_RE = re.compile(
    r"free usage (?:exceeded|limit)|used today'?s free|free messages|subscribe to go|"
    r"free[- ]tier.{0,40}(?:limit|exceeded|used up)|usage limit|quota", re.I)
_OPENCODE_TRANSIENT_RE = re.compile(
    r"rate limit|too many requests|try again later|temporarily|overloaded|"
    r"timed? ?out|timeout|econnreset|econnrefused|fetch failed|network error|"
    r"service unavailable|\b(?:429|500|502|503|504|529)\b", re.I)
_OPENCODE_MODEL_MISSING_RE = re.compile(
    r"model unavailable|model not found|no such model|unknown model|does not offer", re.I)
_LAST_OPENCODE_USED = {"model": ""}


def _strip_ansi(text):
    return _ANSI_RE.sub("", str(text or ""))


def normalize_opencode_model(name):
    """Accept friendly names like "Big Pickle" and return the OpenCode model ID."""
    s = str(name or "").strip()
    if not s:
        return _OPENCODE_DEFAULT_MODEL
    low = re.sub(r"[\s_/-]+", " ", s.lower())
    if "big pickle" in low or "big packle" in low:
        return _OPENCODE_DEFAULT_MODEL
    if "/" not in s:
        return "opencode/" + s
    return s


def _prefer_real_opencode(exe):
    """An npm .cmd shim is slower and can flash a console; prefer the real .exe."""
    p = str(exe or "")
    if p.lower().endswith((".cmd", ".bat")):
        base = Path(p).parent
        for rel in (
            Path("node_modules") / "@opencode" / "cli" / "bin" / "opencode.exe",
            Path("node_modules") / "@opencode" / "cli" / "bin" / "opencode",
            Path("node_modules") / "opencode-ai" / "bin" / "opencode.exe",
        ):
            q = base / rel
            if q.is_file():
                return str(q)
    return p


def find_opencode(explicit=""):
    """Locate the opencode program from Settings, PATH or common install folders."""
    raw = []
    exp = str(explicit or "").strip().strip('"')
    if exp:
        p = Path(os.path.expandvars(os.path.expanduser(exp)))
        names = ("opencode.exe", "opencode.cmd", "opencode.bat", "opencode") if os.name == "nt" else ("opencode",)
        try:
            if p.is_file():
                raw.append(str(p))
            elif p.is_dir():
                for n in names:
                    q = p / n
                    if q.is_file():
                        raw.append(str(q))
        except OSError:
            pass
    for name in ("opencode", "opencode.exe", "opencode.cmd", "opencode.bat"):
        try:
            found = shutil.which(name)
        except Exception:
            found = None
        if found:
            raw.append(found)
    home = Path.home()
    env = os.environ
    appdata = env.get("APPDATA") or str(home / "AppData" / "Roaming")
    local = env.get("LOCALAPPDATA") or str(home / "AppData" / "Local")
    programdata = env.get("ProgramData") or r"C:\ProgramData"
    dirs = [
        env.get("OPENCODE_BIN_DIR", ""),
        str(home / ".opencode" / "bin"),
        str(Path(local) / "opencode" / "bin"),
        str(Path(local) / "Programs" / "opencode"),
        str(Path(local) / "Programs" / "OpenCode"),
        str(Path(appdata) / "npm"),
        str(home / ".bun" / "bin"),
        str(home / "scoop" / "shims"),
        str(Path(programdata) / "chocolatey" / "bin"),
    ]
    names = ("opencode.exe", "opencode.cmd", "opencode.bat", "opencode") if os.name == "nt" else ("opencode",)
    for d in dirs:
        if not d:
            continue
        for n in names:
            q = Path(d) / n
            try:
                if q.is_file():
                    raw.append(str(q))
            except OSError:
                pass
    out, seen = [], set()
    for c in raw:
        c = _prefer_real_opencode(c)
        try:
            key = os.path.normcase(os.path.abspath(c))
        except Exception:
            key = c
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out[0] if out else ""


def _hidden_process_kwargs():
    kw = {}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            kw["startupinfo"] = si
        except Exception:
            pass
    return kw


def _exec_opencode(exe, args, timeout, cwd=None, stdin_bytes=None):
    cmd = [exe, *args]
    if os.name == "nt" and str(exe).lower().endswith((".cmd", ".bat")):
        cmd = [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", exe, *args]
    env = os.environ.copy()
    env.setdefault("NO_COLOR", "1")
    kw = _hidden_process_kwargs()
    if stdin_bytes is None:
        kw["stdin"] = subprocess.DEVNULL
    return subprocess.run(
        cmd, cwd=cwd, input=stdin_bytes, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=timeout, env=env, **kw,
    )


def _decode(data):
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data or "")


def opencode_info(explicit="", refresh=False):
    """Return {"found", "path", "version", "major", "flags", "error"} for opencode."""
    out = {"found": False, "path": "", "version": "", "major": 0,
           "flags": {}, "error": ""}
    exe = find_opencode(explicit)
    if not exe:
        out["error"] = "opencode program not found"
        return out
    out["found"] = True
    out["path"] = exe
    now = time.time()
    cached = _OPENCODE_CACHE.get(exe)
    if cached and not refresh and now - cached.get("ts", 0) < 300:
        info = dict(cached["info"])
        info["found"] = True
        info["path"] = exe
        return info
    version, major, err = "", 0, ""
    try:
        r = _exec_opencode(exe, ["--version"], 10)
        txt = _strip_ansi((_decode(r.stdout) or _decode(r.stderr)).strip())
        m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", txt)
        if m:
            version, major = m.group(0), int(m.group(1))
        elif r.returncode != 0:
            err = (txt or f"exit code {r.returncode}")[:200]
    except Exception as e:  # noqa
        err = str(e)[:200]
    flags = {}
    if not err:
        try:
            h = _exec_opencode(exe, ["run", "--help"], 10)
            help_text = _decode(h.stdout) + _decode(h.stderr)
            flags = {
                "standalone": "--standalone" in help_text,
                "archived": "--archived" in help_text,
                "format": "--format" in help_text,
                "agent": "--agent" in help_text,
                "model": "--model" in help_text,
            }
        except Exception:  # noqa
            flags = {}
    info = {"found": True, "path": exe, "version": version, "major": major,
            "flags": flags, "error": err}
    _OPENCODE_CACHE[exe] = {"ts": now, "info": info}
    return dict(info)


def _is_opencode_free_model(model):
    m = str(model or "").lower()
    return m == _OPENCODE_DEFAULT_MODEL or m.endswith("-free")


def opencode_free_models(exe, refresh=False):
    """Return the free OpenCode model IDs (Big Pickle first) from `opencode models`."""
    key = str(exe or "")
    now = time.time()
    cached = _OPENCODE_FREE_CACHE.get(key)
    if cached and not refresh and now - cached.get("ts", 0) < 900:
        return list(cached.get("models") or [])
    models = []
    try:
        r = _exec_opencode(key, ["models"], 20)
        for raw in (_decode(r.stdout) + "\n" + _decode(r.stderr)).splitlines():
            line = _strip_ansi(raw).strip()
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.:+-]+", line):
                continue
            if line == _OPENCODE_DEFAULT_MODEL or (
                    line.startswith("opencode/") and line.lower().endswith("-free")):
                if line not in models:
                    models.append(line)
    except Exception:  # noqa
        models = []
    models.sort(key=lambda m: (m != _OPENCODE_DEFAULT_MODEL, m))
    _OPENCODE_FREE_CACHE[key] = {"ts": now, "models": models}
    return list(models)


def _ensure_opencode_sandbox(use_agent=True):
    """Create an empty work folder with a locked-down OpenCode agent config."""
    d = _OPENCODE_DIR
    try:
        d.mkdir(parents=True, exist_ok=True)
    except Exception:
        return None
    cfg_path = d / "opencode.json"
    if use_agent:
        cfg = {
            "$schema": "https://opencode.ai/config.json",
            "model": _OPENCODE_DEFAULT_MODEL,
            "agents": {
                _OPENCODE_AGENT: {
                    "description": "HOMAND desktop assistant (answers directly, no tools)",
                    "mode": "primary",
                    "system": _OPENCODE_AGENT_SYSTEM,
                    "permissions": [
                        {"action": a, "resource": "*", "effect": "deny"} for a in _OPENCODE_DENY
                    ],
                }
            },
        }
        text = json.dumps(cfg, indent=2) + "\n"
        try:
            if not cfg_path.exists() or cfg_path.read_text(encoding="utf-8") != text:
                cfg_path.write_text(text, encoding="utf-8")
        except Exception:
            pass
    else:
        try:
            if cfg_path.exists():
                cfg_path.unlink()
        except Exception:
            pass
    return d


def _friendly_opencode_error(msg, model=""):
    s = re.sub(r"\s+", " ", _strip_ansi(msg)).strip()
    low = s.lower()
    if _OPENCODE_QUOTA_RE.search(low) and not (
            "free tier can only be used" in low or "no longer supports free models" in low):
        hint = ""
        m = re.search(r"reset[s]?\s+(?:at\s+)?([^.\n;]{1,80})", s, re.I)
        if m:
            hint = f" (resets {m.group(1).strip()})"
        return ("OpenCode's free daily limit is used up for now" + hint + ". HOMAND uses your next "
                "AI provider automatically when one is set up (Local AI / Ollama or a free API key "
                "in Settings). Otherwise wait for the reset or switch provider in Settings.")
    if "free tier can only be used" in low or ("free models" in low and "opencode" in low):
        return ("OpenCode refused the free model. Run `opencode upgrade` in a terminal, then "
                "`opencode auth login opencode` if it still fails.")
    if ("1.18.0 or newer" in low or "required to use the free tier" in low
            or "no longer supports free models" in low):
        return "Your OpenCode is too old for the free Big Pickle model. Run `opencode upgrade` in a terminal."
    if _OPENCODE_MODEL_MISSING_RE.search(low):
        return (f"OpenCode does not offer the model '{model}'. Run `opencode models` in a terminal "
                "to see the available models, then set it in Settings.")
    if "not logged in" in low or "unauthorized" in low or " 401" in low:
        return "OpenCode is not signed in for this model. Run `opencode auth login` in a terminal, or use opencode/big-pickle."
    return s[:300] or "OpenCode did not answer"


def _opencode_generate(model, system, user, on_delta=None, timeout=None, json_mode=False, explicit_path=""):
    """Run one prompt through the installed opencode program (Big Pickle)."""
    model = normalize_opencode_model(model)
    info = opencode_info(explicit_path)
    if not info.get("found"):
        raise RuntimeError(
            "OpenCode was not found on this PC. Install OpenCode 2 from https://opencode.ai "
            "(the free Big Pickle model needs OpenCode 2 or newer), or choose another AI provider in Settings."
        )
    if info.get("error") and not info.get("version"):
        raise RuntimeError(f"OpenCode could not start ({info['path']}): {info['error']}")
    major = int(info.get("major") or 0)
    flags = info.get("flags") or {}
    use_agent = major >= 2 and bool(flags.get("agent", True))
    sandbox = _ensure_opencode_sandbox(use_agent=use_agent)
    if sandbox is None:
        use_agent = False
    use_json = bool(flags.get("format", major >= 2))
    full = ((str(system or "").strip() + "\n\n" + str(user or "")).strip() if system else str(user or ""))
    if json_mode:
        full += "\n\nReturn ONLY valid JSON. No markdown fences, no commentary."
    plain_full = ("Do not call tools, run commands, read files or browse the web. Reply directly with the answer.\n\n" + full)
    limit = max(_OPENCODE_TIMEOUT, int(timeout or 0))

    def _args(agent_on, model_id):
        a = ["run"]
        if flags.get("standalone", major >= 2):
            a.append("--standalone")
        if flags.get("archived", False):
            a.append("--archived")
        if agent_on:
            a += ["--agent", _OPENCODE_AGENT]
        if flags.get("model", True):
            a += ["--model", model_id]
        if use_json:
            a += ["--format", "json"]
        return a

    def _run(agent_on, model_id):
        prompt = full if agent_on else plain_full
        try:
            r = _exec_opencode(info["path"], _args(agent_on, model_id), limit,
                               cwd=str(sandbox) if sandbox else None,
                               stdin_bytes=prompt.encode("utf-8"))
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"Big Pickle did not answer within {limit}s. Please try again.")
        except OSError as e:
            raise RuntimeError(f"Could not start OpenCode ({info['path']}): {e}")
        stdout, stderr = _decode(r.stdout), _decode(r.stderr)
        parts, errors, loose = [], [], []
        if use_json:
            for raw in stdout.splitlines():
                line = _strip_ansi(raw).strip()
                if not line:
                    continue
                if line.startswith("{"):
                    try:
                        obj = json.loads(line)
                    except Exception:
                        loose.append(line)
                        continue
                    if not isinstance(obj, dict):
                        continue
                    typ = obj.get("type")
                    if typ == "text":
                        piece = (obj.get("part") or {}).get("text") or ""
                        if piece:
                            parts.append(str(piece))
                    elif typ == "error":
                        err = obj.get("error")
                        if isinstance(err, dict):
                            m = err.get("message") or (err.get("data") or {}).get("message") or err.get("name") or ""
                        else:
                            m = str(err or "")
                        if m:
                            errors.append(str(m))
                else:
                    loose.append(line)
            answer = "".join(parts).strip()
        else:
            answer = stdout.strip()
        if not answer:
            msg = "; ".join(errors) or stderr.strip() or "\n".join(loose).strip()
            if not msg:
                msg = f"OpenCode exited with code {r.returncode}"
            return "", msg
        return answer, ""

    def _attempt(agent_on, model_id):
        answer, err = _run(agent_on, model_id)
        if not answer and use_agent and err:
            # Old or unusual OpenCode config: retry once without the custom agent.
            low = err.lower()
            if any(w in low for w in ("agent", "config", "unknown", "unexpected", "invalid")):
                answer, err2 = _run(False, model_id)
                if answer:
                    return answer, ""
                err = err2 or err
        return answer, err

    def _attempt_with_retry(agent_on, model_id):
        answer, err = _attempt(agent_on, model_id)
        if answer:
            return answer, ""
        # A used-up free quota will not clear in a few seconds: do not retry it.
        if _OPENCODE_QUOTA_RE.search(err or ""):
            return "", err
        for delay in _OPENCODE_RETRY_DELAYS:
            if not _OPENCODE_TRANSIENT_RE.search(err or ""):
                break
            time.sleep(delay)
            answer, err2 = _attempt(agent_on, model_id)
            if answer:
                return answer, ""
            err = err2 or err
        return "", err

    answer, err = _attempt_with_retry(use_agent, model)
    used_model = model
    if (not answer and _is_opencode_free_model(model)
            and _OPENCODE_MODEL_MISSING_RE.search(err or "")):
        # Free models come and go. Try the other free models before giving up.
        alts = [m for m in opencode_free_models(info["path"]) if m.lower() != model.lower()]
        for alt in alts[:3]:
            alt_answer, alt_err = _attempt_with_retry(use_agent, alt)
            if alt_answer:
                answer, err, used_model = alt_answer, "", alt
                break
            if _OPENCODE_QUOTA_RE.search(alt_err or ""):
                err = alt_err
                break
            err = alt_err or err
    if not answer:
        raise RuntimeError(_friendly_opencode_error(err, model))
    _LAST_OPENCODE_USED["model"] = used_model
    if on_delta:
        try:
            on_delta(answer)
        except Exception:  # noqa
            pass
    return answer


# Last AI failure (module-level) so the UI can show real health, not just
# "a key is configured".
LAST_ERROR = {"ts": 0.0, "error": ""}
LAST_USED = {"ts": 0.0, "provider": "", "model": ""}


def last_error():
    if not LAST_ERROR["error"]:
        return ""
    return LAST_ERROR["error"][:300]


def last_used():
    return dict(LAST_USED)


class AIEngine:
    def __init__(self, cfg):
        self.cfg = cfg or {}
        self.api_key = self.cfg.get("gemini_api_key", "")
        self.model_name = self.cfg.get("gemini_model", "gemini-2.5-flash")
        self.groq_key = self.cfg.get("groq_api_key", "")
        self.groq_model = self.cfg.get("groq_model", "llama-3.3-70b-versatile")
        self.openrouter_key = self.cfg.get("openrouter_api_key", "")
        self.openrouter_model = self.cfg.get("openrouter_model", "qwen/qwen-2.5-72b-instruct:free")
        self.deepseek_key = self.cfg.get("deepseek_api_key", "")
        self.deepseek_model = self.cfg.get("deepseek_model", "deepseek-chat")
        self.ollama_base = self.cfg.get("ollama_base_url") or DEFAULT_LOCAL_URL
        self.ollama_model = str(self.cfg.get("ollama_model") or "").strip()
        self.ollama_key = self.cfg.get("ollama_api_key", "") or "ollama"
        self.opencode_path = str(self.cfg.get("opencode_path") or "").strip()
        self.opencode_model = normalize_opencode_model(self.cfg.get("opencode_model"))
        self.preferred = str(self.cfg.get("ai_provider") or "auto").lower()
        self._opencode = opencode_info(self.opencode_path)
        self.available = bool(
            self._opencode.get("found") or self.ollama_model or self.api_key
            or self.groq_key or self.openrouter_key or self.deepseek_key
        )
        self.error = None
        self.last_provider = ""
        self.last_model = ""
        if _HAVE_SDK and self.api_key:
            try:
                self._client = _genai.Client(api_key=self.api_key)
            except Exception as e:  # noqa
                self.error = str(e)

    def _provider_order(self):
        order = ["opencode", "ollama", "gemini", "groq", "openrouter", "deepseek"]
        if self.preferred and self.preferred != "auto" and self.preferred in order:
            order = [self.preferred] + [p for p in order if p != self.preferred]
        return order

    def _key_and_model(self, provider):
        if provider == "opencode":
            return (self.opencode_path or "opencode"), self.opencode_model
        if provider == "ollama":
            return self.ollama_key, self.ollama_model
        if provider == "gemini":
            return self.api_key, self.model_name
        if provider == "groq":
            return self.groq_key, self.groq_model
        if provider == "openrouter":
            return self.openrouter_key, self.openrouter_model
        if provider == "deepseek":
            return self.deepseek_key, self.deepseek_model
        return None, None

    def _call(self, provider, system, user, json_mode, timeout=None):
        key, model = self._key_and_model(provider)
        if provider == "opencode":
            return _opencode_generate(
                model, system, user, timeout=timeout, json_mode=json_mode,
                explicit_path=self.opencode_path,
            )
        if provider == "ollama":
            if json_mode:
                system = (system or "") + "\nReturn ONLY valid JSON. No markdown, no commentary."
            return _call_openai_compat(
                local_chat_url(self.ollama_base), key, model, system, user, False,
                timeout or _LOCAL_TIMEOUT,
            )
        if provider == "gemini":
            config = {"temperature": 0.2}
            if json_mode:
                config["response_mime_type"] = "application/json"
            gen_config = _types.GenerateContentConfig(**config)
            contents = [system, user] if system else [user]
            return _call_gemini(self._client, model, contents, gen_config,
                                timeout or _AI_CALL_TIMEOUT).text
        if provider == "groq":
            return _call_openai_compat(_GROQ_URL, key, model, system, user, json_mode,
                                        timeout or _AI_CALL_TIMEOUT)
        if provider == "openrouter":
            return _call_openai_compat(_OPENROUTER_URL, key, model, system, user, json_mode,
                                        timeout or _AI_CALL_TIMEOUT)
        if provider == "deepseek":
            return _call_openai_compat(_DEEPSEEK_URL, key, model, system, user, json_mode,
                                        timeout or _AI_CALL_TIMEOUT)
        raise RuntimeError(f"unknown provider {provider}")

    def generate(self, system_prompt, user_prompt, json_mode=False, timeout=None):
        if not self.available:
            return None
        errors = []
        tried = []
        for provider in self._provider_order():
            key, model = self._key_and_model(provider)
            if provider != "opencode" and not key:
                continue
            if provider == "ollama" and not model:
                continue
            if provider == "gemini" and not (_HAVE_SDK and self.api_key):
                if not self.api_key:
                    continue
            tried.append(f"{provider} ({model})")
            try:
                text = self._call(provider, system_prompt, user_prompt, json_mode, timeout)
                if text:
                    if provider == "opencode":
                        model = _LAST_OPENCODE_USED.get("model") or model
                    self.last_provider = provider
                    self.last_model = model
                    self.error = None
                    LAST_USED["provider"] = provider
                    LAST_USED["model"] = model
                    LAST_USED["ts"] = time.time()
                    return text
            except Exception as e:  # noqa
                errors.append((provider, str(e)[:200]))
                continue
        if errors:
            first_p, first_m = errors[0]
            if len(errors) == 1:
                err = first_m
            else:
                err = f"{first_p}: {first_m} (also failed: {', '.join(p for p, _ in errors[1:])})"
        else:
            err = "no AI provider configured"
        err = err[:300]
        LAST_ERROR["error"] = err
        LAST_ERROR["ts"] = time.time()
        self.error = err
        return None

    def _endpoint(self, provider):
        if provider == "ollama":
            return local_chat_url(self.ollama_base)
        if provider == "groq":
            return _GROQ_URL
        if provider == "openrouter":
            return _OPENROUTER_URL
        if provider == "deepseek":
            return _DEEPSEEK_URL
        return ""

    def stream(self, system_prompt, user_prompt, on_delta, timeout=None):
        """Like generate(), but calls on_delta(text) as tokens arrive.

        Falls back to the next provider when a provider fails before any
        token. Returns the full text, or None when every provider failed.
        """
        if not self.available:
            return None
        tried = []
        errors = []
        for provider in self._provider_order():
            key, model = self._key_and_model(provider)
            if provider != "opencode" and not key:
                continue
            if provider == "ollama" and not model:
                continue
            if provider == "gemini" and not (_HAVE_SDK and self.api_key):
                if not self.api_key:
                    continue
            tried.append(f"{provider} ({model})")
            got = []

            def _delta(piece):
                got.append(piece)
                if on_delta:
                    try:
                        on_delta(piece)
                    except Exception:  # noqa
                        pass

            try:
                if provider in ("opencode", "gemini"):
                    text = self._call(provider, system_prompt, user_prompt, False, timeout)
                    if text:
                        _delta(text)
                else:
                    text = _stream_openai_compat(
                        self._endpoint(provider), key, model, system_prompt, user_prompt,
                        _delta, timeout or _LOCAL_TIMEOUT,
                    )
                    if not text:
                        # Server ignored the stream flag: retry without streaming.
                        text = self._call(provider, system_prompt, user_prompt, False, timeout)
                        if text:
                            _delta(text)
                if text:
                    if provider == "opencode":
                        model = _LAST_OPENCODE_USED.get("model") or model
                    self.last_provider = provider
                    self.last_model = model
                    self.error = None
                    LAST_USED["provider"] = provider
                    LAST_USED["model"] = model
                    LAST_USED["ts"] = time.time()
                    return text
            except Exception as e:  # noqa
                errors.append((provider, str(e)[:200]))
                if got:
                    # Tokens were already shown to the user: keep them.
                    self.last_provider = provider
                    self.last_model = model
                    self.error = None
                    return "".join(got)
                continue
        if errors:
            first_p, first_m = errors[0]
            if len(errors) == 1:
                err = first_m
            else:
                err = f"{first_p}: {first_m} (also failed: {', '.join(p for p, _ in errors[1:])})"
        else:
            err = f"AI failed after {' -> '.join(tried)}" if tried else "no AI provider configured"
        err = err[:300]
        LAST_ERROR["error"] = err
        LAST_ERROR["ts"] = time.time()
        self.error = err
        return None

    def generate_json(self, system_prompt, user_prompt):
        last_parse = False
        for _ in range(3):
            text = self.generate(system_prompt, user_prompt, json_mode=True)
            if not text:
                if last_parse:
                    continue
                return None
            try:
                return json.loads(_strip_fences(text))
            except Exception:  # noqa
                m = re.search(r"(\{.*\}|\[.*\])", text, re.S)
                if m:
                    try:
                        return json.loads(m.group(1))
                    except Exception:  # noqa
                        pass
                last_parse = True
                continue
        self.error = "model returned non-JSON output repeatedly"
        return None


def _strip_fences(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines)
    return text


def build_engine(cfg) -> AIEngine:
    return AIEngine(cfg)
