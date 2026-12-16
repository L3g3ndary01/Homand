"""AI analysis engine with automatic provider fallback.

Providers:
  - Ollama / local OpenAI-compatible server (free, private, runs on your machine)
  - Gemini  (google.genai SDK, AI Studio key)
  - Groq    (OpenAI-compatible REST, free tier, Llama/Qwen models)
  - OpenRouter (OpenAI-compatible REST, ``:free`` community models)
  - DeepSeek (OpenAI-compatible REST)

``ai_provider`` in config selects the preferred provider; ``auto`` tries the
local Ollama server first, then the free cloud providers in order, until one
succeeds. A quota-exhausted or offline provider never breaks a request.
"""
import concurrent.futures
import json
import re
import time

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
        self.preferred = str(self.cfg.get("ai_provider") or "auto").lower()
        self.available = bool(
            self.ollama_model or self.api_key or self.groq_key
            or self.openrouter_key or self.deepseek_key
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
        order = ["ollama", "gemini", "groq", "openrouter", "deepseek"]
        if self.preferred and self.preferred != "auto" and self.preferred in order:
            order = [self.preferred] + [p for p in order if p != self.preferred]
        return order

    def _key_and_model(self, provider):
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
            return _call_gemini(self._client, model, contents, gen_config, _AI_CALL_TIMEOUT).text
        if provider == "groq":
            return _call_openai_compat(_GROQ_URL, key, model, system, user, json_mode, _AI_CALL_TIMEOUT)
        if provider == "openrouter":
            return _call_openai_compat(_OPENROUTER_URL, key, model, system, user, json_mode, _AI_CALL_TIMEOUT)
        if provider == "deepseek":
            return _call_openai_compat(_DEEPSEEK_URL, key, model, system, user, json_mode, _AI_CALL_TIMEOUT)
        raise RuntimeError(f"unknown provider {provider}")

    def generate(self, system_prompt, user_prompt, json_mode=False, timeout=None):
        if not self.available:
            return None
        last_err = None
        tried = []
        for provider in self._provider_order():
            key, model = self._key_and_model(provider)
            if not key or (provider == "ollama" and not model):
                continue
            if provider == "gemini" and not (_HAVE_SDK and self.api_key):
                if not self.api_key:
                    continue
            tried.append(f"{provider} ({model})")
            try:
                text = self._call(provider, system_prompt, user_prompt, json_mode, timeout)
                if text:
                    self.last_provider = provider
                    self.last_model = model
                    self.error = None
                    LAST_USED["provider"] = provider
                    LAST_USED["model"] = model
                    LAST_USED["ts"] = time.time()
                    return text
            except Exception as e:  # noqa
                last_err = e
                continue
        err = str(last_err)[:300] if last_err else "generation failed"
        err = f"AI failed after {' -> '.join(tried)}: {err}" if tried else "no AI provider configured"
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
        last_err = None
        tried = []
        for provider in self._provider_order():
            key, model = self._key_and_model(provider)
            if not key or (provider == "ollama" and not model):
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
                if provider == "gemini":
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
                    self.last_provider = provider
                    self.last_model = model
                    self.error = None
                    LAST_USED["provider"] = provider
                    LAST_USED["model"] = model
                    LAST_USED["ts"] = time.time()
                    return text
            except Exception as e:  # noqa
                last_err = e
                if got:
                    # Tokens were already shown to the user: keep them.
                    self.last_provider = provider
                    self.last_model = model
                    self.error = None
                    return "".join(got)
                continue
        err = str(last_err)[:300] if last_err else "generation failed"
        err = f"AI failed after {' -> '.join(tried)}: {err}" if tried else "no AI provider configured"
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
