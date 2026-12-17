"""Configuration loader / saver. API keys and user settings live in config.json."""
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
EVIDENCE_DIR = DATA_DIR / "evidence"
REPORT_DIR = DATA_DIR / "reports"
WORDLIST_DIR = DATA_DIR / "wordlists"
UPLOAD_DIR = DATA_DIR / "uploads"
BUILTIN_WORDLIST_DIR = BASE_DIR / "wordlists"
CONFIG_FILE = BASE_DIR / "config.json"

for _d in (DATA_DIR, EVIDENCE_DIR, REPORT_DIR, WORDLIST_DIR, UPLOAD_DIR, BUILTIN_WORDLIST_DIR):
    _d.mkdir(parents=True, exist_ok=True)

DEFAULTS = {
    "ai_provider": "opencode",
    "opencode_model": "opencode/big-pickle",
    "opencode_path": "",
    "gemini_api_key": "",
    "gemini_model": "gemini-2.5-flash",
    "groq_api_key": "",
    "groq_model": "llama-3.3-70b-versatile",
    "openrouter_api_key": "",
    "openrouter_model": "qwen/qwen-2.5-72b-instruct:free",
    "deepseek_api_key": "",
    "deepseek_model": "deepseek-chat",
    "ollama_base_url": "http://127.0.0.1:11434",
    "ollama_model": "qwen2.5:7b",
    "ollama_api_key": "",
    "hibp_api_key": "",
    "linkedin_cookie": "",
    "http_timeout": 12,
    "max_threads": 24,
    "phone_default_country": "QA",
    "consent_accepted": False,
    "legal_name": "",
    "pc_control_enabled": True,
}


def load_config() -> dict:
    raw = {}
    if CONFIG_FILE.exists():
        try:
            raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            raw = {}
    cfg = {**DEFAULTS, **raw}
    # Older installs had no OpenCode provider. Move them to OpenCode Big Pickle
    # on first load after this update (the user can still pick another provider).
    if raw and "ai_default_rev" not in raw:
        cfg["ai_provider"] = "opencode"
    return cfg


def save_config(cfg: dict) -> dict:
    merged = {**DEFAULTS, **cfg}
    merged["ai_default_rev"] = 2
    CONFIG_FILE.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged


def get() -> dict:
    return load_config()
