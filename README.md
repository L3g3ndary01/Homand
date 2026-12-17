# HOMAND — AI-Powered OSINT Intelligence Platform

> A single web platform that unifies **open-source intelligence (OSINT)**, **AI-assisted
> identity confirmation** and **professional security-testing tools** — designed for
> cybersecurity education, CTFs and **authorized engagements only**.

---

## Why HOMAND?

Investigating a person or testing an environment today means juggling a pile of
disconnected command-line tools — Sherlock, Nmap, Hydra, wordlist generators — each with
its own interface, output format and install hassle. Nobody joins them together.

HOMAND solves that with **one dashboard**:

- **Identity Search** — give it a name, username, email or phone and it enumerates ~65
  platforms, plus email / phone / passive-web intelligence.
- **AI identity grouping** — Gemini groups the found accounts by likely owner with a
  confidence score, so you can confirm *who* the person is before digging deeper.
- **Deep dive & report** — confirm the target and HOMAND collects profile data and photos,
  then writes a full digital-footprint report (Markdown + JSON).
- **AI Assistant (HOMAND Copilot)** — ask anything about hacking, security testing,
  methodology or the HOMAND tools. It answers with professional structure (PTES, OWASP
  WSTG, MITRE ATT&CK, NIST SP 800-115), keeps saved conversations, and can pre-fill the
  right tool with settings for you to review and run.
- **18 security tools** — network scanning, web attacks, password breaking and offensive
  utilities, all running in parallel in the background. Each tool card shows its
  methodology phase and risk level, and any finished run can be sent to the AI for
  analysis and next steps.
- **Live output** — results stream to the browser over WebSockets; everything is saved as
  evidence automatically.

---

## Features

### Identity Search
1. Enter a **name, username, email or phone** (auto-detected, or you can force the type).
2. HOMAND:
   - enumerates the username across **~65 platforms** (Sherlock-style),
   - runs **email intelligence** (Gravatar, Have I Been Pwned, emailrep.io, search),
   - runs **phone intelligence** (validation, carrier, WhatsApp presence, search),
   - runs passive web searches (DuckDuckGo) for names.
3. **Gemini** groups the found accounts into potential identities with confidence scores.
4. You confirm the person, and HOMAND **deep-dives** the confirmed accounts (GitHub,
   Reddit, Chess.com, Mastodon, Keybase...), downloads profile photos, and writes a
   Markdown + JSON digital-footprint report.

### Security Tools (21)
- **Nmap** — port / network scanning (presets: quick, intense, OS+version, full TCP, SYN).
- **Masscan** — ultra-fast TCP port scanner (needs root).
- **Nikto** — web-server scanner for outdated software, risky files and misconfigs.
- **WPScan** — WordPress security scanner (plugins, users, vulnerabilities).
- **Passive Recon** — whois, DNS, crt.sh subdomain discovery, HTTP fingerprinting.
- **SQLMap** — automated SQL-injection detection/exploitation.
- **Ffuf** — web & subdomain fuzzing (FUZZ keyword, wordlists, extensions, recursion).
- **PC Control** — let the agent open apps, files, folders and links on the computer where
  HOMAND runs, inspect system info / folders / processes, and run local commands behind a
  safety block-list (no destructive deletes, formatting, shutdown, privilege elevation,
  registry deletion or piped shell installs), a timeout and a clear audit log. Can be
  switched off in Settings (**Allow PC control**). Use it on your own desktop only and do
  not expose an instance with PC control enabled to the Internet.
- **Web Vulnerability Hunter (webhunt)** — maps an authorized website and reports
  real weaknesses live: missing security headers, cookie flags, TLS/HTTPS problems,
  exposed sensitive files (`.git`, `.env`, backups, logs, API docs), robots.txt hints,
  directory listing, HTML comment leaks, JS secrets, form CSRF/HTTP issues, reflected
  XSS, error-based SQLi, open redirect, CORS, risky HTTP methods. It also finds the
  downloadable app packages on the site (`.apk`, `.exe`, `.msi`, `.dmg`, `.ipa`, ...)
  and, with `download_apps=true`, downloads and analyzes each one automatically.
- **App Binary Analyzer (appscan)** — download or open an app package and analyze it
  natively (no external tools needed): Android APK (binary manifest parsing:
  debuggable, allowBackup, cleartext traffic, exported components, dangerous
  permissions, hardcoded secrets, WebView JS bridge, weak crypto, signature scheme),
  Windows PE/EXE (ASLR/DEP/CFG flags, packing/entropy, suspicious imported APIs,
  embedded commands/secrets, EICAR test string), ELF (PIE, executable stack, RELRO),
  Mach-O and generic files.
- **Web Vuln Scanner** — non-destructive professional probe: XSS, SQLi, SSTI, CMDi,
  traversal, CORS, HTTP methods + AI analysis.
- **Web Load Tester** — HTTP stress / DoS tester with rate-limit-bypass testing.
- **Hydra** — online password brute-forcer **with a visual HTTP login-form picker**.
- **Hash Cracker** — wordlist hash cracking (MD5, SHA1/2/3, Blake2, bcrypt).
- **WPA WiFi** — crack WPA/WPA2-PSK from an uploaded `.cap/.pcap` handshake
  (wordlist or brute-force).
- **Cupp** — personalized wordlist generator built from a person's profile.
- **Crunch** — charset × length-range wordlist generator (pure Python, progress + cap).
- **SearchSploit** — search the local Exploit-DB for known exploits.
- **Reverse Shell Generator** — one-liner payloads (bash, python, php, nc, powershell).
- **DoS/DDoS** — educational denial-of-service tool (HTTP flood, Slowloris,
  TCP/UDP/SYN/ICMP, mixed, up to 64 terminals) with latency + downtime monitor.

> All tools run as independent background **jobs** — you can run several at once and
> closing the window never stops a scan.

### Wordlists
Generated (Cupp/Crunch), uploaded (rockyou, directory lists...) and the built-in
subdomains list are managed in the **Wordlists** tab and feed directly into Ffuf, Hydra
and the WPA cracker.

### AI Autopilot + Live Findings
Give the AI Assistant a website or app. Autopilot plans the work, runs the HOMAND tools
itself (webhunt -> appscan -> deeper checks), reads the real output and repeats until the
goal is done. Every confirmed weakness is stored as a **finding** and appears in the
**Findings** panel in real time while the hunt is running. Click any finding to see what
it is, the evidence, how to use/reproduce it, what an attacker can do with it, how to fix
it, and an optional AI deep explanation for your exact target.

### Evidence & Reports
Every scan is saved with its photos and artifacts and can be reopened in one click.

---

## Technology Stack

| Layer      | Tech |
|------------|------|
| Frontend   | HTML5, CSS3, JavaScript (dark SPA), SVG |
| Backend    | Python, FastAPI (REST + WebSockets) |
| AI         | OpenCode Big Pickle first (uses the installed `opencode` program), with automatic retry, free-model fallback and provider fallback; then local Ollama, then Gemini / Groq / OpenRouter / DeepSeek |
| Database   | SQLite |
| Libraries  | httpx, beautifulsoup4, phonenumbers, python-whois, dnspython |

---

## Installation

Requires **Python 3.10+** (developed on 3.14).

### 1. Clone & install

```bash
git clone https://github.com/L3g3ndary01/Homand.git
cd Homand

# (recommended) create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

python3 -m pip install -r requirements.txt
```

The optional extras (OpenCV, Pillow, bcrypt, pysocks) are included in that single file;
every module falls back gracefully if you choose not to install them.

### 2. Optional system tools

Used by the Nmap / SQLMap / Ffuf / Hydra / WPScan / Nikto / Masscan cards only. Wordlist
generation (Cupp/Crunch) and passive recon work without them.

```bash
# Debian / Ubuntu
sudo apt install nmap sqlmap ffuf hydra nikto masscan wpscan crunch whois

# Fedora / RHEL
sudo dnf install -y nmap sqlmap ffuf hydra nikto masscan crunch whois
```

---

## Configuration

### Option A — OpenCode Big Pickle (default, free, strongest recommendation)

HOMAND uses the **Big Pickle** model (`opencode/big-pickle`) through the `opencode`
program already installed on your PC. No API key is needed. Big Pickle is free on
OpenCode for a limited time and needs **OpenCode 2 or newer**.

1. In a terminal run `opencode --version`. If it starts with `1`, run
   `opencode upgrade --major` to get OpenCode 2.
2. Open **Settings → AI Provider** and keep **OpenCode - Big Pickle** (this is the default).
3. Press **Test AI connection**. A working engine replies with a green `Working: Big Pickle (OpenCode) answered "OK"`.

HOMAND starts `opencode run` in an empty work folder with a text-only agent: the model
plans and answers, and HOMAND's own tools (webhunt, appscan, PC Control and the rest) do the
work. HOMAND retries short network errors, tries another free OpenCode model when the chosen
one is retired, and falls back to the next provider if OpenCode is missing, offline or out of
free quota for the day. You can also set an explicit `opencode.exe` / `opencode.cmd` path or
another model ID (run `opencode models` to list them) in Settings.

**HOMAND adds no caps of its own:** Autopilot has no step limit (0 = keep going until the goal
is done or you press Stop), long chats keep 30 messages of history, tool output is passed to
the model up to 40,000 characters, and long Big Pickle answers can take up to 10 minutes
before HOMAND reports a timeout. OpenCode's free daily limit is set by OpenCode's servers and
HOMAND cannot raise it; when it runs out, add a backup provider (Local AI or a free API key)
and HOMAND switches to it automatically.

### Option B — Local AI (free, private, works offline)

1. Install [Ollama](https://ollama.com) and start it (it usually runs automatically).
2. Pull a capable model:

```bash
ollama pull qwen2.5:7b      # strong general model, good on 8 GB RAM
# or: ollama pull llama3.1:8b
```

3. Open **Settings → AI Provider**, choose **Local / Ollama**, confirm
the URL `http://127.0.0.1:11434` and the model name, then save.

HOMAND tries local Ollama after OpenCode Big Pickle. LM Studio and llama.cpp work too —
enter their OpenAI-compatible base URL and model name.

### Option C — Free cloud API keys

Create a **free Gemini API key** at <https://aistudio.google.com/apikey>; it powers the
assistant, Autopilot agent (plans, runs tools, reads output and repeats), AI grouping and report writer. You can also add keys for **Groq**,
**OpenRouter**, **DeepSeek** (all free), plus a **Have I Been Pwned** key for breach
reports and a **LinkedIn** session cookie for full profiles.

Keys are stored in `config.json` (git-ignored) — never committed.

---

## Run

```bash
python3 run.py
```

Then open **<http://127.0.0.1:8080>** in your browser.

To use a different port:

```bash
HOMAND_PORT=8081 python3 run.py
```

### Quick start on Linux (launcher script)

```bash
bash scripts/install_linux.sh             # creates .venv and installs requirements
# optional: also install the external security tools with sudo
# bash scripts/install_linux.sh --with-system-tools
./homand.sh                               # starts HOMAND and opens the browser
```

- `./homand.sh` works from any folder; it creates `.venv` automatically on the first run
  and opens `http://127.0.0.1:8080/` in your browser (`HOMAND_OPEN_BROWSER=0 ./homand.sh`
  on a headless Linux server, `HOMAND_PORT=8081 ./homand.sh` for another port).
- External tools (Nmap, SQLMap, Ffuf, Hydra, Nikto, WPScan, Masscan, SearchSploit) are
  optional: install them with your package manager and HOMAND finds them on `PATH`.
  All native Python tools (Autopilot, webhunt, appscan, vulnscan, PC Control, ...) work
  without them.

### Windows desktop app (.exe package)

**Download:** the ready-to-run package is stored in this repository at
[`dist/HOMAND-Windows-x64.zip`](dist/HOMAND-Windows-x64.zip) (~92 MB). On GitHub,
open that file and click **Download raw file** (the download icon).

`dist/HOMAND-Windows-x64.zip` is a self-contained Windows 10/11 x64 desktop package:
`HOMAND.exe` launcher + bundled Python 3.12 (embeddable, win_amd64) + every Python
library (including the desktop window stack) + the app. No Python install and no
Internet needed on the Windows PC.

1. Unzip the archive into a folder (for example `C:\HOMAND`).
2. Double-click **HOMAND.exe** — a **native Windows desktop window** opens with the
   HOMAND interface (Microsoft Edge WebView2). No console window and no browser open.
   Close the window to stop HOMAND.
3. The app needs the Microsoft Edge WebView2 Runtime (already included with
   Windows 11 and current Windows 10).
4. See `README-Windows.md` inside the package for details and troubleshooting.

The desktop window is defined in `run_desktop.py` (pywebview + WebView2). It starts
the same FastAPI engine on a private `127.0.0.1` port and stops it when the window
closes. The browser mode above stays available for Linux/macOS and development.

Rebuild the package from Linux with: `bash scripts/build_windows.sh`
(downloads the Python embeddable zip + Windows wheels from PyPI, compiles the icon,
manifest and version resources, and cross-compiles `HOMAND.exe` as a GUI executable
with the Zig compiler).

---

## First run — authorized-use consent

On first launch you must accept the **authorized-use terms** before any scan or tool can
run. This is enforced on the server.

> **Use it only on targets you own or have explicit written permission to test.**
> Unauthorized scanning of networks, systems, or people is illegal in most jurisdictions.
> This is an educational tool — you are responsible for how you use it.

---

## Project layout

```
homand/
├── app/
│   ├── main.py            # FastAPI app, REST + WebSocket routes
│   ├── tasks.py           # background job manager + streaming
│   ├── assistant.py       # HOMAND Copilot chat engine (memory, tool actions)
│   ├── agent.py           # Autopilot loop (plan -> run tool -> read output -> repeat)
│   ├── findings.py        # finding store + live finding events (tool job + parents)
│   ├── catalog.py         # professional methodology + tool catalog (phase / risk)
│   ├── ai.py              # OpenCode Big Pickle + local Ollama + free cloud AI engine with fallback
│   ├── db.py              # SQLite store (scans, wordlists, stats)
│   ├── config.py          # config.json loader
│   ├── modules/           # OSINT engines
│   │   ├── platforms.py   # curated platform list for username enumeration
│   │   ├── username_enum.py / email_intel.py / phone_intel.py / name_search.py
│   │   ├── api_modules.py # deep-dive platform APIs
│   │   ├── identity.py    # two-phase scan orchestrator
│   │   ├── verify.py      # Gemini identity grouping
│   │   └── report.py      # report generation
│   ├── tools/             # nmap / sqlmap / ffuf / hydra / wpa / webhunt / appscan / pc / ...
│   │   ├── pc_tool.py         # guarded local PC control (open apps/files/links, commands)
│   │   ├── webhunt_tool.py    # website hunt + app downloader
│   │   ├── appscan_tool.py    # APK / EXE / ELF / Mach-O analyzer
│   │   └── secrets.py         # secret/URL patterns shared by both
│   └── static/            # web UI (HTML/CSS/JS)
├── data/                  # runtime db, evidence, reports, wordlists (git-ignored)
├── wordlists/subdomains.txt
├── scripts/
│   ├── launcher.c         # HOMAND.exe (Windows GUI launcher, C, compiled by Zig cc)
│   ├── homand.rc          # Windows icon, DPI manifest and version resources
│   ├── homand.manifest    # DPI awareness + Windows 10/11 compatibility manifest
│   ├── make_icon.py       # generates assets/homand.ico
│   ├── build_windows.sh   # builds dist/HOMAND-Windows-x64.zip from Linux
│   └── install_linux.sh   # Python environment (+ optional system tools) for Linux
├── assets/homand.ico      # app icon (window + HOMAND.exe)
├── requirements-desktop.txt  # desktop window dependencies (pywebview / WebView2)
├── dist/HOMAND-Windows-x64.zip  # ready-to-run Windows desktop package
├── homand.sh              # Linux/macOS launcher (auto .venv, opens browser)
├── config.json            # settings + API keys (git-ignored)
├── run.py                 # browser-mode entry point (port 8080, UTF-8)
└── run_desktop.py         # desktop entry point (native window, no browser)
```

---

## Legal & ethical notes (important)

- This project exists for **cybersecurity education, CTFs, and authorized engagements**.
- Some social platforms block automated access; those are reported as *blocked* rather
  than guessed at.
- Public APIs used here (GitHub, Reddit, Chess.com, Mastodon, Keybase, Gravatar, HIBP,
  crt.sh, DuckDuckGo) have their own rate limits and terms — keep requests low and add
  API keys where required.
- **Always confirm targets are authorized before scanning.**

---

## License

Educational use. You are responsible for how this software is used. No warranty is
provided.
