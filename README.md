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
- **18 security tools** — network scanning, web attacks, password breaking and offensive
  utilities, all running in parallel in the background.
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

### Security Tools (18)
- **Nmap** — port / network scanning (presets: quick, intense, OS+version, full TCP, SYN).
- **Masscan** — ultra-fast TCP port scanner (needs root).
- **Nikto** — web-server scanner for outdated software, risky files and misconfigs.
- **WPScan** — WordPress security scanner (plugins, users, vulnerabilities).
- **Passive Recon** — whois, DNS, crt.sh subdomain discovery, HTTP fingerprinting.
- **SQLMap** — automated SQL-injection detection/exploitation.
- **Ffuf** — web & subdomain fuzzing (FUZZ keyword, wordlists, extensions, recursion).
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
- **DoS/DDoS Simulator** — educational attack simulator (HTTP flood, Slowloris,
  TCP/UDP/SYN/ICMP, mixed, up to 64 terminals) with latency + downtime monitor.

> All tools run as independent background **jobs** — you can run several at once and
> closing the window never stops a scan.

### Wordlists
Generated (Cupp/Crunch), uploaded (rockyou, directory lists...) and the built-in
subdomains list are managed in the **Wordlists** tab and feed directly into Ffuf, Hydra
and the WPA cracker.

### Evidence & Reports
Every scan is saved with its photos and artifacts and can be reopened in one click.

---

## Technology Stack

| Layer      | Tech |
|------------|------|
| Frontend   | HTML5, CSS3, JavaScript (dark SPA), SVG |
| Backend    | Python, FastAPI (REST + WebSockets) |
| AI         | Google Gemini (`google-genai`) with Groq / OpenRouter / DeepSeek fallback |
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

### 1b. Optional extras

The core app runs without these — every module falls back gracefully — but they unlock
local face detection, image handling, `bcrypt` hash cracking and Tor proxy support:

```bash
python3 -m pip install -r requirements-opt.txt
```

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

Create a **free Gemini API key** at <https://aistudio.google.com/apikey> — optional but
strongly recommended; it powers the AI grouping and report writer.

You can also add keys for **Groq**, **OpenRouter**, **DeepSeek** (all free), plus a
**Have I Been Pwned** key for breach reports and a **LinkedIn** session cookie for full
profiles. The provider set in "Auto" mode falls back automatically when one quota is
exhausted.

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
│   ├── ai.py              # Gemini engine (google.genai) + multi-provider fallback
│   ├── db.py              # SQLite store (scans, wordlists, stats)
│   ├── config.py          # config.json loader
│   ├── modules/           # OSINT engines
│   │   ├── platforms.py   # curated platform list for username enumeration
│   │   ├── username_enum.py / email_intel.py / phone_intel.py / name_search.py
│   │   ├── api_modules.py # deep-dive platform APIs
│   │   ├── identity.py    # two-phase scan orchestrator
│   │   ├── verify.py      # Gemini identity grouping
│   │   └── report.py      # report generation
│   ├── tools/             # nmap / sqlmap / ffuf / hydra / wpa / cupp / crunch / ...
│   └── static/            # web UI (HTML/CSS/JS)
├── data/                  # runtime db, evidence, reports, wordlists (git-ignored)
├── wordlists/subdomains.txt
├── config.json            # settings + API keys (git-ignored)
└── run.py                 # launcher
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
