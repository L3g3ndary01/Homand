# HOMAND on Windows (self-contained desktop package)

This folder is the complete HOMAND desktop app for a 64-bit Windows PC
(Windows 10 / 11). It includes its own Python 3.12 runtime and every Python
library, so you do **not** need to install Python, and it works offline on the
first run.

`HOMAND.exe` opens a **native Windows desktop window** (Microsoft Edge WebView2)
with the full HOMAND interface. It does **not** open a console window and does
**not** open your web browser.

## Start HOMAND

1. Unzip the whole `HOMAND-Windows-x64.zip` into a normal folder you can write to,
   for example `C:\HOMAND` or your Desktop. Keep every file together
   (`HOMAND.exe`, `python\`, `app\`, `assets\`, `run_desktop.py`, `wordlists\`).
2. Double-click **HOMAND.exe**.
   - The **HOMAND** desktop window opens directly. Nothing else opens.
   - Use HOMAND in that window (Dashboard, AI Assistant, Identity Search,
     Security Tools, Wordlists, Evidence, Settings).
   - Close the window to exit HOMAND. The app stops completely when the window
     closes. You can open more than one HOMAND window.
3. On first launch, read and accept the **Authorized-Use Consent** gate.
4. Open **Settings** and check the AI. HOMAND uses **OpenCode Big Pickle** by default,
   through the `opencode` program already installed on your PC (free, no API key):
   - Run `opencode --version` in a terminal. For Big Pickle it must be **OpenCode 2** or
     newer; if it shows version 1, run `opencode upgrade --major` once.
   - Keep **AI Provider = OpenCode - Big Pickle** and press **Test AI connection**.
     A green `Working: Big Pickle (OpenCode) answered "OK"` means the AI is ready.
   - Autopilot has no step limit: **Max steps = 0** means keep going until your goal is
     done or you press **Stop**. OpenCode retries short network errors and tries another free
     OpenCode model if the chosen one is retired.
   - If OpenCode is missing, offline or out of its free daily limit, HOMAND falls back to
     **Local AI (Ollama)** (install from ollama.com, run `ollama pull qwen2.5:7b`) or a free
     cloud key (Gemini, Groq, OpenRouter, DeepSeek).
5. **Allow PC control** (Settings) lets the Autopilot open apps, files, folders and
   links on this PC and run guarded local commands. Keep it on for your own desktop,
   and turn it off if other people can reach this HOMAND instance.

## How the desktop app works

- HOMAND's engine runs inside the app on a private local address
  (`127.0.0.1`, random port) that only this computer can reach. You never type
  an address or open a browser. The engine starts with the window and stops when
  the window closes.
- Links that point to other websites (profile pages, references) open in your
  normal browser.
- Report, JSON and wordlist downloads show a **Save As** dialog.
- The app needs the **Microsoft Edge WebView2 Runtime** to draw the window. It is
  already included with Windows 11 and current Windows 10. If it is missing,
  HOMAND tells you and gives the Microsoft download link:
  <https://developer.microsoft.com/microsoft-edge/webview2/>.

## What runs on Windows

These HOMAND tools are built in Python and work fully on Windows:
PC Control, Web Vulnerability Hunter (webhunt), App Binary Analyzer (appscan, including
Windows PE/EXE analysis), Web Vuln Scanner, Web Load Tester, Passive Recon, Reverse
Shell Generator, Hash Cracker, Cupp, Crunch, WPA cracker (needs aircrack-ng) and the
AI Assistant + Autopilot, Findings panel, Evidence and Wordlists.

Tools that call an external program need that program installed for Windows and on
your `PATH` (or in a `bin\` folder next to `HOMAND.exe`):
Nmap, SQLMap, Ffuf, Hydra, Nikto, WPScan, Masscan, SearchSploit (Exploit-DB).
On Windows you can install many of them with `winget` or `choco`, for example:

```
winget install --id Insecure.Nmap
```

If an external tool is missing, HOMAND says so in the tool output and the native
tools above still work.

## Files and data

- `config.json` (created after the first Save/Consent): your settings and API keys.
  Keep it private. Delete it to reset HOMAND.
- `data\`: SQLite database, evidence, reports, wordlists, downloaded app packages,
  the desktop window data (`data\webview\`) and the log
  (`data\logs\homand-desktop.log`).
- To upgrade: keep your `config.json` and `data\` folder, replace the other files
  with the new version.

## Troubleshooting

- **A message says HOMAND needs the Microsoft Edge WebView2 Runtime:** install it
  from <https://developer.microsoft.com/microsoft-edge/webview2/> (Evergreen
  Bootstrapper), then start `HOMAND.exe` again. Restart Windows after installing.
- **HOMAND shows an error message on start:** the message shows the last lines of
  `data\logs\homand-desktop.log`. Read that file for details.
- **"Extract the whole ZIP file first"**: you ran `HOMAND.exe` from inside the ZIP
  preview. Extract all files to a folder, then run it.
- **"python\pythonw.exe was not found next to HOMAND.exe"**: extract the whole ZIP
  again and keep every file together.
- **SmartScreen warning** ("Windows protected your PC"): the launcher is not signed
  with a paid code-signing certificate. Click **More info -> Run anyway**.
- **Antivirus flags the package**: HOMAND is a security testing toolkit, so some
  scanners warn about it. Add the HOMAND folder to your antivirus exclusions if you
  trust the source.
- **Do not expose HOMAND to other computers:** the local engine listens only on
  `127.0.0.1` (this computer). Keep PC control off if other people use this PC.

## Run from source (optional, for developers)

On Windows with Python 3.11 or newer installed:

```
pip install -r requirements.txt -r requirements-desktop.txt "pywebview>=6.2,<7"
python run_desktop.py
```

The classic browser mode is still available for development: `python run.py`
then open `http://127.0.0.1:8080/`.

To rebuild `dist/HOMAND-Windows-x64.zip` on Linux:
`bash scripts/build_windows.sh` (downloads the Python embeddable zip and the
Windows wheels, compiles the icon/resources and cross-compiles `HOMAND.exe` with
the Zig compiler).
