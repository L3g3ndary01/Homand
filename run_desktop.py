#!/usr/bin/env python3
"""HOMAND desktop entry point (Windows GUI, no browser, no console).

Starts the HOMAND engine on a private loopback port and shows the interface
in a native desktop window (Microsoft Edge WebView2). The local engine is
only reachable from this computer on a random port and stops when the
window closes.
"""
import logging
import os
import socket
import sys
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

APP_TITLE = "HOMAND - OSINT & Security Platform"
DATA_DIR = ROOT / "data"
LOG_DIR = DATA_DIR / "logs"
LOG_FILE = LOG_DIR / "homand-desktop.log"
WEBVIEW_DATA_DIR = DATA_DIR / "webview"
ICON_FILE = ROOT / "assets" / "homand.ico"

_LOG_LOCK = threading.Lock()
_ARGS = sys.argv[1:]


def _log_line(text):
    line = "[%s] %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), str(text).rstrip())
    try:
        with _LOG_LOCK:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            with open(LOG_FILE, "a", encoding="utf-8", errors="replace") as fh:
                fh.write(line)
    except OSError:
        pass
    try:
        if sys.stderr is not None:
            sys.stderr.write(line)
            sys.stderr.flush()
    except Exception:  # noqa
        pass


def _setup_logging():
    """pythonw.exe has no console: send all output to data/logs/homand-desktop.log."""
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    fallback = None
    if sys.stdout is None or sys.stderr is None:
        try:
            fallback = open(LOG_FILE, "a", encoding="utf-8", errors="replace", buffering=1)
        except OSError:
            fallback = None
        if sys.stdout is None and fallback is not None:
            sys.stdout = fallback
        if sys.stderr is None and fallback is not None:
            sys.stderr = fallback
    try:
        logging.basicConfig(
            filename=str(LOG_FILE), filemode="a", level=logging.INFO,
            format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
        )
    except Exception:  # noqa
        pass


def _notify(title, text, error=True):
    """Show a native message box (unless the launcher shows the error itself)."""
    _log_line(title + ": " + text)
    if os.environ.get("HOMAND_LAUNCHER") == "1":
        return
    if sys.platform == "win32":
        try:
            import ctypes
            flags = 0x10 if error else 0x40  # MB_ICONERROR / MB_ICONINFORMATION
            ctypes.windll.user32.MessageBoxW(None, str(text), str(title), flags | 0x40000)
            return
        except Exception:  # noqa
            pass
    try:
        print("[%s] %s" % (title, text), file=sys.stderr)
    except Exception:  # noqa
        pass


def _has_webview2_runtime():
    """Check that the Microsoft Edge WebView2 Runtime is installed (Windows 10/11)."""
    if sys.platform != "win32":
        return True
    client = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    try:
        import winreg
        locations = (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\\" + client),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\EdgeUpdate\Clients\\" + client),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\EdgeUpdate\Clients\\" + client),
        )
        for root, path in locations:
            try:
                with winreg.OpenKey(root, path) as key:
                    pv = str(winreg.QueryValueEx(key, "pv")[0] or "").strip()
                    if pv and pv != "0.0.0.0":
                        return True
            except OSError:
                continue
    except Exception:  # noqa
        pass
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if not base:
            continue
        try:
            if (Path(base) / "Microsoft" / "EdgeWebView" / "Application").is_dir():
                return True
        except OSError:
            continue
    return False


def _find_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _start_server(port, timeout=120.0):
    """Start the HOMAND engine on 127.0.0.1:port in a background thread."""
    import uvicorn

    uv_config = uvicorn.Config(
        "app.main:app",
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(uv_config)
    thread = threading.Thread(target=server.run, name="homand-engine", daemon=True)
    thread.start()

    deadline = time.time() + timeout
    while time.time() < deadline:
        if not thread.is_alive():
            raise RuntimeError("The HOMAND engine stopped during start-up. See %s" % LOG_FILE)
        if getattr(server, "started", False):
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("The HOMAND engine did not start in time. See %s" % LOG_FILE)

    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return server, thread
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("The HOMAND engine did not open its local port. See %s" % LOG_FILE)


def _set_app_id():
    """Give the process its own taskbar identity so Windows uses the HOMAND icon."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("HOMAND.OSINT.Desktop")
    except Exception:  # noqa
        pass


def main(argv=None):
    _setup_logging()
    _log_line("HOMAND desktop starting (Python %s)" % sys.version.split()[0])

    if sys.platform == "win32" and not _has_webview2_runtime():
        _notify(
            "HOMAND",
            "HOMAND needs the Microsoft Edge WebView2 Runtime to show its desktop window.\n\n"
            "It is already included with Windows 11 and current Windows 10.\n"
            "If it is missing, install it from Microsoft:\n"
            "https://developer.microsoft.com/microsoft-edge/webview2/\n\n"
            "Then start HOMAND.exe again.",
        )
        return 2

    try:
        import webview
    except Exception as exc:  # noqa
        _log_line(traceback.format_exc())
        _notify(
            "HOMAND",
            "HOMAND could not load its desktop window module.\n\n%s\n\nDetails: %s" % (exc, LOG_FILE),
        )
        return 3

    _set_app_id()
    server = None
    try:
        port = _find_free_port()
        url = "http://127.0.0.1:%d/" % port
        server, _thread = _start_server(port)
        _log_line("HOMAND engine ready on %s" % url)

        # Desktop window settings: allow report/wordlist downloads and open
        # external links (profile pages, references) in the default browser.
        webview.settings["ALLOW_DOWNLOADS"] = True
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
        webview.settings["ALLOW_FILE_URLS"] = False

        try:
            WEBVIEW_DATA_DIR.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

        webview.create_window(
            APP_TITLE,
            url,
            width=1440,
            height=920,
            min_size=(1080, 680),
            resizable=True,
            background_color="#0a0e17",
            text_select=True,
            zoomable=False,
            confirm_close=False,
        )

        start_kwargs = {
            "private_mode": False,
            "storage_path": str(WEBVIEW_DATA_DIR),
        }
        if ICON_FILE.is_file():
            start_kwargs["icon"] = str(ICON_FILE)
        if sys.platform == "win32":
            start_kwargs["gui"] = "edgechromium"

        webview.start(**start_kwargs)
        _log_line("HOMAND window closed")
        return 0
    except Exception as exc:  # noqa
        _log_line(traceback.format_exc())
        _notify(
            "HOMAND",
            "HOMAND could not open its desktop window.\n\n%s\n\nDetails: %s" % (exc, LOG_FILE),
        )
        return 1
    finally:
        if server is not None:
            try:
                server.should_exit = True
            except Exception:  # noqa
                pass


if __name__ == "__main__":
    sys.exit(main())
