#!/usr/bin/env bash
# Build the self-contained HOMAND Windows desktop package: dist/HOMAND-Windows-x64.zip
#
#   dist/HOMAND-Windows-x64.zip
#     HOMAND.exe            native GUI launcher (no console, no browser; icon + manifest)
#     run_desktop.py        desktop entry point (opens the HOMAND desktop window)
#     python\               Python 3.12 embeddable (amd64) + all Windows wheels (incl. pywebview)
#     assets\               app icon
#     app\ wordlists\ requirements.txt README-Windows.md ...
#
# The target Windows PC needs NO Python install and NO Internet on first run.
# It needs the Microsoft Edge WebView2 Runtime (already included with Windows 11
# and current Windows 10) to show the desktop window.
#
# Run from Linux:  bash scripts/build_windows.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PY="$ROOT/.venv/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"
EMBED_VER="${EMBED_VER:-3.12.10}"
CACHE="$ROOT/build/cache"
OUT="$ROOT/build/win"
DIST="$ROOT/dist"
EMBED_ZIP="$CACHE/python-$EMBED_VER-embed-amd64.zip"
EMBED_URL="https://www.python.org/ftp/python/$EMBED_VER/python-$EMBED_VER-embed-amd64.zip"

mkdir -p "$CACHE" "$DIST"

step() { printf '\n== %s\n' "$*"; }

step "1/8 Build tools (Zig cross-compiler for the Windows launcher + icon)"
if ! "$PY" -c "import ziglang" >/dev/null 2>&1; then
  "$PY" -m pip install -q ziglang
fi
"$PY" -m ziglang version

# Application icon (assets/homand.ico) is committed; regenerate if missing.
if [ ! -s "$ROOT/assets/homand.ico" ]; then
  "$PY" -m pip install -q Pillow
  "$PY" "$ROOT/scripts/make_icon.py"
fi

step "2/8 Python $EMBED_VER embeddable (amd64)"
if [ ! -s "$EMBED_ZIP" ]; then
  curl -fL -m 300 -o "$EMBED_ZIP" "$EMBED_URL"
fi
ls -l "$EMBED_ZIP"

step "3/8 Prepare build/win"
rm -rf "$OUT"
mkdir -p "$OUT/python" "$OUT/python/Lib/site-packages" "$OUT/assets"
unzip -q -o "$EMBED_ZIP" -d "$OUT/python"
PTH_FILE="$(ls "$OUT/python"/python*._pth | head -1)"
# Enable site-packages and allow importing from the app folder.
printf 'python312.zip\r\n.\r\nLib\\site-packages\r\nimport site\r\n' > "$PTH_FILE"
cat "$PTH_FILE"
[ -f "$OUT/python/pythonw.exe" ] || { echo "[!] pythonw.exe missing from the embeddable Python zip"; exit 1; }

step "4/8 Install Windows (win_amd64, cp312) wheels into the bundle (app + desktop window)"
# pip checks environment markers against the BUILD host (Linux), so on Linux it
# would pull uvloop for uvicorn[standard] (uvloop has no Windows wheel) and skip
# pywebview's Windows dependency pythonnet. Use plain uvicorn plus websockets,
# and install the desktop window packages explicitly.
REQ_WIN="$ROOT/build/requirements-windows.txt"
sed -e 's/uvicorn\[standard\]/uvicorn/' "$ROOT/requirements.txt" > "$REQ_WIN"
grep -v '^[[:space:]]*#' "$ROOT/requirements-desktop.txt" | grep -v '^[[:space:]]*$' >> "$REQ_WIN"
echo "websockets>=12.0" >> "$REQ_WIN"
"$PY" -m pip install -q --disable-pip-version-check --no-compile --upgrade \
  --target "$OUT/python/Lib/site-packages" \
  --platform win_amd64 --python-version 3.12 --implementation cp --only-binary=:all: \
  -r "$REQ_WIN"
# pywebview (pure Python) is installed without dependencies because one of its
# dependencies (proxy_tools) is published as a source distribution only; all its
# real dependencies are in requirements-desktop.txt and proxy_tools is copied below.
"$PY" -m pip install -q --disable-pip-version-check --no-compile --upgrade --no-deps \
  --target "$OUT/python/Lib/site-packages" \
  --platform win_amd64 --python-version 3.12 --implementation cp --only-binary=:all: \
  "pywebview>=6.2,<7"

SP="$OUT/python/Lib/site-packages"

# proxy_tools (needed by pywebview) is published as a source distribution only.
# It is one pure-Python package, so copy it straight into site-packages.
PT_TGZ="$CACHE/proxy_tools-0.1.0.tar.gz"
if [ ! -s "$PT_TGZ" ]; then
  "$PY" -m pip download -q --no-deps --no-binary=:all: -d "$CACHE" proxy_tools
  PT_TGZ="$(ls "$CACHE"/proxy_tools-*.tar.gz | head -1)"
fi
rm -rf "$SP/proxy_tools"
tar xzf "$PT_TGZ" -C "$CACHE" --wildcards '*/proxy_tools/*'
PT_DIR="$(find "$CACHE" -maxdepth 2 -type d -name proxy_tools | head -1)"
cp -r "$PT_DIR" "$SP/proxy_tools"

# pip evaluates some environment markers on the build host, so Linux-only
# packages may slip in. Remove anything that is not a Windows build.
rm -rf "$SP"/uvloop "$SP"/uvloop-*.dist-info 2>/dev/null || true
find "$SP" -name "*.so" -type f -delete 2>/dev/null || true
find "$SP" -name "*.pyd" -type f | sed -n '1,12p'
echo "site-packages size: $(du -sh "$SP" | cut -f1)"

# Verify the desktop window stack is complete before packing.
for f in \
  "$SP/webview/__init__.py" \
  "$SP/webview/lib/Microsoft.Web.WebView2.Core.dll" \
  "$SP/webview/lib/Microsoft.Web.WebView2.WinForms.dll" \
  "$SP/webview/lib/runtimes/win-x64/native/WebView2Loader.dll" \
  "$SP/pythonnet/runtime/Python.Runtime.dll" \
  "$SP/clr_loader/ffi/dlls/amd64/ClrLoader.dll" \
  "$SP/proxy_tools/__init__.py" \
  "$SP/bottle.py"; do
  [ -e "$f" ] || { echo "[!] Missing desktop dependency in bundle: $f"; exit 1; }
done

step "5/8 Add HOMAND application files"
cp "$ROOT/run.py" "$ROOT/run_desktop.py" "$ROOT/requirements.txt" "$ROOT/README.md" "$OUT/"
[ -f "$ROOT/README-Windows.md" ] && cp "$ROOT/README-Windows.md" "$OUT/"
cp -r "$ROOT/app" "$OUT/app"
cp "$ROOT/assets/homand.ico" "$OUT/assets/homand.ico"
cp -r "$ROOT/wordlists" "$OUT/wordlists"
find "$OUT/app" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true
find "$OUT/app" -name "*.pyc" -delete 2>/dev/null || true
mkdir -p "$OUT/data"
"$PY" -m py_compile "$OUT/run_desktop.py" "$OUT/app/main.py"

step "6/8 Compile resources (icon, manifest, version info)"
"$PY" -m ziglang rc "$ROOT/scripts/homand.rc" "$ROOT/build/homand.res"
ls -l "$ROOT/build/homand.res"

step "7/8 Compile HOMAND.exe (native Windows x64 GUI launcher, no console)"
"$PY" -m ziglang cc -target x86_64-windows-gnu -O2 -s -Wl,--subsystem,windows -municode \
  -o "$OUT/HOMAND.exe" "$ROOT/scripts/launcher.c" "$ROOT/build/homand.res"
EXE_INFO="$(file "$OUT/HOMAND.exe")"
echo "$EXE_INFO"
case "$EXE_INFO" in *"PE32+ executable (GUI)"*) ;; *) echo "[!] HOMAND.exe is not a GUI executable"; exit 1 ;; esac
ls -l "$OUT/HOMAND.exe"

step "8/8 Create dist/HOMAND-Windows-x64.zip"
ZIP="$DIST/HOMAND-Windows-x64.zip"
rm -f "$ZIP"
( cd "$OUT" && zip -q -r -6 "$ZIP" . )
ls -lh "$ZIP"
echo
echo "[+] Windows desktop package ready: $ZIP"
echo "    Unzip it on Windows and double-click HOMAND.exe (opens the HOMAND desktop window)."
