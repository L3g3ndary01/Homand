/*
 * HOMAND.exe - native Windows launcher for the HOMAND desktop app.
 *
 * GUI-subsystem executable: double-clicking it opens no console window and
 * no browser. It starts the bundled Python (pythonw.exe) with run_desktop.py,
 * which opens the HOMAND desktop window (Microsoft Edge WebView2) and serves
 * the engine on a private loopback port until the window is closed.
 *
 * Lives next to:
 *   python\pythonw.exe   (bundled Python 3.12 embeddable + all dependencies)
 *   run_desktop.py       (HOMAND desktop entry point)
 *
 * Build (cross-compile from Linux with Zig):
 *   python -m ziglang rc scripts/homand.rc build/homand.res
 *   python -m ziglang cc -target x86_64-windows-gnu -O2 -s -mwindows -municode \
 *       -o HOMAND.exe scripts/launcher.c build/homand.res
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define PATH_CAP 4096
#define CMD_CAP 12288
#define LOG_TAIL_CAP 3000

static void show_error(const wchar_t *text) {
    MessageBoxW(NULL, text, L"HOMAND", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
}

/* Append the tail of the log file to the error message so users can see what failed. */
static void read_log_tail(wchar_t *out, int out_cap, const wchar_t *log_path) {
    out[0] = L'\0';
    HANDLE f = CreateFileW(log_path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        return;
    }
    LARGE_INTEGER size;
    if (!GetFileSizeEx(f, &size) || size.QuadPart == 0) {
        CloseHandle(f);
        return;
    }
    long long max_tail = LOG_TAIL_CAP - 1;
    long long pos = size.QuadPart > max_tail ? size.QuadPart - max_tail : 0;
    LARGE_INTEGER move_to;
    move_to.QuadPart = pos;
    SetFilePointerEx(f, move_to, NULL, FILE_BEGIN);
    char raw[LOG_TAIL_CAP];
    DWORD got = 0;
    ReadFile(f, raw, sizeof(raw) - 1, &got, NULL);
    CloseHandle(f);
    raw[got] = 0;
    /* Skip a possibly cut first line when we started in the middle of the file. */
    char *start = raw;
    if (pos > 0) {
        char *nl = strchr(raw, '\n');
        if (nl) {
            start = nl + 1;
        }
    }
    MultiByteToWideChar(CP_UTF8, 0, start, -1, out, out_cap);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR cmd_line, int show_cmd) {
    (void)hInst; (void)hPrev; (void)cmd_line; (void)show_cmd;

    wchar_t exe_path[PATH_CAP];
    DWORD n = GetModuleFileNameW(NULL, exe_path, PATH_CAP);
    if (n == 0 || n >= PATH_CAP) {
        show_error(L"HOMAND could not find its own folder.\n\nExtract the whole ZIP file to a normal folder and start HOMAND.exe again.");
        return 1;
    }
    wchar_t *last_slash = wcsrchr(exe_path, L'\\');
    if (last_slash) {
        *last_slash = L'\0';
    } else {
        show_error(L"HOMAND could not find its own folder.\n\nExtract the whole ZIP file to a normal folder and start HOMAND.exe again.");
        return 1;
    }

    wchar_t py_path[PATH_CAP], script_path[PATH_CAP], cmd[CMD_CAP];
    wchar_t data_path[PATH_CAP], logs_path[PATH_CAP], log_path[PATH_CAP];
    _snwprintf(py_path, PATH_CAP - 1, L"%ls\\python\\pythonw.exe", exe_path);
    _snwprintf(script_path, PATH_CAP - 1, L"%ls\\run_desktop.py", exe_path);
    _snwprintf(data_path, PATH_CAP - 1, L"%ls\\data", exe_path);
    _snwprintf(logs_path, PATH_CAP - 1, L"%ls\\data\\logs", exe_path);
    _snwprintf(log_path, PATH_CAP - 1, L"%ls\\data\\logs\\homand-desktop.log", exe_path);

    if (GetFileAttributesW(py_path) == INVALID_FILE_ATTRIBUTES) {
        show_error(L"python\\pythonw.exe was not found next to HOMAND.exe.\n\n"
                   L"Extract the whole ZIP file first (keep HOMAND.exe, python\\, app\\, assets\\,\n"
                   L"run_desktop.py and wordlists\\ in the same folder), then double-click HOMAND.exe again.");
        return 1;
    }
    if (GetFileAttributesW(script_path) == INVALID_FILE_ATTRIBUTES) {
        show_error(L"run_desktop.py was not found next to HOMAND.exe.\n\nExtract the whole ZIP file again and keep every file together.");
        return 1;
    }

    SetCurrentDirectoryW(exe_path);
    CreateDirectoryW(data_path, NULL);
    CreateDirectoryW(logs_path, NULL);
    SetEnvironmentVariableW(L"HOMAND_LAUNCHER", L"1");
    SetEnvironmentVariableW(L"HOMAND_DESKTOP", L"1");
    SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
    SetEnvironmentVariableW(L"PYTHONIOENCODING", L"utf-8");

    _snwprintf(cmd, CMD_CAP - 1, L"\"%ls\" \"%ls\"", py_path, script_path);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));

    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, exe_path, &si, &pi)) {
        wchar_t msg[512];
        _snwprintf(msg, 511, L"HOMAND could not start the bundled Python (error %lu).\n\n"
                   L"Extract the whole ZIP file again into a folder you can write to.",
                   (unsigned long)GetLastError());
        show_error(msg);
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    if (exit_code != 0) {
        wchar_t tail[LOG_TAIL_CAP];
        read_log_tail(tail, LOG_TAIL_CAP, log_path);
        wchar_t msg[LOG_TAIL_CAP + 1200];
        if (tail[0]) {
            _snwprintf(msg, LOG_TAIL_CAP + 1199,
                       L"HOMAND stopped with an error (code %lu).\n\n%s\n\nLog file:\n%ls\n\n"
                       L"If Windows reports a missing Microsoft Edge WebView2 Runtime, install it from:\n"
                       L"https://developer.microsoft.com/microsoft-edge/webview2/",
                       (unsigned long)exit_code, tail, log_path);
        } else {
            _snwprintf(msg, LOG_TAIL_CAP + 1199,
                       L"HOMAND stopped with an error (code %lu).\n\nLog file:\n%ls\n\n"
                       L"If Windows reports a missing Microsoft Edge WebView2 Runtime, install it from:\n"
                       L"https://developer.microsoft.com/microsoft-edge/webview2/",
                       (unsigned long)exit_code, log_path);
        }
        /* Make sure the message ends. */
        msg[LOG_TAIL_CAP + 1199] = L'\0';
        show_error(msg);
        return (int)exit_code;
    }
    return 0;
}
