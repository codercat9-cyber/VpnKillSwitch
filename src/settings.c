#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN

#include "settings.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const WCHAR *OUR_KEY_W =
    L"Software\\VPNProxyDaemon";
static const WCHAR *RUN_KEY_W =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const WCHAR *RUN_VALUE_W = L"VPNProxyDaemon";

static CRITICAL_SECTION g_lock;
static int      g_ready = 0;
static Settings g_set;

/* ------------------------------------------------------------------ */
/* UTF-8 <-> UTF-16 registry helpers                                  */
/* ------------------------------------------------------------------ */

static void RegGetUtf8(HKEY k, const WCHAR *name, char *out, int cap,
                       const char *def) {
    WCHAR wbuf[1024];
    DWORD type, size = sizeof(wbuf);

    out[0] = '\0';
    if (RegQueryValueExW(k, name, NULL, &type, (LPBYTE)wbuf, &size)
            == ERROR_SUCCESS && type == REG_SZ) {
        wbuf[(size / sizeof(WCHAR)) < 1024 ? (size / sizeof(WCHAR)) : 1023] = 0;
        if (WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, out, cap, NULL, NULL) > 0) {
            out[cap - 1] = '\0';
            return;
        }
    }
    lstrcpynA(out, def ? def : "", cap);
}

static void RegSetUtf8(HKEY k, const WCHAR *name, const char *utf8) {
    WCHAR wbuf[1024];
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8 ? utf8 : "", -1,
                                wbuf, 1024);
    if (n <= 0) {
        wbuf[0] = 0;
        n = 1;
    }
    RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)wbuf,
                   (DWORD)(n * sizeof(WCHAR)));
}

static int RegGetInt(HKEY k, const WCHAR *name, int def) {
    DWORD type, val = 0, size = sizeof(val);
    if (RegQueryValueExW(k, name, NULL, &type, (LPBYTE)&val, &size)
            != ERROR_SUCCESS || type != REG_DWORD) return def;
    return (int)val;
}

static void RegSetInt(HKEY k, const WCHAR *name, int v) {
    DWORD d = (DWORD)v;
    RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE *)&d, sizeof(d));
}

/* ------------------------------------------------------------------ */

static void LoadLocked(void) {
    HKEY k;

    memset(&g_set, 0, sizeof(g_set));
    lstrcpynA(g_set.dns, "1.1.1.1", NU_IP_LEN);
    g_set.port = 1080;
    g_set.sysProxy = 0;          /* off: another VPN client may own it */
    g_set.verbose = 0;
    g_set.autoStartProxy = 1;
    g_set.lockExitIp = 0;

    if (RegOpenKeyExW(HKEY_CURRENT_USER, OUR_KEY_W, 0, KEY_READ, &k)
        != ERROR_SUCCESS) return;

    RegGetUtf8(k, L"Iface", g_set.iface, NU_NAME_LEN, "");
    RegGetUtf8(k, L"Dns", g_set.dns, NU_IP_LEN, "1.1.1.1");
    RegGetUtf8(k, L"BackupProxy", g_set.backup, sizeof(g_set.backup), "");
    g_set.port           = RegGetInt(k, L"Port", 1080);
    g_set.sysProxy       = RegGetInt(k, L"SysProxy", 0);
    g_set.verbose        = RegGetInt(k, L"Verbose", 0);
    g_set.autoStartProxy = RegGetInt(k, L"AutoStartProxy", 1);
    g_set.lockExitIp     = RegGetInt(k, L"LockExitIp", 0);
    RegCloseKey(k);

    if (g_set.port <= 0 || g_set.port > 65535) g_set.port = 1080;
    if (!g_set.dns[0]) lstrcpynA(g_set.dns, "1.1.1.1", NU_IP_LEN);
}

static void SaveLocked(void) {
    HKEY k;

    if (RegCreateKeyExW(HKEY_CURRENT_USER, OUR_KEY_W, 0, NULL, 0,
                        KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS) return;

    RegSetUtf8(k, L"Iface", g_set.iface);
    RegSetUtf8(k, L"Dns", g_set.dns);
    RegSetUtf8(k, L"BackupProxy", g_set.backup);
    RegSetInt(k, L"Port", g_set.port);
    RegSetInt(k, L"SysProxy", g_set.sysProxy);
    RegSetInt(k, L"Verbose", g_set.verbose);
    RegSetInt(k, L"AutoStartProxy", g_set.autoStartProxy);
    RegSetInt(k, L"LockExitIp", g_set.lockExitIp);
    RegCloseKey(k);
}

void SettingsInit(void) {
    if (g_ready) return;
    InitializeCriticalSection(&g_lock);
    g_ready = 1;
    EnterCriticalSection(&g_lock);
    LoadLocked();
    LeaveCriticalSection(&g_lock);
}

void SettingsShutdown(void) {
    if (!g_ready) return;
    g_ready = 0;
    DeleteCriticalSection(&g_lock);
}

void SettingsGet(Settings *out) {
    if (!out) return;
    if (!g_ready) { memset(out, 0, sizeof(*out)); return; }
    EnterCriticalSection(&g_lock);
    *out = g_set;
    LeaveCriticalSection(&g_lock);
}

void SettingsSave(const Settings *in) {
    if (!g_ready || !in) return;
    EnterCriticalSection(&g_lock);
    g_set = *in;
    if (g_set.port <= 0 || g_set.port > 65535) g_set.port = 1080;
    if (!g_set.dns[0]) lstrcpynA(g_set.dns, "1.1.1.1", NU_IP_LEN);
    SaveLocked();
    LeaveCriticalSection(&g_lock);
}

int SettingsSetKV(const char *key, const char *value) {
    int known = 1;

    if (!g_ready || !key) return 0;
    if (!value) value = "";

    EnterCriticalSection(&g_lock);

    if (_stricmp(key, "iface") == 0) {
        lstrcpynA(g_set.iface, value, NU_NAME_LEN);
    } else if (_stricmp(key, "dns") == 0) {
        lstrcpynA(g_set.dns, value[0] ? value : "1.1.1.1", NU_IP_LEN);
    } else if (_stricmp(key, "backup") == 0) {
        lstrcpynA(g_set.backup, value, sizeof(g_set.backup));
    } else if (_stricmp(key, "port") == 0) {
        int p = atoi(value);
        if (p > 0 && p < 65536) g_set.port = p;
    } else if (_stricmp(key, "sysproxy") == 0) {
        g_set.sysProxy = atoi(value) ? 1 : 0;
    } else if (_stricmp(key, "verbose") == 0) {
        g_set.verbose = atoi(value) ? 1 : 0;
    } else if (_stricmp(key, "autostartproxy") == 0) {
        g_set.autoStartProxy = atoi(value) ? 1 : 0;
    } else if (_stricmp(key, "lockexitip") == 0) {
        g_set.lockExitIp = atoi(value) ? 1 : 0;
    } else {
        known = 0;
    }

    if (known) SaveLocked();
    LeaveCriticalSection(&g_lock);

    /* Autorun lives in a different hive, so it is handled separately. */
    if (!known && _stricmp(key, "autorun") == 0) {
        AutorunSet(atoi(value) ? 1 : 0);
        known = 1;
    }
    return known;
}

/* ------------------------------------------------------------------ */

int AutorunGet(void) {
    HKEY k;
    WCHAR buf[1024];
    DWORD type, size = sizeof(buf);
    int found;

    if (RegOpenKeyExW(HKEY_CURRENT_USER, RUN_KEY_W, 0, KEY_READ, &k)
        != ERROR_SUCCESS) return 0;
    found = (RegQueryValueExW(k, RUN_VALUE_W, NULL, &type,
                              (LPBYTE)buf, &size) == ERROR_SUCCESS);
    RegCloseKey(k);
    return found;
}

void AutorunSet(int on) {
    HKEY k;

    if (RegOpenKeyExW(HKEY_CURRENT_USER, RUN_KEY_W, 0, KEY_WRITE, &k)
        != ERROR_SUCCESS) return;

    if (on) {
        WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
        DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            /* Quoted: the path may well contain spaces or non-ASCII. */
            _snwprintf(cmd, MAX_PATH + 31, L"\"%s\" --tray", exe);
            cmd[MAX_PATH + 31] = 0;
            RegSetValueExW(k, RUN_VALUE_W, 0, REG_SZ, (const BYTE *)cmd,
                           (DWORD)((lstrlenW(cmd) + 1) * sizeof(WCHAR)));
        }
    } else {
        RegDeleteValueW(k, RUN_VALUE_W);
    }
    RegCloseKey(k);
}
