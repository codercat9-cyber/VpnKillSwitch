#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "proxy_core.h"
#include "netutil.h"
#include "settings.h"
#include "logbuf.h"
#include "ipc.h"
#include "cleanup.h"

/*
 * The daemon is headless: no controls, no layout, no DPI handling. It
 * owns a hidden window purely so the tray icon has somewhere to send
 * its callbacks, and everything else talks to it over the control pipe.
 * The pretty part lives in a separate process that is only running when
 * the user is actually looking at it.
 */

#define WM_TRAYICON     (WM_APP + 1)
#define ID_TRAY_OPEN    2001
#define ID_TRAY_START   2002
#define ID_TRAY_STOP    2003
#define ID_TRAY_RECHECK 2004
#define ID_TRAY_AUTORUN 2005
#define ID_TRAY_EXIT    2006
#define ID_TRAY_KICK    2007

#define TIMER_STATUS    1
#define UI_EXE_NAME     L"VpnKillUI.exe"

static const char  CLASS_NAME[] = "VPNProxyDaemonClass";
static const char  MUTEX_NAME[] = "Local\\VPNProxyDaemon_SingleInstance";

static HINSTANCE g_inst;
static HWND      g_hwnd;
static NOTIFYICONDATAA g_nid;
static int       g_trayAdded = 0;
static UINT      g_msgShow = 0;
static EgressKind g_lastKind = (EgressKind)-1;
static DWORD     g_lastVer = 0xFFFFFFFF;
static DWORD     g_lastBalloon = 0;

#define BALLOON_GAP_MS 300000   /* at most one popup per five minutes */

/* ------------------------------------------------------------------ */

static void CfgFromSettings(ProxyCfg *cfg, const Settings *s) {
    memset(cfg, 0, sizeof(*cfg));
    lstrcpynA(cfg->ifaceName, s->iface, NU_NAME_LEN);
    lstrcpynA(cfg->dnsServer, s->dns, NU_IP_LEN);
    lstrcpynA(cfg->backupProxy, s->backup, sizeof(cfg->backupProxy));
    cfg->listenPort = s->port;
    cfg->verbose = s->verbose;
    cfg->lockExitIp = s->lockExitIp;
}

static void DoStart(void) {
    Settings s;
    ProxyCfg cfg;

    if (ProxyIsRunning()) return;

    SettingsGet(&s);
    CfgFromSettings(&cfg, &s);

    if (ProxyStart(&cfg) && s.sysProxy) {
        SysProxyApply(s.port);
        LogBufAdd("[SYSTEM] System proxy pointed at this daemon "
                  "(previous setting saved).");
    }
}

static void DoStop(void) {
    ProxyStop();
    SysProxyRestore();
}

static void LaunchUi(void) {
    WCHAR dir[MAX_PATH], target[MAX_PATH], *slash;
    DWORD n = GetModuleFileNameW(NULL, dir, MAX_PATH);

    if (n == 0 || n >= MAX_PATH) return;
    slash = wcsrchr(dir, L'\\');
    if (!slash) return;
    slash[1] = 0;

    /* 1. VpnKillUI.exe next to the daemon */
    if (wcslen(dir) + wcslen(UI_EXE_NAME) < MAX_PATH) {
        wcscpy(target, dir);
        wcscat(target, UI_EXE_NAME);
        if (GetFileAttributesW(target) != INVALID_FILE_ATTRIBUTES) {
            ShellExecuteW(NULL, L"open", target, NULL, dir, SW_SHOWNORMAL);
            return;
        }
    }

    /* 2. VpnKillUi.lnk next to the daemon (used by Plitka Wigets profile) */
    if (wcslen(dir) + wcslen(L"VpnKillUi.lnk") < MAX_PATH) {
        wcscpy(target, dir);
        wcscat(target, L"VpnKillUi.lnk");
        if (GetFileAttributesW(target) != INVALID_FILE_ATTRIBUTES) {
            ShellExecuteW(NULL, L"open", target, NULL, NULL, SW_SHOWNORMAL);
            return;
        }
    }

    /* 3. Fallback to Desktop VpnKillSwitch folder */
    {
        const WCHAR *fallback = L"C:\\Users\\KOT\\Desktop\\VpnKillSwitch\\VpnKillUI.exe";
        if (GetFileAttributesW(fallback) != INVALID_FILE_ATTRIBUTES) {
            ShellExecuteW(NULL, L"open", fallback, NULL,
                          L"C:\\Users\\KOT\\Desktop\\VpnKillSwitch", SW_SHOWNORMAL);
            return;
        }
    }

    LogBufAdd("[SYSTEM] VpnKillUI.exe is not next to the daemon.");
}

/*
 * Shows what would be terminated and asks first. Available from the tray
 * as well as the window, because the machine having no internet is
 * exactly when someone reaches for the tray.
 */
static void DoKick(HWND hwnd) {
    CleanItem items[CLEAN_MAX];
    char msg[2600], report[160];
    int n, i, dead = 0, o = 0;

    n = CleanScan(items, CLEAN_MAX, &dead);

    if (n == 0 && !dead) {
        MessageBoxA(hwnd, "No other VPN or proxy client is running, and the "
                          "system proxy setting looks healthy.",
                    "Nothing to kick out", MB_ICONINFORMATION | MB_OK);
        return;
    }

    if (n > 0) {
        o += _snprintf(msg + o, sizeof(msg) - o - 1,
                       "These processes will be terminated:\n\n");
        for (i = 0; i < n && o < (int)sizeof(msg) - 200; ++i) {
            o += _snprintf(msg + o, sizeof(msg) - o - 1,
                           "    %s   (pid %lu)%s\n",
                           items[i].name, (unsigned long)items[i].pid,
                           items[i].killable ? "" : "   [needs administrator]");
        }
    } else {
        o += _snprintf(msg + o, sizeof(msg) - o - 1,
                       "No other client is running.\n");
    }

    if (dead)
        o += _snprintf(msg + o, sizeof(msg) - o - 1,
                       "\nThe system proxy points at a local port nothing "
                       "answers on. It will be cleared.\n");

    _snprintf(msg + o, sizeof(msg) - o - 1,
              "\nSecurity software and system processes are never touched.\n"
              "\nGo ahead?");
    msg[sizeof(msg) - 1] = '\0';

    if (MessageBoxA(hwnd, msg, "Kick out other clients?",
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES) {
        CleanKick(1, report, sizeof(report));
        ProxyRecheck();
    }
}

/* ------------------------------------------------------------------ */
/* Tray                                                               */
/* ------------------------------------------------------------------ */

static void TrayAdd(HWND hwnd) {
    if (g_trayAdded) return;
    memset(&g_nid, 0, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAYICON;
    g_nid.hIcon = LoadIconA(g_inst, MAKEINTRESOURCEA(1));
    if (!g_nid.hIcon) g_nid.hIcon = LoadIconA(NULL, IDI_APPLICATION);
    lstrcpynA(g_nid.szTip, "VPN Proxy Daemon", sizeof(g_nid.szTip));
    Shell_NotifyIconA(NIM_ADD, &g_nid);
    g_trayAdded = 1;
}

static void TrayRemove(void) {
    if (!g_trayAdded) return;
    Shell_NotifyIconA(NIM_DELETE, &g_nid);
    g_trayAdded = 0;
}

static void Balloon(const char *text) {
    if (!g_trayAdded) return;
    g_nid.uFlags = NIF_INFO;
    lstrcpynA(g_nid.szInfoTitle, "VPN Proxy Daemon",
              sizeof(g_nid.szInfoTitle));
    lstrcpynA(g_nid.szInfo, text, sizeof(g_nid.szInfo));
    g_nid.dwInfoFlags = NIIF_WARNING;
    Shell_NotifyIconA(NIM_MODIFY, &g_nid);
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
}

static void RefreshTray(void) {
    ProxyState st;
    char tip[128];

    ProxyGetState(&st);
    if (st.ver == g_lastVer) return;
    g_lastVer = st.ver;

    if (!st.running)
        lstrcpynA(tip, "VPN Proxy Daemon - stopped", sizeof(tip));
    else if (st.kind == EG_TUNNEL)
        _snprintf(tip, sizeof(tip) - 1, "Protected - %s",
                  st.exitIp[0] ? st.exitIp : st.bindIp);
    else if (st.kind == EG_BACKUP)
        _snprintf(tip, sizeof(tip) - 1, "Backup path - %s", st.exitIp);
    else
        lstrcpynA(tip, "VPN Proxy Daemon - BLOCKING", sizeof(tip));
    tip[sizeof(tip) - 1] = '\0';

    if (g_trayAdded) {
        lstrcpynA(g_nid.szTip, tip, sizeof(g_nid.szTip));
        Shell_NotifyIconA(NIM_MODIFY, &g_nid);
    }

    if (st.running && st.kind != g_lastKind) {
        /* Rate limited on purpose. A flapping path used to produce one
           balloon per second, which is worse than useless. */
        DWORD now = GetTickCount();
        if (g_lastKind != (EgressKind)-1 &&
            (g_lastBalloon == 0 || (now - g_lastBalloon) >= BALLOON_GAP_MS)) {
            if (st.kind == EG_NONE) {
                Balloon("Tunnel is down. Traffic is blocked, nothing leaks.");
                g_lastBalloon = now;
            } else if (st.kind == EG_BACKUP) {
                Balloon("Tunnel is down. Switched to the verified backup path.");
                g_lastBalloon = now;
            }
        }
        g_lastKind = st.kind;
    }
    if (!st.running) g_lastKind = (EgressKind)-1;
}

static void TrayMenu(HWND hwnd) {
    POINT pt;
    HMENU m = CreatePopupMenu();
    int running = ProxyIsRunning();

    AppendMenuA(m, MF_STRING, ID_TRAY_OPEN, "Open window");
    AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    AppendMenuA(m, MF_STRING | (running ? MF_GRAYED : 0), ID_TRAY_START, "Start");
    AppendMenuA(m, MF_STRING | (running ? 0 : MF_GRAYED), ID_TRAY_STOP, "Stop");
    AppendMenuA(m, MF_STRING, ID_TRAY_RECHECK, "Re-check paths");
    AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    AppendMenuA(m, MF_STRING, ID_TRAY_KICK, "Kick out other VPN clients...");
    AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    AppendMenuA(m, MF_STRING | (AutorunGet() ? MF_CHECKED : 0),
                ID_TRAY_AUTORUN, "Run at startup");
    AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    AppendMenuA(m, MF_STRING, ID_TRAY_EXIT, "Exit");

    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(m, TPM_BOTTOMALIGN | TPM_RIGHTALIGN, pt.x, pt.y, 0, hwnd, NULL);
    PostMessageA(hwnd, WM_NULL, 0, 0);
    DestroyMenu(m);
}

/* ------------------------------------------------------------------ */
/* Control channel callbacks                                          */
/* ------------------------------------------------------------------ */

static void OnIpcStart(void) { DoStart(); }
static void OnIpcStop(void)  { DoStop(); }

static void OnIpcQuit(void) {
    PostMessageA(g_hwnd, WM_CLOSE, 0, 0);
}

static void OnIpcSettingChanged(const char *key) {
    Settings s;
    ProxyCfg cfg;

    SettingsGet(&s);

    if (_stricmp(key, "sysproxy") == 0) {
        if (ProxyIsRunning()) {
            if (s.sysProxy) SysProxyApply(s.port);
            else SysProxyRestore();
        }
        return;
    }

    if (_stricmp(key, "port") == 0) {
        if (ProxyIsRunning()) {   /* the one change that needs a bounce */
            DoStop();
            DoStart();
        }
        return;
    }

    CfgFromSettings(&cfg, &s);
    if (ProxyIsRunning()) ProxyUpdateCfg(&cfg);
}

/* ------------------------------------------------------------------ */

static LRESULT CALLBACK WindowProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == g_msgShow && g_msgShow) {
        LaunchUi();
        return 0;
    }

    switch (msg) {
    case WM_CREATE:
        TrayAdd(hwnd);
        SetTimer(hwnd, TIMER_STATUS, 1000, NULL);
        return 0;

    case WM_TIMER:
        if (wp == TIMER_STATUS) RefreshTray();
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_TRAY_OPEN:    LaunchUi();     return 0;
        case ID_TRAY_START:   DoStart();      return 0;
        case ID_TRAY_STOP:    DoStop();       return 0;
        case ID_TRAY_RECHECK:
            ProxyRecheck();
            LogBufAdd("[SYSTEM] Re-checking every path...");
            return 0;
        case ID_TRAY_KICK:
            DoKick(hwnd);
            return 0;
        case ID_TRAY_AUTORUN:
            AutorunSet(!AutorunGet());
            return 0;
        case ID_TRAY_EXIT:
            DestroyWindow(hwnd);
            return 0;
        }
        break;

    case WM_TRAYICON:
        if (lp == WM_LBUTTONDBLCLK) LaunchUi();
        else if (lp == WM_RBUTTONUP) TrayMenu(hwnd);
        return 0;

    case WM_QUERYENDSESSION:
        SysProxyRestore();
        return TRUE;

    case WM_ENDSESSION:
        if (wp) {
            ProxyStop();
            SysProxyRestore();
            TrayRemove();
        }
        return 0;

    case WM_DESTROY:
        KillTimer(hwnd, TIMER_STATUS);
        ProxyStop();
        SysProxyRestore();
        TrayRemove();
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* ------------------------------------------------------------------ */

static int HasFlag(const char *cmd, const char *flag) {
    char needle[32];
    if (!cmd) return 0;
    _snprintf(needle, sizeof(needle) - 1, "--%s", flag);
    needle[sizeof(needle) - 1] = '\0';
    if (strstr(cmd, needle)) return 1;
    _snprintf(needle, sizeof(needle) - 1, "/%s", flag);
    needle[sizeof(needle) - 1] = '\0';
    return strstr(cmd, needle) != NULL;
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrev, LPSTR lpCmdLine,
                   int nCmdShow) {
    WNDCLASSA wc;
    WSADATA wsa;
    MSG msg;
    HANDLE mutex;
    IpcCallbacks cb;
    Settings s;

    (void)hPrev; (void)nCmdShow;
    g_inst = hInstance;
    g_msgShow = RegisterWindowMessageA("VPNProxyDaemon_ShowWindow");

    /* One daemon per session. A second copy would fight the first one
       for the port, the pipe and the system proxy setting. */
    mutex = CreateMutexA(NULL, TRUE, MUTEX_NAME);
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        /*
         * Already running. Opening the window here is right when she
         * double-clicks the exe, and wrong at logon: a leftover Startup
         * shortcut plus the Run entry would race, and the loser would ask
         * the winner to pop the window. A background start stays silent.
         */
        if (!HasFlag(lpCmdLine, "tray")) {
            HWND other = FindWindowA(CLASS_NAME, NULL);
            if (other) PostMessageA(other, g_msgShow, 0, 0);
            else if (g_msgShow) PostMessageA(HWND_BROADCAST, g_msgShow, 0, 0);
        }
        if (mutex) CloseHandle(mutex);
        return 0;
    }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        MessageBoxA(NULL, "Winsock failed to start.", "VPN Proxy Daemon",
                    MB_ICONERROR);
        CloseHandle(mutex);
        return 1;
    }

    LogBufInit();
    SettingsInit();
    ProxyInit();

    /* Rewrite an existing startup entry in the current format: older ones
       lack quoting and the --tray flag, and pointed at a build that asked
       for elevation, which Windows simply refuses to launch at logon. */
    if (AutorunGet()) AutorunSet(1);

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = WindowProc;
    wc.hInstance     = hInstance;
    wc.lpszClassName = CLASS_NAME;
    wc.hIcon         = LoadIconA(hInstance, MAKEINTRESOURCEA(1));
    RegisterClassA(&wc);

    /* Never shown. A real top-level window rather than HWND_MESSAGE so
       the tray context menu behaves. */
    g_hwnd = CreateWindowExA(0, CLASS_NAME, "VPN Proxy Daemon",
                             WS_POPUP, 0, 0, 0, 0,
                             NULL, NULL, hInstance, NULL);
    if (!g_hwnd) {
        WSACleanup();
        CloseHandle(mutex);
        return 1;
    }

    /* A stale system proxy from a crash would silently break the network. */
    if (SysProxyIsOurs()) {
        SysProxyRestore();
        LogBufAdd("[SYSTEM] Restored the system proxy left over from last time.");
    }

    LogBufAdd("[SYSTEM] Daemon started.");

    /* The channel comes up before anything else and stays up regardless
       of the proxy state, so the UI can always connect and be told what
       is actually going on. */
    memset(&cb, 0, sizeof(cb));
    cb.onStart = OnIpcStart;
    cb.onStop = OnIpcStop;
    cb.onQuit = OnIpcQuit;
    cb.onSettingChanged = OnIpcSettingChanged;
    if (IpcStart(&cb)) LogBufAdd("[SYSTEM] Control channel ready.");
    else LogBufAdd("[ERROR] Could not open the control channel.");

    SettingsGet(&s);
    if (s.autoStartProxy) DoStart();

    if (!HasFlag(lpCmdLine, "tray")) LaunchUi();

    while (GetMessage(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    IpcStop();
    ProxyShutdown();
    SettingsShutdown();
    LogBufShutdown();
    WSACleanup();
    ReleaseMutex(mutex);
    CloseHandle(mutex);
    return (int)msg.wParam;
}
