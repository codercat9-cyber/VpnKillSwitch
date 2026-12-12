#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN

/* winsock2 first: windows.h would otherwise drag in the 1.1 headers. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include "cleanup.h"
#include "proxy_core.h"
#include "logbuf.h"
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Who we are willing to touch                                        */
/* ------------------------------------------------------------------ */

/*
 * Candidates. Matched as a substring of the image name, lower-cased.
 * Deliberately specific: no two-letter tokens, nothing that could match
 * an unrelated program by accident.
 */
static const char *kCandidates[] = {
    "openvpn", "wireguard", "wgcli", "tunnelblick",
    "amnezia", "karing", "sing-box", "singbox", "clash", "clash-verge",
    "v2ray", "xray", "hiddify", "nekoray", "nekobox", "tun2socks",
    "proxifier", "shadowsocks", "ss-local", "ssr-local", "outline",
    "warp-svc", "cloudflare-warp", "softether", "openconnect",
    "windscribe", "protonvpn", "nordvpn", "expressvpn", "surfshark",
    "mullvad", "psiphon", "lantern", "tunnelbear", "hotspotshield",
    "privateinternetaccess", "cyberghost", "hola", "browsec",
    "goodbyedpi", "zapret", "byedpi", "spoofdpi", "greenteaproxy",
    "3proxy", "privoxy", "squid", "tinyproxy", "gost",
    NULL
};

/*
 * Never terminated, whatever else matches. Security software first,
 * because switching someone's protection off is not a feature; then the
 * processes that keep the session alive.
 */
static const char *kNeverTouch[] = {
    /* security */
    "msmpeng", "nissrv", "securityhealth", "smartscreen", "mpdefendercore",
    "windefend", "avp", "avpui", "kavfs", "klnagent", "ekrn", "egui",
    "avastsvc", "avastui", "avgsvc", "avgui", "bdagent", "bdservicehost",
    "vsserv", "nortonsecurity", "nsservice", "mcshield", "masvc",
    "drweb", "dwengine", "spideragent", "sophos", "savservice",
    "csfalconservice", "csfalcon", "sentinelagent", "sentinelone",
    "cylancesvc", "trendmicro", "tmbmsrv", "eset", "kaspersky",
    "bitdefender", "malwarebytes", "mbamservice", "webroot", "cybereason",
    "carbonblack", "cbdefense", "tanium", "qualys", "nessus",
    /* system */
    "system", "smss", "csrss", "wininit", "winlogon", "services", "lsass",
    "svchost", "fontdrvhost", "dwm", "explorer", "audiodg", "spoolsv",
    "taskhostw", "sihost", "ctfmon", "runtimebroker", "dllhost",
    "conhost", "wudfhost", "memory compression", "registry", "idle",
    /* ourselves */
    "vpn_proxy_daemon", "vpnkillui",
    NULL
};

static void lower_copy(const char *src, char *dst, int cap) {
    int i = 0;
    for (; src[i] && i < cap - 1; ++i) {
        char c = src[i];
        dst[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    dst[i] = '\0';
}

static int matches_any(const char *lowered, const char **list, const char **hit) {
    int i;
    for (i = 0; list[i]; ++i) {
        if (strstr(lowered, list[i])) {
            if (hit) *hit = list[i];
            return 1;
        }
    }
    return 0;
}

/* The one that decides. Exclusion always wins. */
static int is_candidate(const char *imageName, DWORD pid, const char **why) {
    char low[CLEAN_NAME_LEN];

    if (pid == 0 || pid == 4) return 0;
    if (pid == GetCurrentProcessId()) return 0;

    lower_copy(imageName, low, sizeof(low));

    if (matches_any(low, kNeverTouch, NULL)) return 0;
    return matches_any(low, kCandidates, why);
}

/* ------------------------------------------------------------------ */
/* System proxy health                                                */
/* ------------------------------------------------------------------ */

/*
 * A system proxy pointing at a local port nobody answers on is what
 * makes a machine look disconnected after a VPN client dies.
 */
static int sysproxy_is_dead(void) {
    HKEY k;
    char server[256] = "";
    DWORD type, size, enable = 0;
    const char *colon;
    char host[64];
    int port = 0, alive = 0, n;
    SOCKET s;
    struct sockaddr_in a;

    if (RegOpenKeyExA(HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            0, KEY_READ, &k) != ERROR_SUCCESS) return 0;

    size = sizeof(enable);
    RegQueryValueExA(k, "ProxyEnable", NULL, &type, (LPBYTE)&enable, &size);
    size = sizeof(server);
    if (RegQueryValueExA(k, "ProxyServer", NULL, &type,
                         (LPBYTE)server, &size) != ERROR_SUCCESS)
        server[0] = '\0';
    RegCloseKey(k);

    if (!enable || !server[0]) return 0;

    /* Accept both "127.0.0.1:1080" and "socks=127.0.0.1:1080". */
    {
        const char *p = strchr(server, '=');
        const char *start = p ? p + 1 : server;
        colon = strrchr(start, ':');
        if (!colon) return 0;
        n = (int)(colon - start);
        if (n <= 0 || n >= (int)sizeof(host)) return 0;
        memcpy(host, start, n);
        host[n] = '\0';
        port = atoi(colon + 1);
    }

    if (port <= 0 || port > 65535) return 0;
    if (strncmp(host, "127.", 4) != 0 && strcmp(host, "localhost") != 0)
        return 0;                     /* not ours to judge */

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;

    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);

    {
        u_long nb = 1;
        fd_set wr;
        struct timeval tv;
        ioctlsocket(s, FIONBIO, &nb);
        if (connect(s, (struct sockaddr *)&a, sizeof(a)) == 0) {
            alive = 1;
        } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
            FD_ZERO(&wr); FD_SET(s, &wr);
            tv.tv_sec = 0; tv.tv_usec = 400000;
            if (select(0, NULL, &wr, NULL, &tv) > 0) {
                int err = 0, len = sizeof(err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &len) == 0
                    && err == 0) alive = 1;
            }
        }
    }
    closesocket(s);

    return !alive;
}

static void sysproxy_clear(void) {
    HKEY k;
    DWORD zero = 0;

    /* If the setting is ours, put back whatever was there before us. */
    if (SysProxyIsOurs()) {
        SysProxyRestore();
        return;
    }

    if (RegOpenKeyExA(HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            0, KEY_WRITE, &k) != ERROR_SUCCESS) return;
    RegSetValueExA(k, "ProxyEnable", 0, REG_DWORD,
                   (const BYTE *)&zero, sizeof(zero));
    RegCloseKey(k);
}

/* ------------------------------------------------------------------ */
/* Scan                                                               */
/* ------------------------------------------------------------------ */

int CleanScan(CleanItem *out, int max, int *sysProxyDead) {
    HANDLE snap;
    PROCESSENTRY32W pe;
    int count = 0;

    if (sysProxyDead) *sysProxyDead = sysproxy_is_dead();
    if (!out || max <= 0) return 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(snap, &pe)) {
        do {
            char name[CLEAN_NAME_LEN];
            const char *why = NULL;
            HANDLE h;

            if (count >= max) break;

            name[0] = '\0';
            WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1,
                                name, sizeof(name), NULL, NULL);
            name[sizeof(name) - 1] = '\0';

            if (!is_candidate(name, pe.th32ProcessID, &why)) continue;

            memset(&out[count], 0, sizeof(out[count]));
            out[count].pid = pe.th32ProcessID;
            lstrcpynA(out[count].name, name, CLEAN_NAME_LEN);
            _snprintf(out[count].why, CLEAN_WHY_LEN - 1,
                      "matches '%s'", why ? why : "?");
            out[count].why[CLEAN_WHY_LEN - 1] = '\0';

            h = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
            if (h) {
                out[count].killable = 1;
                CloseHandle(h);
            }

            count++;
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return count;
}

/* ------------------------------------------------------------------ */
/* Kick                                                               */
/* ------------------------------------------------------------------ */

int CleanKick(int fixSysProxy, char *report, int reportCap) {
    CleanItem items[CLEAN_MAX];
    int n, i, killed = 0, denied = 0, o = 0, dead = 0;

    if (report && reportCap > 0) report[0] = '\0';

    n = CleanScan(items, CLEAN_MAX, &dead);

    for (i = 0; i < n; ++i) {
        HANDLE h;
        const char *why = NULL;

        /* Checked again here on purpose: the scan may be stale, and PID
           reuse is a real thing. Nothing is terminated that would not
           pass the rules a second time. */
        if (!is_candidate(items[i].name, items[i].pid, &why)) continue;

        h = OpenProcess(PROCESS_TERMINATE, FALSE, items[i].pid);
        if (!h) {
            denied++;
            LogBufAddFmt("[CLEAN] %s (pid %lu): access denied, needs "
                         "administrator.", items[i].name,
                         (unsigned long)items[i].pid);
            continue;
        }

        if (TerminateProcess(h, 1)) {
            killed++;
            LogBufAddFmt("[CLEAN] Terminated %s (pid %lu).",
                         items[i].name, (unsigned long)items[i].pid);
        } else {
            denied++;
            LogBufAddFmt("[CLEAN] %s (pid %lu): could not terminate.",
                         items[i].name, (unsigned long)items[i].pid);
        }
        CloseHandle(h);
    }

    if (fixSysProxy && dead) {
        sysproxy_clear();
        LogBufAdd("[CLEAN] Cleared a system proxy that pointed at a dead "
                  "local port.");
    }

    if (report && reportCap > 8) {
        o = _snprintf(report, reportCap - 1,
                      "killed=%d denied=%d sysproxy=%s",
                      killed, denied,
                      (fixSysProxy && dead) ? "cleared" : "untouched");
        if (o < 0) o = 0;
        report[o] = '\0';
    }

    if (killed == 0 && denied == 0 && !(fixSysProxy && dead))
        LogBufAdd("[CLEAN] Nothing to kick out - no other VPN or proxy "
                  "client is running.");

    return killed;
}
