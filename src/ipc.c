#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN

#include "ipc.h"
#include "proxy_core.h"
#include "settings.h"
#include "logbuf.h"
#include "cleanup.h"
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RESP_CAP   98304
#define REQ_CAP    1024

static volatile LONG g_run = 0;
static HANDLE        g_thread = NULL;
static IpcCallbacks  g_cb;

/* ------------------------------------------------------------------ */
/* Only this user may command the daemon                              */
/* ------------------------------------------------------------------ */

static PSECURITY_DESCRIPTOR BuildOwnerOnlySd(void) {
    HANDLE tok = NULL;
    TOKEN_USER *tu = NULL;
    LPSTR sidStr = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    char sddl[256];
    DWORD len = 0;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return NULL;

    GetTokenInformation(tok, TokenUser, NULL, 0, &len);
    if (len == 0) { CloseHandle(tok); return NULL; }

    tu = (TOKEN_USER *)malloc(len);
    if (!tu) { CloseHandle(tok); return NULL; }

    if (GetTokenInformation(tok, TokenUser, tu, len, &len) &&
        ConvertSidToStringSidA(tu->User.Sid, &sidStr)) {
        /* P = protected: no inherited ACEs widen this. */
        _snprintf(sddl, sizeof(sddl) - 1,
                  "D:P(A;;GA;;;%s)(A;;GA;;;SY)", sidStr);
        sddl[sizeof(sddl) - 1] = '\0';
        ConvertStringSecurityDescriptorToSecurityDescriptorA(
            sddl, SDDL_REVISION_1, &sd, NULL);
        LocalFree(sidStr);
    }

    free(tu);
    CloseHandle(tok);
    return sd;
}

/* ------------------------------------------------------------------ */
/* Response builders                                                  */
/* ------------------------------------------------------------------ */

static const char *KindName(EgressKind k) {
    switch (k) {
    case EG_TUNNEL: return "tunnel";
    case EG_BACKUP: return "backup";
    default:        return "blocked";
    }
}

static int BuildState(char *out, int cap) {
    ProxyState st;
    char iface[NU_NAME_LEN * 2 + 8];

    ProxyGetState(&st);
    if (JsonEscape(st.ifaceName, iface, sizeof(iface)) < 0) iface[0] = '\0';

    return _snprintf(out, cap - 1,
        "{\"ok\":true,\"running\":%d,\"listening\":%d,\"port\":%d,"
        "\"kind\":%d,\"kindName\":\"%s\",\"iface\":\"%s\",\"bindIp\":\"%s\","
        "\"exitIp\":\"%s\",\"realIp\":\"%s\",\"verified\":%d,"
        "\"served\":%lu,\"blocked\":%lu,\"ver\":%lu}",
        st.running, st.listening, st.port,
        (int)st.kind, KindName(st.kind), iface, st.bindIp,
        st.exitIp, st.realIp, st.verified,
        (unsigned long)st.served, (unsigned long)st.blocked,
        (unsigned long)st.ver);
}

static int BuildIfaces(char *out, int cap) {
    IfaceAudit list[NU_MAX_IF];
    int n, i, o = 0;

    n = ProxyGetAudit(list, NU_MAX_IF);

    o += _snprintf(out + o, cap - o - 1, "{\"ok\":true,\"ifaces\":[");
    for (i = 0; i < n; ++i) {
        char name[NU_NAME_LEN * 2 + 8];
        int w;
        if (JsonEscape(list[i].name, name, sizeof(name)) < 0) continue;
        w = _snprintf(out + o, cap - o - 4,
            "%s{\"name\":\"%s\",\"ip\":\"%s\",\"exitIp\":\"%s\","
            "\"tunnel\":%d,\"up\":%d,\"gw\":%d,\"reach\":%d,\"active\":%d}",
            i ? "," : "", name, list[i].ip, list[i].exitIp,
            list[i].isTunnel, list[i].isUp, list[i].hasGateway,
            list[i].reachable, list[i].isActive);
        if (w <= 0) break;
        o += w;
    }
    o += _snprintf(out + o, cap - o - 1, "]}");
    return o;
}

static int BuildSettings(char *out, int cap) {
    Settings s;
    char iface[NU_NAME_LEN * 2 + 8], backup[200], dns[64];

    SettingsGet(&s);
    if (JsonEscape(s.iface, iface, sizeof(iface)) < 0) iface[0] = '\0';
    if (JsonEscape(s.backup, backup, sizeof(backup)) < 0) backup[0] = '\0';
    if (JsonEscape(s.dns, dns, sizeof(dns)) < 0) dns[0] = '\0';

    return _snprintf(out, cap - 1,
        "{\"ok\":true,\"iface\":\"%s\",\"dns\":\"%s\",\"backup\":\"%s\","
        "\"port\":%d,\"sysProxy\":%d,\"verbose\":%d,\"autoStartProxy\":%d,"
        "\"autorun\":%d}",
        iface, dns, backup, s.port, s.sysProxy, s.verbose,
        s.autoStartProxy, AutorunGet());
}

static int BuildScan(char *out, int cap) {
    CleanItem items[CLEAN_MAX];
    int n, i, o = 0, dead = 0;

    n = CleanScan(items, CLEAN_MAX, &dead);

    o += _snprintf(out + o, cap - o - 1,
                   "{\"ok\":true,\"sysProxyDead\":%d,\"items\":[", dead);

    for (i = 0; i < n; ++i) {
        char name[CLEAN_NAME_LEN * 2 + 8], why[CLEAN_WHY_LEN * 2 + 8];
        int w;
        if (JsonEscape(items[i].name, name, sizeof(name)) < 0) continue;
        if (JsonEscape(items[i].why, why, sizeof(why)) < 0) why[0] = '\0';
        w = _snprintf(out + o, cap - o - 4,
                      "%s{\"pid\":%lu,\"name\":\"%s\",\"why\":\"%s\","
                      "\"killable\":%d}",
                      i ? "," : "", (unsigned long)items[i].pid,
                      name, why, items[i].killable);
        if (w <= 0) break;
        o += w;
    }

    o += _snprintf(out + o, cap - o - 1, "]}");
    return o;
}

static int BuildKick(char *out, int cap) {
    char report[160];
    int killed = CleanKick(1, report, sizeof(report));
    char esc[320];

    if (JsonEscape(report, esc, sizeof(esc)) < 0) esc[0] = '\0';
    return _snprintf(out, cap - 1,
                     "{\"ok\":true,\"killed\":%d,\"report\":\"%s\"}",
                     killed, esc);
}

static int BuildLog(const char *arg, char *out, int cap) {
    int from = arg ? atoi(arg) : 0;
    int next = 0, o = 0, w;

    o += _snprintf(out + o, cap - o - 1, "{\"ok\":true,\"lines\":");
    w = LogBufToJson(from, out + o, cap - o - 64, &next);
    o += w;
    o += _snprintf(out + o, cap - o - 1, ",\"next\":%d}", next);
    return o;
}

/* ------------------------------------------------------------------ */
/* Request dispatch                                                   */
/* ------------------------------------------------------------------ */

static int Dispatch(char *line, char *out, int cap) {
    char *arg;
    char *sp;

    while (*line == ' ' || *line == '\t') line++;
    sp = strchr(line, ' ');
    if (sp) { *sp = '\0'; arg = sp + 1; } else { arg = NULL; }

    if (_stricmp(line, "PING") == 0)
        return _snprintf(out, cap - 1, "{\"ok\":true,\"pong\":1}");

    if (_stricmp(line, "STATE") == 0)    return BuildState(out, cap);
    if (_stricmp(line, "IFACES") == 0)   return BuildIfaces(out, cap);
    if (_stricmp(line, "SETTINGS") == 0) return BuildSettings(out, cap);
    if (_stricmp(line, "LOG") == 0)      return BuildLog(arg, out, cap);
    if (_stricmp(line, "SCAN") == 0)     return BuildScan(out, cap);
    if (_stricmp(line, "KICK") == 0)     return BuildKick(out, cap);

    if (_stricmp(line, "START") == 0) {
        if (g_cb.onStart) g_cb.onStart();
        return _snprintf(out, cap - 1, "{\"ok\":true}");
    }
    if (_stricmp(line, "STOP") == 0) {
        if (g_cb.onStop) g_cb.onStop();
        return _snprintf(out, cap - 1, "{\"ok\":true}");
    }
    if (_stricmp(line, "RECHECK") == 0) {
        ProxyRecheck();
        return _snprintf(out, cap - 1, "{\"ok\":true}");
    }
    if (_stricmp(line, "QUIT") == 0) {
        if (g_cb.onQuit) g_cb.onQuit();
        return _snprintf(out, cap - 1, "{\"ok\":true}");
    }

    if (_stricmp(line, "SET") == 0 && arg) {
        char *eq = strchr(arg, '=');
        const char *val = "";
        if (eq) { *eq = '\0'; val = eq + 1; }
        if (SettingsSetKV(arg, val)) {
            if (g_cb.onSettingChanged) g_cb.onSettingChanged(arg);
            return _snprintf(out, cap - 1, "{\"ok\":true}");
        }
        return _snprintf(out, cap - 1,
                         "{\"ok\":false,\"error\":\"unknown key\"}");
    }

    return _snprintf(out, cap - 1, "{\"ok\":false,\"error\":\"bad command\"}");
}

/* ------------------------------------------------------------------ */
/* Connection worker                                                  */
/* ------------------------------------------------------------------ */

static DWORD WINAPI ClientWorker(LPVOID param) {
    HANDLE pipe = (HANDLE)param;
    char *resp = (char *)malloc(RESP_CAP);
    char req[REQ_CAP];
    int used = 0;

    if (!resp) {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        return 0;
    }

    while (g_run) {
        DWORD got = 0;
        char chunk[512];
        int i;

        if (!ReadFile(pipe, chunk, sizeof(chunk), &got, NULL) || got == 0) break;

        for (i = 0; i < (int)got; ++i) {
            char c = chunk[i];

            if (c == '\r') continue;
            if (c != '\n') {
                if (used < REQ_CAP - 1) req[used++] = c;
                continue;
            }

            req[used] = '\0';
            used = 0;

            if (req[0]) {
                DWORD wrote = 0;
                int n = Dispatch(req, resp, RESP_CAP - 2);
                if (n < 0 || n >= RESP_CAP - 2)
                    n = _snprintf(resp, RESP_CAP - 2,
                                  "{\"ok\":false,\"error\":\"overflow\"}");
                resp[n++] = '\n';
                if (!WriteFile(pipe, resp, (DWORD)n, &wrote, NULL)) {
                    free(resp);
                    DisconnectNamedPipe(pipe);
                    CloseHandle(pipe);
                    return 0;
                }
            }
        }
    }

    free(resp);
    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Server                                                             */
/* ------------------------------------------------------------------ */

static DWORD WINAPI ServerThread(LPVOID param) {
    PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)param;
    SECURITY_ATTRIBUTES sa;

    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;
    sa.lpSecurityDescriptor = sd;

    while (g_run) {
        HANDLE pipe = CreateNamedPipeA(
            IPC_PIPE_NAME,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536, 65536, 0,
            sd ? &sa : NULL);

        if (pipe == INVALID_HANDLE_VALUE) {
            Sleep(1000);
            continue;
        }

        if (!ConnectNamedPipe(pipe, NULL) &&
            GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(pipe);
            continue;
        }

        /* IpcStop wakes us by connecting to our own pipe. */
        if (!g_run) {
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            break;
        }

        {
            HANDLE th = CreateThread(NULL, 0, ClientWorker, pipe, 0, NULL);
            if (th) CloseHandle(th);
            else { DisconnectNamedPipe(pipe); CloseHandle(pipe); }
        }
    }

    if (sd) LocalFree(sd);
    return 0;
}

int IpcStart(const IpcCallbacks *cb) {
    PSECURITY_DESCRIPTOR sd;

    if (g_thread) return 1;
    if (cb) g_cb = *cb;
    else memset(&g_cb, 0, sizeof(g_cb));

    sd = BuildOwnerOnlySd();
    g_run = 1;
    g_thread = CreateThread(NULL, 0, ServerThread, sd, 0, NULL);
    if (!g_thread) {
        g_run = 0;
        if (sd) LocalFree(sd);
        return 0;
    }
    return 1;
}

void IpcStop(void) {
    if (!g_thread) return;
    g_run = 0;

    /* Unblock the pending ConnectNamedPipe. */
    {
        HANDLE h = CreateFileA(IPC_PIPE_NAME, GENERIC_READ | GENERIC_WRITE,
                               0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    WaitForSingleObject(g_thread, 3000);
    CloseHandle(g_thread);
    g_thread = NULL;
}
