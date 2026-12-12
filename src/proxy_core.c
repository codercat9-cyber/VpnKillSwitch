#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN

#include "proxy_core.h"
#include "logbuf.h"
#include "asm_api.h"
#include <ws2tcpip.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

#define RELAY_BUF        16384
#define HANDSHAKE_TO_MS  15000
#define CONNECT_TO_MS    10000
#define WATCH_TICK_MS    1000
#define PROBE_EVERY_MS   15000
#define REAL_IP_EVERY_MS 60000
#define AUDIT_EVERY_MS   300000
#define RELISTEN_WAIT_MS 3000

static CRITICAL_SECTION g_lock;
static int           g_lockReady   = 0;
static ProxyCfg      g_cfg;
static ProxyState    g_state;
static IfaceAudit    g_audit[NU_MAX_IF];
static int           g_auditCount  = 0;
static volatile LONG g_running     = 0;
static volatile LONG g_clients     = 0;
static volatile LONG g_forceProbe  = 0;
static volatile LONG g_verbose     = 0;
static volatile LONG g_epoch       = 0;
static int           g_stateLogged = 0;

/*
 * Verdict for the address we are currently considering.
 *  -1 not measured yet,  0 exits as the unprotected address,  1 verified.
 *
 * It has to be remembered rather than re-derived every second. Without it
 * the cheap tick keeps optimistically re-announcing a tunnel that the last
 * probe already rejected, and the two fight each other once a second.
 */
static char          g_probeIp[NU_IP_LEN] = "";
static int           g_probeVerdict = -1;
static char          g_pinnedExitIp[NU_IP_LEN] = "";
static char          g_warnedIface[NU_NAME_LEN] = "";
static int           g_sysProxyWarned = 0;
static SOCKET        g_listen      = INVALID_SOCKET;
static HANDLE        g_thAccept    = NULL;
static HANDLE        g_thWatch     = NULL;

/* ------------------------------------------------------------------ */
/* Logging                                                            */
/* ------------------------------------------------------------------ */

static void Log(const char *fmt, ...) {
    char buf[LOGBUF_MSG_LEN];
    va_list ap;

    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    LogBufAdd(buf);
}

static void LogV(const char *fmt, ...) {
    char buf[LOGBUF_MSG_LEN];
    va_list ap;

    if (!g_verbose) return;
    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    LogBufAdd(buf);
}

void ProxySetVerbose(int on) {
    InterlockedExchange(&g_verbose, on ? 1 : 0);
}

/* ------------------------------------------------------------------ */
/* Socket helpers                                                     */
/* ------------------------------------------------------------------ */

static int send_all(SOCKET s, const char *buf, int len) {
    int sent = 0;
    while (sent < len) {
        int n = send(s, buf + sent, len - sent, 0);
        if (n <= 0) return 0;
        sent += n;
    }
    return 1;
}

/* SOCKS headers can and do arrive split across packets. */
static int recv_until(SOCKET s, char *buf, int cap, int *have, int need) {
    while (*have < need) {
        int n;
        if (need > cap) return 0;
        n = recv(s, buf + *have, cap - *have, 0);
        if (n <= 0) return 0;
        *have += n;
    }
    return 1;
}

static int connect_timeout(SOCKET s, struct sockaddr_in *addr, int ms) {
    u_long nb = 1;
    fd_set wr, ex;
    struct timeval tv;
    int rc, err = 0, len = sizeof(err);

    ioctlsocket(s, FIONBIO, &nb);
    rc = connect(s, (struct sockaddr *)addr, sizeof(*addr));
    if (rc != 0) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) return 0;
        FD_ZERO(&wr); FD_SET(s, &wr);
        FD_ZERO(&ex); FD_SET(s, &ex);
        tv.tv_sec  = ms / 1000;
        tv.tv_usec = (ms % 1000) * 1000;
        if (select(0, NULL, &wr, &ex, &tv) <= 0) return 0;
        if (FD_ISSET(s, &ex)) return 0;
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &len) != 0 || err != 0)
            return 0;
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    return 1;
}

/* An empty bindIp is refused on purpose: an unbound socket is exactly
   how traffic escapes. */
#define make_bound_socket(ip) NuBoundSocket((ip), SOCK_STREAM, IPPROTO_TCP)

static int split_hostport(const char *hp, char *host, int hostLen, int *port) {
    const char *colon = strrchr(hp, ':');
    int n;
    if (!colon || colon == hp) return 0;
    n = (int)(colon - hp);
    if (n >= hostLen) return 0;
    memcpy(host, hp, n);
    host[n] = '\0';
    *port = atoi(colon + 1);
    return (*port > 0 && *port < 65536);
}

/* ------------------------------------------------------------------ */
/* Upstream SOCKS5 (used for the backup path)                         */
/* ------------------------------------------------------------------ */

static int socks5_upstream_connect(SOCKET s, const char *host, int port) {
    unsigned char req[300];
    char resp[16];
    int have = 0, n, hl;

    if (!send_all(s, "\x05\x01\x00", 3)) return 0;
    if (!recv_until(s, resp, sizeof(resp), &have, 2)) return 0;
    if ((unsigned char)resp[0] != 0x05 || (unsigned char)resp[1] != 0x00) return 0;

    hl = (int)strlen(host);
    if (hl < 1 || hl > 255) return 0;

    n = 0;
    req[n++] = 0x05; req[n++] = 0x01; req[n++] = 0x00; req[n++] = 0x03;
    req[n++] = (unsigned char)hl;
    memcpy(req + n, host, hl); n += hl;
    req[n++] = (unsigned char)((port >> 8) & 0xFF);
    req[n++] = (unsigned char)(port & 0xFF);

    if (!send_all(s, (const char *)req, n)) return 0;

    have = 0;
    if (!recv_until(s, resp, sizeof(resp), &have, 5)) return 0;
    if ((unsigned char)resp[0] != 0x05 || (unsigned char)resp[1] != 0x00) return 0;

    /* Drain the bound-address tail so the stream starts clean. */
    {
        int atyp = (unsigned char)resp[3], total;
        if (atyp == 0x01)      total = 10;
        else if (atyp == 0x03) total = 4 + 1 + (unsigned char)resp[4] + 2;
        else if (atyp == 0x04) total = 22;
        else return 0;

        if (total > (int)sizeof(resp)) {
            char sink[64];
            int left = total - have;
            while (left > 0) {
                int k = recv(s, sink, left > (int)sizeof(sink)
                                        ? (int)sizeof(sink) : left, 0);
                if (k <= 0) return 0;
                left -= k;
            }
        } else if (!recv_until(s, resp, sizeof(resp), &have, total)) {
            return 0;
        }
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Egress auditing                                                    */
/* ------------------------------------------------------------------ */

static int PickPhysicalIp(char *ipOut, int len) {
    NuIface ifs[NU_MAX_IF];
    int n, i;

    ipOut[0] = '\0';
    n = NuEnumIfaces(ifs, NU_MAX_IF);
    for (i = 0; i < n; ++i) {
        if (!ifs[i].isTunnel && ifs[i].isUp && ifs[i].hasGateway && ifs[i].ip[0]) {
            lstrcpynA(ipOut, ifs[i].ip, len);
            return 1;
        }
    }
    return 0;
}

/*
 * Walks every adapter that could carry this machine to the internet and
 * records what the world sees through each one. Two things come out of
 * it: the unprotected address (anything measuring equal to it is a leak
 * by definition) and the per-adapter view the UI shows.
 */
static void AuditAdapters(const char *dnsServer, char *realOut, int realLen) {
    NuIface ifs[NU_MAX_IF];
    IfaceAudit local[NU_MAX_IF];
    int n, i, count = 0, gotReal = 0;

    n = NuEnumIfaces(ifs, NU_MAX_IF);

    for (i = 0; i < n && count < NU_MAX_IF; ++i) {
        IfaceAudit *a = &local[count];

        memset(a, 0, sizeof(*a));
        lstrcpynA(a->name, ifs[i].name, NU_NAME_LEN);
        lstrcpynA(a->ip, ifs[i].ip, NU_IP_LEN);
        a->isTunnel   = ifs[i].isTunnel;
        a->isUp       = ifs[i].isUp;
        a->hasGateway = ifs[i].hasGateway;
        a->reachable  = 0;

        if (ifs[i].isUp && ifs[i].ip[0]) {
            a->reachable = NuReachable(ifs[i].ip, 1500);
            if (a->reachable && ifs[i].hasGateway)
                NuPublicIp(ifs[i].ip, dnsServer, a->exitIp, NU_IP_LEN);
        }

        /* The unprotected address is whatever a non-tunnel adapter shows. */
        if (!gotReal && !a->isTunnel && a->exitIp[0]) {
            lstrcpynA(realOut, a->exitIp, realLen);
            gotReal = 1;
        }

        count++;
    }

    EnterCriticalSection(&g_lock);
    memcpy(g_audit, local, sizeof(IfaceAudit) * count);
    g_auditCount = count;
    g_state.ver++;
    LeaveCriticalSection(&g_lock);
}

/* Cheaper variant used when only the unprotected address is wanted. */
static int MeasureRealIp(const char *dnsServer, char *ipOut, int len) {
    NuIface ifs[NU_MAX_IF];
    int n, i;

    ipOut[0] = '\0';
    n = NuEnumIfaces(ifs, NU_MAX_IF);
    for (i = 0; i < n; ++i) {
        if (ifs[i].isTunnel || !ifs[i].isUp || !ifs[i].hasGateway || !ifs[i].ip[0])
            continue;
        if (NuPublicIp(ifs[i].ip, dnsServer, ipOut, len)) return 1;
    }
    return 0;
}

/*
 * Asks the backup path what the world sees. The echo host is handed to
 * the upstream by name, so nothing is resolved on this machine and the
 * answer necessarily comes from the far side.
 */
static int MeasureBackupIp(const char *backup, const char *dnsServer,
                           char *ipOut, int len) {
    static const char *echoHost = "checkip.amazonaws.com";
    char host[128], physIp[NU_IP_LEN];
    struct sockaddr_in dst;
    struct in_addr hostAddr;
    SOCKET s;
    int port = 0, ok = 0;

    ipOut[0] = '\0';
    if (!backup || !backup[0]) return 0;
    if (!split_hostport(backup, host, sizeof(host), &port)) return 0;
    if (!PickPhysicalIp(physIp, sizeof(physIp))) return 0;

    if (inet_pton(AF_INET, host, &hostAddr) != 1) {
        if (!NuDnsResolve(host, physIp, dnsServer, 3000, &hostAddr)) return 0;
    }

    s = make_bound_socket(physIp);
    if (s == INVALID_SOCKET) return 0;

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((unsigned short)port);
    dst.sin_addr = hostAddr;

    if (connect_timeout(s, &dst, CONNECT_TO_MS) &&
        socks5_upstream_connect(s, echoHost, 80)) {
        ok = NuHttpEchoOnSocket(s, echoHost, ipOut, len);
    }

    closesocket(s);
    return ok;
}

static void ApplyState(EgressKind kind, const char *iface, const char *ip,
                       const char *exitIp, const char *realIp, int verified) {
    EgressKind oldKind;
    char oldExit[NU_IP_LEN], oldBind[NU_IP_LEN];
    int changed, i;

    if (!iface)  iface  = "";
    if (!ip)     ip     = "";
    if (!exitIp) exitIp = "";

    EnterCriticalSection(&g_lock);
    oldKind = g_state.kind;
    lstrcpynA(oldExit, g_state.exitIp, NU_IP_LEN);
    lstrcpynA(oldBind, g_state.bindIp, NU_IP_LEN);

    g_state.kind     = kind;
    g_state.verified = verified;
    lstrcpynA(g_state.ifaceName, iface, NU_NAME_LEN);
    lstrcpynA(g_state.bindIp, ip, NU_IP_LEN);
    lstrcpynA(g_state.exitIp, exitIp, NU_IP_LEN);
    if (realIp && realIp[0]) lstrcpynA(g_state.realIp, realIp, NU_IP_LEN);

    for (i = 0; i < g_auditCount; ++i)
        g_audit[i].isActive = (iface[0] && strcmp(g_audit[i].name, iface) == 0);

    g_state.ver++;
    LeaveCriticalSection(&g_lock);

    /* The very first verdict is always worth a line, even when it happens
       to match the zero-initialised state. */
    if ((oldKind != kind) ||
        (strcmp(oldBind, ip) != 0) ||
        (oldExit[0] && exitIp[0] && strcmp(oldExit, exitIp) != 0)) {
        InterlockedIncrement(&g_epoch);
    }

    changed = !g_stateLogged ||
              (oldKind != kind) ||
              (strcmp(oldExit, exitIp) != 0) ||
              (strcmp(oldBind, ip) != 0);
    g_stateLogged = 1;
    if (!changed) return;

    if (kind == EG_TUNNEL)
        Log("[EGRESS] Tunnel '%s' (%s), seen from outside as %s", iface, ip,
            exitIp[0] ? exitIp : "not measured yet");
    else if (kind == EG_BACKUP)
        Log("[EGRESS] Backup path active, seen from outside as %s", exitIp);
    else
        Log("[KILL] No protected path. Every request is refused until a "
            "tunnel is back.");
}

static void VerifyNow(int probe) {
    ProxyCfg cfg;
    ProxyState prev;
    char iface[NU_NAME_LEN], ip[NU_IP_LEN];
    char realIp[NU_IP_LEN], exitIp[NU_IP_LEN];
    int haveIp, looksTunnel = 0, usable;
    static DWORD lastAudit = 0, lastRealIp = 0;

    EnterCriticalSection(&g_lock);
    cfg  = g_cfg;
    prev = g_state;
    LeaveCriticalSection(&g_lock);

    lstrcpynA(realIp, prev.realIp, sizeof(realIp));
    exitIp[0] = '\0';

    /* Provider-agnostic: whatever tunnel is up right now wins. Karing
       leaving and WireGuard arriving is handled without a restart. */
    if (cfg.ifaceName[0]) lstrcpynA(iface, cfg.ifaceName, sizeof(iface));
    else if (!NuPickTunnel(iface, sizeof(iface))) iface[0] = '\0';

    haveIp = (iface[0] && NuLookupIface(iface, ip, sizeof(ip), &looksTunnel));
    if (!haveIp) ip[0] = '\0';

    /* A new address invalidates whatever the last probe concluded. */
    if (strcmp(ip, g_probeIp) != 0) {
        lstrcpynA(g_probeIp, ip, NU_IP_LEN);
        g_probeVerdict = -1;
        if (haveIp) probe = 1;
    }

    /* A pinned adapter is not automatically a tunnel. Say so once, or she
       is left staring at a blocked proxy with no idea why. */
    if (haveIp && !looksTunnel && strcmp(g_warnedIface, iface) != 0) {
        lstrcpynA(g_warnedIface, iface, NU_NAME_LEN);
        Log("[KILL] '%s' does not look like a tunnel. It will carry nothing "
            "until a probe proves it hides the real address - choose Auto "
            "or a VPN adapter.", iface);
    }

    /*
     * Phase one, no network round-trips, so the switch still snaps shut
     * the instant an adapter disappears.
     *
     * Trust differs by adapter kind, and that is the whole point: a socket
     * bound to a tunnel physically cannot leave through Ethernet, so a
     * tunnel may be used before it has been measured. A physical adapter
     * can leave exactly that way, so it carries nothing until a probe has
     * proved it changes the exit address.
     */
    usable = haveIp && g_probeVerdict != 0 &&
             (looksTunnel || g_probeVerdict == 1);

    if (usable) {
        if (strcmp(ip, prev.bindIp) == 0 && prev.kind == EG_TUNNEL)
            lstrcpynA(exitIp, prev.exitIp, sizeof(exitIp));
        ApplyState(EG_TUNNEL, iface, ip, exitIp, realIp, g_probeVerdict == 1);
    }

    if (!probe) {
        if (!usable) {
            if (prev.kind == EG_BACKUP && prev.exitIp[0])
                ApplyState(EG_BACKUP, "", "", prev.exitIp, realIp, 1);
            else
                ApplyState(EG_NONE, "", "", "", realIp, 0);
        }
        return;
    }

    /* Phase two: confirm with actual measurements. The full per-adapter
       audit runs on a slower cadence than the main check. */
    {
        DWORD now = GetTickCount();
        if (!lastAudit || (now - lastAudit) >= AUDIT_EVERY_MS || !realIp[0]) {
            AuditAdapters(cfg.dnsServer, realIp, sizeof(realIp));
            lastAudit = now;
            lastRealIp = now;
        } else if ((now - lastRealIp) >= REAL_IP_EVERY_MS) {
            MeasureRealIp(cfg.dnsServer, realIp, sizeof(realIp));
            lastRealIp = now;
        }
    }

    if (haveIp) {
        /* An adapter can sit there with an address and still lead nowhere,
           which is what a hung tunnel client looks like. Treat that as
           down so the backup path gets its turn. */
        if (!NuReachable(ip, 1500)) {
            if (g_probeVerdict != -1) {          /* say it once, not per minute */
                g_probeVerdict = -1;
                Log("[KILL] Adapter '%s' (%s) is up but reaches nothing.",
                    iface, ip);
            }
        } else {
            NuPublicIp(ip, cfg.dnsServer, exitIp, sizeof(exitIp));

            if (exitIp[0] && realIp[0] && strcmp(exitIp, realIp) == 0) {
                if (g_probeVerdict != 0) {
                    g_probeVerdict = 0;
                    Log("[KILL] '%s' (%s) exits as %s - that is the "
                        "unprotected address. Refusing to use it.",
                        iface, ip, exitIp);
                }
            } else if (exitIp[0]) {
                if (cfg.lockExitIp) {
                    if (!g_pinnedExitIp[0]) {
                        lstrcpynA(g_pinnedExitIp, exitIp, NU_IP_LEN);
                        Log("[LOCK] Pinned exit IP: %s", g_pinnedExitIp);
                    } else if (strcmp(exitIp, g_pinnedExitIp) != 0) {
                        if (g_probeVerdict != 0) {
                            g_probeVerdict = 0;
                            Log("[KILL] Exit IP jumped (%s -> %s)! Blocking "
                                "traffic until %s returns or Recheck.",
                                g_pinnedExitIp, exitIp, g_pinnedExitIp);
                        }
                        ApplyState(EG_NONE, "", "", "", realIp, 0);
                        return;
                    }
                }
                g_probeVerdict = 1;
                ApplyState(EG_TUNNEL, iface, ip, exitIp, realIp, 1);
                return;
            } else if (looksTunnel) {
                /* Unmeasurable, but bound to a tunnel: still safe to use. */
                ApplyState(EG_TUNNEL, iface, ip, "", realIp, 0);
                return;
            }
        }
    }

    if (cfg.backupProxy[0]) {
        char bexit[NU_IP_LEN];
        if (MeasureBackupIp(cfg.backupProxy, cfg.dnsServer, bexit, sizeof(bexit))) {
            if (!realIp[0] || strcmp(bexit, realIp) != 0) {
                ApplyState(EG_BACKUP, "", "", bexit, realIp, 1);
                return;
            }
            Log("[KILL] Backup proxy exits as %s, the same as the "
                "unprotected address. Not using it.", bexit);
        }
    }

    ApplyState(EG_NONE, "", "", "", realIp, 0);
}

/* ------------------------------------------------------------------ */
/* Client handling                                                    */
/* ------------------------------------------------------------------ */

static void socks_reply(SOCKET s, unsigned char code) {
    char rep[10];
    memset(rep, 0, sizeof(rep));
    rep[0] = 0x05;
    rep[1] = (char)code;
    rep[3] = 0x01;
    send_all(s, rep, 10);
}

/* Opens a socket bound exclusively to the verified egress path.
   Returns 0 on success, or a SOCKS5 error code (0x01..0x05) on failure. */
static int open_egress_socket(const char *host, int port, const ProxyState *st,
                              const ProxyCfg *cfg, SOCKET *osOut) {
    SOCKET os = INVALID_SOCKET;
    *osOut = INVALID_SOCKET;

    if (st->kind == EG_NONE) {
        EnterCriticalSection(&g_lock);
        g_state.blocked++;
        g_state.ver++;
        LeaveCriticalSection(&g_lock);
        Log("[KILL] Blocked %s:%d - no protected path available.", host, port);
        return 0x02;
    }

    if (st->kind == EG_TUNNEL) {
        struct sockaddr_in dst;
        struct in_addr a;

        if (!NuDnsResolve(host, st->bindIp, cfg->dnsServer, 4000, &a)) {
            LogV("[DNS] Could not resolve %s through the tunnel.", host);
            return 0x04;
        }

        os = make_bound_socket(st->bindIp);
        if (os == INVALID_SOCKET) {
            Log("[KILL] Bind to %s failed - the adapter went away. "
                "Blocking %s:%d.", st->bindIp, host, port);
            ProxyRecheck();
            return 0x03;
        }

        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons((unsigned short)port);
        dst.sin_addr = a;

        if (!connect_timeout(os, &dst, CONNECT_TO_MS)) {
            LogV("[NET] Connect to %s:%d failed.", host, port);
            closesocket(os);
            return 0x05;
        }
    } else {
        char bhost[128], physIp[NU_IP_LEN];
        struct sockaddr_in dst;
        struct in_addr a;
        int bport = 0;

        if (!split_hostport(cfg->backupProxy, bhost, sizeof(bhost), &bport) ||
            !PickPhysicalIp(physIp, sizeof(physIp))) {
            return 0x01;
        }
        if (inet_pton(AF_INET, bhost, &a) != 1 &&
            !NuDnsResolve(bhost, physIp, cfg->dnsServer, 4000, &a)) {
            return 0x04;
        }

        os = make_bound_socket(physIp);
        if (os == INVALID_SOCKET) return 0x03;

        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons((unsigned short)bport);
        dst.sin_addr = a;

        if (!connect_timeout(os, &dst, CONNECT_TO_MS) ||
            !socks5_upstream_connect(os, host, port)) {
            LogV("[NET] The backup proxy refused %s:%d.", host, port);
            closesocket(os);
            ProxyRecheck();
            return 0x05;
        }
    }

    *osOut = os;
    return 0;
}

static void relay_loop(SOCKET cs, SOCKET os, LONG myEpoch, char *buf, int bufCap) {
    DWORD tv = 0;
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    while (g_running && g_epoch == myEpoch) {
        fd_set rd;
        struct timeval to;
        int r;

        FD_ZERO(&rd);
        FD_SET(cs, &rd);
        FD_SET(os, &rd);
        to.tv_sec = 0;
        to.tv_usec = 100000;

        r = select(0, &rd, NULL, NULL, &to);
        if (r < 0) break;
        if (r == 0) continue;

        if (FD_ISSET(cs, &rd)) {
            int n = recv(cs, buf, bufCap, 0);
            if (n <= 0 || !send_all(os, buf, n)) break;
        }
        if (FD_ISSET(os, &rd)) {
            int n = recv(os, buf, bufCap, 0);
            if (n <= 0 || !send_all(cs, buf, n)) break;
        }
    }
}

static int parse_http_connect(SOCKET cs, char *buf, int cap, int have,
                              char *hostOut, int hostCap, int *portOut,
                              int *isConnectOut) {
    int endPos = -1;
    char *lineEnd, *sp1, *sp2, *colon;
    int tlen;

    *isConnectOut = 0;
    while (have < cap - 1) {
        int i;
        buf[have] = '\0';
        for (i = 0; i <= have - 4; ++i) {
            if (buf[i] == '\r' && buf[i + 1] == '\n' &&
                buf[i + 2] == '\r' && buf[i + 3] == '\n') {
                endPos = i + 4;
                break;
            }
        }
        if (endPos >= 0) break;
        {
            int n = recv(cs, buf + have, cap - 1 - have, 0);
            if (n <= 0) return 0;
            have += n;
        }
    }
    if (endPos < 0) return 0;
    buf[endPos] = '\0';

    lineEnd = strstr(buf, "\r\n");
    if (!lineEnd) return 0;
    *lineEnd = '\0';

    sp1 = strchr(buf, ' ');
    if (!sp1) return 0;
    *sp1 = '\0';
    if (_stricmp(buf, "CONNECT") != 0) {
        *isConnectOut = 0;
        return 1;
    }
    *isConnectOut = 1;

    sp1++;
    while (*sp1 == ' ') sp1++;
    sp2 = strchr(sp1, ' ');
    if (sp2) *sp2 = '\0';

    /* Refuse IPv6 bracket literals just like SOCKS5 ATYP=0x04. */
    if (sp1[0] == '[') return -1;

    colon = strrchr(sp1, ':');
    if (colon) {
        *colon = '\0';
        *portOut = atoi(colon + 1);
        if (*portOut <= 0 || *portOut > 65535) return 0;
    } else {
        *portOut = 443;
    }
    tlen = (int)strlen(sp1);
    if (tlen <= 0 || tlen >= hostCap) return 0;
    lstrcpynA(hostOut, sp1, hostCap);
    return 1;
}

typedef struct { SOCKET s; } ClientCtx;

static DWORD WINAPI ClientThreadProc(LPVOID param) {
    ClientCtx *ctx = (ClientCtx *)param;
    SOCKET cs = ctx->s, os = INVALID_SOCKET;
    char buf[RELAY_BUF];
    char host[300];
    ProxyState st;
    ProxyCfg cfg;
    SocksReq req;
    LONG myEpoch;
    int have = 0, atyp, port = 0, isHttp = 0, err;
    DWORD tv = HANDSHAKE_TO_MS;

    free(ctx);
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));

    /* Peek first byte to support both SOCKS5 (0x05) and HTTP CONNECT. */
    if (!recv_until(cs, buf, sizeof(buf), &have, 1)) goto cleanup;

    if ((unsigned char)buf[0] == 0x05) {
        /* --- SOCKS5 greeting --- */
        if (!recv_until(cs, buf, sizeof(buf), &have, 2)) goto cleanup;
        if (!recv_until(cs, buf, sizeof(buf), &have, 2 + (unsigned char)buf[1])) goto cleanup;
        if (!send_all(cs, "\x05\x00", 2)) goto cleanup;

        /* --- SOCKS5 request --- */
        have = 0;
        for (;;) {
            int verdict = asm_socks_parse((const unsigned char *)buf, have, &req);
            int n;

            if (verdict == 1) break;

            if (verdict < 0) {
                if (have >= 4 && (unsigned char)buf[3] == 0x04) {
                    LogV("[SOCKS] Refused an IPv6 request.");
                    socks_reply(cs, 0x08);
                } else if (have >= 2 && (unsigned char)buf[1] != 0x01) {
                    socks_reply(cs, 0x07);
                } else {
                    socks_reply(cs, 0x01);
                }
                goto cleanup;
            }

            n = recv(cs, buf + have, (int)sizeof(buf) - have, 0);
            if (n <= 0) goto cleanup;
            have += n;
        }

        atyp = req.atyp;
        port = req.port;
        if (atyp == 0x01) {
            struct in_addr a;
            memcpy(&a.s_addr, buf + req.addrOff, 4);
            if (!inet_ntop(AF_INET, &a, host, sizeof(host))) goto cleanup;
        } else {
            fast_copy_asm(host, buf + req.addrOff, (size_t)req.addrLen);
            host[req.addrLen] = '\0';
        }
    } else if ((buf[0] >= 'A' && buf[0] <= 'Z') ||
               (buf[0] >= 'a' && buf[0] <= 'z')) {
        int isConnect = 0, pr;
        isHttp = 1;
        pr = parse_http_connect(cs, buf, sizeof(buf), have,
                                host, sizeof(host), &port, &isConnect);
        if (pr < 0) {
            LogV("[HTTP] Refused an IPv6 CONNECT request.");
            send_all(cs, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n", 45);
            goto cleanup;
        }
        if (pr == 0) {
            send_all(cs, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", 47);
            goto cleanup;
        }
        if (!isConnect) {
            send_all(cs, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n", 54);
            goto cleanup;
        }
    } else {
        goto cleanup;
    }

    myEpoch = InterlockedCompareExchange(&g_epoch, 0, 0);
    ProxyGetState(&st);
    EnterCriticalSection(&g_lock);
    cfg = g_cfg;
    LeaveCriticalSection(&g_lock);

    if (InterlockedCompareExchange(&g_epoch, 0, 0) != myEpoch) {
        st.kind = EG_NONE;
    }

    err = open_egress_socket(host, port, &st, &cfg, &os);
    if (err != 0) {
        if (isHttp) {
            if (err == 0x02)
                send_all(cs, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n", 45);
            else
                send_all(cs, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n", 47);
        } else {
            socks_reply(cs, (unsigned char)err);
        }
        goto cleanup;
    }

    if (isHttp) {
        if (!send_all(cs, "HTTP/1.1 200 Connection Established\r\n\r\n", 39))
            goto cleanup;
    } else {
        socks_reply(cs, 0x00);
    }

    EnterCriticalSection(&g_lock);
    g_state.served++;
    g_state.ver++;
    LeaveCriticalSection(&g_lock);
    LogV("[%s] %s:%d via %s", isHttp ? "HTTP" : "NET", host, port,
         st.kind == EG_TUNNEL ? st.bindIp : "the backup path");

    relay_loop(cs, os, myEpoch, buf, sizeof(buf));

cleanup:
    if (os != INVALID_SOCKET) closesocket(os);
    closesocket(cs);
    InterlockedDecrement(&g_clients);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Accept and watchdog threads                                        */
/* ------------------------------------------------------------------ */

static SOCKET OpenListener(int port, int quiet) {
    struct sockaddr_in addr;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    if (s == INVALID_SOCKET) return INVALID_SOCKET;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR ||
        listen(s, SOMAXCONN) == SOCKET_ERROR) {
        if (!quiet)
            Log("[ERROR] Cannot listen on 127.0.0.1:%d - the port is taken.",
                port);
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static DWORD WINAPI AcceptThreadProc(LPVOID param) {
    int port = (int)(INT_PTR)param;
    int announced = 0;

    while (g_running) {
        fd_set rd;
        struct timeval to;
        SOCKET cs;

        /* Self-healing: if the listener ever dies, reopen it rather than
           silently stopping. */
        if (g_listen == INVALID_SOCKET) {
            g_listen = OpenListener(port, announced);
            if (g_listen == INVALID_SOCKET) {
                EnterCriticalSection(&g_lock);
                g_state.listening = 0;
                g_state.ver++;
                LeaveCriticalSection(&g_lock);
                Sleep(RELISTEN_WAIT_MS);
                continue;
            }
            EnterCriticalSection(&g_lock);
            g_state.listening = 1;
            g_state.ver++;
            LeaveCriticalSection(&g_lock);
            Log("[SYSTEM] SOCKS5 listening on 127.0.0.1:%d", port);
            announced = 1;
        }

        FD_ZERO(&rd);
        FD_SET(g_listen, &rd);
        to.tv_sec = 0;
        to.tv_usec = 200000;

        if (select(0, &rd, NULL, NULL, &to) < 0) {
            if (!g_running) break;
            closesocket(g_listen);
            g_listen = INVALID_SOCKET;
            continue;
        }
        if (!FD_ISSET(g_listen, &rd)) continue;

        cs = accept(g_listen, NULL, NULL);
        if (cs == INVALID_SOCKET) continue;
        if (!g_running) { closesocket(cs); break; }

        {
            ClientCtx *ctx = (ClientCtx *)malloc(sizeof(ClientCtx));
            HANDLE th;
            if (!ctx) { closesocket(cs); continue; }
            ctx->s = cs;
            InterlockedIncrement(&g_clients);
            th = CreateThread(NULL, 0, ClientThreadProc, ctx, 0, NULL);
            if (!th) {
                InterlockedDecrement(&g_clients);
                closesocket(cs);
                free(ctx);
            } else {
                CloseHandle(th);
            }
        }
    }
    return 0;
}

static DWORD WINAPI WatchThreadProc(LPVOID param) {
    DWORD lastProbe;
    int ticks = 0;
    (void)param;

    VerifyNow(1);
    lastProbe = GetTickCount();

    while (g_running) {
        DWORD now;
        int forced;

        Sleep(WATCH_TICK_MS);
        if (!g_running) break;

        forced = (InterlockedExchange(&g_forceProbe, 0) != 0);
        now = GetTickCount();

        if (forced || (now - lastProbe) >= PROBE_EVERY_MS) {
            VerifyNow(1);
            lastProbe = GetTickCount();
        } else {
            VerifyNow(0);      /* cheap: adapter presence only */
        }

        if (++ticks >= 3) {
            ticks = 0;
            if (SysProxyIsOurs()) {
                int port;
                EnterCriticalSection(&g_lock);
                port = g_cfg.listenPort;
                LeaveCriticalSection(&g_lock);
                SysProxyEnsure(port);
            }
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Public API                                                         */
/* ------------------------------------------------------------------ */

void ProxyInit(void) {
    if (!g_lockReady) {
        InitializeCriticalSection(&g_lock);
        g_lockReady = 1;
    }
    memset(&g_state, 0, sizeof(g_state));
    g_auditCount = 0;
}

void ProxyShutdown(void) {
    ProxyStop();
    if (g_lockReady) {
        DeleteCriticalSection(&g_lock);
        g_lockReady = 0;
    }
}

int ProxyIsRunning(void) {
    return g_running != 0;
}

void ProxyGetState(ProxyState *out) {
    if (!out) return;
    EnterCriticalSection(&g_lock);
    *out = g_state;
    out->running = (g_running != 0);
    LeaveCriticalSection(&g_lock);
}

int ProxyGetAudit(IfaceAudit *out, int max) {
    int n;
    if (!out || max <= 0) return 0;
    EnterCriticalSection(&g_lock);
    n = g_auditCount < max ? g_auditCount : max;
    memcpy(out, g_audit, sizeof(IfaceAudit) * n);
    LeaveCriticalSection(&g_lock);
    return n;
}

void ProxyRecheck(void) {
    EnterCriticalSection(&g_lock);
    g_pinnedExitIp[0] = '\0';
    g_probeVerdict = -1;
    LeaveCriticalSection(&g_lock);
    InterlockedExchange(&g_forceProbe, 1);
}

int ProxyStart(const ProxyCfg *cfg) {
    int port;

    if (g_running) return 1;
    if (!cfg) return 0;

    EnterCriticalSection(&g_lock);
    g_cfg = *cfg;
    if (!g_cfg.dnsServer[0]) lstrcpynA(g_cfg.dnsServer, "1.1.1.1", NU_IP_LEN);
    if (g_cfg.listenPort <= 0) g_cfg.listenPort = 1080;
    port = g_cfg.listenPort;
    g_state.served = 0;
    g_state.blocked = 0;
    g_state.port = port;
    g_stateLogged = 0;
    g_state.ver++;
    g_probeIp[0] = '\0';
    g_probeVerdict = -1;
    g_pinnedExitIp[0] = '\0';
    g_warnedIface[0] = '\0';
    g_sysProxyWarned = 0;
    LeaveCriticalSection(&g_lock);

    ProxySetVerbose(cfg->verbose);

    /* Opened here so a busy port is reported immediately; from now on the
       accept thread owns it and will reopen it if it ever dies. */
    g_listen = OpenListener(port, 0);

    g_running = 1;
    g_thAccept = CreateThread(NULL, 0, AcceptThreadProc,
                              (LPVOID)(INT_PTR)port, 0, NULL);
    g_thWatch  = CreateThread(NULL, 0, WatchThreadProc, NULL, 0, NULL);

    if (!g_thAccept || !g_thWatch) {
        Log("[ERROR] Could not start worker threads.");
        ProxyStop();
        return 0;
    }

    if (g_listen != INVALID_SOCKET) {
        EnterCriticalSection(&g_lock);
        g_state.listening = 1;
        g_state.ver++;
        LeaveCriticalSection(&g_lock);
        Log("[SYSTEM] SOCKS5 listening on 127.0.0.1:%d", port);
    }
    return 1;
}

void ProxyUpdateCfg(const ProxyCfg *cfg) {
    if (!cfg) return;

    EnterCriticalSection(&g_lock);
    lstrcpynA(g_cfg.ifaceName, cfg->ifaceName, NU_NAME_LEN);
    lstrcpynA(g_cfg.dnsServer,
              cfg->dnsServer[0] ? cfg->dnsServer : "1.1.1.1", NU_IP_LEN);
    lstrcpynA(g_cfg.backupProxy, cfg->backupProxy, sizeof(g_cfg.backupProxy));
    g_cfg.verbose = cfg->verbose;
    g_cfg.lockExitIp = cfg->lockExitIp;
    g_pinnedExitIp[0] = '\0';
    g_probeVerdict = -1;
    g_state.ver++;
    LeaveCriticalSection(&g_lock);

    ProxySetVerbose(cfg->verbose);
    ProxyRecheck();
}

void ProxyStop(void) {
    int spins = 0;

    if (!g_running) return;
    g_running = 0;

    if (g_listen != INVALID_SOCKET) {
        closesocket(g_listen);
        g_listen = INVALID_SOCKET;
    }

    if (g_thAccept) {
        WaitForSingleObject(g_thAccept, 4000);
        CloseHandle(g_thAccept);
        g_thAccept = NULL;
    }
    if (g_thWatch) {
        WaitForSingleObject(g_thWatch, 4000);
        CloseHandle(g_thWatch);
        g_thWatch = NULL;
    }

    /* Client threads poll g_running every 100 ms. */
    while (g_clients > 0 && spins++ < 60) Sleep(100);

    EnterCriticalSection(&g_lock);
    g_state.kind = EG_NONE;
    g_state.verified = 0;
    g_state.listening = 0;
    g_state.ver++;
    LeaveCriticalSection(&g_lock);

    Log("[SYSTEM] Proxy stopped.");
}

/* ------------------------------------------------------------------ */
/* System proxy: saved and restored, never clobbered                  */
/* ------------------------------------------------------------------ */

static const char *IE_KEY =
    "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
static const char *OUR_KEY = "Software\\VPNProxyDaemon";

static void ie_notify(void) {
    InternetSetOptionA(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    InternetSetOptionA(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
}

void SysProxyApply(int port) {
    HKEY hIe, hOur;
    char server[96], oldServer[256] = "";
    DWORD oldEnable = 0, size, type, one = 1;

    if (RegOpenKeyExA(HKEY_CURRENT_USER, IE_KEY, 0, KEY_READ | KEY_WRITE, &hIe)
        != ERROR_SUCCESS) return;

    size = sizeof(oldEnable);
    RegQueryValueExA(hIe, "ProxyEnable", NULL, &type, (LPBYTE)&oldEnable, &size);
    size = sizeof(oldServer);
    if (RegQueryValueExA(hIe, "ProxyServer", NULL, &type,
                         (LPBYTE)oldServer, &size) != ERROR_SUCCESS)
        oldServer[0] = '\0';

    /* Remember whatever was there - very likely another VPN client's
       setting, which must survive us being switched off. */
    if (RegCreateKeyExA(HKEY_CURRENT_USER, OUR_KEY, 0, NULL, 0,
                        KEY_WRITE, NULL, &hOur, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(hOur, "SavedProxyEnable", 0, REG_DWORD,
                       (const BYTE *)&oldEnable, sizeof(oldEnable));
        RegSetValueExA(hOur, "SavedProxyServer", 0, REG_SZ,
                       (const BYTE *)oldServer, (DWORD)strlen(oldServer) + 1);
        one = 1;
        RegSetValueExA(hOur, "SysProxyActive", 0, REG_DWORD,
                       (const BYTE *)&one, sizeof(one));
        RegCloseKey(hOur);
    }

    _snprintf(server, sizeof(server) - 1,
              "http=127.0.0.1:%d;https=127.0.0.1:%d;socks=127.0.0.1:%d",
              port, port, port);
    server[sizeof(server) - 1] = '\0';

    one = 1;
    RegSetValueExA(hIe, "ProxyEnable", 0, REG_DWORD,
                   (const BYTE *)&one, sizeof(one));
    RegSetValueExA(hIe, "ProxyServer", 0, REG_SZ,
                   (const BYTE *)server, (DWORD)strlen(server) + 1);
    RegCloseKey(hIe);
    g_sysProxyWarned = 0;
    ie_notify();
}

void SysProxyEnsure(int port) {
    HKEY hIe;
    char expected[96], curServer[256] = "";
    DWORD curEnable = 0, size, type, one = 1;

    if (port <= 0) return;
    _snprintf(expected, sizeof(expected) - 1,
              "http=127.0.0.1:%d;https=127.0.0.1:%d;socks=127.0.0.1:%d",
              port, port, port);
    expected[sizeof(expected) - 1] = '\0';

    if (RegOpenKeyExA(HKEY_CURRENT_USER, IE_KEY, 0, KEY_READ | KEY_WRITE, &hIe)
        != ERROR_SUCCESS) return;

    size = sizeof(curEnable);
    RegQueryValueExA(hIe, "ProxyEnable", NULL, &type, (LPBYTE)&curEnable, &size);
    size = sizeof(curServer);
    if (RegQueryValueExA(hIe, "ProxyServer", NULL, &type,
                         (LPBYTE)curServer, &size) != ERROR_SUCCESS)
        curServer[0] = '\0';

    if (curEnable != 1 || strcmp(curServer, expected) != 0) {
        RegSetValueExA(hIe, "ProxyEnable", 0, REG_DWORD,
                       (const BYTE *)&one, sizeof(one));
        RegSetValueExA(hIe, "ProxyServer", 0, REG_SZ,
                       (const BYTE *)expected, (DWORD)strlen(expected) + 1);
        RegCloseKey(hIe);
        ie_notify();
        if (!g_sysProxyWarned) {
            g_sysProxyWarned = 1;
            Log("[SYSTEM] System proxy was overwritten (was '%s'), restored to 127.0.0.1:%d.",
                curServer[0] ? curServer : "disabled", port);
        }
        return;
    }
    RegCloseKey(hIe);
}

int SysProxyIsOurs(void) {
    HKEY hOur;
    DWORD active = 0, size = sizeof(active), type;

    if (RegOpenKeyExA(HKEY_CURRENT_USER, OUR_KEY, 0, KEY_READ, &hOur)
        != ERROR_SUCCESS) return 0;
    RegQueryValueExA(hOur, "SysProxyActive", NULL, &type,
                     (LPBYTE)&active, &size);
    RegCloseKey(hOur);
    return active != 0;
}

void SysProxyRestore(void) {
    HKEY hIe, hOur;
    char oldServer[256] = "";
    DWORD oldEnable = 0, size, type, zero = 0;

    if (!SysProxyIsOurs()) return;

    if (RegOpenKeyExA(HKEY_CURRENT_USER, OUR_KEY, 0, KEY_READ | KEY_WRITE, &hOur)
        != ERROR_SUCCESS) return;
    size = sizeof(oldEnable);
    RegQueryValueExA(hOur, "SavedProxyEnable", NULL, &type,
                     (LPBYTE)&oldEnable, &size);
    size = sizeof(oldServer);
    if (RegQueryValueExA(hOur, "SavedProxyServer", NULL, &type,
                         (LPBYTE)oldServer, &size) != ERROR_SUCCESS)
        oldServer[0] = '\0';
    RegSetValueExA(hOur, "SysProxyActive", 0, REG_DWORD,
                   (const BYTE *)&zero, sizeof(zero));
    RegCloseKey(hOur);

    if (RegOpenKeyExA(HKEY_CURRENT_USER, IE_KEY, 0, KEY_WRITE, &hIe)
        != ERROR_SUCCESS) return;
    RegSetValueExA(hIe, "ProxyEnable", 0, REG_DWORD,
                   (const BYTE *)&oldEnable, sizeof(oldEnable));
    if (oldServer[0])
        RegSetValueExA(hIe, "ProxyServer", 0, REG_SZ,
                       (const BYTE *)oldServer, (DWORD)strlen(oldServer) + 1);
    RegCloseKey(hIe);
    ie_notify();
}
