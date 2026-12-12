#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN

#include "netutil.h"
#include "asm_api.h"
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef IF_TYPE_TUNNEL
#define IF_TYPE_TUNNEL 131
#endif
#ifndef IF_TYPE_PPP
#define IF_TYPE_PPP 23
#endif
#ifndef IF_TYPE_SOFTWARE_LOOPBACK
#define IF_TYPE_SOFTWARE_LOOPBACK 24
#endif

/* ------------------------------------------------------------------ */
/* Adapter enumeration                                                */
/* ------------------------------------------------------------------ */

static void nu_lower(char *s) {
    for (; *s; ++s) {
        if (*s >= 'A' && *s <= 'Z') *s = (char)(*s - 'A' + 'a');
    }
}

/*
 * A tunnel is what we are willing to trust as an egress. Note that
 * "vpn" is deliberately NOT a keyword: Radmin VPN is a LAN-emulation
 * adapter, not an anonymising tunnel, and treating it as one would be
 * exactly the kind of silent leak this daemon exists to prevent.
 */
static int nu_is_tunnel(DWORD ifType, const char *desc, const char *name) {
    static const char *kw[] = {
        "tun", "tap", "wireguard", "wintun", "openvpn", "amnezia",
        "warp", "tunnel", "sing-box", "singbox", "clash", "hiddify",
        "nekoray", "outline", "proton", "mullvad", "karing", NULL
    };
    char buf[NU_DESC_LEN + NU_NAME_LEN + 4];
    int i;

    if (ifType == IF_TYPE_TUNNEL || ifType == IF_TYPE_PPP) return 1;

    _snprintf(buf, sizeof(buf) - 1, "%s %s", desc ? desc : "", name ? name : "");
    buf[sizeof(buf) - 1] = '\0';
    nu_lower(buf);

    for (i = 0; kw[i]; ++i) {
        if (strstr(buf, kw[i])) return 1;
    }
    return 0;
}

/* UTF-8, not the ANSI code page: adapter names here contain Cyrillic,
   and these strings travel over the control channel to the UI. */
static void nu_wide_to_utf8(const WCHAR *src, char *dst, int dstLen) {
    dst[0] = '\0';
    if (!src) return;
    WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, dstLen, NULL, NULL);
    dst[dstLen - 1] = '\0';
}

int NuEnumIfaces(NuIface *out, int maxCount) {
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                  GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG size = 16384;
    IP_ADAPTER_ADDRESSES *buf = NULL, *cur;
    DWORD rc;
    int count = 0, tries = 0;

    if (!out || maxCount <= 0) return 0;

    do {
        free(buf);
        buf = (IP_ADAPTER_ADDRESSES *)malloc(size);
        if (!buf) return 0;
        rc = GetAdaptersAddresses(AF_INET, flags, NULL, buf, &size);
    } while (rc == ERROR_BUFFER_OVERFLOW && ++tries < 4);

    if (rc != NO_ERROR) {
        free(buf);
        return 0;
    }

    for (cur = buf; cur && count < maxCount; cur = cur->Next) {
        NuIface *e;
        IP_ADAPTER_UNICAST_ADDRESS *ua;

        if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

        e = &out[count];
        memset(e, 0, sizeof(*e));

        nu_wide_to_utf8(cur->FriendlyName, e->name, NU_NAME_LEN);
        nu_wide_to_utf8(cur->Description, e->desc, NU_DESC_LEN);
        e->ifType     = cur->IfType;
        e->metric     = cur->Ipv4Metric;
        e->isUp       = (cur->OperStatus == IfOperStatusUp);
        e->hasGateway = (cur->FirstGatewayAddress != NULL);
        e->isTunnel   = nu_is_tunnel(cur->IfType, e->desc, e->name);

        for (ua = cur->FirstUnicastAddress; ua; ua = ua->Next) {
            struct sockaddr_in *sa = (struct sockaddr_in *)ua->Address.lpSockaddr;
            if (sa && sa->sin_family == AF_INET) {
                if (inet_ntop(AF_INET, &sa->sin_addr, e->ip, NU_IP_LEN)) break;
            }
        }

        if (e->name[0] == '\0') continue;
        count++;
    }

    free(buf);
    return count;
}

int NuFindIfaceIp(const char *name, char *ipOut, int ipLen) {
    NuIface ifs[NU_MAX_IF];
    int n, i;

    if (!name || !ipOut || ipLen <= 0) return 0;
    ipOut[0] = '\0';

    n = NuEnumIfaces(ifs, NU_MAX_IF);
    for (i = 0; i < n; ++i) {
        if (_stricmp(ifs[i].name, name) == 0) {
            if (!ifs[i].isUp || ifs[i].ip[0] == '\0') return 0;
            lstrcpynA(ipOut, ifs[i].ip, ipLen);
            return 1;
        }
    }
    return 0;
}

int NuLookupIface(const char *name, char *ipOut, int ipLen, int *isTunnelOut) {
    NuIface ifs[NU_MAX_IF];
    int n, i;

    if (isTunnelOut) *isTunnelOut = 0;
    if (!name || !ipOut || ipLen <= 0) return 0;
    ipOut[0] = '\0';

    n = NuEnumIfaces(ifs, NU_MAX_IF);
    for (i = 0; i < n; ++i) {
        if (_stricmp(ifs[i].name, name) != 0) continue;
        if (isTunnelOut) *isTunnelOut = ifs[i].isTunnel;
        if (!ifs[i].isUp || ifs[i].ip[0] == '\0') return 0;
        lstrcpynA(ipOut, ifs[i].ip, ipLen);
        return 1;
    }
    return 0;
}

int NuPickTunnel(char *nameOut, int nameLen) {
    NuIface ifs[NU_MAX_IF];
    int n, i, pass;

    if (!nameOut || nameLen <= 0) return 0;
    nameOut[0] = '\0';

    n = NuEnumIfaces(ifs, NU_MAX_IF);
    /* Pass 0: tunnel with gateway + reachable;
       Pass 1: any non-link-local reachable tunnel;
       Pass 2: fallback non-link-local tunnel. */
    for (pass = 0; pass < 3; ++pass) {
        for (i = 0; i < n; ++i) {
            if (!ifs[i].isTunnel || !ifs[i].isUp || !ifs[i].ip[0]) continue;
            if (strncmp(ifs[i].ip, "169.254.", 8) == 0) continue;
            if (pass == 0 && !ifs[i].hasGateway) continue;
            if (pass < 2 && !NuReachable(ifs[i].ip, 400)) continue;
            lstrcpynA(nameOut, ifs[i].name, nameLen);
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Small socket helpers                                               */
/* ------------------------------------------------------------------ */

static int nu_connect_timeout(SOCKET s, struct sockaddr_in *addr, int ms) {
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

SOCKET NuBoundSocket(const char *bindIp, int type, int proto) {
    SOCKET s;
    struct sockaddr_in local;

    if (!bindIp || !bindIp[0]) return INVALID_SOCKET;

    s = socket(AF_INET, type, proto);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;

    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_port = 0;
    if (inet_pton(AF_INET, bindIp, &local.sin_addr) != 1 ||
        bind(s, (struct sockaddr *)&local, sizeof(local)) == SOCKET_ERROR) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

/*
 * Can this source address reach the internet at all? A single short
 * TCP handshake against an anycast address. Adapters like Radmin VPN
 * carry a default route but go nowhere, and probing them properly
 * costs tens of seconds - this gate keeps that off the critical path.
 */
int NuReachable(const char *bindIp, int timeoutMs) {
    struct sockaddr_in dst;
    SOCKET s;
    int ok;

    s = NuBoundSocket(bindIp, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(443);
    inet_pton(AF_INET, "1.1.1.1", &dst.sin_addr);

    ok = nu_connect_timeout(s, &dst, timeoutMs > 0 ? timeoutMs : 1500);
    closesocket(s);
    return ok;
}

/* ------------------------------------------------------------------ */
/* Minimal DNS client, bound to a chosen source address               */
/* ------------------------------------------------------------------ */

static int nu_encode_name(const char *host, unsigned char *out, int outCap) {
    int o = 0;
    const char *p = host;

    while (*p) {
        const char *dot = strchr(p, '.');
        int seg = dot ? (int)(dot - p) : (int)strlen(p);
        if (seg <= 0 || seg > 63) return -1;
        if (o + 1 + seg + 1 > outCap) return -1;
        out[o++] = (unsigned char)seg;
        memcpy(out + o, p, seg);
        o += seg;
        p = dot ? dot + 1 : p + seg;
    }
    if (o + 1 > outCap) return -1;
    out[o++] = 0;
    return o;
}

int NuDnsBuildQuery(const char *host, unsigned short id,
                    unsigned char *out, int cap) {
    int qlen, off;

    if (!host || !out || cap < 32) return -1;

    memset(out, 0, 12);
    out[0] = (unsigned char)(id >> 8);
    out[1] = (unsigned char)(id & 0xFF);
    out[2] = 0x01;  /* recursion desired */
    out[5] = 0x01;  /* QDCOUNT = 1 */

    qlen = nu_encode_name(host, out + 12, cap - 12 - 4);
    if (qlen < 0) return -1;

    off = 12 + qlen;
    out[off++] = 0; out[off++] = 1;   /* QTYPE  = A  */
    out[off++] = 0; out[off++] = 1;   /* QCLASS = IN */
    return off;
}

int NuDnsParseA(const unsigned char *rsp, int n, unsigned short id,
                struct in_addr *out) {
    int off, i, qdcount, ancount;

    if (!rsp || !out || n < 12) return 0;
    if (rsp[0] != (unsigned char)(id >> 8)) return 0;
    if (rsp[1] != (unsigned char)(id & 0xFF)) return 0;
    if ((rsp[3] & 0x0F) != 0) return 0;               /* rcode != NOERROR */

    qdcount = (rsp[4] << 8) | rsp[5];
    ancount = (rsp[6] << 8) | rsp[7];
    if (ancount <= 0) return 0;

    /* Walking records is the one genuinely byte-by-byte job in here, so
       it is done in assembly - see proxy_core_asm.s and asmtest.c. */
    off = 12;
    for (i = 0; i < qdcount; ++i) {
        off = asm_dns_skip_name(rsp, n, off);
        if (off < 0 || off + 4 > n) return 0;
        off += 4;
    }

    return asm_dns_find_a(rsp, n, off, ancount, (unsigned int *)&out->s_addr);
}

static int nu_dns_udp(const char *host, const char *bindIp, const char *server,
                      int port, DWORD timeoutMs, struct in_addr *out) {
    unsigned char pkt[512], rsp[1024];
    struct sockaddr_in srv;
    SOCKET s;
    int qlen, n;
    unsigned short id;
    DWORD tv = timeoutMs ? timeoutMs : 4000;

    id = (unsigned short)(GetTickCount() ^ (GetCurrentThreadId() << 3));
    qlen = NuDnsBuildQuery(host, id, pkt, (int)sizeof(pkt));
    if (qlen < 0) return 0;

    s = NuBoundSocket(bindIp, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;

    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));

    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, server, &srv.sin_addr) != 1) {
        closesocket(s);
        return 0;
    }

    if (sendto(s, (const char *)pkt, qlen, 0,
               (struct sockaddr *)&srv, sizeof(srv)) == SOCKET_ERROR) {
        closesocket(s);
        return 0;
    }

    n = recv(s, (char *)rsp, (int)sizeof(rsp), 0);
    closesocket(s);
    if (n < 12) return 0;
    return NuDnsParseA(rsp, n, id, out);
}

static int nu_recv_until(SOCKET s, char *buf, int cap, int *have, int need) {
    while (*have < need) {
        int n;
        if (need > cap) return 0;
        n = recv(s, buf + *have, cap - *have, 0);
        if (n <= 0) return 0;
        *have += n;
    }
    return 1;
}

/* DNS over TCP: needed because some tunnels swallow UDP/53 entirely. */
static int nu_dns_tcp(const char *host, const char *bindIp, const char *server,
                      int port, DWORD timeoutMs, struct in_addr *out) {
    unsigned char pkt[512], framed[514];
    char rsp[2048];
    struct sockaddr_in srv;
    SOCKET s;
    int qlen, have = 0, rlen, ok = 0;
    unsigned short id;
    DWORD tv = timeoutMs ? timeoutMs : 4000;

    id = (unsigned short)(GetTickCount() ^ (GetCurrentThreadId() << 5));
    qlen = NuDnsBuildQuery(host, id, pkt, (int)sizeof(pkt));
    if (qlen < 0) return 0;

    framed[0] = (unsigned char)((qlen >> 8) & 0xFF);
    framed[1] = (unsigned char)(qlen & 0xFF);
    memcpy(framed + 2, pkt, qlen);

    s = NuBoundSocket(bindIp, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;

    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, server, &srv.sin_addr) != 1 ||
        !nu_connect_timeout(s, &srv, (int)tv)) {
        closesocket(s);
        return 0;
    }

    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));

    if (send(s, (const char *)framed, qlen + 2, 0) == qlen + 2 &&
        nu_recv_until(s, rsp, (int)sizeof(rsp), &have, 2)) {
        rlen = ((unsigned char)rsp[0] << 8) | (unsigned char)rsp[1];
        if (rlen > 0 && rlen + 2 <= (int)sizeof(rsp) &&
            nu_recv_until(s, rsp, (int)sizeof(rsp), &have, rlen + 2)) {
            ok = NuDnsParseA((unsigned char *)rsp + 2, rlen, id, out);
        }
    }

    closesocket(s);
    return ok;
}

int NuDnsResolve(const char *host, const char *bindIp, const char *dnsServer,
                 DWORD timeoutMs, struct in_addr *out) {
    struct in_addr lit;

    if (!host || !out || !dnsServer || !dnsServer[0]) return 0;

    /* Literal address: nothing to resolve, and nothing to leak. */
    if (inet_pton(AF_INET, host, &lit) == 1) {
        *out = lit;
        return 1;
    }

    if (nu_dns_udp(host, bindIp, dnsServer, 53, timeoutMs, out)) return 1;
    return nu_dns_tcp(host, bindIp, dnsServer, 53, timeoutMs, out);
}

/* ------------------------------------------------------------------ */
/* "What does the world see?"                                         */
/* ------------------------------------------------------------------ */

static int nu_valid_ip(const char *s) {
    struct in_addr a;
    return s && s[0] && inet_pton(AF_INET, s, &a) == 1;
}

int NuHttpEchoOnSocket(SOCKET s, const char *hostHdr, char *ipOut, int ipLen) {
    char req[256], buf[4096];
    char *body, *p, *end;
    int total = 0, n;
    DWORD tv = 6000;

    if (!ipOut || ipLen <= 0) return 0;
    ipOut[0] = '\0';

    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));

    n = _snprintf(req, sizeof(req) - 1,
                  "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8\r\n"
                  "Accept: */*\r\nConnection: close\r\n\r\n", hostHdr);
    if (n <= 0) return 0;
    req[n] = '\0';
    if (send(s, req, n, 0) != n) return 0;

    while (total < (int)sizeof(buf) - 1) {
        int k = recv(s, buf + total, (int)sizeof(buf) - 1 - total, 0);
        if (k <= 0) break;
        total += k;
    }
    if (total <= 0) return 0;
    buf[total] = '\0';

    body = strstr(buf, "\r\n\r\n");
    if (!body) return 0;
    body += 4;

    while (*body == ' ' || *body == '\r' || *body == '\n' || *body == '\t') body++;
    p = body;
    end = p;
    while (*end && *end != '\r' && *end != '\n' && *end != ' ') end++;
    *end = '\0';

    if (!nu_valid_ip(p)) return 0;
    lstrcpynA(ipOut, p, ipLen);
    return 1;
}

static int nu_http_echo_direct(const char *bindIp, const char *dnsServer,
                               const char *host, char *ipOut, int ipLen) {
    struct in_addr addr;
    struct sockaddr_in dst;
    SOCKET s;
    int ok;

    if (!NuDnsResolve(host, bindIp, dnsServer, 4000, &addr)) return 0;

    s = NuBoundSocket(bindIp, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;

    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(80);
    dst.sin_addr = addr;

    if (!nu_connect_timeout(s, &dst, 8000)) {
        closesocket(s);
        return 0;
    }
    ok = NuHttpEchoOnSocket(s, host, ipOut, ipLen);
    closesocket(s);
    return ok;
}

/*
 * Two independent techniques, because a tunnel that hijacks DNS breaks
 * the first one and a network that blocks port 53 breaks the second.
 *
 *  1. myip.opendns.com against OpenDNS on 53 / 5353 / 443. One packet,
 *     no name resolution needed - the resolver address is a literal.
 *  2. a plain-HTTP echo service, which survives DNS interception because
 *     the answer comes back in the HTTP body.
 */
int NuPublicIp(const char *bindIp, const char *dnsServer,
               char *ipOut, int ipLen) {
    static const char *resolvers[] = { "208.67.222.222", "208.67.220.220" };
    static const int   ports[]     = { 5353, 443, 53 };
    static const char *echoHosts[] = { "checkip.amazonaws.com", "icanhazip.com" };
    struct in_addr a;
    int r, p, h;

    if (!ipOut || ipLen <= 0) return 0;
    ipOut[0] = '\0';

    if (!NuReachable(bindIp, 1500)) return 0;

    for (p = 0; p < 3; ++p) {
        for (r = 0; r < 2; ++r) {
            if (nu_dns_udp("myip.opendns.com", bindIp, resolvers[r],
                           ports[p], 1200, &a)) {
                if (inet_ntop(AF_INET, &a, ipOut, ipLen)) return 1;
            }
        }
    }

    for (h = 0; h < 2; ++h) {
        if (nu_http_echo_direct(bindIp, dnsServer && dnsServer[0] ? dnsServer
                                                                 : "1.1.1.1",
                                echoHosts[h], ipOut, ipLen))
            return 1;
    }

    return 0;
}
