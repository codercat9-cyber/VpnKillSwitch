#ifndef NETUTIL_H
#define NETUTIL_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#define NU_NAME_LEN 128
#define NU_DESC_LEN 160
#define NU_IP_LEN   16
#define NU_MAX_IF   32

typedef struct {
    char  name[NU_NAME_LEN];   /* friendly name, e.g. "Karing TUN Network Adapter" */
    char  desc[NU_DESC_LEN];   /* hardware description                            */
    char  ip[NU_IP_LEN];       /* current IPv4, "" if none                        */
    DWORD ifType;
    DWORD metric;
    int   isTunnel;            /* VPN/TUN-like adapter                            */
    int   hasGateway;          /* can carry the box to the internet               */
    int   isUp;
} NuIface;

/* Adapter enumeration. Returns the number of entries written. */
int NuEnumIfaces(NuIface *out, int maxCount);

/* Current IPv4 of a named adapter. Returns 1 on success, 0 if gone/down. */
int NuFindIfaceIp(const char *name, char *ipOut, int ipLen);

/* Same, but also reports whether the adapter looks like a tunnel. Knowing
   that matters: binding to a tunnel cannot leak, binding to a physical
   adapter can, so the two are trusted differently. */
int NuLookupIface(const char *name, char *ipOut, int ipLen, int *isTunnelOut);

/* Name of the first tunnel-like adapter that is up and has an IPv4. */
int NuPickTunnel(char *nameOut, int nameLen);

/*
 * DNS A-record lookup over UDP, from a socket bound to bindIp.
 * This is the whole point: the query itself cannot escape the tunnel,
 * so a dead VPN cannot silently fall back to the ISP resolver.
 */
int NuDnsResolve(const char *host, const char *bindIp, const char *dnsServer,
                 DWORD timeoutMs, struct in_addr *out);

/* Raw query building/parsing, so the same code can run over TCP through
   an upstream proxy when we audit a backup path. */
int NuDnsBuildQuery(const char *host, unsigned short id,
                    unsigned char *out, int cap);
int NuDnsParseA(const unsigned char *rsp, int n, unsigned short id,
                struct in_addr *out);

/* A TCP or UDP socket bound to bindIp. An empty bindIp is refused:
   an unbound socket is exactly how traffic escapes. */
SOCKET NuBoundSocket(const char *bindIp, int type, int proto);

/* Cheap "does this source address reach the internet at all" test. */
int NuReachable(const char *bindIp, int timeoutMs);

/* Reads an IP-echo service's answer from an already-connected socket,
   so the same parser serves a direct probe and a probe through a proxy. */
int NuHttpEchoOnSocket(SOCKET s, const char *hostHdr, char *ipOut, int ipLen);

/*
 * Public IP as seen from the outside, measured through bindIp.
 * Tries the OpenDNS myip trick first, then a plain-HTTP echo, because
 * a DNS-hijacking tunnel defeats the former and a blocked port 53
 * defeats nothing else.
 */
int NuPublicIp(const char *bindIp, const char *dnsServer,
               char *ipOut, int ipLen);

#endif
