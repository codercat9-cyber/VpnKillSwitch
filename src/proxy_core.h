#ifndef PROXY_CORE_H
#define PROXY_CORE_H

#include <winsock2.h>
#include <windows.h>
#include "netutil.h"

typedef enum {
    EG_NONE   = 0,   /* nothing safe is available -> fail closed */
    EG_TUNNEL = 1,   /* bound directly to a tunnel adapter       */
    EG_BACKUP = 2    /* chained through a verified upstream      */
} EgressKind;

typedef struct {
    char ifaceName[NU_NAME_LEN];  /* "" = auto-detect any tunnel   */
    char dnsServer[NU_IP_LEN];    /* resolver reached via the VPN  */
    char backupProxy[80];         /* "host:port" SOCKS5, "" = none */
    int  listenPort;
    int  verbose;
    int  lockExitIp;
} ProxyCfg;

typedef struct {
    int        running;
    EgressKind kind;
    char       ifaceName[NU_NAME_LEN];
    char       bindIp[NU_IP_LEN];
    char       exitIp[NU_IP_LEN];   /* what the world sees on the active path */
    char       realIp[NU_IP_LEN];   /* unprotected exit: must never be used   */
    int        verified;
    int        listening;
    int        port;
    DWORD      served;
    DWORD      blocked;
    DWORD      ver;                 /* bumped on every change */
} ProxyState;

/* Per-adapter verdict, refreshed on a slow cadence. This is the
   "watching every adapter, not just the chosen one" view. */
typedef struct {
    char name[NU_NAME_LEN];
    char ip[NU_IP_LEN];
    char exitIp[NU_IP_LEN];        /* "" if never measured */
    int  isTunnel;
    int  isUp;
    int  hasGateway;
    int  reachable;
    int  isActive;                 /* currently carrying traffic */
} IfaceAudit;

void ProxyInit(void);
void ProxyShutdown(void);

int  ProxyStart(const ProxyCfg *cfg);
void ProxyStop(void);
int  ProxyIsRunning(void);

/* Applies configuration to a running proxy without dropping it. The
   listening port is the one thing that cannot change in place. */
void ProxyUpdateCfg(const ProxyCfg *cfg);

void ProxyGetState(ProxyState *out);
int  ProxyGetAudit(IfaceAudit *out, int max);
void ProxyRecheck(void);            /* force an immediate re-verification */
void ProxySetVerbose(int on);

/* System-wide proxy settings, saved and restored rather than clobbered. */
void SysProxyApply(int port);
void SysProxyEnsure(int port);
void SysProxyRestore(void);
int  SysProxyIsOurs(void);

#endif
