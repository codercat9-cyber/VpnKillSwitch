#ifndef IPC_H
#define IPC_H

#include <windows.h>

/*
 * Control channel. Lives for the whole lifetime of the process,
 * independently of whether the proxy is started and of whether any
 * tunnel client is present - the UI must always be able to connect and
 * be told the truth, including "nothing is protected right now".
 *
 * Line protocol, UTF-8, one request per line, one JSON object back:
 *
 *   PING                -> {"ok":true,...}
 *   STATE               -> live egress state
 *   IFACES              -> per-adapter audit
 *   SETTINGS            -> current configuration
 *   LOG <fromIndex>     -> {"next":N,"lines":[{"i","t","m"},...]}
 *   START | STOP        -> control the proxy
 *   RECHECK             -> force an immediate re-verification
 *   SET <key>=<value>   -> change one setting
 *   QUIT                -> shut the daemon down
 */

#define IPC_PIPE_NAME "\\\\.\\pipe\\vpnkill.v1"

typedef struct {
    void (*onStart)(void);
    void (*onStop)(void);
    void (*onQuit)(void);
    void (*onSettingChanged)(const char *key);
} IpcCallbacks;

int  IpcStart(const IpcCallbacks *cb);
void IpcStop(void);

#endif
