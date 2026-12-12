#ifndef CLEANUP_H
#define CLEANUP_H

#include <windows.h>

/*
 * "Kick the other guys out."
 *
 * A crashed VPN client is a common way to end up with no internet: the
 * process is gone or wedged, but its kill switch, its TUN adapter or a
 * system proxy setting pointing at a port nobody listens on are still in
 * place. This clears that up on the user's own machine.
 *
 * Two deliberate constraints:
 *
 *  1. It never sweeps by wildcard. Only processes matching a curated list
 *     of VPN/proxy clients are ever candidates.
 *  2. Security software and core system processes are excluded, and the
 *     exclusion is re-checked at kill time, not only at scan time. A tool
 *     that switches off someone's antivirus is malware, whatever the
 *     button says.
 *
 * Scan and kick are separate on purpose: the caller shows the list and
 * asks before anything is terminated.
 */

#define CLEAN_MAX      64
#define CLEAN_NAME_LEN 64
#define CLEAN_WHY_LEN  96

typedef struct {
    DWORD pid;
    char  name[CLEAN_NAME_LEN];   /* image name, UTF-8            */
    char  why[CLEAN_WHY_LEN];     /* which rule matched           */
    int   killable;               /* we can open it to terminate  */
} CleanItem;

/*
 * Fills `out` with candidates. `sysProxyDead` receives 1 when the system
 * proxy points at a local port nothing is listening on - the single most
 * common reason a machine looks "offline" after a VPN crash.
 * Returns the number of candidates.
 */
int CleanScan(CleanItem *out, int max, int *sysProxyDead);

/*
 * Terminates the candidates and, if `fixSysProxy`, clears a dead system
 * proxy. Re-scans internally rather than trusting PIDs from an earlier
 * call. Writes a human-readable summary into `report`.
 * Returns the number of processes actually terminated.
 */
int CleanKick(int fixSysProxy, char *report, int reportCap);

#endif
