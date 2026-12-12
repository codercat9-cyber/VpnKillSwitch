#ifndef SETTINGS_H
#define SETTINGS_H

#include <windows.h>
#include "netutil.h"

/*
 * Shared configuration. Read and written from the tray thread and from
 * pipe worker threads, so every accessor takes the lock. Strings are
 * UTF-8 throughout - the registry is accessed through the wide API with
 * an explicit conversion, because both adapter names and the install
 * path contain non-ASCII characters here.
 */

typedef struct {
    char iface[NU_NAME_LEN];   /* "" = auto-detect a tunnel      */
    char dns[NU_IP_LEN];
    char backup[80];           /* "host:port" or ""              */
    int  port;
    int  sysProxy;
    int  verbose;
    int  autoStartProxy;
    int  lockExitIp;
} Settings;

void SettingsInit(void);
void SettingsShutdown(void);

void SettingsGet(Settings *out);
void SettingsSave(const Settings *in);

/* Applies one key from the control channel. Returns 1 if the key is
   known, 0 otherwise. Persists on success. */
int  SettingsSetKV(const char *key, const char *value);

int  AutorunGet(void);
void AutorunSet(int on);

#endif
