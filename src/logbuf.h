#ifndef LOGBUF_H
#define LOGBUF_H

#include <windows.h>

#define LOGBUF_CAP     400
#define LOGBUF_MSG_LEN 480

/*
 * The log used to live in a listbox. Now that the core is headless it
 * keeps its own ring, and every consumer (tray tooltip, the UI over the
 * pipe) reads from here by index. Indices never repeat, so a client can
 * ask for "everything after N" and never miss or duplicate a line.
 */

void LogBufInit(void);
void LogBufShutdown(void);

void LogBufAdd(const char *msg);
void LogBufAddFmt(const char *fmt, ...);

/* Index that the next added entry will receive. */
int  LogBufNextIndex(void);

/*
 * Serialises entries with index >= from as a JSON array. Entries older
 * than the ring are silently skipped; *outNext receives the index to ask
 * for next time. Returns the number of bytes written.
 */
int  LogBufToJson(int from, char *out, int cap, int *outNext);

/* Escapes a UTF-8 string for embedding in JSON. Returns bytes written,
   or -1 if it would not fit. */
int  JsonEscape(const char *in, char *out, int cap);

#endif
