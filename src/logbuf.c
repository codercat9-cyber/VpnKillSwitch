#define WIN32_LEAN_AND_MEAN

#include "logbuf.h"
#include <stdio.h>
#include <string.h>
#include <stdarg.h>

typedef struct {
    int  index;
    char time[12];
    char msg[LOGBUF_MSG_LEN];
} LogEntry;

static CRITICAL_SECTION g_lock;
static int       g_ready = 0;
static LogEntry  g_ring[LOGBUF_CAP];
static int       g_count = 0;   /* entries currently held */
static int       g_next  = 0;   /* index the next entry will get */

void LogBufInit(void) {
    if (g_ready) return;
    InitializeCriticalSection(&g_lock);
    memset(g_ring, 0, sizeof(g_ring));
    g_count = 0;
    g_next  = 0;
    g_ready = 1;
}

void LogBufShutdown(void) {
    if (!g_ready) return;
    g_ready = 0;
    DeleteCriticalSection(&g_lock);
}

void LogBufAdd(const char *msg) {
    SYSTEMTIME st;
    LogEntry *e;

    if (!g_ready || !msg) return;

    GetLocalTime(&st);

    EnterCriticalSection(&g_lock);
    e = &g_ring[g_next % LOGBUF_CAP];
    e->index = g_next;
    _snprintf(e->time, sizeof(e->time) - 1, "%02d:%02d:%02d",
              st.wHour, st.wMinute, st.wSecond);
    e->time[sizeof(e->time) - 1] = '\0';
    lstrcpynA(e->msg, msg, LOGBUF_MSG_LEN);
    g_next++;
    if (g_count < LOGBUF_CAP) g_count++;
    LeaveCriticalSection(&g_lock);
}

void LogBufAddFmt(const char *fmt, ...) {
    char buf[LOGBUF_MSG_LEN];
    va_list ap;

    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    LogBufAdd(buf);
}

int LogBufNextIndex(void) {
    int n;
    if (!g_ready) return 0;
    EnterCriticalSection(&g_lock);
    n = g_next;
    LeaveCriticalSection(&g_lock);
    return n;
}

int JsonEscape(const char *in, char *out, int cap) {
    int o = 0;

    if (!out || cap < 1) return -1;
    if (!in) in = "";

    for (; *in; ++in) {
        unsigned char c = (unsigned char)*in;
        const char *esc = NULL;
        char ubuf[8];

        switch (c) {
        case '"':  esc = "\\\""; break;
        case '\\': esc = "\\\\"; break;
        case '\n': esc = "\\n";  break;
        case '\r': esc = "\\r";  break;
        case '\t': esc = "\\t";  break;
        default:
            if (c < 0x20) {
                _snprintf(ubuf, sizeof(ubuf), "\\u%04x", c);
                esc = ubuf;
            }
            break;
        }

        if (esc) {
            int n = (int)strlen(esc);
            if (o + n >= cap) return -1;
            memcpy(out + o, esc, n);
            o += n;
        } else {
            if (o + 1 >= cap) return -1;
            out[o++] = (char)c;
        }
    }

    out[o] = '\0';
    return o;
}

int LogBufToJson(int from, char *out, int cap, int *outNext) {
    int o = 0, i, first = 1, oldest, nextIdx;

    if (!out || cap < 4) return 0;
    out[o++] = '[';

    if (!g_ready) {
        out[o++] = ']';
        out[o] = '\0';
        if (outNext) *outNext = 0;
        return o;
    }

    EnterCriticalSection(&g_lock);

    oldest = g_next - g_count;
    if (from < oldest) from = oldest;
    nextIdx = g_next;

    for (i = from; i < g_next; ++i) {
        LogEntry *e = &g_ring[i % LOGBUF_CAP];
        char esc[LOGBUF_MSG_LEN * 2 + 8];
        char item[LOGBUF_MSG_LEN * 2 + 64];
        int n;

        if (e->index != i) continue;          /* overwritten mid-read */
        if (JsonEscape(e->msg, esc, sizeof(esc)) < 0) continue;

        n = _snprintf(item, sizeof(item) - 1, "%s{\"i\":%d,\"t\":\"%s\",\"m\":\"%s\"}",
                      first ? "" : ",", e->index, e->time, esc);
        if (n <= 0) continue;
        item[n] = '\0';

        if (o + n + 2 >= cap) {               /* leave room for "]\0" */
            nextIdx = i;                      /* resume here, lose nothing */
            break;
        }
        memcpy(out + o, item, n);
        o += n;
        first = 0;
    }

    if (outNext) *outNext = nextIdx;
    LeaveCriticalSection(&g_lock);

    out[o++] = ']';
    out[o] = '\0';
    return o;
}
