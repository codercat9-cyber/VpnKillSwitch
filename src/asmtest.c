/*
 * Differential test for the assembly routines.
 *
 * Each asm routine is compared against a C implementation written
 * separately from it, over hand-picked nasty cases and then a few
 * hundred thousand random buffers. Assembly with no compiler checking
 * bounds for you does not go into a security tool untested.
 *
 * Build: gcc -O2 -Wall -Wextra asmtest.c proxy_core_asm.o -o asmtest.exe
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "asm_api.h"

static int g_fail = 0;
static int g_checks = 0;

static void fail(const char *what, const unsigned char *buf, int len) {
    int i;
    g_fail++;
    printf("  MISMATCH: %s\n    buf[%d] =", what, len);
    for (i = 0; i < len && i < 48; ++i) printf(" %02x", buf[i]);
    printf("\n");
}

/* ------------------------------------------------------------------ */
/* Reference implementations                                          */
/* ------------------------------------------------------------------ */

static int ref_skip_name(const unsigned char *buf, int len, int off) {
    int hops = 0;
    for (;;) {
        unsigned c;
        if (off < 0 || off >= len) return -1;
        if (hops >= 128) return -1;
        hops++;
        c = buf[off];
        if (c == 0) return off + 1;
        if ((c & 0xC0) == 0xC0) return (off + 2 <= len) ? off + 2 : -1;
        off += 1 + (int)c;
    }
}

static int ref_find_a(const unsigned char *buf, int len, int off,
                      int ancount, unsigned int *out) {
    int i;
    if (ancount <= 0) return 0;
    for (i = 0; i < ancount; ++i) {
        int type, rdlen;
        off = ref_skip_name(buf, len, off);
        if (off < 0) return 0;
        if (off + 10 > len) return 0;
        type  = (buf[off] << 8) | buf[off + 1];
        rdlen = (buf[off + 8] << 8) | buf[off + 9];
        off += 10;
        if (off + rdlen > len) return 0;
        if (type == 1 && rdlen == 4) {
            memcpy(out, buf + off, 4);
            return 1;
        }
        off += rdlen;
    }
    return 0;
}

static int ref_socks(const unsigned char *buf, int have, SocksReq *out) {
    int atyp, total, addrOff, addrLen, port;

    if (have < 5) return 0;
    if (buf[0] != 5) return -1;
    if (buf[1] != 1) return -1;

    atyp = buf[3];
    if (atyp == 1) {
        total = 10; addrOff = 4; addrLen = 4;
    } else if (atyp == 3) {
        int dlen = buf[4];              /* unsigned on purpose */
        if (dlen == 0) return -1;
        total = dlen + 7; addrOff = 5; addrLen = dlen;
    } else {
        return -1;
    }

    if (have < total) return 0;
    port = (buf[total - 2] << 8) | buf[total - 1];
    if (port == 0) return -1;

    out->atyp = atyp;
    out->addrOff = addrOff;
    out->addrLen = addrLen;
    out->port = port;
    out->total = total;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Comparisons                                                        */
/* ------------------------------------------------------------------ */

static void check_skip(const unsigned char *buf, int len, int off) {
    int a = asm_dns_skip_name(buf, len, off);
    int r = ref_skip_name(buf, len, off);
    g_checks++;
    if (a != r) {
        char msg[128];
        sprintf(msg, "skip_name(off=%d) asm=%d ref=%d", off, a, r);
        fail(msg, buf, len);
    }
}

static void check_find(const unsigned char *buf, int len, int off, int anc) {
    unsigned int ia = 0xDEADBEEF, ir = 0xDEADBEEF;
    int a = asm_dns_find_a(buf, len, off, anc, &ia);
    int r = ref_find_a(buf, len, off, anc, &ir);
    g_checks++;
    if (a != r || (r == 1 && ia != ir)) {
        char msg[160];
        sprintf(msg, "find_a(off=%d,anc=%d) asm=%d/%08x ref=%d/%08x",
                off, anc, a, ia, r, ir);
        fail(msg, buf, len);
    }
}

static void check_socks(const unsigned char *buf, int have) {
    SocksReq sa, sr;
    int a, r;

    memset(&sa, 0, sizeof(sa));
    memset(&sr, 0, sizeof(sr));
    a = asm_socks_parse(buf, have, &sa);
    r = ref_socks(buf, have, &sr);
    g_checks++;

    if (a != r) {
        char msg[128];
        sprintf(msg, "socks(have=%d) asm=%d ref=%d", have, a, r);
        fail(msg, buf, have > 0 ? have : 0);
        return;
    }
    if (r == 1 && memcmp(&sa, &sr, sizeof(sa)) != 0) {
        char msg[200];
        sprintf(msg, "socks fields: asm{%d,%d,%d,%d,%d} ref{%d,%d,%d,%d,%d}",
                sa.atyp, sa.addrOff, sa.addrLen, sa.port, sa.total,
                sr.atyp, sr.addrOff, sr.addrLen, sr.port, sr.total);
        fail(msg, buf, have);
    }
}

/* ------------------------------------------------------------------ */
/* Hand-picked cases                                                  */
/* ------------------------------------------------------------------ */

static void targeted(void) {
    unsigned char b[512];
    int i;

    printf("targeted cases...\n");

    /* --- SOCKS5 --- */

    /* the signed-char trap: a 200 byte hostname */
    memset(b, 'a', sizeof(b));
    b[0] = 5; b[1] = 1; b[2] = 0; b[3] = 3; b[4] = 200;
    b[205] = 0x01; b[206] = 0xBB;            /* port 443 */
    check_socks(b, 207);
    check_socks(b, 206);                     /* one byte short */
    check_socks(b, 5);

    /* maximum length hostname */
    b[4] = 255;
    b[260] = 0x00; b[261] = 0x50;
    check_socks(b, 262);

    /* empty hostname */
    b[4] = 0;
    check_socks(b, 32);

    /* IPv4 */
    memset(b, 0, sizeof(b));
    b[0] = 5; b[1] = 1; b[3] = 1;
    b[4] = 8; b[5] = 8; b[6] = 8; b[7] = 8;
    b[8] = 0x01; b[9] = 0xBB;
    check_socks(b, 10);
    check_socks(b, 9);

    /* port zero */
    b[8] = 0; b[9] = 0;
    check_socks(b, 10);

    /* IPv6 must be refused */
    b[3] = 4;
    check_socks(b, 32);

    /* wrong version and wrong command */
    b[0] = 4; b[3] = 1; check_socks(b, 10);
    b[0] = 5; b[1] = 2; check_socks(b, 10);

    /* nothing at all */
    check_socks(b, 0);
    check_socks(b, 1);
    check_socks(b, 4);

    /* --- DNS names --- */

    /* a pointer that points at itself */
    memset(b, 0, sizeof(b));
    b[12] = 0xC0; b[13] = 12;
    for (i = 0; i < 20; ++i) check_skip(b, 64, i);

    /* a name that runs off the end */
    memset(b, 0, sizeof(b));
    b[0] = 60;
    check_skip(b, 20, 0);

    /* a long chain of one-byte labels: hits the hop guard */
    memset(b, 1, sizeof(b));
    check_skip(b, 400, 0);

    /* well formed name */
    memset(b, 0, sizeof(b));
    b[0] = 3; memcpy(b + 1, "www", 3);
    b[4] = 7; memcpy(b + 5, "example", 7);
    b[12] = 3; memcpy(b + 13, "com", 3);
    b[16] = 0;
    check_skip(b, 32, 0);

    /* pointer at the very edge of the buffer */
    memset(b, 0, sizeof(b));
    b[10] = 0xC0; b[11] = 0;
    check_skip(b, 11, 10);
    check_skip(b, 12, 10);

    /* --- DNS answers --- */

    /* question, then one A record */
    memset(b, 0, sizeof(b));
    b[0] = 0; b[1] = 0;                      /* root name */
    b[1] = 0x00;
    {
        int o = 0;
        b[o++] = 0;                          /* name = root */
        b[o++] = 0; b[o++] = 1;              /* type A */
        b[o++] = 0; b[o++] = 1;              /* class IN */
        b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 60;  /* ttl */
        b[o++] = 0; b[o++] = 4;              /* rdlength */
        b[o++] = 1; b[o++] = 2; b[o++] = 3; b[o++] = 4;
        check_find(b, o, 0, 1);
        check_find(b, o - 1, 0, 1);          /* truncated rdata */
        check_find(b, o, 0, 5);              /* lying ancount */
    }

    /* CNAME first, A second */
    {
        int o = 0;
        memset(b, 0, sizeof(b));
        b[o++] = 0;
        b[o++] = 0; b[o++] = 5;              /* CNAME */
        b[o++] = 0; b[o++] = 1;
        b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 60;
        b[o++] = 0; b[o++] = 2;              /* rdlength 2 */
        b[o++] = 0xAA; b[o++] = 0xBB;
        b[o++] = 0;
        b[o++] = 0; b[o++] = 1;              /* A */
        b[o++] = 0; b[o++] = 1;
        b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 60;
        b[o++] = 0; b[o++] = 4;
        b[o++] = 9; b[o++] = 9; b[o++] = 9; b[o++] = 9;
        check_find(b, o, 0, 2);
    }

    /* rdlength that claims more than the buffer holds */
    {
        int o = 0;
        memset(b, 0, sizeof(b));
        b[o++] = 0;
        b[o++] = 0; b[o++] = 1;
        b[o++] = 0; b[o++] = 1;
        b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 60;
        b[o++] = 0xFF; b[o++] = 0xFF;
        check_find(b, o + 4, 0, 1);
    }

    printf("  %d checks, %d failures\n", g_checks, g_fail);
}

/* ------------------------------------------------------------------ */
/* Fuzzing                                                            */
/* ------------------------------------------------------------------ */

static unsigned int rnd_state = 0x12345678u;
static unsigned int rnd(void) {
    rnd_state ^= rnd_state << 13;
    rnd_state ^= rnd_state >> 17;
    rnd_state ^= rnd_state << 5;
    return rnd_state;
}

static void fuzz(int rounds) {
    unsigned char b[300];
    int i;

    printf("fuzzing %d rounds...\n", rounds);

    for (i = 0; i < rounds; ++i) {
        int len = (int)(rnd() % 80);
        int j;

        for (j = 0; j < len; ++j) b[j] = (unsigned char)(rnd() & 0xFF);

        /* bias towards plausible headers so the deep paths get hit */
        if (len >= 5 && (rnd() & 1)) {
            b[0] = 5;
            b[1] = (unsigned char)((rnd() & 1) ? 1 : (rnd() & 0xFF));
            b[3] = (unsigned char)(1 + (rnd() % 4));
        }

        check_socks(b, len);
        check_skip(b, len, (int)(rnd() % (len ? (unsigned)len + 4 : 4)));
        check_find(b, len, (int)(rnd() % (len ? (unsigned)len + 2 : 2)),
                   (int)(rnd() % 6));
    }

    printf("  %d checks total, %d failures\n", g_checks, g_fail);
}

/* ------------------------------------------------------------------ */

static void copy_test(void) {
    static unsigned char src[2048], dst[2048 + 32];
    int i, n;

    printf("fast_copy_asm...\n");

    for (i = 0; i < (int)sizeof(src); ++i) src[i] = (unsigned char)(rnd() & 0xFF);

    for (n = 0; n <= 1024; ++n) {
        memset(dst, 0xCD, sizeof(dst));
        fast_copy_asm((char *)dst, (const char *)src, (size_t)n);
        g_checks++;
        if (memcmp(dst, src, (size_t)n) != 0) {
            printf("  MISMATCH: copy of %d bytes differs\n", n);
            g_fail++;
            break;
        }
        if (dst[n] != 0xCD) {                /* wrote past the end */
            printf("  MISMATCH: copy of %d bytes overran\n", n);
            g_fail++;
            break;
        }
    }
    printf("  done\n");
}

int main(void) {
    printf("=== assembly differential test ===\n");
    targeted();
    fuzz(200000);
    copy_test();

    printf("\n%s  (%d checks, %d failures)\n",
           g_fail ? "FAILED" : "ALL PASSED", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
