#ifndef ASM_API_H
#define ASM_API_H

#include <stddef.h>

/*
 * The byte-chewing parts of the daemon, hand written in x86-64.
 *
 * These are the only places in this program with actual loops over
 * attacker-supplied bytes - the rest is Winsock calls, where assembly
 * would buy nothing. Every routine here does its own bounds checking
 * and is expected to be fed deliberately malformed input; asmtest.c
 * compares each one against an independent C implementation.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Buffer copy (rep movsb). */
void fast_copy_asm(char *dest, const char *src, size_t count);

/*
 * Steps over one DNS name at `off`, honouring 0xC0 compression
 * pointers. Returns the offset just past the name, or -1 if the name
 * runs off the end of the buffer or loops.
 */
int asm_dns_skip_name(const unsigned char *buf, int len, int off);

/*
 * Walks `ancount` resource records starting at `off` and stores the
 * first A record found. Returns 1 on success, 0 if there is none or
 * the records are malformed. `out` receives the address in network
 * byte order.
 */
int asm_dns_find_a(const unsigned char *buf, int len, int off,
                   int ancount, unsigned int *out);

typedef struct {
    int atyp;      /* 1 = IPv4, 3 = domain            */
    int addrOff;   /* offset of the address in buf    */
    int addrLen;   /* 4, or the domain length          */
    int port;
    int total;     /* full size of the request header */
} SocksReq;

/*
 * Parses a SOCKS5 CONNECT request header.
 *   1  parsed, `out` is filled
 *   0  need more bytes
 *  -1  malformed, or a command/address type we refuse
 *
 * The domain length is read unsigned on purpose: as a signed char, a
 * 200-byte hostname reads as -56 and turns the following copy into a
 * buffer overflow. That was a real bug in the C version.
 */
int asm_socks_parse(const unsigned char *buf, int have, SocksReq *out);

#ifdef __cplusplus
}
#endif

#endif
