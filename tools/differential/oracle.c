/*
 * Differential-test oracle: runs the upstream libinjection C library on
 * length-prefixed inputs read from stdin and prints one result line per
 * input. tools/differential/run.php compiles this against an upstream
 * checkout and compares its output with the PHP translation.
 *
 * Input:  repeated [uint32 little-endian length][bytes]
 * Output: one line per input:
 *   <sqli result> <sqli fingerprint or -> <fp ansi> <fp mysql> <fp single>
 *   <fp single-mysql> <fp double> <xss data> <xss noquote> <xss single>
 *   <xss double> <xss backquote> <xss result>
 * where each "fp" is the fingerprint for that context followed by ":1" if
 * it passes libinjection_sqli_check_fingerprint, ":0" otherwise.
 *
 * Copyright (c) 2026, Vested Solutions Group. BSD 3-Clause licence: see LICENSE.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libinjection.h"
#include "libinjection_sqli.h"
#include "libinjection_xss.h"

static void print_fp(struct libinjection_sqli_state *sf, int flags) {
    const char *fp = libinjection_sqli_fingerprint(sf, flags);
    int ok = libinjection_sqli_check_fingerprint(sf);
    printf(" %s:%d", fp[0] ? fp : "-", ok ? 1 : 0);
}

int main(void) {
    static const int contexts[5] = {
        FLAG_QUOTE_NONE | FLAG_SQL_ANSI, FLAG_QUOTE_NONE | FLAG_SQL_MYSQL,
        FLAG_QUOTE_SINGLE | FLAG_SQL_ANSI, FLAG_QUOTE_SINGLE | FLAG_SQL_MYSQL,
        FLAG_QUOTE_DOUBLE | FLAG_SQL_MYSQL};
    unsigned char hdr[4];
    char fingerprint[8];
    char *buf = NULL;
    size_t cap = 0;
    int i;

    while (fread(hdr, 1, 4, stdin) == 4) {
        size_t len = (size_t)hdr[0] | ((size_t)hdr[1] << 8) |
                     ((size_t)hdr[2] << 16) | ((size_t)hdr[3] << 24);
        struct libinjection_sqli_state sf;
        /* +1 so the input is NUL-terminated, as for typical C callers */
        if (len + 1 > cap) {
            cap = len + 1;
            buf = (char *)realloc(buf, cap);
            if (buf == NULL) {
                return 2;
            }
        }
        if (len > 0 && fread(buf, 1, len, stdin) != len) {
            return 3;
        }
        buf[len] = '\0';

        i = libinjection_sqli(buf, len, fingerprint);
        printf("%d %s", i, fingerprint[0] ? fingerprint : "-");
        libinjection_sqli_init(&sf, buf, len, 0);
        for (i = 0; i < 5; ++i) {
            print_fp(&sf, contexts[i]);
        }
        for (i = 0; i < 5; ++i) {
            printf(" %d", (int)libinjection_is_xss(buf, len, i));
        }
        printf(" %d\n", (int)libinjection_xss(buf, len));
    }
    free(buf);
    return 0;
}
