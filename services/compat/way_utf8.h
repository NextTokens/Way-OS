/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Shared shortest-form decoder from services/broker/json_simple.c. */
#ifndef WAY_UTF8_H
#define WAY_UTF8_H
#include <stdint.h>

static inline int way_utf8_cont(unsigned char c)
{
    return c >= 0x80 && c <= 0xBF;
}

/* Return the exact shortest-form UTF-8 sequence length at i, or -1. */
static inline int way_utf8_sequence_length(const char *doc, uint32_t len, uint32_t i)
{
    if (!doc || i >= len) return -1;
    unsigned char c0 = (unsigned char)doc[i];
    if (c0 <= 0x7F) return 1;
    if (c0 >= 0xC2 && c0 <= 0xDF) {
        if (i + 2 > len || !way_utf8_cont((unsigned char)doc[i + 1])) return -1;
        return 2;
    }
    if (c0 >= 0xE0 && c0 <= 0xEF) {
        if (i + 3 > len) return -1;
        unsigned char c1 = (unsigned char)doc[i + 1];
        unsigned char c2 = (unsigned char)doc[i + 2];
        if (!way_utf8_cont(c2)) return -1;
        if (c0 == 0xE0) {
            if (c1 < 0xA0 || c1 > 0xBF) return -1; /* overlong */
        } else if (c0 == 0xED) {
            if (c1 < 0x80 || c1 > 0x9F) return -1; /* UTF-16 surrogate */
        } else if (!way_utf8_cont(c1)) {
            return -1;
        }
        return 3;
    }
    if (c0 >= 0xF0 && c0 <= 0xF4) {
        if (i + 4 > len) return -1;
        unsigned char c1 = (unsigned char)doc[i + 1];
        if (!way_utf8_cont((unsigned char)doc[i + 2]) ||
            !way_utf8_cont((unsigned char)doc[i + 3])) return -1;
        if (c0 == 0xF0) {
            if (c1 < 0x90 || c1 > 0xBF) return -1; /* overlong */
        } else if (c0 == 0xF4) {
            if (c1 < 0x80 || c1 > 0x8F) return -1; /* above U+10FFFF */
        } else if (!way_utf8_cont(c1)) {
            return -1;
        }
        return 4;
    }
    return -1;
}

#endif
