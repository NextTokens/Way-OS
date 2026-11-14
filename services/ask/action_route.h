/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Exact grammar carried from WayOS2 userland/ask/ask.c, commit
 * ce2d61e8b2e4e63e6f941a1f1e9a41f5cbd03d0b (consent-unify).
 * Unknown/ambiguous requests remain questions. No model output enters here. */
#ifndef WAY_ACTION_ROUTE_H
#define WAY_ACTION_ROUTE_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
/* -1 malformed text, 0 question, 1 exact action with a copied argument. */
static inline int way_action_route(const char *s, size_t n, char service[21])
{
    if (!s || !n || n > 3072) return -1;
    for (size_t i = 0; i < n;) {
        unsigned char c = s[i++];
        uint32_t cp = c, min = 0;
        unsigned extra = 0;
        if (c >= 0xc2 && c <= 0xdf) { cp = c & 31; min = 0x80; extra = 1; }
        else if (c >= 0xe0 && c <= 0xef) { cp = c & 15; min = 0x800; extra = 2; }
        else if (c >= 0xf0 && c <= 0xf4) { cp = c & 7; min = 0x10000; extra = 3; }
        else if (c >= 0x80) return -1;
        if (extra > n - i) return -1;
        while (extra--) {
            c = s[i++];
            if ((c & 0xc0) != 0x80) return -1;
            cp = (cp << 6) | (c & 63);
        }
        if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ||
            cp < 32 || (cp >= 127 && cp <= 159) || cp == 0x061c ||
            (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x2028 && cp <= 0x202e) ||
            (cp >= 0x2060 && cp <= 0x206f) || cp == 0xfeff) return -1;
    }
    while (n && *s == ' ') { ++s; --n; }
    while (n && s[n-1] == ' ') --n;
    if (!n) return -1;
    if (n <= 8 || memcmp(s, "restart ", 8)) return 0;
    s += 8; n -= 8;
    if (n > 20) return 0;
    for (size_t i = 0; i < n; ++i)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') ||
              (s[i] >= '0' && s[i] <= '9') || s[i] == '-' || s[i] == '_')) return 0;
    /* The reviewed Linux executor currently admits exactly this service. */
    if (n != sizeof("way-w1-harmless")-1 || memcmp(s, "way-w1-harmless", n)) return 0;
    memcpy(service, s, n); service[n] = 0;
    return 1;
}
#endif
