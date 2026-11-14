/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The owner's setup answers that switch the agent parts off.
 *
 * Origin: userland/lib/wayagent_setup.h of the old WayOS tree at commit
 * a581659e.  The scanner is unchanged; only this note was added.
 */
#ifndef WAYOS_WAYAGENT_SETUP_H
#define WAYOS_WAYAGENT_SETUP_H

#include <stdint.h>
#include <stddef.h>

#define WA_SETUP_AI_DISABLED     1u
#define WA_SETUP_AGENTS_DISABLED 2u

/* Keep line state across reads: a valid answer after byte 255 must not be
 * ignored just because the first read filled its buffer. Overlong individual
 * lines are discarded, without hiding later complete literal lines. */
typedef struct {
    uint32_t flags;
    uint32_t match;
    size_t line_len;
} wa_setup_scan_t;

static inline void wa_setup_scan_bytes(wa_setup_scan_t *scan,
                                        const char *text, size_t len)
{
    static const char ai[] = "ai=disabled";
    static const char agents[] = "agents=disabled";
    if (!scan || !text) return;
    for (size_t i = 0; i < len; i++) {
        char c = text[i];
        if (c == '\n') {
            if (scan->line_len == sizeof(ai) - 1 &&
                (scan->match & WA_SETUP_AI_DISABLED))
                scan->flags |= WA_SETUP_AI_DISABLED;
            if (scan->line_len == sizeof(agents) - 1 &&
                (scan->match & WA_SETUP_AGENTS_DISABLED))
                scan->flags |= WA_SETUP_AGENTS_DISABLED;
            scan->line_len = 0;
            scan->match = WA_SETUP_AI_DISABLED | WA_SETUP_AGENTS_DISABLED;
            continue;
        }
        if (scan->line_len >= sizeof(agents) - 1) {
            scan->match = 0;
            continue;
        }
        if (scan->line_len >= sizeof(ai) - 1 || c != ai[scan->line_len])
            scan->match &= ~WA_SETUP_AI_DISABLED;
        if (c != agents[scan->line_len])
            scan->match &= ~WA_SETUP_AGENTS_DISABLED;
        scan->line_len++;
    }
}

/* A final line without a newline is still complete. */
static inline uint32_t wa_setup_scan_finish(wa_setup_scan_t *scan)
{
    if (!scan) return 0;
    wa_setup_scan_bytes(scan, "\n", 1);
    return scan->flags;
}

/* Only complete literal lines carry an answer. Absent or unreadable files and
 * malformed lines have no disabling effect; no substring or prefix counts. */
static inline uint32_t wa_setup_parse(const char *text, size_t len)
{
    wa_setup_scan_t scan = {0, WA_SETUP_AI_DISABLED | WA_SETUP_AGENTS_DISABLED, 0};
    wa_setup_scan_bytes(&scan, text, len);
    return wa_setup_scan_finish(&scan);
}

#endif
