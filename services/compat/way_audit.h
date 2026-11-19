/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * way_audit: one record on the audit chain.
 *
 * Ported interface: userland/libc/include/wayos/audit.h (wayos_audit_emit) of
 * the old tree at commit a581659e.  The old kernel kept the chain; here the
 * records go to the kernel's audit chain in BACKEND=kernel builds, stamping the emitter
 * itself. The host-test backend way_audit_file.c appends them to a file.
 *
 * Changed from the original: the function is renamed from wayos_audit_emit;
 * only the two categories the ported services emit (POLICY and AGENT) are
 * kept, with their old values; the old system call's wire structure is
 * removed; the backends above replace the old kernel call.  The category and
 * severity values, the key and value bounds and the emit's arguments are the
 * portions that keep their Apache-2.0 origin (see NOTICE).
 *
 * The services depend on two properties and on nothing else:
 *   - a successful emit returns the record's own sequence number, greater
 *     than zero and never repeated (a consent card's correlation is the
 *     sequence number of its first record);
 *   - an emit may be refused at any time, and says so with a negative errno.
 *     The consent plane makes no state change whose record was refused
 *     (consent/consent_audit.h).
 */
#ifndef WAY_AUDIT_H
#define WAY_AUDIT_H

#include <stdint.h>

/* Categories and severities, with the old values. */
enum {
    WAUD_POLICY = 1,   /* a policy or authority decision */
    WAUD_AGENT  = 2,   /* an agent action or a consent step */
};

enum {
    WAUD_INFO = 0,
    WAUD_WARN = 1,
    WAUD_ERR  = 2,
    WAUD_CRIT = 3,
};

#define WAY_AUDIT_KEY_MAX  63u
#define WAY_AUDIT_VAL_MAX 159u

/* Returns the record's sequence number (> 0), or a negative errno.  Longer
 * keys and values are cut at the bounds above, as the old kernel cut them. */
int way_audit_emit(uint32_t category, uint32_t severity, const char *key,
                   const char *val);

#endif
