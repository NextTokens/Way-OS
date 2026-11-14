/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Origin: userland/lib/consent_done_retry.h of the old WayOS tree at commit
 * a581659e.  The code is unchanged; only this note and the first comment's
 * references to the old tree were edited.
 */
#ifndef WAYOS_CONSENT_DONE_RETRY_H
#define WAYOS_CONSENT_DONE_RETRY_H

/* How wayagent finishes a claimed card.
 *
 * After the approved handler, wayagent owes agentd one DONE.  The call can
 * fail without agentd seeing it, or agentd can have recorded it and the
 * answer be lost, or
 * agentd can refuse to record it now (-11, its audit record refused).  DONE is
 * idempotent at agentd (a repeat is acknowledged, agentd_consent_fsm.h), so
 * wayagent resends the same DONE until agentd answers definitively:
 *
 *   0                acknowledged (recorded now, earlier, or as late)
 *   -13 -22 -114     refused for good (not this raiser / unknown card,
 *                    never claimed, a different DONE already recorded)
 *   anything else    resend later, with backoff, until CONSENT_DONE_GIVE_UP_MS
 *                    after the first try; agentd itself closes the card at
 *                    CONSENT_RUN_MAX_MS and records a later DONE as late.
 *
 * The slot keeps its outcome while a DONE is pending, so neither the settle
 * pass nor slot reclamation can drop it, and nothing ever runs the effect a
 * second time: a resend carries only the recorded outcome.  Pure. */

#include <stdint.h>
#include "agentd_consent.h"

#define CONSENT_DONE_SYNC_TRIES      3u      /* inside the asker's poll */
#define CONSENT_DONE_BACKOFF_MIN_MS 25u
#define CONSENT_DONE_BACKOFF_MAX_MS 2000u
#define CONSENT_DONE_GIVE_UP_MS (CONSENT_RUN_MAX_MS + CONSENT_KEEP_MS)
#define CONSENT_DONE_PENDING         1       /* wa_consent_done_send: resent later */

typedef enum {
    CONSENT_DONE_NEXT_ACKED = 0,
    CONSENT_DONE_NEXT_RETRY,
    CONSENT_DONE_NEXT_REFUSED,
    CONSENT_DONE_NEXT_GIVE_UP
} consent_done_next_t;

static inline consent_done_next_t consent_done_next(int32_t rc, uint64_t elapsed_ms)
{
    if (rc == 0) return CONSENT_DONE_NEXT_ACKED;
    if (rc == CONSENT_BEGIN_E_ACCES || rc == CONSENT_BEGIN_E_INVAL ||
        rc == CONSENT_BEGIN_E_ALREADY)
        return CONSENT_DONE_NEXT_REFUSED;
    if (elapsed_ms >= CONSENT_DONE_GIVE_UP_MS) return CONSENT_DONE_NEXT_GIVE_UP;
    return CONSENT_DONE_NEXT_RETRY;
}

/* Delay before resend number `tries` (1-based count of sends so far). */
static inline uint32_t consent_done_backoff(uint32_t tries)
{
    uint32_t ms = CONSENT_DONE_BACKOFF_MIN_MS;
    for (uint32_t i = 1; i < tries && ms < CONSENT_DONE_BACKOFF_MAX_MS; i++) ms <<= 1;
    return ms > CONSENT_DONE_BACKOFF_MAX_MS ? CONSENT_DONE_BACKOFF_MAX_MS : ms;
}

/* A slot the sweep must neither settle nor reclaim: its handler is running
 * (executed, the asker not yet answered) or its DONE is still owed. */
static inline int consent_slot_busy(int executed, int finished, int done_pending)
{
    return (executed && !finished) || done_pending;
}

/* The settle pass closes a decided card its asker no longer polls.  It never
 * closes a RUNNING one, stale or not: that card's handler may have acted, and
 * only its DONE (or agentd's own close) finishes it. */
static inline int consent_settle_keeps(int known, uint32_t state, int stale,
                                       int within_wait)
{
    if (known && state == CS_RUNNING) return 1;
    if (stale) return 0;
    if (known) return state == CS_WAITING || state == CS_APPROVED;
    return within_wait;
}

#endif
