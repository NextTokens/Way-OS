/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Origin: userland/lib/agentd_consent_fsm.h of the old WayOS tree at commit
 * a581659e.  The code is unchanged; only this note and the first comment's
 * references to the old tree were edited.
 */
#ifndef WAYOS_AGENTD_CONSENT_FSM_H
#define WAYOS_AGENTD_CONSENT_FSM_H

/* The consent card state machine's decisions, kept pure so that a test can
 * compile this exact file and run it against its tables.  consent_plane.c
 * applies each decision with its audit record; nothing here performs I/O.
 *
 *   WAITING --display approve--> APPROVED --BEGIN by raiser+asker--> RUNNING
 *   WAITING --deny/expire/withdraw--> DENIED | EXPIRED | WITHDRAWN
 *   APPROVED --withdraw / 60 s grace--> WITHDRAWN | ABANDONED
 *   RUNNING --DONE from the raiser--> DONE_OK | DONE_FAIL
 *   RUNNING --runner dead past CONSENT_RUN_DONE_MS--> DONE_FAIL (runner lost)
 *   RUNNING --CONSENT_RUN_MAX_MS after the claim--> DONE_FAIL (run expired)
 *
 * A RUNNING card is never withdrawn or abandoned: once claimed, the handler
 * may already have acted.  Its runner's DONE finishes it; otherwise agentd
 * closes it with an effect-unknown record, after CONSENT_RUN_DONE_MS for a
 * dead runner and at CONSENT_RUN_MAX_MS for any runner.  A live runner past
 * CONSENT_RUN_DONE_MS is recorded overdue once.
 *
 * Every transition's record is written first (consent_audit.h, CA_INTENT):
 * a sweep decision whose record is refused is not applied, and the card is
 * frozen (consent_fsm_frozen) - no approval and no claim - until it is. */

#include <stdint.h>
#include "agentd_consent.h"

typedef enum {
    CONSENT_SWEEP_NONE = 0,
    CONSENT_SWEEP_WITHDRAW,
    CONSENT_SWEEP_EXPIRE,
    CONSENT_SWEEP_ABANDON,
    CONSENT_SWEEP_RUN_OVERDUE,
    CONSENT_SWEEP_RUN_LOST,
    CONSENT_SWEEP_RUN_EXPIRED,
    CONSENT_SWEEP_RECLAIM
} consent_sweep_action_t;

static inline int consent_fsm_finished(uint32_t state)
{
    return state == CS_DONE_OK || state == CS_DONE_FAIL;
}

/* bound_live: the session, its uid and serial, the consent authority and the
 * card's asker are all still live.  runner_alive: the card's raiser PID. */
static inline consent_sweep_action_t
consent_fsm_sweep(uint32_t state, uint64_t now, uint64_t deadline_ms,
                  uint64_t approved_ms, uint64_t began_ms, uint64_t decided_ms,
                  int bound_live, int runner_alive, int overdue_recorded)
{
    switch (state) {
    case CS_WAITING:
        if (!bound_live) return CONSENT_SWEEP_WITHDRAW;
        if (now >= deadline_ms) return CONSENT_SWEEP_EXPIRE;
        return CONSENT_SWEEP_NONE;
    case CS_APPROVED:
        if (!bound_live) return CONSENT_SWEEP_WITHDRAW;
        if (now >= approved_ms && now - approved_ms >= CONSENT_RUN_GRACE_MS)
            return CONSENT_SWEEP_ABANDON;
        return CONSENT_SWEEP_NONE;
    case CS_RUNNING:
        if (now < began_ms || now - began_ms < CONSENT_RUN_DONE_MS)
            return CONSENT_SWEEP_NONE;
        if (now - began_ms >= CONSENT_RUN_MAX_MS) return CONSENT_SWEEP_RUN_EXPIRED;
        if (!runner_alive) return CONSENT_SWEEP_RUN_LOST;
        return overdue_recorded ? CONSENT_SWEEP_NONE : CONSENT_SWEEP_RUN_OVERDUE;
    default:
        if (now >= decided_ms && now - decided_ms >= CONSENT_KEEP_MS)
            return CONSENT_SWEEP_RECLAIM;
        return CONSENT_SWEEP_NONE;
    }
}

/* The claim.  identity_ok: the sender is the card's raiser, the correlation
 * matches and the kernel reports the offered port as owned by the card's
 * asker PID and euid.  0 means the caller may move the card to RUNNING. */
static inline int32_t consent_fsm_claim(uint32_t state, uint64_t now,
                                        uint64_t approved_ms, int identity_ok)
{
    if (!identity_ok) return CONSENT_BEGIN_E_ACCES;
    if (state == CS_RUNNING || consent_fsm_finished(state))
        return CONSENT_BEGIN_E_ALREADY;
    if (state != CS_APPROVED) return CONSENT_BEGIN_E_CANCELED;
    if (now < approved_ms || now - approved_ms >= CONSENT_RUN_GRACE_MS)
        return CONSENT_BEGIN_E_CANCELED;
    return 0;
}

/* The terminal state a due sweep decision ends a card in, or 0 for none.
 * This is the only place a decision's reason is
 * chosen; every agentd branch that ends a WAITING or APPROVED card for a
 * reason it did not choose itself applies this mapping to the decision due
 * now, so the state and its record never name a different reason. */
static inline uint32_t consent_fsm_due_state(consent_sweep_action_t a)
{
    return a == CONSENT_SWEEP_WITHDRAW ? CS_WITHDRAWN :
           a == CONSENT_SWEEP_EXPIRE   ? CS_EXPIRED :
           a == CONSENT_SWEEP_ABANDON  ? CS_ABANDONED : 0u;
}

/* A sweep decision that changes the card's state but has not been applied
 * (its record was refused, or liveness changed after the last sweep): the
 * card takes no approval, no denial and no claim; the due decision is
 * applied instead. */
static inline int consent_fsm_frozen(consent_sweep_action_t a)
{
    return consent_fsm_due_state(a) != 0u;
}

/* DONE.  ACCEPT finishes a claimed card.  A repeat of the runner's recorded
 * DONE is acknowledged (DUPLICATE) and a different one refused.  After agentd
 * closed the card (lost or expired) the first DONE is recorded as LATE and
 * acknowledged; repeats of it are DUPLICATE.  Anything else ran nothing. */
#define CONSENT_DONE_ACCEPT     0
#define CONSENT_DONE_DUPLICATE  1
#define CONSENT_DONE_LATE       2
static inline int32_t consent_fsm_done(uint32_t state, int closed_by_agentd,
                                       int late_recorded, int32_t recorded,
                                       int32_t result)
{
    if (state == CS_RUNNING) return CONSENT_DONE_ACCEPT;
    if (!consent_fsm_finished(state)) return CONSENT_BEGIN_E_INVAL;
    if (closed_by_agentd && !late_recorded) return CONSENT_DONE_LATE;
    return recorded == result ? CONSENT_DONE_DUPLICATE : CONSENT_BEGIN_E_ALREADY;
}

#endif
