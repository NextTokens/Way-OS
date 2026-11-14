/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * way_ticket: the kernel object behind a consent card.
 *
 * The real backend uses way_kernel.h for requester-owned issuance and
 * pidfd/token-bearing operations. These legacy calls remain for host tests;
 * cancel/close also notify the real plane FSM (see way-w1.md).
 *
 * In the old system every card was a kernel task that the consent plane
 * created and moved with SYS_TASK_CREATE, SYS_TASK_APPROVE, SYS_TASK_REJECT,
 * SYS_TASK_CANCEL and SYS_TASK_APPEND_EVENT; the task's id was the card's id.
 * Each function below stands at one of those call sites.
 *
 * Here the object will be the `way` security module's consent ticket: it
 * holds the verb, a hash of the arguments, the requester and an expiry;
 * approval mints a single-use token; the claim redeems it.  way_ticket_redeem
 * is the one call the old code had no counterpart for, placed where the
 * approval is claimed.  Until the module exists way_ticket_stub.c keeps the
 * tickets in the consent plane's own memory.
 */
#ifndef WAY_TICKET_H
#define WAY_TICKET_H

#include <stdint.h>

typedef struct {
    const char *verb;         /* the card's verb, or "" for an unstructured card */
    const char *args;         /* the exact argument text the card shows */
    uint32_t    args_len;
    int         requester;    /* descriptor of the process the card is bound to */
    uint32_t    requester_uid;
    uint32_t    wait_ms;      /* how long the ticket may wait for a decision */
} way_ticket_req_t;

/* A new ticket waiting for a decision.  Its id (> 0, rising), or a negative
 * errno. */
int64_t way_ticket_create(const way_ticket_req_t *req);

/* Each returns 0 or a negative errno and changes nothing when refused. */
int way_ticket_approve(uint32_t id);   /* waiting -> approved: the token exists */
int way_ticket_reject(uint32_t id);    /* waiting -> gone */
int way_ticket_cancel(uint32_t id);    /* waiting -> gone (withdrawn, expired) */
int way_ticket_redeem(uint32_t id);    /* approved -> redeemed, once */
/* An approved or redeemed ticket ends: ok says whether the action succeeded. */
int way_ticket_close(uint32_t id, int ok, const char *why);

#endif
