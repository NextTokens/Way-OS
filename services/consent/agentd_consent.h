/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The consent plane's wire protocol.  An interface header: Apache-2.0
 * (decision 12 of docs/DECISIONS.md); the plane stays GPL-3.0-or-later.
 *
 * Origin: userland/lib/agentd_consent.h of the old WayOS tree at commit
 * a581659e (the owner's own work, GPL-3.0-or-later there; docs/PROVENANCE.md),
 * with the message numbers of agentd.c and wayconsent.c gathered here.
 *
 * Changed in the port: a process is no longer named by a port number or a
 * pid inside a message; the field is reserved and the thing it named rides
 * with the message as an attached descriptor (docs/interfaces/way-services.md):
 *   CONSENT_RAISE, CONSENT_BEGIN   the asker's reply handle
 *   SESSION_UPDATE (active)        a descriptor of the session leader
 *   CONSENT_NOMINATE (nominee)     a descriptor of the prompt process
 * The pid fields that remain are a cross-check and a label for people.
 * CONSENT_RAISE is 31, the shipping plane's: its reserved field carries the
 * requester's kernel ticket.  Only the project's host stand-in build defines
 * WAY_STANDIN_WIRE, and uses 25 with that field zero.
 */
#ifndef WAY_AGENTD_CONSENT_H
#define WAY_AGENTD_CONSENT_H

#include <stdint.h>

#define AGENTD_ENDPOINT "agentd"

/* The first four request bytes are the verb, and the first four reply bytes
 * are its signed status.  Every consent message still fits the old kernel's
 * 256-byte frame. */
#define AGENTD_TASK_CANCEL      13
#define AGENTD_TASK_APPROVE     14
#define AGENTD_TASK_REJECT      15
#define AGENTD_CONSENT_NOMINATE 24
#ifndef WAY_STANDIN_WIRE
#define AGENTD_CONSENT_RAISE    31 /* v2: reserved carries the requester ticket */
#else
#define AGENTD_CONSENT_RAISE    25 /* the host stand-in build only */
#endif
#define AGENTD_CONSENT_NEXT     26
#define AGENTD_CONSENT_POLL     27
#define AGENTD_CONSENT_DONE     28
#define AGENTD_SESSION_UPDATE   29
#define AGENTD_CONSENT_BEGIN    30

#define CONSENT_CARD_MAX       224u
#define CONSENT_WAIT_MS_MAX    120000u
#define CONSENT_KEEP_MS         60000u
#define CONSENT_RUN_GRACE_MS    60000u
/* A claimed card is never abandoned.  Its runner reports DONE (retried until
 * acknowledged; a duplicate DONE is acknowledged).  A runner that died leaves
 * the card RUNNING until CONSENT_RUN_DONE_MS after the claim, then the plane
 * closes it FAILED with a runner-lost record.  A live runner past that gets
 * one overdue record; at CONSENT_RUN_MAX_MS the plane closes the card FAILED
 * with a run-expired record whatever the runner's state.  Both closes say the
 * effect is unknown, and a DONE that arrives after one is acknowledged and
 * recorded as late.  Limits: a close is a record-first change, so it waits
 * while the audit emitter refuses its record; and a DONE after the closed
 * card's CONSENT_KEEP_MS retention finds no card (-13) rather than a late
 * record.  At CONSENT_RUN_MAX_MS a dead runner's card is reported expired:
 * the lifetime bound is the reason. */
#define CONSENT_RUN_DONE_MS     60000u
#define CONSENT_RUN_MAX_MS     120000u
#define CONSENT_MAX_WAITING         4u
#define CONSENT_SLOTS               8u

typedef enum {
    CS_WAITING = 0,
    CS_APPROVED = 1,
    CS_DENIED = 2,
    CS_EXPIRED = 3,
    CS_WITHDRAWN = 4,
    CS_DONE_OK = 5,
    CS_DONE_FAIL = 6,
    CS_ABANDONED = 7,
    CS_RUNNING = 8   /* claimed by AGENTD_CONSENT_BEGIN; the handler may act */
} consent_state_t;

typedef struct {
    uint32_t asker_uid;
    uint32_t asker_pid;
    uint32_t reserved;   /* was asker_port; 0: the reply handle is attached */
    uint32_t wait_ms;
    uint32_t card_len;
    char card[CONSENT_CARD_MAX];
} consent_raise_req_t;

typedef struct {
    uint32_t corr;
    uint32_t granted_wait_ms;
} consent_raise_extra_t;

typedef struct {
    uint32_t task_id;
    uint32_t corr;
    uint32_t asker_uid;
    uint32_t asker_pid;
    uint32_t remaining_ms;
    uint32_t waiting_total;
    uint32_t card_len;
    char card[CONSENT_CARD_MAX];
} consent_next_extra_t;

typedef struct {
    uint32_t state;
    uint32_t remaining_ms;
    uint32_t corr;
} consent_poll_extra_t;

typedef struct {
    uint32_t task_id;
    int32_t result;
} consent_done_req_t;

/* The claim.  The raiser sends BEGIN after an APPROVED poll and before the
 * approved handler.  The plane moves APPROVED to RUNNING in the one message,
 * only for the card's raiser, its correlation, and an attached reply handle
 * that the kernel reports as a live call from the card's bound asker (that
 * exact process and its uid: the asker's outstanding poll).  Anything else is
 * refused and the handler must not run.  DONE is accepted only from RUNNING;
 * a repeat of the recorded DONE, or a DONE after the plane closed the card,
 * is acknowledged with 0.  A DONE whose record could not be written is
 * refused with -11 and must be resent.  Replies: 0 with
 * consent_begin_extra_t, or a 4-byte refusal below. */
typedef struct {
    uint32_t task_id;
    uint32_t corr;
    uint32_t reserved;   /* was asker_port; 0: the reply handle is attached */
} consent_begin_req_t;

typedef struct {
    uint32_t state;   /* CS_RUNNING on success */
    uint32_t corr;
    uint32_t run_ms;  /* CONSENT_RUN_MAX_MS */
} consent_begin_extra_t;

#define CONSENT_BEGIN_E_ACCES     (-13)  /* not the raiser, asker or corr; or unknown task */
#define CONSENT_BEGIN_E_AGAIN     (-11)  /* the claim record was not written: not claimed */
#define CONSENT_BEGIN_E_INVAL     (-22)  /* malformed request */
#define CONSENT_BEGIN_E_ALREADY  (-114)  /* already RUNNING or finished */
#define CONSENT_BEGIN_E_CANCELED (-125)  /* the approval no longer stands */
#define CONSENT_RESULT_RUNNER_LOST (-32) /* the plane closed a dead runner's card */
#define CONSENT_RESULT_RUN_EXPIRED (-62) /* the plane closed a card at CONSENT_RUN_MAX_MS */

/* A holder of the session right announces one live display session.  A
 * serial changes at every login, even when the same uid logs in again.
 * active=0 withdraws it.  leader_pid labels the attached descriptor. */
typedef struct {
    uint32_t active;
    uint32_t uid;
    uint32_t leader_pid;
    uint32_t _pad;
    uint64_t serial;
} agentd_session_update_t;

_Static_assert(4 + sizeof(consent_raise_req_t) <= 256,
               "consent raise keeps the old frame");
_Static_assert(4 + sizeof(consent_next_extra_t) <= 256,
               "consent next reply keeps the old frame");
_Static_assert(4 + sizeof(agentd_session_update_t) <= 256,
               "session update keeps the old frame");
_Static_assert(4 + sizeof(consent_begin_req_t) <= 256 &&
               4 + sizeof(consent_begin_extra_t) <= 256,
               "consent claim keeps the old frame");

#endif
