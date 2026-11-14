/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The consent plane, driven step by step with everything outside it played
 * by this file: the clock, which processes are alive, who holds which right,
 * the audit emitter and the ticket.  That lets a test stand in several users
 * at once, stop the clock at a bound, and refuse a record at a chosen moment,
 * none of which ordinary processes on one machine can do.
 */
#include "../../../services/consent/consent_plane.h"
#include "../../../services/consent/consent_card.h"
#include "../../../services/compat/way_audit.h"
#include "../../../services/compat/way_proc.h"
#include "../../../services/compat/way_rights.h"
#include "../../../services/compat/way_ticket.h"
#include "t_common.h"

#include <errno.h>
#include <stdarg.h>
#include <string.h>

/* ---- the world, as this test plays it ---------------------------------- */

#define NPROC 40
static struct {
    int      alive;
    uint32_t rights;
    int      holds;
} procs[NPROC];
static uint64_t now_ms;

static way_peer_t peer(int index, uint32_t uid)
{
    way_peer_t p = { 100u + (uint32_t)index, uid, uid, 5000u + (uint64_t)index,
                     1000 + index };
    return p;
}

uint64_t way_clock_ms(void) { return now_ms; }
int way_proc_alive(int pidfd)
{
    return pidfd >= 1000 && pidfd < 1000 + NPROC && procs[pidfd - 1000].alive;
}
int way_proc_hold(int pidfd)
{
    if (pidfd < 1000 || pidfd >= 1000 + NPROC) return -EBADF;
    procs[pidfd - 1000].holds++;
    return pidfd;
}
void way_proc_drop(int pidfd)
{
    if (pidfd >= 1000 && pidfd < 1000 + NPROC) procs[pidfd - 1000].holds--;
}
void way_log(const char *fmt, ...) { (void)fmt; }
int way_rights_of(int pidfd, uint32_t *rights)
{
    *rights = 0;
    if (pidfd < 1000 || pidfd >= 1000 + NPROC) return -ESRCH;
    *rights = procs[pidfd - 1000].rights;
    return 0;
}
/* The wire layer asks these about attachments; the tests of the wire attach
 * a number that stands for a process of this file. */
int way_proc_of_pidfd(int pidfd, way_peer_t *out)
{
    if (pidfd < 1000 || pidfd >= 1000 + NPROC) return -EBADF;
    *out = peer(pidfd - 1000, WAY_ID_NOBODY);
    return 0;
}
int way_handle_owner(int handle, way_peer_t *out)
{
    way_peer_t nobody = { 0, WAY_ID_NOBODY, WAY_ID_NOBODY, 0, -1 };
    *out = nobody;
    if (handle < 2000 || handle >= 2000 + NPROC) return -ESTALE;
    *out = peer(handle - 2000, 1000);
    return 0;
}
void way_peer_close(way_peer_t *p) { (void)p; }

/* audit */
static struct {
    int  seq;
    char key[64];
    char val[160];
    int  state_at_emit;
} records[512];
static int n_records, audit_refuse, audit_seq;
static uint32_t watch_task;
static way_peer_t watch_raiser;

int way_audit_emit(uint32_t category, uint32_t severity, const char *key,
                   const char *val)
{
    (void)category; (void)severity;
    if (audit_refuse)
        return -EAGAIN;
    if (n_records < 512) {
        consent_poll_extra_t seen;
        records[n_records].seq = ++audit_seq;
        snprintf(records[n_records].key, 64, "%s", key);
        snprintf(records[n_records].val, 160, "%s", val);
        /* what the card's state is at the moment its record is written */
        records[n_records].state_at_emit =
            watch_task && consent_poll(&watch_raiser, watch_task, &seen) == 0
            ? (int)seen.state : -1;
        n_records++;
    }
    return audit_seq;
}

static int audit_count(const char *key)
{
    int n = 0;
    for (int i = 0; i < n_records; i++)
        if (strcmp(records[i].key, key) == 0) n++;
    return n;
}

static int audit_last(const char *key)
{
    for (int i = n_records - 1; i >= 0; i--)
        if (strcmp(records[i].key, key) == 0) return i;
    return -1;
}

static int state_at(const char *key)
{
    int i = audit_last(key);
    return i < 0 ? -2 : records[i].state_at_emit;
}

/* ticket */
static struct { uint32_t id; int state; } tickets[32];
static uint32_t ticket_last;
static int ticket_fail_create, ticket_fail_approve, ticket_fail_redeem;
static int ticket_approved, ticket_redeemed, ticket_closed, ticket_cancelled,
           ticket_rejected;
static char ticket_verb[40], ticket_args[64];

static int tfind(uint32_t id)
{
    for (int i = 0; i < 32; i++)
        if (tickets[i].state && tickets[i].id == id) return i;
    return -1;
}
int64_t way_ticket_create(const way_ticket_req_t *req)
{
    if (ticket_fail_create) return -ENOSPC;
    for (int i = 0; i < 32; i++) {
        if (tickets[i].state) continue;
        tickets[i].id = ++ticket_last;
        tickets[i].state = 1;
        snprintf(ticket_verb, sizeof ticket_verb, "%s", req->verb);
        snprintf(ticket_args, sizeof ticket_args, "%.*s", (int)req->args_len,
                 req->args);
        return tickets[i].id;
    }
    return -ENOSPC;
}
int way_ticket_approve(uint32_t id)
{
    int i = tfind(id);
    if (ticket_fail_approve || i < 0 || tickets[i].state != 1) return -EINVAL;
    tickets[i].state = 2; ticket_approved++;
    return 0;
}
int way_ticket_reject(uint32_t id)
{
    int i = tfind(id);
    if (i < 0 || tickets[i].state != 1) return -EINVAL;
    tickets[i].state = 0; ticket_rejected++;
    return 0;
}
int way_ticket_cancel(uint32_t id)
{
    int i = tfind(id);
    if (i < 0 || tickets[i].state != 1) return -EINVAL;
    tickets[i].state = 0; ticket_cancelled++;
    return 0;
}
int way_ticket_redeem(uint32_t id)
{
    int i = tfind(id);
    if (ticket_fail_redeem || i < 0 || tickets[i].state != 2) return -EINVAL;
    tickets[i].state = 3; ticket_redeemed++;
    return 0;
}
int way_ticket_close(uint32_t id, int ok, const char *why)
{
    int i = tfind(id);
    (void)ok; (void)why;
    if (i < 0 || tickets[i].state == 1) return -EINVAL;
    tickets[i].state = 0; ticket_closed++;
    return 0;
}

/* ---- the cast ---------------------------------------------------------- */

enum { SUP = 1, PROMPT, LEADER, GATE, ASKER, TWIN, STRANGER, GATE2, PROMPT2,
       USER0 = 20 };
#define UID 1000u

static way_peer_t sup, prompt, leader, gate, asker, twin, stranger, gate2, prompt2;

static void fresh(void)
{
    /* first: the plane lets go of the processes of the test before */
    consent_plane_init();
    memset(procs, 0, sizeof procs);
    for (int i = 0; i < NPROC; i++) procs[i].alive = 1;
    procs[SUP].rights = WAY_SVC_RIGHT_NOMINATE | WAY_SVC_RIGHT_SESSION;
    procs[GATE].rights = WAY_SVC_RIGHT_AGENT | WAY_SVC_RIGHT_FS;
    procs[GATE2].rights = WAY_SVC_RIGHT_AGENT;
    sup = peer(SUP, 0);          prompt = peer(PROMPT, UID);
    leader = peer(LEADER, UID);  gate = peer(GATE, 0);
    asker = peer(ASKER, UID);    twin = peer(TWIN, UID);
    stranger = peer(STRANGER, UID); gate2 = peer(GATE2, 0);
    prompt2 = peer(PROMPT2, UID);
    now_ms = 1000000;
    n_records = 0; audit_refuse = 0; audit_seq = 0; watch_task = 0;
    watch_raiser = gate;
    memset(tickets, 0, sizeof tickets);
    ticket_last = 0;
    ticket_fail_create = ticket_fail_approve = ticket_fail_redeem = 0;
    ticket_approved = ticket_redeemed = ticket_closed = ticket_cancelled = 0;
    ticket_rejected = 0;
}

static int32_t session(uint32_t uid, uint64_t serial, const way_peer_t *lead)
{
    agentd_session_update_t req = { 1, uid, lead->pid, 0, serial };
    return consent_session_update(&sup, &req, lead);
}

static void session_up(void)
{
    CHECK_EQ(consent_nominate(&sup, &prompt), 0);
    CHECK_EQ(session(UID, 77, &leader), 0);
}

static consent_raise_req_t card_for(const way_peer_t *who, uint32_t wait_ms,
                                    const char *service)
{
    consent_raise_req_t r;
    memset(&r, 0, sizeof r);
    r.asker_uid = who->uid;
    r.asker_pid = who->pid;
    r.wait_ms = wait_ms;
    int n = consent_card_format(r.card, CONSENT_CARD_SYSTEM, "service.restart",
                                service, "Restart a service");
    r.card_len = n > 0 ? (uint32_t)n : 0;
    return r;
}

static int32_t raise_for(const way_peer_t *who, uint32_t *corr)
{
    consent_raise_req_t r = card_for(who, 120000, "netd");
    consent_raise_extra_t extra = {0};
    int32_t task = consent_raise(&r, &gate, who, 0, &extra);
    if (corr) *corr = extra.corr;
    return task;
}

static int state_of(uint32_t task)
{
    consent_poll_extra_t out;
    return consent_poll(&gate, task, &out) == 0 ? (int)out.state : -1;
}

static int32_t begin(uint32_t task, uint32_t corr, const way_peer_t *raiser,
                     const way_peer_t *who)
{
    consent_begin_req_t r = { task, corr, 0 };
    consent_begin_extra_t out;
    memset(&out, 0, sizeof out);
    int32_t rc = consent_begin(&r, raiser, who, who ? 0 : -ESTALE, &out);
    if (rc == 0) {
        CHECK_EQ(out.state, CS_RUNNING);
        CHECK_EQ(out.corr, corr);
        CHECK_EQ(out.run_ms, CONSENT_RUN_MAX_MS);
    }
    return rc;
}

static int32_t done(uint32_t task, int32_t result, const way_peer_t *raiser)
{
    consent_done_req_t r = { task, result };
    return consent_done(&r, raiser);
}

/* ---- the tests --------------------------------------------------------- */

static void test_nomination(void)
{
    fresh();
    /* only a holder of the nominate right nominates */
    CHECK_EQ(consent_nominate(&stranger, &prompt), -13);
    CHECK_EQ(consent_nominate(&prompt, &prompt), -13);
    CHECK_EQ(audit_count("agentd.consent.deny.unauthorized"), 2);
    /* the nominator is not the prompt */
    CHECK_EQ(consent_nominate(&sup, &sup), -22);
    CHECK_EQ(consent_nominate(&sup, &prompt), 0);
    CHECK_EQ(audit_count("agentd.consent.nominate"), 1);
    CHECK_EQ(procs[PROMPT].holds, 1);
    /* replacement drops the old grant and its hold on the old process */
    CHECK_EQ(consent_nominate(&sup, &prompt2), 0);
    CHECK_EQ(procs[PROMPT].holds, 0);
    CHECK_EQ(procs[PROMPT2].holds, 1);
    /* revocation */
    CHECK_EQ(consent_nominate(&sup, NULL), 0);
    CHECK_EQ(audit_count("agentd.consent.revoke"), 1);
    CHECK_EQ(procs[PROMPT2].holds, 0);
}

static void test_session(void)
{
    agentd_session_update_t end = { 0, UID, 0, 0, 77 };
    agentd_session_update_t wrong = { 0, UID, 0, 0, 78 };
    consent_next_extra_t offer;
    fresh();
    CHECK_EQ(consent_nominate(&sup, &prompt), 0);
    /* a session is announced by a holder of the session right */
    agentd_session_update_t up = { 1, UID, leader.pid, 0, 77 };
    CHECK_EQ(consent_session_update(&stranger, &up, &leader), -13);
    CHECK_EQ(consent_session_update(&gate, &up, &leader), -13);
    /* it needs a serial and a live leader, attached */
    up.serial = 0;
    CHECK_EQ(consent_session_update(&sup, &up, &leader), -22);
    up.serial = 77;
    CHECK_EQ(consent_session_update(&sup, &up, NULL), -22);
    procs[LEADER].alive = 0;
    CHECK_EQ(consent_session_update(&sup, &up, &leader), -22);
    procs[LEADER].alive = 1;
    /* no session: the prompt is offered nothing */
    CHECK_EQ(consent_next(&prompt, 0, &offer), -22);
    CHECK_EQ(consent_session_update(&sup, &up, &leader), 0);
    CHECK_EQ(consent_next(&prompt, 0, &offer), 1);
    /* only the session that is up can be ended */
    CHECK_EQ(consent_session_update(&sup, &wrong, NULL), -22);
    CHECK_EQ(consent_session_update(&sup, &end, NULL), 0);
    CHECK_EQ(consent_next(&prompt, 0, &offer), -22);
}

static void test_raise_checks(void)
{
    consent_raise_req_t r;
    consent_raise_extra_t extra = {0};
    fresh();
    session_up();
    r = card_for(&asker, 500000, "netd");

    /* only an agent service raises cards */
    CHECK_EQ(consent_raise(&r, &stranger, &asker, 0, &extra), -13);
    CHECK_EQ(audit_count("agentd.capability.deny.unauthorized"), 1);
    /* the asker is who the kernel says the attached handle belongs to: a
     * raiser that names someone else, or attaches nothing live, is refused */
    CHECK_EQ(consent_raise(&r, &gate, &twin, 0, &extra), -13);
    CHECK_EQ(consent_raise(&r, &gate, NULL, -ESTALE, &extra), -13);
    r.asker_uid = 0;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -13);
    CHECK_EQ(audit_count("agentd.consent.deny.identity"), 3);
    r = card_for(&asker, 500000, "netd");
    r.reserved = 5;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -13);
    r.reserved = 0;

    /* the card's own limits */
    r.card_len = 0;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -22);
    r = card_for(&asker, 0, "netd");
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -22);
    r = card_for(&asker, 1000, "netd");
    r.card[3] = 7;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -22);
    r = card_for(&asker, 1000, "netd");
    memset(r.card, 'x', 77);                 /* a 77-column line */
    r.card_len = 77;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -22);
    memcpy(r.card, "1\n2\n3\n4\n5\n6\n7\n8\n9", 17); /* nine lines */
    r.card_len = 17;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -22);

    /* the session must be this asker's, and live; the prompt must be live */
    way_peer_t foreign = peer(USER0, 1234);
    r = card_for(&foreign, 1000, "netd");
    CHECK_EQ(consent_raise(&r, &gate, &foreign, 0, &extra), -6);
    r = card_for(&asker, 500000, "netd");
    procs[ASKER].alive = 0;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -6);
    procs[ASKER].alive = 1;
    procs[PROMPT].alive = 0;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -19);
    procs[PROMPT].alive = 1;
    CHECK_EQ(audit_count("agentd.consent.raise"), 0);

    /* a refused first record raises nothing */
    audit_refuse = 1;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -11);
    audit_refuse = 0;
    CHECK_EQ(ticket_last, 0);
    /* a ticket the kernel will not make raises nothing either */
    ticket_fail_create = 1;
    CHECK_EQ(consent_raise(&r, &gate, &asker, 0, &extra), -5);
    ticket_fail_create = 0;
    CHECK_EQ(procs[ASKER].holds, 0);
    CHECK_EQ(procs[GATE].holds, 0);

    /* raised: the wait is cut to the plane's bound, the correlation is the
     * sequence number of the raise record, the ticket binds verb and args */
    int32_t task = consent_raise(&r, &gate, &asker, 0, &extra);
    CHECK(task > 0);
    CHECK_EQ(extra.granted_wait_ms, CONSENT_WAIT_MS_MAX);
    CHECK_EQ(extra.corr, (uint32_t)records[audit_last("agentd.consent.raise")].seq);
    CHECK(extra.corr > 0);
    CHECK(strcmp(ticket_verb, "service.restart") == 0);
    CHECK(strcmp(ticket_args, "netd") == 0);
    CHECK_EQ(state_of((uint32_t)task), CS_WAITING);
    CHECK_EQ(procs[ASKER].holds, 1);
    CHECK_EQ(procs[GATE].holds, 1);
}

static void test_limits(void)
{
    fresh();
    session_up();
    /* one waiting card per user */
    int32_t first = raise_for(&asker, NULL);
    CHECK(first > 0);
    CHECK_EQ(raise_for(&asker, NULL), -16);
    CHECK_EQ(raise_for(&twin, NULL), -16);   /* another process, the same user */

    /* four waiting in all.  Each user's session replaces the one before; the
     * cards left behind are due to be withdrawn but their records are
     * refused, so they still wait when the next user asks. */
    way_peer_t user[5];
    for (int i = 1; i < 5; i++) {
        user[i] = peer(USER0 + i, 2000u + (uint32_t)i);
        audit_refuse = 1;
        CHECK_EQ(session(user[i].uid, 100u + (uint64_t)i, &leader), 0);
        audit_refuse = 0;
        int32_t rc = raise_for(&user[i], NULL);
        if (i < 4) CHECK(rc > 0);
        else CHECK_EQ(rc, -28);
    }
    /* once the records can be written the stale cards go, and with them the
     * refusal */
    consent_plane_housekeep();
    CHECK_EQ(state_of((uint32_t)first), CS_WITHDRAWN);
    CHECK(raise_for(&user[4], NULL) > 0);

    /* the rate: three cards a minute for one user, whatever became of them */
    fresh();
    session_up();
    for (int i = 0; i < 3; i++) {
        int32_t task = raise_for(&asker, NULL);
        CHECK(task > 0);
        CHECK_EQ(consent_task_reject((uint32_t)task, &prompt), 0);
        now_ms += 1000;
    }
    CHECK_EQ(raise_for(&asker, NULL), -11);
    /* a new login does not reset the budget */
    CHECK_EQ(session(UID, 78, &leader), 0);
    CHECK_EQ(raise_for(&asker, NULL), -11);
    now_ms = 1000000 + 59999;
    CHECK_EQ(raise_for(&asker, NULL), -11);
    now_ms = 1000000 + 60000;
    CHECK(raise_for(&asker, NULL) > 0);
}

static void test_full_path_and_record_order(void)
{
    consent_next_extra_t offer;
    uint32_t corr = 0;
    fresh();
    session_up();
    int32_t t = raise_for(&asker, &corr);
    CHECK(t > 0);
    uint32_t task = (uint32_t)t;
    watch_task = task;

    CHECK_EQ(consent_next(&prompt, 0, &offer), 0);
    CHECK_EQ(offer.task_id, task);
    CHECK_EQ(offer.corr, corr);
    CHECK_EQ(offer.asker_uid, UID);
    CHECK_EQ(offer.waiting_total, 1);
    CHECK_EQ(offer.remaining_ms, 120000);
    CHECK(offer.card_len > 0 && memcmp(offer.card, "WAYOS-CONSENT/1\n", 16) == 0);
    /* offering is recorded once, however often the prompt looks */
    CHECK_EQ(consent_next(&prompt, 0, &offer), 0);
    CHECK_EQ(audit_count("agentd.consent.offered"), 1);
    CHECK_EQ(consent_next(&prompt, task, &offer), 1); /* nothing after it */

    now_ms += 2000;
    CHECK_EQ(consent_task_approve(task, &prompt), 0);
    CHECK_EQ(state_of(task), CS_APPROVED);
    CHECK_EQ(ticket_approved, 1);
    now_ms += 500;
    CHECK_EQ(begin(task, corr, &gate, &asker), 0);
    CHECK_EQ(state_of(task), CS_RUNNING);
    CHECK_EQ(ticket_redeemed, 1);
    now_ms += 30;
    CHECK_EQ(done(task, 0, &gate), 0);
    CHECK_EQ(state_of(task), CS_DONE_OK);
    CHECK_EQ(ticket_closed, 1);

    /* every change's record was written while the card was still in the
     * state it was leaving */
    CHECK_EQ(state_at("agentd.consent.approve"), CS_WAITING);
    CHECK_EQ(state_at("agentd.consent.approve.result"), CS_APPROVED);
    CHECK_EQ(state_at("agentd.consent.begin"), CS_APPROVED);
    CHECK_EQ(state_at("agentd.consent.done"), CS_RUNNING);
    CHECK(audit_last("agentd.consent.raise") < audit_last("agentd.consent.offered"));
    CHECK(audit_last("agentd.consent.offered") < audit_last("agentd.consent.approve"));
    CHECK(audit_last("agentd.consent.approve") < audit_last("agentd.consent.begin"));
    CHECK(audit_last("agentd.consent.begin") < audit_last("agentd.consent.done"));

    /* a denial, the same way */
    fresh();
    session_up();
    task = (uint32_t)raise_for(&asker, &corr);
    watch_task = task;
    CHECK_EQ(consent_task_reject(task, &prompt), 0);
    CHECK_EQ(state_of(task), CS_DENIED);
    CHECK_EQ(state_at("agentd.consent.deny"), CS_WAITING);
    CHECK_EQ(state_at("agentd.consent.deny.result"), CS_DENIED);
    CHECK_EQ(ticket_rejected, 1);
    /* a denied card cannot be approved, claimed or finished */
    CHECK_EQ(consent_task_approve(task, &prompt), -22);
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(done(task, 0, &gate), CONSENT_BEGIN_E_INVAL);
}

static void test_no_change_without_its_record(void)
{
    consent_next_extra_t offer;
    uint32_t corr = 0;
    fresh();
    session_up();
    uint32_t task = (uint32_t)raise_for(&asker, &corr);

    audit_refuse = 1;
    CHECK_EQ(consent_next(&prompt, 0, &offer), -11);
    CHECK_EQ(consent_task_approve(task, &prompt), -11);
    CHECK_EQ(consent_task_reject(task, &prompt), -11);
    CHECK_EQ(state_of(task), CS_WAITING);
    CHECK_EQ(ticket_approved + ticket_rejected, 0);
    audit_refuse = 0;
    CHECK_EQ(consent_task_approve(task, &prompt), 0);

    audit_refuse = 1;
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_AGAIN);
    CHECK_EQ(state_of(task), CS_APPROVED);
    CHECK_EQ(ticket_redeemed, 0);
    audit_refuse = 0;
    CHECK_EQ(begin(task, corr, &gate, &asker), 0);

    audit_refuse = 1;
    CHECK_EQ(done(task, 0, &gate), CONSENT_BEGIN_E_AGAIN);
    CHECK_EQ(state_of(task), CS_RUNNING);
    CHECK_EQ(ticket_closed, 0);
    audit_refuse = 0;
    CHECK_EQ(done(task, 0, &gate), 0);
    CHECK_EQ(state_of(task), CS_DONE_OK);

    /* an expiry whose record is refused leaves the card waiting but frozen:
     * it can be neither approved nor denied, and expires once the record is
     * written */
    fresh();
    session_up();
    task = (uint32_t)raise_for(&asker, &corr);
    now_ms += 120000;
    audit_refuse = 1;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_WAITING);
    CHECK_EQ(consent_task_approve(task, &prompt), -110);
    CHECK_EQ(consent_task_reject(task, &prompt), -110);
    CHECK_EQ(state_of(task), CS_WAITING);
    audit_refuse = 0;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_EXPIRED);
    CHECK_EQ(audit_count("agentd.consent.expire"), 1);
    CHECK_EQ(ticket_cancelled, 1);

    /* the same for a withdrawal that is due: the approval that arrives finds
     * the card frozen, and the decision that was due is applied instead */
    fresh();
    session_up();
    task = (uint32_t)raise_for(&asker, &corr);
    procs[ASKER].alive = 0;
    audit_refuse = 1;
    consent_plane_housekeep();
    CHECK_EQ(consent_task_approve(task, &prompt), CONSENT_BEGIN_E_AGAIN);
    CHECK_EQ(state_of(task), CS_WAITING);
    audit_refuse = 0;
    CHECK_EQ(consent_task_approve(task, &prompt), -22);
    CHECK_EQ(state_of(task), CS_WITHDRAWN);
    CHECK_EQ(audit_count("agentd.consent.approve"), 0);
    CHECK_EQ(audit_count("agentd.consent.withdraw"), 1);
    CHECK_EQ(ticket_approved, 0);
}

static void test_claim_binding_and_replay(void)
{
    uint32_t corr = 0;
    fresh();
    session_up();
    uint32_t task = (uint32_t)raise_for(&asker, &corr);

    /* nothing to claim before the approval */
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(consent_task_approve(task, &prompt), 0);
    /* a second approval of the same card is not an approval */
    CHECK_EQ(consent_task_approve(task, &prompt), -22);
    CHECK_EQ(ticket_approved, 1);

    /* the claim is the raiser's alone: another agent service, even one with
     * the right to raise cards, is a stranger to this card */
    CHECK_EQ(begin(task, corr, &gate2, &asker), CONSENT_BEGIN_E_ACCES);
    CHECK_EQ(begin(task, corr, &asker, &asker), CONSENT_BEGIN_E_ACCES);
    /* an unknown task answers as a foreign one does */
    CHECK_EQ(begin(task + 50, corr, &gate, &asker), CONSENT_BEGIN_E_ACCES);
    /* and only with the original requester waiting: not another process of
     * the same user, not nobody, not under another correlation */
    CHECK_EQ(begin(task, corr, &gate, &twin), CONSENT_BEGIN_E_ACCES);
    CHECK_EQ(begin(task, corr, &gate, NULL), CONSENT_BEGIN_E_ACCES);
    CHECK_EQ(begin(task, corr + 1, &gate, &asker), CONSENT_BEGIN_E_ACCES);
    way_peer_t same_pid_new_process = asker;
    same_pid_new_process.proc += 1000;      /* the pid number, used again */
    CHECK_EQ(begin(task, corr, &gate, &same_pid_new_process), CONSENT_BEGIN_E_ACCES);
    way_peer_t same_process_other_uid = asker;
    same_process_other_uid.uid = UID + 1;
    CHECK_EQ(begin(task, corr, &gate, &same_process_other_uid), CONSENT_BEGIN_E_ACCES);
    /* none of that spent the approval */
    CHECK_EQ(state_of(task), CS_APPROVED);
    CHECK_EQ(ticket_redeemed, 0);
    CHECK_EQ(audit_count("agentd.consent.begin"), 0);
    CHECK(audit_count("agentd.consent.begin.refused") >= 5);

    /* an unclaimed approval ran nothing, so it cannot be finished */
    CHECK_EQ(done(task, 0, &gate), CONSENT_BEGIN_E_INVAL);

    CHECK_EQ(begin(task, corr, &gate, &asker), 0);
    /* used once: the same claim again is refused, by anyone */
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_ALREADY);
    CHECK_EQ(consent_task_approve(task, &prompt), -22);
    CHECK_EQ(ticket_redeemed, 1);
    CHECK_EQ(audit_count("agentd.consent.begin"), 1);

    /* DONE is the raiser's, is recorded once, and its repeat is acknowledged */
    CHECK_EQ(done(task, 0, &gate2), -13);
    CHECK_EQ(done(task, 0, &asker), -13);
    CHECK_EQ(done(task + 50, 0, &gate), -13);
    CHECK_EQ(done(task, 0, &gate), 0);
    CHECK_EQ(done(task, 0, &gate), 0);
    CHECK_EQ(done(task, -6, &gate), CONSENT_BEGIN_E_ALREADY);
    CHECK_EQ(audit_count("agentd.consent.done"), 1);
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_ALREADY);
    CHECK_EQ(state_of(task), CS_DONE_OK);

    /* a failed action is a finished card too */
    fresh();
    session_up();
    task = (uint32_t)raise_for(&asker, &corr);
    CHECK_EQ(consent_task_approve(task, &prompt), 0);
    CHECK_EQ(begin(task, corr, &gate, &asker), 0);
    CHECK_EQ(done(task, -6, &gate), 0);
    CHECK_EQ(state_of(task), CS_DONE_FAIL);
}

static void test_time_and_liveness(void)
{
    uint32_t corr = 0;
    /* expiry at the deadline, not before */
    fresh();
    session_up();
    uint32_t task = (uint32_t)raise_for(&asker, &corr);
    watch_task = task;
    now_ms += 119999;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_WAITING);
    now_ms += 1;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_EXPIRED);
    CHECK_EQ(state_at("agentd.consent.expire"), CS_WAITING);
    CHECK_EQ(consent_task_approve(task, &prompt), -22);
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_CANCELED);

    /* each process a waiting card is bound to: gone, the card is withdrawn */
    static const int bound[] = { ASKER, PROMPT, LEADER };
    for (unsigned i = 0; i < 3; i++) {
        fresh();
        session_up();
        task = (uint32_t)raise_for(&asker, &corr);
        procs[bound[i]].alive = 0;
        consent_plane_housekeep();
        CHECK_EQ(state_of(task), CS_WITHDRAWN);
        CHECK_EQ(audit_count("agentd.consent.withdraw"), 1);
        CHECK_EQ(consent_task_approve(task, &prompt), -22);
    }
    /* the raiser is not one of them while the card waits */
    fresh();
    session_up();
    task = (uint32_t)raise_for(&asker, &corr);
    agentd_session_update_t end = { 0, UID, 0, 0, 77 };
    CHECK_EQ(consent_session_update(&sup, &end, NULL), 0);
    CHECK_EQ(state_of(task), CS_WITHDRAWN);

    /* an approval stands only while its requester lives ... */
    fresh();
    session_up();
    task = (uint32_t)raise_for(&asker, &corr);
    CHECK_EQ(consent_task_approve(task, &prompt), 0);
    procs[ASKER].alive = 0;
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(state_of(task), CS_WITHDRAWN);
    CHECK_EQ(ticket_redeemed, 0);

    /* ... and for sixty seconds */
    fresh();
    session_up();
    task = (uint32_t)raise_for(&asker, &corr);
    watch_task = task;
    CHECK_EQ(consent_task_approve(task, &prompt), 0);
    now_ms += CONSENT_RUN_GRACE_MS - 1;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_APPROVED);
    now_ms += 1;
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(state_of(task), CS_ABANDONED);
    CHECK_EQ(state_at("agentd.consent.abandon"), CS_APPROVED);
    CHECK_EQ(done(task, 0, &gate), CONSENT_BEGIN_E_INVAL);
}

static void test_running_card_lifetime(void)
{
    uint32_t corr = 0;
    /* a claimed card is never withdrawn, whoever goes away */
    fresh();
    session_up();
    uint32_t task = (uint32_t)raise_for(&asker, &corr);
    CHECK_EQ(consent_task_approve(task, &prompt), 0);
    CHECK_EQ(begin(task, corr, &gate, &asker), 0);
    procs[ASKER].alive = procs[PROMPT].alive = procs[LEADER].alive = 0;
    now_ms += CONSENT_RUN_DONE_MS - 1;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_RUNNING);
    /* a live runner past sixty seconds is recorded overdue, once */
    now_ms += 1;
    consent_plane_housekeep();
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_RUNNING);
    CHECK_EQ(audit_count("agentd.consent.run.overdue"), 1);
    /* at a hundred and twenty the plane closes it, effect unknown */
    now_ms += CONSENT_RUN_MAX_MS - CONSENT_RUN_DONE_MS;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_DONE_FAIL);
    CHECK_EQ(audit_count("agentd.consent.run.expired"), 1);
    CHECK(strstr(records[audit_last("agentd.consent.run.expired")].val,
                 "effect=unknown") != 0);
    /* the runner's own DONE, arriving after, is recorded as late, once */
    CHECK_EQ(done(task, 0, &gate), 0);
    CHECK_EQ(done(task, 0, &gate), 0);
    CHECK_EQ(audit_count("agentd.consent.done.late"), 1);
    CHECK_EQ(audit_count("agentd.consent.done"), 0);

    /* a runner that died: closed as lost at sixty seconds */
    fresh();
    session_up();
    task = (uint32_t)raise_for(&asker, &corr);
    CHECK_EQ(consent_task_approve(task, &prompt), 0);
    CHECK_EQ(begin(task, corr, &gate, &asker), 0);
    procs[GATE].alive = 0;
    now_ms += CONSENT_RUN_DONE_MS - 1;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_RUNNING);
    now_ms += 1;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_DONE_FAIL);
    CHECK_EQ(audit_count("agentd.consent.run.lost"), 1);
}

static void test_not_the_nominee(void)
{
    consent_next_extra_t offer;
    uint32_t corr = 0;
    fresh();
    session_up();
    uint32_t task = (uint32_t)raise_for(&asker, &corr);
    int before = audit_count("agentd.consent.deny.unauthorized");

    /* a second prompt program, the asker itself, the gate: none may see or
     * decide a card */
    CHECK_EQ(consent_next(&prompt2, 0, &offer), -13);
    CHECK_EQ(consent_next(&asker, 0, &offer), -13);
    CHECK_EQ(consent_task_approve(task, &prompt2), -13);
    CHECK_EQ(consent_task_approve(task, &asker), -13);
    CHECK_EQ(consent_task_approve(task, &gate), -13);
    CHECK_EQ(consent_task_approve(task, &sup), -13);
    CHECK_EQ(consent_task_reject(task, &prompt2), -13);
    CHECK_EQ(consent_task_cancel(task, &gate), -13);
    CHECK_EQ(consent_task_cancel(task, &prompt), -13);
    CHECK_EQ(audit_count("agentd.consent.deny.unauthorized"), before + 9);
    CHECK_EQ(state_of(task), CS_WAITING);
    /* the card's state is the raiser's to read and no one else's */
    consent_poll_extra_t out;
    CHECK_EQ(consent_poll(&asker, task, &out), -13);
    CHECK_EQ(consent_poll(&prompt, task, &out), -13);
    CHECK_EQ(consent_poll(&gate, task + 9, &out), -13);

    /* the same pid number in a new process is not the nominee */
    way_peer_t reused = prompt;
    reused.proc += 1000;
    CHECK_EQ(consent_task_approve(task, &reused), -13);
    /* after a new nomination the old prompt is one of the others */
    CHECK_EQ(consent_nominate(&sup, &prompt2), 0);
    CHECK_EQ(consent_task_approve(task, &prompt), -13);
    CHECK_EQ(consent_task_approve(task, &prompt2), 0);
    CHECK_EQ(state_of(task), CS_APPROVED);
    /* an unknown task: the same answer */
    CHECK_EQ(consent_task_approve(task + 9, &prompt2), -13);
    CHECK_EQ(consent_task_reject(task + 9, &prompt2), -13);
}

static void test_ticket_has_the_last_word(void)
{
    uint32_t corr = 0;
    fresh();
    session_up();
    uint32_t task = (uint32_t)raise_for(&asker, &corr);
    /* an approval the ticket refuses is no approval, and says so */
    ticket_fail_approve = 1;
    CHECK(consent_task_approve(task, &prompt) != 0);
    CHECK_EQ(state_of(task), CS_WAITING);
    CHECK(strstr(records[audit_last("agentd.consent.approve.result")].val,
                 "result=-") != 0);
    ticket_fail_approve = 0;
    CHECK_EQ(consent_task_approve(task, &prompt), 0);
    /* a token that cannot be redeemed claims nothing */
    ticket_fail_redeem = 1;
    CHECK_EQ(begin(task, corr, &gate, &asker), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(state_of(task), CS_APPROVED);
    CHECK_EQ(audit_count("agentd.consent.begin.result"), 1);
    ticket_fail_redeem = 0;
    CHECK_EQ(begin(task, corr, &gate, &asker), 0);
}

static void test_reclaim_and_holds(void)
{
    uint32_t corr = 0;
    fresh();
    session_up();
    uint32_t task = (uint32_t)raise_for(&asker, &corr);
    CHECK_EQ(consent_task_reject(task, &prompt), 0);
    now_ms += CONSENT_KEEP_MS - 1;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), CS_DENIED);
    CHECK_EQ(procs[ASKER].holds, 1);
    /* after the keep time the card is forgotten and holds no process */
    now_ms += 1;
    consent_plane_housekeep();
    CHECK_EQ(state_of(task), -1);
    CHECK_EQ(procs[ASKER].holds, 0);
    CHECK_EQ(procs[GATE].holds, 0);
    /* a DONE for a forgotten card finds nothing */
    CHECK_EQ(done(task, 0, &gate), -13);
}

static int32_t wire(const way_peer_t *from, int attached, const void *bytes,
                    uint32_t len, uint8_t *reply, uint32_t *reply_len)
{
    static way_msg_t msg;
    int32_t status;
    memset(&msg, 0, sizeof msg);
    memcpy(msg.data, bytes, len);
    msg.len = len;
    msg.sender = *from;
    msg.attached = attached;
    msg.reply.fd = -1;
    *reply_len = consent_plane_serve(&msg, reply, WAY_MSG_MAX);
    memcpy(&status, reply, 4);
    return status;
}

static void test_wire(void)
{
    static uint8_t reply[WAY_MSG_MAX];
    uint8_t m[300];
    uint32_t rl = 0;
    int32_t verb;
    fresh();

    /* too short to carry a verb; a verb nobody serves */
    CHECK_EQ(wire(&stranger, -1, "ab", 2, reply, &rl), -22);
    CHECK_EQ(rl, 4);
    verb = 999;
    CHECK_EQ(wire(&stranger, -1, &verb, 4, reply, &rl), -1);

    /* nomination and session ride with a process attached; the pid in the
     * message is a label that must match it */
    struct { int32_t v; uint32_t pid; } nom = { AGENTD_CONSENT_NOMINATE, prompt.pid };
    CHECK_EQ(wire(&sup, -1, &nom, sizeof nom, reply, &rl), -22);
    CHECK_EQ(wire(&sup, 1000 + STRANGER, &nom, sizeof nom, reply, &rl), -22);
    CHECK_EQ(wire(&stranger, 1000 + PROMPT, &nom, sizeof nom, reply, &rl), -13);
    CHECK_EQ(wire(&sup, 1000 + PROMPT, &nom, sizeof nom, reply, &rl), 0);
    agentd_session_update_t up = { 1, UID, leader.pid, 0, 77 };
    verb = AGENTD_SESSION_UPDATE;
    memcpy(m, &verb, 4);
    memcpy(m + 4, &up, sizeof up);
    CHECK_EQ(wire(&sup, -1, m, 4 + sizeof up, reply, &rl), -22);
    CHECK_EQ(wire(&sup, 1000 + STRANGER, m, 4 + sizeof up, reply, &rl), -22);
    CHECK_EQ(wire(&sup, 1000 + LEADER, m, 3 + sizeof up, reply, &rl), -13);
    CHECK_EQ(wire(&sup, 1000 + LEADER, m, 4 + sizeof up, reply, &rl), 0);

    /* a raise is exactly its frame, with the asker's handle attached */
    consent_raise_req_t r = card_for(&asker, 120000, "netd");
    verb = AGENTD_CONSENT_RAISE;
    memcpy(m, &verb, 4);
    memcpy(m + 4, &r, sizeof r);
    CHECK_EQ(wire(&gate, 2000 + ASKER, m, 3 + sizeof r, reply, &rl), -22);
    CHECK_EQ(wire(&gate, -1, m, 4 + sizeof r, reply, &rl), -13);
    CHECK_EQ(wire(&gate, 2000 + TWIN, m, 4 + sizeof r, reply, &rl), -13);
    int32_t task = wire(&gate, 2000 + ASKER, m, 4 + sizeof r, reply, &rl);
    CHECK(task > 0);
    CHECK_EQ(rl, 4 + sizeof(consent_raise_extra_t));
    consent_raise_extra_t extra;
    memcpy(&extra, reply + 4, sizeof extra);

    /* the prompt's view */
    struct { int32_t v; uint32_t a; } q = { AGENTD_CONSENT_NEXT, 0 };
    CHECK_EQ(wire(&prompt, -1, &q, sizeof q, reply, &rl), 0);
    CHECK_EQ(rl, 4 + sizeof(consent_next_extra_t));
    CHECK_EQ(wire(&prompt, -1, &q, 4, reply, &rl), -22);
    CHECK_EQ(wire(&stranger, -1, &q, sizeof q, reply, &rl), -13);
    q.v = AGENTD_TASK_APPROVE; q.a = (uint32_t)task;
    CHECK_EQ(wire(&prompt, -1, &q, 4, reply, &rl), -1);
    CHECK_EQ(wire(&stranger, -1, &q, sizeof q, reply, &rl), -13);
    CHECK_EQ(wire(&prompt, -1, &q, sizeof q, reply, &rl), 0);

    /* the claim: its frame, and the asker's handle again */
    consent_begin_req_t b = { (uint32_t)task, extra.corr, 0 };
    verb = AGENTD_CONSENT_BEGIN;
    memcpy(m, &verb, 4);
    memcpy(m + 4, &b, sizeof b);
    CHECK_EQ(wire(&gate, 2000 + ASKER, m, 3 + sizeof b, reply, &rl), CONSENT_BEGIN_E_INVAL);
    CHECK_EQ(wire(&gate, -1, m, 4 + sizeof b, reply, &rl), CONSENT_BEGIN_E_ACCES);
    CHECK_EQ(wire(&gate, 2000 + TWIN, m, 4 + sizeof b, reply, &rl), CONSENT_BEGIN_E_ACCES);
    b.reserved = 2000 + ASKER;   /* naming the asker in the message does nothing */
    memcpy(m + 4, &b, sizeof b);
    CHECK_EQ(wire(&gate, -1, m, 4 + sizeof b, reply, &rl), CONSENT_BEGIN_E_ACCES);
    b.reserved = 0;
    memcpy(m + 4, &b, sizeof b);
    CHECK_EQ(wire(&gate, 2000 + ASKER, m, 4 + sizeof b, reply, &rl), 0);
    CHECK_EQ(rl, 4 + sizeof(consent_begin_extra_t));
    CHECK_EQ(wire(&gate, 2000 + ASKER, m, 4 + sizeof b, reply, &rl), CONSENT_BEGIN_E_ALREADY);

    consent_done_req_t d = { (uint32_t)task, 0 };
    verb = AGENTD_CONSENT_DONE;
    memcpy(m, &verb, 4);
    memcpy(m + 4, &d, sizeof d);
    CHECK_EQ(wire(&gate, -1, m, 3 + sizeof d, reply, &rl), -22);
    CHECK_EQ(wire(&gate, -1, m, 4 + sizeof d, reply, &rl), 0);
    q.v = AGENTD_CONSENT_POLL; q.a = (uint32_t)task;
    CHECK_EQ(wire(&gate, -1, &q, sizeof q, reply, &rl), 0);
    consent_poll_extra_t seen;
    memcpy(&seen, reply + 4, sizeof seen);
    CHECK_EQ(seen.state, CS_DONE_OK);
    CHECK_EQ(seen.corr, extra.corr);
}

int main(void)
{
    test_nomination();
    test_session();
    test_raise_checks();
    test_limits();
    test_full_path_and_record_order();
    test_no_change_without_its_record();
    test_claim_binding_and_replay();
    test_time_and_liveness();
    test_running_card_lifetime();
    test_not_the_nominee();
    test_ticket_has_the_last_word();
    test_reclaim_and_holds();
    test_wire();
    return t_done("consent plane");
}
