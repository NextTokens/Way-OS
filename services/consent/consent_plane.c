/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The consent plane.
 *
 * Origin: userland/servers/agentd/agentd.c of the old WayOS tree at commit
 * a581659e: the consent state (lines 280-326), the consent core (898-1668)
 * and the consent cases of handle_message (2096-2422).  The decisions, their
 * order, the limits, the record keys and the status numbers are the old ones.
 *
 * What changed, and why:
 *   - A process is identified by way_peer_t.proc (the kernel's name for one
 *     exact process) wherever the old code compared pids, and its liveness
 *     is read from a held descriptor instead of a null signal to a pid.
 *   - The right to raise a card (old CAP_AGENT), to announce a session (old
 *     effective uid 0) and to nominate the prompt (old pid 1) are asked of
 *     way_rights.h.
 *   - The kernel task behind a card is a way_ticket.h ticket, and the claim
 *     redeems it.
 *   - The old agent and task planes around the consent core (registration,
 *     journal, broker execution, tool profiles) are not here, so a task verb
 *     aimed at anything that is not a card is refused.
 */
#include "consent_plane.h"
#include "agentd_consent_fsm.h"
#include "consent_audit.h"
#include "consent_card.h"
#include "../compat/way_audit.h"
#include "../compat/way_proc.h"
#ifdef WAY_KERNEL
#include "../compat/way_kernel.h"
#endif
#include "../compat/way_rights.h"
#include "../compat/way_ticket.h"

#include <stdio.h>
#include <string.h>

/* One process the plane has bound something to.  proc 0 is nobody. */
typedef struct {
    uint32_t pid;
    uint64_t proc;
    int      pidfd;
} consent_proc_t;

typedef struct {
    uint32_t       active, uid, announcer_pid;
    consent_proc_t leader;
    uint64_t       serial;
} consent_session_t;

typedef struct {
    uint32_t       used, task_id, corr, asker_uid;
    consent_proc_t raiser, asker;
    uint32_t       state, offered, card_len, run_overdue;
    uint32_t       closed_by_agentd, late_recorded; /* DONE replay */
    int32_t        done_result;
    uint64_t       session_serial, deadline_ms, approved_ms, decided_ms, began_ms;
    char           card[CONSENT_CARD_MAX + 1];
} consent_entry_t;

typedef struct {
    uint32_t used, uid, count, next;
    uint64_t marks[3];
} consent_rate_t;

/* The one prompt that may decide.  A dead prompt cannot pass this grant to a
 * later process: the grant names the process, not its pid number. */
static consent_proc_t    consent_authority;
static consent_session_t consent_session;
static consent_entry_t   consent_entries[CONSENT_SLOTS];
static consent_rate_t    consent_rates[8];

/* Every record goes through the consent_audit.h policy.  The class at each
 * call site is the record's rule: CA_INTENT before a change (refused = no
 * change), CA_RESULT for an outcome already made (kept in order until
 * written), CA_REFUSAL budgeted so refusals cannot crowd out the first two. */
static ca_state_t agentd_audit;

static int ad_audit(uint32_t cls, uint32_t severity, const char *key,
                    const char *val, int64_t *seq)
{
    if (!agentd_audit.emit)
        ca_init(&agentd_audit, way_audit_emit, WAUD_AGENT, "agentd");
    return ca_emit(&agentd_audit, way_clock_ms(), cls, severity, key, val, seq);
}

static void proc_release(consent_proc_t *p)
{
    if (p->proc)
        way_proc_drop(p->pidfd);
    p->pid = 0;
    p->proc = 0;
    p->pidfd = -1;
}

static int proc_live(const consent_proc_t *p)
{
    return p->proc != 0 && way_proc_alive(p->pidfd);
}

static void entry_reset(consent_entry_t *e)
{
    proc_release(&e->raiser);
    proc_release(&e->asker);
    memset(e, 0, sizeof *e);
    e->raiser.pidfd = e->asker.pidfd = -1;
}

void consent_plane_init(void)
{
    proc_release(&consent_authority);
    proc_release(&consent_session.leader);
    memset(&consent_session, 0, sizeof consent_session);
    consent_session.leader.pidfd = -1;
    for (unsigned i = 0; i < CONSENT_SLOTS; i++)
        entry_reset(&consent_entries[i]);
    memset(consent_rates, 0, sizeof consent_rates);
    ca_init(&agentd_audit, way_audit_emit, WAUD_AGENT, "agentd");
}

static int32_t peer_pid(const way_peer_t *p)
{
    return p && p->proc ? (int32_t)p->pid : -1;
}

/* A silent denial is indistinguishable from a request that was never sent,
 * so a refused caller leaves a record naming who asked, for what, and
 * against which target. */
static void agentd_deny_consent(const char *verb, uint32_t target,
                                const way_peer_t *sender)
{
    char value[96];
    snprintf(value, sizeof value, "verb=%s target=%u sender_pid=%d", verb,
             target, peer_pid(sender));
    way_log("DENY %s target=%u sender_pid=%d: not the card's raiser or the "
            "nominated consent prompt", verb, target, peer_pid(sender));
    (void)ad_audit(CA_REFUSAL, WAUD_WARN, "agentd.consent.deny.unauthorized",
                   value, 0);
}

static int sender_has(const way_peer_t *sender, uint32_t right)
{
    uint32_t rights = 0;
    return sender && sender->proc &&
           way_rights_of(sender->pidfd, &rights) == 0 &&
           (rights & right) == right;
}

/* Only a holder of the nominate right may grant or revoke consent authority.
 * A NULL nominee revokes the grant; the nominator itself is not accepted as
 * the prompt.  Who the caller is comes from the kernel, never from the
 * message. */
int32_t consent_nominate(const way_peer_t *sender, const way_peer_t *nominee)
{
    int32_t result = 0;
    if (!sender_has(sender, WAY_SVC_RIGHT_NOMINATE)) {
        result = -13; /* -EACCES */
    } else if (nominee && (!nominee->proc || nominee->proc == sender->proc)) {
        result = -22; /* -EINVAL */
    } else {
        int held = -1;
        if (nominee && (held = way_proc_hold(nominee->pidfd)) < 0)
            return -5;
        proc_release(&consent_authority);
        if (nominee) {
            consent_authority.pid = nominee->pid;
            consent_authority.proc = nominee->proc;
            consent_authority.pidfd = held;
        }
    }
    if (result == 0) {
        char value[80];
        snprintf(value, sizeof value, "nominator_pid=%d authority_pid=%u",
                 peer_pid(sender), nominee ? nominee->pid : 0u);
        way_log("consent authority %s: pid=%u",
                nominee ? "nominated" : "revoked", nominee ? nominee->pid : 0u);
        (void)ad_audit(CA_RESULT, WAUD_INFO,
                       nominee ? "agentd.consent.nominate"
                               : "agentd.consent.revoke", value, 0);
    } else {
        agentd_deny_consent("CONSENT_NOMINATE", nominee ? nominee->pid : 0u,
                            sender);
    }
    return result;
}

static int consent_actor_allowed(const way_peer_t *sender)
{
    return consent_authority.proc != 0 && sender && sender->proc != 0 &&
           sender->proc == consent_authority.proc;
}

static consent_entry_t *consent_find(uint32_t task_id)
{
    for (unsigned i = 0; i < CONSENT_SLOTS; i++)
        if (consent_entries[i].used && consent_entries[i].task_id == task_id)
            return &consent_entries[i];
    return 0;
}

static uint32_t consent_remaining(const consent_entry_t *e, uint64_t now)
{
    if (e->state != CS_WAITING || now >= e->deadline_ms) return 0;
    uint64_t left = e->deadline_ms - now;
    return left > UINT32_MAX ? UINT32_MAX : (uint32_t)left;
}

static int consent_card_valid(const consent_raise_req_t *r)
{
    if (!r->card_len || r->card_len > CONSENT_CARD_MAX || !r->wait_ms)
        return 0;
    unsigned lines = 1, col = 0;
    for (unsigned i = 0; i < r->card_len; i++) {
        unsigned char c = (unsigned char)r->card[i];
        if (c == '\n') {
            if (!col || ++lines > 8) return 0;
            col = 0;
        } else {
            if (c < 0x20 || c > 0x7e || ++col > 76) return 0;
        }
    }
    return col != 0;
}

static int consent_admit(uint32_t uid, consent_entry_t **slot)
{
    unsigned waiting = 0;
    *slot = 0;
    for (unsigned i = 0; i < CONSENT_SLOTS; i++) {
        consent_entry_t *e = &consent_entries[i];
        if (!e->used) { if (!*slot) *slot = e; continue; }
        if (e->state != CS_WAITING) continue;
        waiting++;
        if (e->asker_uid == uid) return -16;
    }
    if (waiting >= CONSENT_MAX_WAITING || !*slot) return -28;
    return 0;
}

/* One active display session is accepted at a time, but a fresh serial must
 * not reset its user's prompt budget. A fourth card inside one minute would
 * let a denying user be trapped under a succession of system modals. */
static consent_rate_t *consent_rate_slot(uint32_t uid, uint64_t now)
{
    consent_rate_t *free_slot = 0;
    for (unsigned i = 0; i < 8; i++) {
        consent_rate_t *r = &consent_rates[i];
        if (r->used && r->uid == uid) return r;
        if (!r->used || (r->count && now >= r->marks[(r->next + 2) % 3] &&
                         now - r->marks[(r->next + 2) % 3] >= 60000u))
            if (!free_slot) free_slot = r;
    }
    return free_slot;
}

static int consent_rate_allowed(uint32_t uid, uint64_t now)
{
    consent_rate_t *r = consent_rate_slot(uid, now);
    if (!r) return 0;
    if (!r->used || r->uid != uid || r->count < 3) return 1;
    return now >= r->marks[r->next] && now - r->marks[r->next] >= 60000u;
}

static void consent_rate_charge(uint32_t uid, uint64_t now)
{
    consent_rate_t *r = consent_rate_slot(uid, now);
    if (!r) return; /* allowed() refuses a full table before the card exists */
    if (!r->used || r->uid != uid) {
        memset(r, 0, sizeof(*r));
        r->used = 1;
        r->uid = uid;
    }
    r->marks[r->next] = now;
    r->next = (r->next + 1) % 3;
    if (r->count < 3) r->count++;
}

static int consent_raiser_allowed(const consent_entry_t *e,
                                  const way_peer_t *sender)
{
    return sender && sender->proc != 0 && sender->proc == e->raiser.proc;
}

/* A decision the plane makes itself (withdraw, expire, abandon).  Its record
 * is written first (CA_INTENT); if refused nothing changes, the card stays
 * frozen (consent_frozen) and the next sweep tries again.  A refused ticket
 * change after the record is reported in its own result record. */
static int consent_decide(consent_entry_t *e, uint32_t state, uint64_t now,
                          const char *reason)
{
    char value[128];
    snprintf(value, sizeof(value), "corr=%u task=%u asker_pid=%u",
             e->corr, e->task_id, e->asker.pid);
    const char *key = state == CS_EXPIRED ? "agentd.consent.expire" :
                      state == CS_ABANDONED ? "agentd.consent.abandon" :
                                              "agentd.consent.withdraw";
    if (ad_audit(CA_INTENT, WAUD_WARN, key, value, 0) != CA_WRITTEN) {
        way_log("WARN consent %s held: corr=%u task=%u record refused; "
                "card frozen until it is written", reason, e->corr, e->task_id);
        return CONSENT_BEGIN_E_AGAIN;
    }
    int rc = e->state == CS_WAITING ? way_ticket_cancel(e->task_id)
                                    : way_ticket_close(e->task_id, 0, reason);
    e->state = state;
    e->decided_ms = now;
    if (rc != 0) {
        snprintf(value, sizeof(value), "corr=%u task=%u rc=%d", e->corr,
                 e->task_id, rc);
        (void)ad_audit(CA_RESULT, WAUD_WARN, "agentd.consent.task.result", value, 0);
    }
    way_log("consent %s: corr=%u task=%u rc=%d", reason, e->corr, e->task_id, rc);
    return 0;
}

/* The one completion path, for the runner's DONE (kind CONSENT_CLOSE_DONE)
 * and for the plane's own closes of a RUNNING card (LOST, EXPIRED).  The
 * terminal record is written first (CA_INTENT): refused, the card stays
 * RUNNING and -11 tells the runner to send DONE again (a close is retried by
 * the next sweep).  After the record the state changes even if the ticket
 * refuses its close; that refusal gets its own result record.
 * consent_fsm_done makes DONE idempotent: a repeat of the recorded DONE is
 * acknowledged, and the first DONE after a close by the plane is recorded
 * late. */
#define CONSENT_CLOSE_DONE    0
#define CONSENT_CLOSE_LOST    1
#define CONSENT_CLOSE_EXPIRED 2
static int32_t consent_complete(consent_entry_t *e, int32_t result,
                                uint64_t now, int32_t actor, int kind)
{
    char value[144];
    unsigned long long ran = now >= e->began_ms ? now - e->began_ms : 0;
    if (kind == CONSENT_CLOSE_DONE) {
        int32_t d = consent_fsm_done(e->state, (int)e->closed_by_agentd,
                                     (int)e->late_recorded, e->done_result, result);
        if (d == CONSENT_DONE_DUPLICATE) {
            way_log("consent done repeated: corr=%u task=%u result=%d "
                    "acknowledged", e->corr, e->task_id, result);
            return 0;
        }
        if (d == CONSENT_DONE_LATE) {
            snprintf(value, sizeof(value),
                     "corr=%u task=%u result=%d raiser_pid=%d closed=%d ran_ms=%llu",
                     e->corr, e->task_id, result, actor, e->done_result, ran);
            if (ad_audit(CA_INTENT, WAUD_WARN, "agentd.consent.done.late",
                         value, 0) != CA_WRITTEN)
                return CONSENT_BEGIN_E_AGAIN;
            e->late_recorded = 1;
            e->done_result = result;
            way_log("WARN consent done late: corr=%u task=%u result=%d "
                    "after the plane closed it", e->corr, e->task_id, result);
            return 0;
        }
        if (d != CONSENT_DONE_ACCEPT) return d;
    } else if (e->state != CS_RUNNING) {
        return CONSENT_BEGIN_E_INVAL;
    }
    const char *key = kind == CONSENT_CLOSE_DONE ? "agentd.consent.done" :
                      kind == CONSENT_CLOSE_LOST ? "agentd.consent.run.lost" :
                                                   "agentd.consent.run.expired";
    snprintf(value, sizeof(value),
             "corr=%u task=%u result=%d raiser_pid=%d ran_ms=%llu%s",
             e->corr, e->task_id, result, actor, ran,
             kind == CONSENT_CLOSE_DONE ? "" : " effect=unknown");
    if (ad_audit(CA_INTENT, kind == CONSENT_CLOSE_DONE ? WAUD_INFO : WAUD_WARN,
                 key, value, 0) != CA_WRITTEN) {
        way_log("WARN consent %s held: corr=%u task=%u record refused; "
                "card stays RUNNING", key + 15, e->corr, e->task_id);
        return CONSENT_BEGIN_E_AGAIN;
    }
    int trc = way_ticket_close(e->task_id, result == 0,
                               kind == CONSENT_CLOSE_DONE ? "consent action finished" :
                               kind == CONSENT_CLOSE_LOST ? "consent runner lost" :
                                                            "consent run expired");
    e->state = result == 0 ? CS_DONE_OK : CS_DONE_FAIL;
    e->decided_ms = now;
    e->done_result = result;
    e->closed_by_agentd = kind != CONSENT_CLOSE_DONE;
    if (trc != 0) {
        snprintf(value, sizeof(value), "corr=%u task=%u rc=%d", e->corr,
                 e->task_id, trc);
        (void)ad_audit(CA_RESULT, WAUD_WARN, "agentd.consent.task.result", value, 0);
    }
    if (kind == CONSENT_CLOSE_DONE)
        way_log("consent done: corr=%u task=%u result=%d", e->corr, e->task_id,
                result);
    else
        way_log("WARN consent run %s: corr=%u task=%u raiser_pid=%u "
                "effect=unknown",
                kind == CONSENT_CLOSE_LOST ? "lost" : "expired", e->corr,
                e->task_id, e->raiser.pid);
    return 0;
}

/* The decision consent_fsm_sweep makes for one card now.  The decision table
 * is in agentd_consent_fsm.h: a RUNNING card is never withdrawn or
 * abandoned. */
static consent_sweep_action_t consent_sweep_action(const consent_entry_t *e,
                                                   uint64_t now)
{
    int bound_live = 1, runner_alive = 1;
    /* Evaluated at decision time, not only in the pre-message sweep: any
     * of these can die between that sweep and the branch asking now. */
    if (e->state == CS_WAITING || e->state == CS_APPROVED)
        bound_live = consent_session.active &&
                     proc_live(&consent_session.leader) &&
                     e->session_serial == consent_session.serial &&
                     e->asker_uid == consent_session.uid &&
                     proc_live(&consent_authority) &&
                     proc_live(&e->asker);
    else if (e->state == CS_RUNNING)
        runner_alive = proc_live(&e->raiser);
    return consent_fsm_sweep(e->state, now, e->deadline_ms, e->approved_ms,
                             e->began_ms, e->decided_ms, bound_live,
                             runner_alive, (int)e->run_overdue);
}

/* A decision is due (its record was refused, or liveness changed after the
 * last sweep): no approval, no denial, no claim. */
static int consent_frozen(const consent_entry_t *e, uint64_t now)
{
    return consent_fsm_frozen(consent_sweep_action(e, now));
}

/* Apply the card's own due decision - withdraw, expire or abandon, as
 * consent_fsm_sweep names it now, mapped only by consent_fsm_due_state.
 * Every branch that ends a WAITING or APPROVED card for a reason it did not
 * choose itself calls this, so the terminal state and its record name the
 * real reason.  Returns 1 applied, 0 nothing due, or CONSENT_BEGIN_E_AGAIN
 * when the record was refused (the card stays frozen). */
static int consent_apply_due(consent_entry_t *e, uint64_t now)
{
    uint32_t st = consent_fsm_due_state(consent_sweep_action(e, now));
    if (!st) return 0;
    const char *reason = st == CS_WITHDRAWN ? "withdraw" :
                         st == CS_EXPIRED ? "expire" : "abandon";
    return consent_decide(e, st, now, reason) == 0 ? 1 : CONSENT_BEGIN_E_AGAIN;
}

/* Called before serving every message and by the housekeeping tick. */
static void consent_sweep(uint64_t now)
{
    if (consent_session.active && !proc_live(&consent_session.leader))
        consent_session.active = 0;
    for (unsigned i = 0; i < CONSENT_SLOTS; i++) {
        consent_entry_t *e = &consent_entries[i];
        if (!e->used) continue;
        switch (consent_sweep_action(e, now)) {
        case CONSENT_SWEEP_WITHDRAW:
        case CONSENT_SWEEP_EXPIRE:
        case CONSENT_SWEEP_ABANDON:
            (void)consent_apply_due(e, now);
            break;
        case CONSENT_SWEEP_RUN_OVERDUE: {
            char value[96];
            snprintf(value, sizeof(value), "corr=%u task=%u raiser_pid=%u",
                     e->corr, e->task_id, e->raiser.pid);
            /* An observation, not a change: written now or kept in order. */
            if (ad_audit(CA_RESULT, WAUD_WARN, "agentd.consent.run.overdue",
                         value, 0) != CA_COUNTED)
                e->run_overdue = 1;
            way_log("WARN consent run overdue: corr=%u task=%u raiser_pid=%u "
                    "recorded=%u", e->corr, e->task_id, e->raiser.pid,
                    e->run_overdue);
            break;
        }
        case CONSENT_SWEEP_RUN_LOST:
            (void)consent_complete(e, CONSENT_RESULT_RUNNER_LOST, now,
                                   (int32_t)e->raiser.pid, CONSENT_CLOSE_LOST);
            break;
        case CONSENT_SWEEP_RUN_EXPIRED:
            (void)consent_complete(e, CONSENT_RESULT_RUN_EXPIRED, now,
                                   (int32_t)e->raiser.pid, CONSENT_CLOSE_EXPIRED);
            break;
        case CONSENT_SWEEP_RECLAIM:
            entry_reset(e);
            break;
        case CONSENT_SWEEP_NONE:
            break;
        }
    }
}

void consent_plane_housekeep(void)
{
    uint64_t now = way_clock_ms();
    (void)ca_flush(&agentd_audit, now);
    consent_sweep(now);
}

/* AGENTD_CONSENT_BEGIN.  The single transition that lets an approved handler
 * run: APPROVED -> RUNNING, in this one message, after the sweep has applied
 * the grace.  The claimer must be the card's raiser, name its correlation,
 * and attach a reply handle the kernel reports as a live call from the
 * card's asker (that process and its uid: the asker's outstanding poll).
 * The claim record is written before the state changes; if it is refused
 * nothing is claimed. */
int32_t consent_begin(const consent_begin_req_t *r, const way_peer_t *sender,
                      const way_peer_t *asker, int ids,
                      consent_begin_extra_t *out)
{
    static const way_peer_t nobody = { 0, WAY_ID_NOBODY, WAY_ID_NOBODY, 0, -1 };
    consent_entry_t *e = consent_find(r->task_id);
    char value[160];
    if (!asker || ids != 0) asker = &nobody;
    if (!e) {
        /* the same answer as a foreign raiser (no task-id oracle), recorded */
        snprintf(value, sizeof(value), "task=%u rc=%d state=-1 raiser_pid=%d",
                 r->task_id, CONSENT_BEGIN_E_ACCES, peer_pid(sender));
        (void)ad_audit(CA_REFUSAL, WAUD_WARN, "agentd.consent.begin.refused",
                       value, 0);
        return CONSENT_BEGIN_E_ACCES;
    }
    if (!consent_raiser_allowed(e, sender)) {
        agentd_deny_consent("CONSENT_BEGIN", r->task_id, sender);
        return CONSENT_BEGIN_E_ACCES;
    }
    int identity_ok = r->corr == e->corr && ids == 0 && asker->proc != 0 &&
                      asker->proc == e->asker.proc && asker->uid == e->asker_uid;
    uint64_t now = way_clock_ms();
    uint32_t before = e->state;
    int32_t rc = consent_fsm_claim(e->state, now, e->approved_ms, identity_ok);
    if (rc == 0 && consent_frozen(e, now))
        rc = CONSENT_BEGIN_E_CANCELED; /* a due withdraw/abandon is unrecorded */
    if (rc == 0) {
        snprintf(value, sizeof(value),
                 "corr=%u task=%u raiser_pid=%d asker_pid=%u asker_uid=%u approved_ms=%llu",
                 e->corr, e->task_id, peer_pid(sender), asker->pid, asker->uid,
                 (unsigned long long)(now - e->approved_ms));
        if (ad_audit(CA_INTENT, WAUD_INFO, "agentd.consent.begin", value,
                     0) != CA_WRITTEN) {
            rc = CONSENT_BEGIN_E_AGAIN; /* no unaudited claim */
        } else {
#ifdef WAY_KERNEL
            /* Claim is the session veto. The executor still MUST redeem the
             * requester's token after this claim, immediately before acting. */
            int redeemed = way_kernel_approved(e->task_id);
#else
            int redeemed = way_ticket_redeem(e->task_id);
#endif
            if (redeemed == 0) {
                e->state = CS_RUNNING;
                e->began_ms = now;
                e->run_overdue = 0;
                out->state = e->state;
                out->corr = e->corr;
                out->run_ms = CONSENT_RUN_MAX_MS;
                way_log("consent begin: corr=%u task=%u raiser_pid=%d "
                        "asker_pid=%u", e->corr, e->task_id, peer_pid(sender),
                        asker->pid);
                return 0;
            }
            /* The ticket has the last word.  The record above is the intent;
             * this one says it did not happen, so nothing was claimed. */
            snprintf(value, sizeof(value), "corr=%u task=%u rc=%d", e->corr,
                     e->task_id, redeemed);
            (void)ad_audit(CA_RESULT, WAUD_WARN, "agentd.consent.begin.result",
                           value, 0);
            rc = CONSENT_BEGIN_E_CANCELED;
        }
    } else if (before == CS_APPROVED && rc == CONSENT_BEGIN_E_CANCELED) {
        /* The approval lapsed, or a withdraw became due after the
         * pre-message sweep: record the card's own due decision, never a
         * reason chosen here. */
        (void)consent_apply_due(e, now);
    }
    snprintf(value, sizeof(value),
             "corr=%u task=%u rc=%d state=%u raiser_pid=%d asker_ids=%d asker_pid=%u asker_uid=%u claimed_corr=%u",
             e->corr, e->task_id, rc, before, peer_pid(sender), ids, asker->pid,
             asker->uid, r->corr);
    (void)ad_audit(CA_REFUSAL, WAUD_WARN, "agentd.consent.begin.refused",
                   value, 0);
    way_log("consent claim refused: corr=%u task=%u rc=%d state=%u", e->corr,
            e->task_id, rc, before);
    return rc;
}

int32_t consent_done(const consent_done_req_t *req, const way_peer_t *sender)
{
    char value[112];
    consent_entry_t *e = consent_find(req->task_id);
    if (e && !consent_raiser_allowed(e, sender)) {
        agentd_deny_consent("CONSENT_DONE", req->task_id, sender);
        return -13;
    }
    int32_t rc = e ? consent_complete(e, req->result, way_clock_ms(),
                                      peer_pid(sender), CONSENT_CLOSE_DONE)
                   : -13;
    if (rc == 0 || rc == CONSENT_BEGIN_E_AGAIN) {
        if (rc)
            way_log("WARN consent done not recorded: corr=%u task=%u rc=%d; "
                    "the runner resends it", e->corr, e->task_id, rc);
        return rc;
    }
    snprintf(value, sizeof(value), "corr=%u task=%u rc=%d state=%d result=%d raiser_pid=%d",
             e ? e->corr : 0, req->task_id, rc, e ? (int)e->state : -1,
             req->result, peer_pid(sender));
    (void)ad_audit(CA_REFUSAL, WAUD_WARN, "agentd.consent.done.refused", value, 0);
    way_log("consent done refused: corr=%u task=%u state=%d rc=%d",
            e ? e->corr : 0, req->task_id, e ? (int)e->state : -1, rc);
    return rc;
}

/* TASK_APPROVE of a consent card, from the nominated prompt. */
static int32_t consent_approve(consent_entry_t *ce, const way_peer_t *actor)
{
    int32_t result = -13;
    int32_t actor_pid = peer_pid(actor);
    uint64_t now = way_clock_ms();
    if (!consent_actor_allowed(actor)) {
        agentd_deny_consent("TASK_APPROVE", ce->task_id, actor);
    } else if (ce->state != CS_WAITING) {
        result = -22;
    } else if (now >= ce->deadline_ms) {
        consent_sweep(now);
        result = -110;
    } else if (consent_frozen(ce, now)) {
        /* a withdraw is due: apply it; never approve past it */
        result = consent_apply_due(ce, now) == 1 ? -22 : CONSENT_BEGIN_E_AGAIN;
    } else {
        char value[96];
        snprintf(value, sizeof(value), "corr=%u task=%u actor_pid=%d",
                 ce->corr, ce->task_id, actor_pid);
        if (ad_audit(CA_INTENT, WAUD_INFO, "agentd.consent.approve", value,
                     0) != CA_WRITTEN) {
            result = -11; /* no unaudited approval */
        } else {
#ifdef WAY_KERNEL
            result = way_kernel_answer(ce->task_id, actor->pidfd, 1);
#else
            result = way_ticket_approve(ce->task_id);
#endif
            if (result == 0) {
                ce->state = CS_APPROVED;
                ce->approved_ms = way_clock_ms();
            }
            /* The record before the ticket call is the fail-closed intent.
             * Add the actual result so a refused approval cannot be mistaken
             * for an effective one on replay (kept in order). */
            char decided[112];
            snprintf(decided, sizeof decided,
                     "corr=%u task=%u actor_pid=%d result=%d",
                     ce->corr, ce->task_id, actor_pid, result);
            (void)ad_audit(CA_RESULT, result == 0 ? WAUD_INFO : WAUD_WARN,
                           "agentd.consent.approve.result", decided, 0);
        }
    }
    way_log("consent approve: corr=%u task=%u actor_pid=%d result=%d",
            ce->corr, ce->task_id, actor_pid, result);
    return result;
}

/* TASK_REJECT of a consent card: the deny is recorded before the ticket is
 * rejected, and its result after. */
static int32_t consent_deny(consent_entry_t *ce, const way_peer_t *actor)
{
    int32_t result = -13;
    int32_t actor_pid = peer_pid(actor);
    uint64_t now = way_clock_ms();
    if (!consent_actor_allowed(actor)) {
        agentd_deny_consent("TASK_REJECT", ce->task_id, actor);
    } else if (ce->state != CS_WAITING) {
        result = -22;
    } else if (now >= ce->deadline_ms) {
        consent_sweep(now);
        result = -110;
    } else if (consent_frozen(ce, now)) {
        /* a withdraw is due: apply it rather than record a deny */
        result = consent_apply_due(ce, now) == 1 ? -22 : CONSENT_BEGIN_E_AGAIN;
    } else {
        char value[96];
        snprintf(value, sizeof(value), "corr=%u task=%u actor_pid=%d",
                 ce->corr, ce->task_id, actor_pid);
        if (ad_audit(CA_INTENT, WAUD_INFO, "agentd.consent.deny", value,
                     0) != CA_WRITTEN) {
            result = -11;
        } else {
#ifdef WAY_KERNEL
            result = way_kernel_answer(ce->task_id, actor->pidfd, 2);
#else
            result = way_ticket_reject(ce->task_id);
#endif
            if (result == 0) {
                ce->state = CS_DENIED;
                ce->decided_ms = now;
            }
            snprintf(value, sizeof(value), "corr=%u task=%u actor_pid=%d result=%d",
                     ce->corr, ce->task_id, actor_pid, result);
            (void)ad_audit(CA_RESULT, result == 0 ? WAUD_INFO : WAUD_WARN,
                           "agentd.consent.deny.result", value, 0);
        }
    }
    way_log("consent deny: corr=%u task=%u actor_pid=%d result=%d",
            ce->corr, ce->task_id, actor_pid, result);
    return result;
}

/* The task verbs reach only consent cards here.  An unknown id gets the
 * answer a stranger gets, so the verbs are no oracle over task ids. */
int32_t consent_task_approve(uint32_t task_id, const way_peer_t *sender)
{
    consent_entry_t *ce = consent_find(task_id);
    if (!ce) {
        agentd_deny_consent("TASK_APPROVE", task_id, sender);
        return -13;
    }
    return consent_approve(ce, sender);
}

int32_t consent_task_reject(uint32_t task_id, const way_peer_t *sender)
{
    consent_entry_t *ce = consent_find(task_id);
    if (!ce) {
        agentd_deny_consent("TASK_REJECT", task_id, sender);
        return -13;
    }
    return consent_deny(ce, sender);
}

/* A card is ended by its decision, its deadline or its bound processes,
 * never by a cancel. */
int32_t consent_task_cancel(uint32_t task_id, const way_peer_t *sender)
{
    agentd_deny_consent("TASK_CANCEL", task_id, sender);
    return -13;
}

/* The text of the card's "Args: " line, for the ticket. */
static void card_args(const char *card, uint32_t len, const char **args,
                      uint32_t *args_len)
{
    static const char tag[] = "\nArgs: ";
    *args = card;
    *args_len = len;
    for (uint32_t i = 0; i + sizeof tag - 1 <= len; i++) {
        if (memcmp(card + i, tag, sizeof tag - 1) != 0)
            continue;
        uint32_t start = i + (uint32_t)sizeof tag - 1, end = start;
        while (end < len && card[end] != '\n')
            end++;
        *args = card + start;
        *args_len = end - start;
        return;
    }
}

int32_t consent_raise(const consent_raise_req_t *r, const way_peer_t *raiser,
                      const way_peer_t *asker, int asker_ids,
                      consent_raise_extra_t *extra)
{
    static const way_peer_t nobody = { 0, WAY_ID_NOBODY, WAY_ID_NOBODY, 0, -1 };
    consent_entry_t *slot = 0;
    uint64_t now = way_clock_ms();
    if (!raiser || !raiser->proc)
        return -13;
    /* Only an agent service raises cards. */
    if (!sender_has(raiser, WAY_SVC_RIGHT_AGENT)) {
        char value[96];
        snprintf(value, sizeof(value), "verb=CONSENT_RAISE sender_pid=%d required=0x%x",
                 peer_pid(raiser), WAY_SVC_RIGHT_AGENT);
        way_log("DENY CONSENT_RAISE sender_pid=%d: lacks the agent right",
                peer_pid(raiser));
        (void)ad_audit(CA_REFUSAL, WAUD_WARN,
                       "agentd.capability.deny.unauthorized", value, 0);
        return -13;
    }
    /* The producer must attach a still-live reply handle of the original
     * asker.  The kernel's word about that handle binds process and uid
     * together; neither comes from the producer's asserted payload.  A handle
     * of a call that has ended names nobody, and a producer's own handle
     * cannot impersonate another uid. */
    if (!asker || asker_ids != 0) asker = &nobody;
    if (asker_ids != 0 || !asker->proc ||
#ifndef WAY_KERNEL
        r->reserved != 0 ||
#endif
        asker->pid != r->asker_pid || asker->uid != r->asker_uid) {
        char denied[160];
        snprintf(denied, sizeof denied,
                 "raiser_pid=%u claimed_pid=%u claimed_uid=%u ids_rc=%d actual_pid=%u actual_uid=%u",
                 raiser->pid, r->asker_pid, r->asker_uid, asker_ids,
                 asker->pid, asker->uid);
        (void)ad_audit(CA_REFUSAL, WAUD_WARN, "agentd.consent.deny.identity",
                       denied, 0);
        return -13;
    }
    if (!consent_card_valid(r)) return -22;
    if (!consent_session.active || consent_session.uid != asker->uid ||
        !proc_live(&consent_session.leader) || !way_proc_alive(asker->pidfd))
        return -6;
    if (!proc_live(&consent_authority))
        return -19;
    int admit = consent_admit(asker->uid, &slot);
    if (admit != 0) return admit;
    if (!consent_rate_allowed(asker->uid, now)) return -11;

    int asker_fd = way_proc_hold(asker->pidfd);
    int raiser_fd = asker_fd >= 0 ? way_proc_hold(raiser->pidfd) : -1;
    if (asker_fd < 0 || raiser_fd < 0) {
        if (asker_fd >= 0) way_proc_drop(asker_fd);
        return -5;
    }

    uint32_t wait_ms = r->wait_ms > CONSENT_WAIT_MS_MAX
                     ? CONSENT_WAIT_MS_MAX : r->wait_ms;
    char value[128];
    snprintf(value, sizeof(value),
             "asker_uid=%u asker_pid=%u raiser_pid=%u wait_ms=%u session=%llu",
             asker->uid, asker->pid, raiser->pid, wait_ms,
             (unsigned long long)consent_session.serial);
    int64_t corr = -1;
    int64_t task_id = -11;
    if (ad_audit(CA_INTENT, WAUD_INFO, "agentd.consent.raise", value,
                 &corr) == CA_WRITTEN && corr > 0) {
        consent_card_info_t info;
        way_ticket_req_t ticket = { .verb = "", .requester = asker->pidfd,
                                    .requester_uid = asker->uid,
                                    .wait_ms = wait_ms };
        memset(&info, 0, sizeof info);
        /* a structured card binds its verb and argument line; any other
         * card binds its whole text */
        if (consent_card_inspect(r->card, r->card_len, &info) == 1) {
            ticket.verb = info.verb;
            card_args(r->card, r->card_len, &ticket.args, &ticket.args_len);
        } else {
            ticket.args = r->card;
            ticket.args_len = r->card_len;
        }
#ifdef WAY_KERNEL
        struct way_consent_request request;
        int valid = way_kernel_request(&request, ticket.verb, info.tier,
                                       ticket.args, ticket.args_len);
        if (!valid) valid = way_kernel_validate(r->reserved, asker, &request);
        task_id = valid ? valid : (int64_t)r->reserved;
#else
        task_id = way_ticket_create(&ticket);
#endif
        if (task_id <= 0 || task_id > INT32_MAX) task_id = -5;
    }
    if (task_id <= 0) {
        way_proc_drop(asker_fd);
        way_proc_drop(raiser_fd);
        return (int32_t)task_id;
    }

    entry_reset(slot);
    slot->used = 1;
    slot->task_id = (uint32_t)task_id;
    slot->corr = (uint32_t)corr;
    slot->raiser.pid = raiser->pid;
    slot->raiser.proc = raiser->proc;
    slot->raiser.pidfd = raiser_fd;
    slot->asker.pid = asker->pid;
    slot->asker.proc = asker->proc;
    slot->asker.pidfd = asker_fd;
    slot->asker_uid = asker->uid;
    slot->state = CS_WAITING;
    slot->session_serial = consent_session.serial;
    slot->deadline_ms = now + wait_ms;
    slot->card_len = r->card_len;
    memcpy(slot->card, r->card, r->card_len);
    consent_rate_charge(asker->uid, now);
    extra->corr = slot->corr;
    extra->granted_wait_ms = wait_ms;
    way_log("consent raise: corr=%u task=%u asker_uid=%u asker_pid=%u "
            "raiser_pid=%u wait_ms=%u", slot->corr, slot->task_id,
            slot->asker_uid, slot->asker.pid, slot->raiser.pid, wait_ms);
    return (int32_t)task_id;
}

/* The nominee receives a card only for the active display session.  The
 * first offer of a card is recorded before it is answered. */
int32_t consent_next(const way_peer_t *sender, uint32_t after,
                     consent_next_extra_t *out)
{
    if (!consent_actor_allowed(sender)) {
        agentd_deny_consent("CONSENT_NEXT", 0, sender);
        return -13;
    }
    if (!consent_session.active)
        return -22;
    for (unsigned i = 0; i < CONSENT_SLOTS; i++) {
        consent_entry_t *e = &consent_entries[i];
        if (!e->used || e->state != CS_WAITING ||
            e->task_id <= after ||
            e->session_serial != consent_session.serial ||
            e->asker_uid != consent_session.uid)
            continue;
        if (!e->offered) {
            char value[96];
            snprintf(value, sizeof(value), "corr=%u task=%u nominee_pid=%d",
                     e->corr, e->task_id, peer_pid(sender));
            if (ad_audit(CA_INTENT, WAUD_INFO, "agentd.consent.offered",
                         value, 0) != CA_WRITTEN)
                return -11;
#ifdef WAY_KERNEL
            int shown = way_kernel_show(e->task_id);
            if (shown) return shown;
#endif
            e->offered = 1;
        }
        memset(out, 0, sizeof(*out));
        out->task_id = e->task_id;
        out->corr = e->corr;
        out->asker_uid = e->asker_uid;
        out->asker_pid = e->asker.pid;
        out->remaining_ms = consent_remaining(e, way_clock_ms());
        out->card_len = e->card_len;
        memcpy(out->card, e->card, e->card_len);
        for (unsigned j = 0; j < CONSENT_SLOTS; j++)
            if (consent_entries[j].used &&
                consent_entries[j].state == CS_WAITING &&
                consent_entries[j].asker_uid == consent_session.uid)
                out->waiting_total++;
        return 0;
    }
    return 1; /* no waiting entry */
}

int32_t consent_poll(const way_peer_t *sender, uint32_t task_id,
                     consent_poll_extra_t *out)
{
    consent_entry_t *e = consent_find(task_id);
    /* unknown ids do not expose a task oracle */
    if (!e)
        return -13;
    if (!consent_raiser_allowed(e, sender)) {
        agentd_deny_consent("CONSENT_POLL", task_id, sender);
        return -13;
    }
#ifdef WAY_KERNEL
    if (e->state == CS_WAITING) {
        int state = way_kernel_state(task_id);
        if (state == WAY_CONSENT_APPROVED || state == WAY_CONSENT_DENIED) {
            char value[128];
            snprintf(value, sizeof value,
                     "corr=%u task=%u kernel_state=%d effect=none",
                     e->corr, e->task_id, state);
            /* The plane did not accept an answer from its nominee. A direct
             * kernel answer must end the request, never authorize a handler.
             * Record that discrepancy before returning a terminal state. */
            if (ad_audit(CA_INTENT, WAUD_WARN,
                         "agentd.consent.foreign_answer", value, 0) == CA_WRITTEN) {
                e->state = CS_WITHDRAWN;
                e->decided_ms = way_clock_ms();
                way_log("WARN consent foreign answer: %s", value);
            }
        }
    }
#endif
    out->state = e->state;
    out->remaining_ms = consent_remaining(e, way_clock_ms());
    out->corr = e->corr;
    return 0;
}

/* Session announcements come from a holder of the session right: this is a
 * live display-session boundary, not a uid any caller may supply. */
int32_t consent_session_update(const way_peer_t *sender,
                               const agentd_session_update_t *req,
                               const way_peer_t *leader)
{
    int32_t result = -22;
    int changed = 0;
    if (!sender_has(sender, WAY_SVC_RIGHT_SESSION)) {
        agentd_deny_consent("SESSION_UPDATE", req->uid, sender);
        return -13;
    }
    if (req->active == 1 && req->serial && leader && leader->proc &&
        way_proc_alive(leader->pidfd)) {
        int held = way_proc_hold(leader->pidfd);
        if (held < 0)
            return -5;
        changed = !consent_session.active ||
                  consent_session.uid != req->uid ||
                  consent_session.leader.proc != leader->proc ||
                  consent_session.serial != req->serial;
        proc_release(&consent_session.leader);
        consent_session.active = 1;
        consent_session.uid = req->uid;
        consent_session.leader.pid = leader->pid;
        consent_session.leader.proc = leader->proc;
        consent_session.leader.pidfd = held;
        consent_session.announcer_pid = sender->pid;
        consent_session.serial = req->serial;
        consent_sweep(way_clock_ms());
        result = 0;
    } else if (req->active == 0 && req->serial &&
               req->serial == consent_session.serial) {
        changed = (int)consent_session.active;
        consent_session.active = 0;
        consent_sweep(way_clock_ms());
        result = 0;
    }
    if (result == 0 && changed)
        way_log("session %s: uid=%u serial=%llu",
                consent_session.active ? "active" : "ended",
                consent_session.uid,
                (unsigned long long)consent_session.serial);
    return result;
}

/* ---- the wire ---------------------------------------------------------- */

static uint32_t put_status(uint8_t *reply, int32_t status)
{
    memcpy(reply, &status, 4);
    return 4;
}

uint32_t consent_plane_serve(const way_msg_t *msg, uint8_t *reply,
                             uint32_t reply_cap)
{
    const uint8_t *buf = msg->data;
    uint32_t len = msg->len;
    const way_peer_t *sender = &msg->sender;
    int32_t type, result;
    uint32_t arg = 0;

    consent_plane_housekeep();
    if (reply_cap < 256u)
        return 0;
    if (len < 4)
        return put_status(reply, -22);
    memcpy(&type, buf, 4);
    if (len >= 8)
        memcpy(&arg, buf + 4, 4);

    switch (type) {
    case AGENTD_TASK_CANCEL:
        return put_status(reply, len < 8 ? -1 : consent_task_cancel(arg, sender));
    case AGENTD_TASK_APPROVE:
        return put_status(reply, len < 8 ? -1 : consent_task_approve(arg, sender));
    case AGENTD_TASK_REJECT:
        return put_status(reply, len < 8 ? -1 : consent_task_reject(arg, sender));

    case AGENTD_CONSENT_NOMINATE: {
        way_peer_t nominee;
        if (len < 8)
            return put_status(reply, -22);
        if (arg == 0)
            return put_status(reply, consent_nominate(sender, NULL));
        /* the pid in the message only labels the attached process */
        if (way_proc_of_pidfd(msg->attached, &nominee) != 0)
            return put_status(reply, -22);
        result = nominee.pid == arg ? consent_nominate(sender, &nominee) : -22;
        way_peer_close(&nominee);
        return put_status(reply, result);
    }

    case AGENTD_SESSION_UPDATE: {
        agentd_session_update_t req;
        way_peer_t leader;
        if (len != 4 + sizeof req)
            return put_status(reply, -13);
        memcpy(&req, buf + 4, sizeof req);
        int have = way_proc_of_pidfd(msg->attached, &leader) == 0;
        if (have && leader.pid != req.leader_pid) {
            way_peer_close(&leader);
            have = 0;
        }
        result = consent_session_update(sender, &req, have ? &leader : NULL);
        if (have)
            way_peer_close(&leader);
        return put_status(reply, result);
    }

    case AGENTD_CONSENT_RAISE: {
        consent_raise_req_t req;
        consent_raise_extra_t extra = {0};
        way_peer_t asker;
        result = -22;
        if (len == 4 + sizeof req) {
            memcpy(&req, buf + 4, sizeof req);
            int ids = way_handle_owner(msg->attached, &asker);
            result = consent_raise(&req, sender, &asker, ids, &extra);
            way_peer_close(&asker);
        } else if (!sender_has(sender, WAY_SVC_RIGHT_AGENT)) {
            result = -13;
        }
        if (result > 0) {
            memcpy(reply + 4, &extra, sizeof extra);
            return put_status(reply, result) + (uint32_t)sizeof extra;
        }
        way_log("consent raise refused: rc=%d", result);
        return put_status(reply, result);
    }

    case AGENTD_CONSENT_NEXT: {
        consent_next_extra_t out;
        if (len != 8) {
            if (!consent_actor_allowed(sender))
                agentd_deny_consent("CONSENT_NEXT", 0, sender);
            return put_status(reply, consent_actor_allowed(sender) ? -22 : -13);
        }
        result = consent_next(sender, arg, &out);
        if (result != 0)
            return put_status(reply, result);
        memcpy(reply + 4, &out, sizeof out);
        return put_status(reply, 0) + (uint32_t)sizeof out;
    }

    case AGENTD_CONSENT_POLL: {
        consent_poll_extra_t out;
        if (len != 8)
            return put_status(reply, -22);
        result = consent_poll(sender, arg, &out);
        if (result != 0)
            return put_status(reply, result);
        memcpy(reply + 4, &out, sizeof out);
        return put_status(reply, 0) + (uint32_t)sizeof out;
    }

    case AGENTD_CONSENT_DONE: {
        /* only a claimed (RUNNING) card finishes; a repeat is acknowledged;
         * an unclaimed APPROVED card ran nothing (-22) */
        consent_done_req_t req;
        if (len != 4 + sizeof req) {
            char value[64];
            snprintf(value, sizeof value, "len=%u rc=%d raiser_pid=%d", len,
                     -22, peer_pid(sender));
            (void)ad_audit(CA_REFUSAL, WAUD_WARN, "agentd.consent.done.refused",
                           value, 0);
            return put_status(reply, -22);
        }
        memcpy(&req, buf + 4, sizeof req);
        return put_status(reply, consent_done(&req, sender));
    }

    case AGENTD_CONSENT_BEGIN: {
        consent_begin_req_t req;
        consent_begin_extra_t out;
        way_peer_t asker = { 0, WAY_ID_NOBODY, WAY_ID_NOBODY, 0, -1 };
        memset(&out, 0, sizeof out);
        if (len != 4 + sizeof req) {
            char value[64];
            snprintf(value, sizeof value, "len=%u rc=%d raiser_pid=%d", len,
                     CONSENT_BEGIN_E_INVAL, peer_pid(sender));
            (void)ad_audit(CA_REFUSAL, WAUD_WARN, "agentd.consent.begin.refused",
                           value, 0);
            return put_status(reply, CONSENT_BEGIN_E_INVAL);
        }
        memcpy(&req, buf + 4, sizeof req);
        int ids = req.reserved == 0 ? way_handle_owner(msg->attached, &asker)
                                    : -22;
        result = consent_begin(&req, sender, &asker, ids, &out);
        way_peer_close(&asker);
        if (result != 0)
            return put_status(reply, result);
        memcpy(reply + 4, &out, sizeof out);
        return put_status(reply, 0) + (uint32_t)sizeof out;
    }

    default:
        return put_status(reply, -1);
    }
}
