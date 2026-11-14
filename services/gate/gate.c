/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * wayagent: the agent action gate.
 *
 * Origin: userland/servers/wayagent/agent.c of the old WayOS tree at commit
 * a581659e: the request responders (lines 206-293, 1774-1853, 3794-3962), the
 * policy gate and consent slots (2189-2704), the requester rules, authority
 * audit and execution seam (2706-3015) and the consent claim and poll
 * (3187-3383).
 *
 * Authority model, unchanged: the gate is an explicit broker.  A handler runs
 * in this process, so it may use this process's rights only when its registry
 * row opts in, and what an ordinary requester may borrow is bounded below.
 * Who the requester is comes from the kernel's word about the connection the
 * request arrived on, and is asked again while the request is in hand.
 *
 * What changed, and why:
 *   - The requester is compared by way_peer_t.proc and uid where the old code
 *     compared pid and uid, and "the reply port is still live" became "the
 *     caller is still waiting on its connection".
 *   - service.restart is asked for by a direct DISPATCH.  The old tree raised
 *     its card only from the natural-language route ("restart <name>"), which
 *     is not carried; the card, the claim and the exact-argument binding are
 *     the old ones, and the request must now also carry a risk budget that
 *     covers SYSTEM.
 *   - Rights, policy and the read check for another process go through
 *     way_rights.h; audit records through way_audit.h.
 *   - The desktop notification that accompanied an OBSERVE verb is not
 *     carried: there is no notification service to post to yet.  The audit
 *     record that every OBSERVE verb leaves before it runs is.
 *   - Requester rules for verbs whose handlers are not carried (the scratch
 *     file rules of fs.write and fs.mkdir, the requester-scoped signal of
 *     proc.kill) are not here; those verbs refuse until they are.
 */
#include "gate.h"
#include "verb_registry.h"
#include "wayagent.h"
#include "wayagent_setup.h"
#include "../compat/way_audit.h"
#include "../compat/way_proc.h"
#ifdef WAY_KERNEL
#include "../compat/way_kernel.h"
#endif
#include "../compat/way_rights.h"
#include "../consent/agentd_consent.h"
#include "../consent/consent_audit.h"
#include "../consent/consent_card.h"
#include "../consent/consent_done_retry.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int s_strlen(const char *s) { int n = 0; while (s && s[n]) n++; return n; }
static void s_strncpy(char *dst, const char *src, unsigned long n)
{
    unsigned long i = 0;
    if (!n) return;
    while (src && src[i] && i + 1 < n) { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}
static int s_streq(const char *a, const char *b)
{
    return a && b && strcmp(a, b) == 0;
}

/* The request in hand, and NULL when a handler runs with no request taken
 * off the endpoint. */
static const way_msg_t *s_request;
static int32_t s_current_requester_pid = -1;
/* Set only while dispatching a received request.  Work the daemon starts by
 * itself runs on its own authority and has no accountable asker. */
static int s_serving_request;
/* Every OBSERVE verb leaves its own skip record; later verbs of one request
 * name the first record as their batch. */
static uint32_t s_observe_batch_corr;

static uint32_t s_consent_wait_ms = CONSENT_WAIT_MS_MAX;
static char s_setup_file[256];

/* The decision is bound to the original kernel-observed process and uid.  An
 * action is consumed only inside a later call from that same live asker, so
 * the requester rules can ask about a fresh connection immediately before
 * use. */
#define WA_CONSENT_PENDING_MAX 4u
#define WA_CONSENT_KEEP_MS 60000u
/* Askers poll every 500 ms; one silent this long has stopped asking, so its
 * decided card may be closed without it. A live asker hears its own outcome. */
#define WA_CONSENT_POLL_GRACE_MS 5000u
typedef struct {
    uint32_t task_id, corr, asker_pid, asker_uid, wait_ms;
    uint64_t asker_proc;
    uint64_t raised_ms, finished_ms, polled_ms;
    int used, finished, executed;
    /* a DONE the consent plane has not acknowledged yet */
    int done_pending;
    int32_t done_result;
    uint32_t done_tries;
    uint64_t done_since, done_next_ms;
    int32_t final_status;
    wa_verb_entry_t entry;
    uint32_t budget, provenance, arg_len;
    uint8_t risk_class;
    char verb[VERB_NAME_MAX];
    char arg[WAYAGENT_ARG_MAX + 1u];
    char final_text[WAYAGENT_OUTPUT_INLINE];
} wa_consent_pending_t;
static wa_consent_pending_t s_consent_pending[WA_CONSENT_PENDING_MAX];
static wa_consent_pending_t *s_consent_executing;
/* The direct-request probe runs every gate before raising a card, without
 * calling a handler. The one approved poll later runs the ordinary seam. */
static int s_consent_preflight;
static int s_consent_preflight_passed;

/* The gate's consent records report outcomes the plane already recorded
 * (claim refusal, effect, settle, DONE delivery), so they are CA_RESULT:
 * written now, or kept in order and written by the once-a-second sweep. */
static ca_state_t wa_audit;
static void wa_audit_result(uint32_t severity, const char *key, const char *val)
{
    if (!wa_audit.emit) ca_init(&wa_audit, way_audit_emit, WAUD_AGENT, "wayagent");
    (void)ca_emit(&wa_audit, way_clock_ms(), CA_RESULT, severity, key, val, 0);
}

void wayagent_gate_init(uint32_t consent_wait_ms, const char *setup_file)
{
    s_consent_wait_ms = consent_wait_ms ? consent_wait_ms : CONSENT_WAIT_MS_MAX;
    s_strncpy(s_setup_file, setup_file ? setup_file : "", sizeof s_setup_file);
    memset(s_consent_pending, 0, sizeof s_consent_pending);
    s_consent_executing = 0;
    ca_init(&wa_audit, way_audit_emit, WAUD_AGENT, "wayagent");
}

/* Read the owner's answers at the execution boundary, every time: an answer
 * given a moment ago counts for the next verb. */
static uint32_t wa_setup_answers(void)
{
    char record[256];
    wa_setup_scan_t scan = {0, WA_SETUP_AI_DISABLED | WA_SETUP_AGENTS_DISABLED, 0};
    if (!s_setup_file[0]) return 0;
    int fd = open(s_setup_file, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return 0;
    for (;;) {
        ssize_t n = read(fd, record, sizeof(record));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        wa_setup_scan_bytes(&scan, record, (size_t)n);
        if (scan.flags == (WA_SETUP_AI_DISABLED | WA_SETUP_AGENTS_DISABLED))
            break;
    }
    close(fd);
    return wa_setup_scan_finish(&scan);
}

/* Risk-budget the caller advertises in hdr->flags. Bottom 4 bits;
 * everything else reserved. 0 = observe-only, 3 = destructive ok. */
static uint32_t hdr_risk_budget(const wayagent_hdr_t *h)
{
    return (h->flags & 0xFu);
}

/* One record per dispatch decision, with semantic meaning (who asked for
 * which verb, and how it ended) rather than a raw operation.  Returns the
 * record's sequence number on the chain, or 0 when it was not written. */
static uint32_t audit_emit(uint32_t req_id, const char *verb,
                            int32_t status, uint32_t risk_class,
                            uint32_t budget, uint32_t arg_h)
{
    char val[160];
    snprintf(val, sizeof(val),
             "req=%u verb=%s status=%d risk=%u budget=%u provenance=BUILTIN "
             "arg_h=%lx",
             req_id, verb, status, risk_class, budget,
             (unsigned long)arg_h);
    int seq = way_audit_emit(WAUD_AGENT,
                             status == 0 ? WAUD_INFO : WAUD_WARN,
                             "verb.dispatch", val);
    return seq > 0 ? (uint32_t)seq : 0;
}

/* fnv1a32 for audit hashing of arg payload. */
static uint32_t fnv1a32(const void *p, uint32_t len)
{
    uint32_t h = 2166136261u;
    const uint8_t *b = p;
    for (uint32_t i = 0; i < len; i++) {
        h ^= b[i];
        h *= 16777619u;
    }
    return h;
}

static void fill_resp_hdr(wayagent_hdr_t *out,
                           const wayagent_hdr_t *req, uint16_t type)
{
    out->version  = WAYAGENT_VERSION;
    out->type     = type;
    out->req_id   = req->req_id;
    out->flags    = 0;
    out->reserved = WAYAGENT_PROVENANCE_BUILTIN;
}

int wayagent_effective_rights(uint32_t *out_rights)
{
    if (!out_rights) return -1;
    /* This describes this process - the effective agent that will execute
     * the handler - not the requester.  Lookup failure is a denial, never
     * invented all-bits access. */
    if (way_rights_self(out_rights) != 0) {
        *out_rights = 0;
        return -1;
    }
    return 0;
}

int wayagent_service_name_ok(const char *name, uint32_t len)
{
    if (!name || len == 0u || len > 20u) return 0;
    for (uint32_t k = 0; k < len; k++) {
        char c = name[k];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

/* The kernel's word on who is waiting in the request in hand, while that
 * caller still waits.  *out borrows the request's process descriptor. */
static int wa_asker(way_peer_t *out)
{
    if (!s_serving_request || !s_request || !s_request->sender.proc ||
        s_request->sender.uid == WAY_ID_NOBODY ||
        !way_reply_live(&s_request->reply))
        return -1;
    *out = s_request->sender;
    return 0;
}

static void wa_policy_audit(uint32_t severity, const char *key,
                            const verb_t *v, uint32_t provenance)
{
    char val[96];
    snprintf(val, sizeof(val), "provenance=%s verb=%s",
             wayagent_provenance_name(provenance),
             v && v->name ? v->name : "<unknown>");
    way_audit_emit(WAUD_POLICY, severity, key, val);
}

/* Returns 1 if the verb is allowed to dispatch, 0 if denied, -1 if it needs
 * approval.  Each verb names an explicit bounded policy domain (for example
 * fs.observe); authority and audit remain per verb. */
static int wa_policy_gate(const verb_t *v, uint32_t provenance)
{
    if (!v->policy_target || !v->policy_target[0]) {
        wa_policy_audit(WAUD_WARN, "wayagent.policy.deny", v, provenance);
        return 0;
    }
    int allowed = way_policy_check(v->policy_target, v->risk_class);
    /* Every refusal is recorded.  An allow writes no record of its own: the
     * authority record that every allowed verb ends with carries it. */
    if (allowed == 0) {
        wa_policy_audit(WAUD_WARN, "wayagent.policy.deny", v, provenance);
        return 0;
    }
    if (allowed < 0) {
        wa_policy_audit(WAUD_INFO, "wayagent.policy.needs_approval", v,
                        provenance);
        return -1;
    }
    return 1;
}

static const char *wa_entry_name(wa_verb_entry_t entry)
{
    if (entry == WA_VERB_ENTRY_DIRECT) return "direct";
    if (entry == WA_VERB_ENTRY_RUNBOOK) return "runbook";
    if (entry == WA_VERB_ENTRY_TOOL) return "tool";
    if (entry == WA_VERB_ENTRY_PLANNER) return "planner";
    if (entry == WA_VERB_ENTRY_NL) return "nl-builtin";
    return "unknown";
}

static void wa_result_error(verb_result_t *out, int32_t status,
                            const char *message)
{
    out->status = status;
    s_strncpy(out->error_msg, message, sizeof(out->error_msg));
}

/* All consent calls are made by this daemon, which holds the agent right.
 * A nested call that attaches the asker's reply handle leaves the asker's
 * outer call live for the plane's identity check; no pid or uid from an
 * untrusted request is accepted as authority. */
static int32_t wa_consent_call(uint32_t op, const void *payload, uint32_t size,
                               void *out, uint32_t out_size, int attach)
{
    uint8_t request[256], reply[256];
    if (size > sizeof(request) - 4u || out_size > sizeof(reply) - 4u)
        return -22;
    memset(request, 0, sizeof(request));
    memset(reply, 0, sizeof(reply));
    memcpy(request, &op, 4);
    if (size) memcpy(request + 4, payload, size);
    int64_t n = way_call(AGENTD_ENDPOINT, request, 4u + size, reply,
                         sizeof(reply), attach);
    if (n == -ENOENT) return -19;
    if (n < 4) return -5;
    int32_t status;
    memcpy(&status, reply, 4);
    if (status >= 0 && out_size) {
        if (n < (int64_t)(4u + out_size)) return -5;
        memcpy(out, reply + 4, out_size);
    }
    return status;
}

/* The asker's sentence, "<verb> <what><detail>".  Built aside: the verb
 * lives in the same slot as the text. */
static void wa_final(wa_consent_pending_t *slot, const char *what,
                     const char *detail)
{
    char text[sizeof slot->final_text], verb[VERB_NAME_MAX];
    s_strncpy(verb, slot->verb, sizeof verb);
    snprintf(text, sizeof text, "%.24s %s%.40s", verb, what, detail);
    s_strncpy(slot->final_text, text, sizeof slot->final_text);
}

/* The asker's reply for a card that ran nothing.  known=0 means the plane
 * could not confirm this task and correlation. */
static void wa_consent_outcome(wa_consent_pending_t *slot, int known,
                               uint32_t state)
{
    if (!known) {
        slot->final_status = WAYAGENT_ERR_CONSENT_UNAVAILABLE;
        s_strncpy(slot->final_text, "consent service unavailable; nothing done",
                  sizeof(slot->final_text));
    } else if (state == CS_DENIED) {
        slot->final_status = WAYAGENT_ERR_CONSENT_DENIED;
        wa_final(slot, "action not done: you denied", "");
    } else if (state == CS_EXPIRED) {
        slot->final_status = WAYAGENT_ERR_TIMEOUT;
        wa_final(slot, "action not done: approval timed out", "");
    } else {
        slot->final_status = WAYAGENT_ERR_CONSENT_UNAVAILABLE;
        wa_final(slot, "action not done: approval withdrawn", "");
    }
}

static void wa_consent_finish(wa_consent_pending_t *slot)
{
    slot->finished = 1;
    slot->finished_ms = way_clock_ms();
}

/* An unpolled card is closed once the plane has decided it, so a dead or
 * silent asker leaves no open slot and no same-uid BUSY after the decision.
 * This never executes: only the original asker's poll consumes an approval,
 * so a WAITING or APPROVED card is left for that poll until it is stale. */
static int wa_consent_settle(wa_consent_pending_t *slot, uint64_t now,
                             int stale)
{
    if (!slot->used || slot->finished ||
        (!stale && now < slot->polled_ms + WA_CONSENT_POLL_GRACE_MS))
        return 0;
    consent_poll_extra_t result;
    memset(&result, 0, sizeof(result));
    int known = wa_consent_call(AGENTD_CONSENT_POLL, &slot->task_id, 4u,
                                &result, sizeof(result), -1) == 0 &&
                result.corr == slot->corr;
    /* RUNNING is a claimed card whose handler may have acted: only its DONE
     * or the plane's own close finishes it, never a settle, stale or not
     * (consent_settle_keeps). */
    if (consent_settle_keeps(known, result.state, stale,
                             now < slot->raised_ms + slot->wait_ms))
        return known && result.state == CS_RUNNING ? 2 : 0;
    wa_consent_outcome(slot, known, result.state);
    wa_consent_finish(slot);
    char audit[96];
    snprintf(audit, sizeof(audit), "corr=%u task=%u state=%d status=%d",
             slot->corr, slot->task_id, known ? (int)result.state : -1,
             slot->final_status);
    wa_audit_result(WAUD_WARN, "wayagent.consent.settle", audit);
    way_log("settled: %s unpolled", audit);
    return 1;
}

/* One DONE send for this slot's recorded outcome (never a rerun). */
static int32_t wa_consent_done_try(wa_consent_pending_t *slot)
{
    consent_done_req_t done = {slot->task_id, slot->done_result};
    int32_t rc = wa_consent_call(AGENTD_CONSENT_DONE, &done, sizeof(done), 0, 0,
                                 -1);
    slot->done_tries++;
    return rc;
}

/* Apply consent_done_next to one answer.  Returns 0 acknowledged,
 * CONSENT_DONE_PENDING to resend later, or the definitive refusal. */
static int32_t wa_consent_done_answer(wa_consent_pending_t *slot, int32_t rc,
                                      uint64_t now)
{
    char audit[112];
    switch (consent_done_next(rc, now - slot->done_since)) {
    case CONSENT_DONE_NEXT_ACKED:
        if (slot->done_tries > 1u) {
            snprintf(audit, sizeof(audit), "corr=%u task=%u result=%d tries=%u",
                     slot->corr, slot->task_id, slot->done_result, slot->done_tries);
            wa_audit_result(WAUD_INFO, "wayagent.consent.done.recorded", audit);
            way_log("WARN consent done recorded: %s", audit);
        }
        slot->done_pending = 0;
        return 0;
    case CONSENT_DONE_NEXT_RETRY:
        slot->done_pending = 1;
        slot->done_next_ms = now + consent_done_backoff(slot->done_tries);
        return CONSENT_DONE_PENDING;
    case CONSENT_DONE_NEXT_REFUSED:
    case CONSENT_DONE_NEXT_GIVE_UP:
    default:
        snprintf(audit, sizeof(audit), "corr=%u task=%u result=%d rc=%d tries=%u",
                 slot->corr, slot->task_id, slot->done_result, rc, slot->done_tries);
        wa_audit_result(WAUD_WARN, "wayagent.consent.done.unrecorded", audit);
        way_log("WARN consent done unrecorded: %s", audit);
        slot->done_pending = 0;
        return rc < 0 ? rc : -5;
    }
}

/* After the approved handler: send DONE, resending briefly inside the
 * asker's poll; an unacknowledged DONE stays pending for the sweep. */
static int32_t wa_consent_done_send(wa_consent_pending_t *slot, int32_t status)
{
    slot->done_result = status;
    slot->done_tries = 0;
    slot->done_since = way_clock_ms();
    int32_t answer = CONSENT_DONE_PENDING;
    for (uint32_t i = 0; i < CONSENT_DONE_SYNC_TRIES; i++) {
        answer = wa_consent_done_answer(slot, wa_consent_done_try(slot),
                                        way_clock_ms());
        if (answer != CONSENT_DONE_PENDING) return answer;
        if (i + 1u < CONSENT_DONE_SYNC_TRIES)
            way_sleep_ms(consent_done_backoff(slot->done_tries));
    }
    way_log("WARN consent done pending: corr=%u task=%u result=%d tries=%u; "
            "resent by the sweep", slot->corr, slot->task_id,
            slot->done_result, slot->done_tries);
    return answer;
}

/* reclaim=1 also forgets receipts past their keep time.  A card still open a
 * keep time after its wait is closed with its terminal audit, then dropped. */
static void wa_consent_sweep(uint64_t now, int reclaim)
{
    if (wa_audit.emit) (void)ca_flush(&wa_audit, now);
    for (unsigned i = 0; i < WA_CONSENT_PENDING_MAX; i++) {
        wa_consent_pending_t *p = &s_consent_pending[i];
        if (!p->used) continue;
        /* a running handler's slot, or one whose DONE is owed, is neither
         * settled nor reclaimed (consent_slot_busy) */
        if (p->done_pending && now >= p->done_next_ms)
            (void)wa_consent_done_answer(p, wa_consent_done_try(p), now);
        if (consent_slot_busy(p->executed, p->finished, p->done_pending))
            continue;
        int stale = !p->finished &&
                    now >= p->raised_ms + p->wait_ms + WA_CONSENT_KEEP_MS;
        if (wa_consent_settle(p, now, stale) == 2) continue; /* RUNNING kept */
        if (reclaim && (stale || (p->finished &&
                                  now >= p->finished_ms + WA_CONSENT_KEEP_MS)))
            memset(p, 0, sizeof(*p));
    }
}

void wayagent_housekeep(void)
{
    wa_consent_sweep(way_clock_ms(), 0);
}

/* A direct registered action is copied exactly into the pending slot. The
 * 52-character display bound refuses an unrepresentable action instead of
 * showing a shortened argument that would authorize different bytes. */
static int32_t wa_consent_raise_registry(const verb_t *v, const char *arg,
                                         uint32_t arg_len, uint32_t budget,
                                         wa_verb_entry_t entry,
                                         const char *reason,
                                         uint32_t ticket, uint32_t *task_id, uint32_t *corr)
{
    if (!v || !arg || arg_len == 0 || arg_len > CONSENT_CARD_FIELD_MAX ||
        arg_len > WAYAGENT_ARG_MAX || entry != WA_VERB_ENTRY_DIRECT ||
        v->risk_class < WAYAGENT_RISK_MUTATE ||
        v->risk_class > WAYAGENT_RISK_DESTRUCT)
        return WAYAGENT_ERR_BAD_REQUEST;
    char shown[CONSENT_CARD_FIELD_MAX + 1u];
    memcpy(shown, arg, arg_len);
    shown[arg_len] = '\0';
    if (!consent_card_printable(shown, CONSENT_CARD_FIELD_MAX) ||
        (uint32_t)s_strlen(shown) != arg_len)
        return WAYAGENT_ERR_BAD_REQUEST;

    /* Root-originated chains use the same complete card and claim. */
    way_peer_t asker;
    if (wa_asker(&asker) != 0 || asker.pid <= 1)
        return WAYAGENT_ERR_POLICY_DENY;
    uint64_t now = way_clock_ms();
    wa_consent_pending_t *slot = 0;
    wa_consent_sweep(now, 1);
    for (unsigned i = 0; i < WA_CONSENT_PENDING_MAX; i++) {
        wa_consent_pending_t *p = &s_consent_pending[i];
        if (p->used && !p->finished && p->asker_uid == asker.uid)
            return WAYAGENT_ERR_CONSENT_BUSY;
        if (!p->used && !slot) slot = p;
    }
    if (!slot) return WAYAGENT_ERR_CONSENT_BUSY;

    consent_raise_req_t req;
    consent_raise_extra_t extra;
    memset(&req, 0, sizeof(req));
    memset(&extra, 0, sizeof(extra));
    req.asker_uid = asker.uid;
    req.asker_pid = asker.pid;
    req.wait_ms = s_consent_wait_ms;
#ifdef WAY_KERNEL
    req.reserved = ticket;
#else
    (void)ticket;
#endif
    int n = consent_card_format(req.card, v->risk_class, v->name, shown,
                                reason);
    if (n < 0) return WAYAGENT_ERR_BAD_REQUEST;
    req.card_len = (uint32_t)n;
    int32_t raised = wa_consent_call(AGENTD_CONSENT_RAISE, &req, sizeof(req),
                                     &extra, sizeof(extra),
                                     way_reply_fd(&s_request->reply));
    if (raised <= 0) {
        if (raised == -16 || raised == -28 || raised == -11)
            return WAYAGENT_ERR_CONSENT_BUSY;
        if (raised == -6 || raised == -19)
            return WAYAGENT_ERR_CONSENT_UNAVAILABLE;
        return WAYAGENT_ERR_INTERNAL;
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    slot->task_id = (uint32_t)raised;
    slot->corr = extra.corr;
    slot->wait_ms = extra.granted_wait_ms;
    slot->asker_pid = asker.pid;
    slot->asker_uid = asker.uid;
    slot->asker_proc = asker.proc;
    slot->raised_ms = slot->polled_ms = now;
    slot->entry = entry;
    slot->budget = budget;
    slot->provenance = WAYAGENT_PROVENANCE_BUILTIN;
    slot->risk_class = v->risk_class;
    slot->arg_len = arg_len;
    s_strncpy(slot->verb, v->name, sizeof(slot->verb));
    memcpy(slot->arg, arg, arg_len);
    slot->arg[arg_len] = '\0';
    *task_id = slot->task_id;
    *corr = slot->corr;
    char audit[128];
    snprintf(audit, sizeof(audit),
             "corr=%u task=%u asker_uid=%u asker_pid=%u verb=%s arg_hash=%u",
             slot->corr, slot->task_id, slot->asker_uid, slot->asker_pid,
             slot->verb, fnv1a32(slot->arg, slot->arg_len));
    wa_audit_result(WAUD_INFO, "wayagent.consent.asked", audit);
    way_log("asked: %s", audit);
    return WAYAGENT_OK;
}

/* The requester rules.  0 = the handler may run, -1 = refusal.  Every route
 * crosses this seam. */
static int wa_deputy_route(wa_verb_entry_t entry, const verb_t *v,
                           const char *arg, uint32_t arg_len)
{
    int restart = s_streq(v->name, "service.restart");
    /* The consent-only verb is never autonomous: even root must arrive
     * through a card and the approved card's claim. */
    if (v->risk_class >= WAYAGENT_RISK_SYSTEM && (!s_serving_request ||
                    (!s_consent_preflight && !s_consent_executing)))
        return -1;
    if (!s_serving_request) return 0;     /* autonomous agent work */
    way_peer_t ids;
    if (wa_asker(&ids) != 0) return -1;
    if (s_consent_executing) {
        /* An approval covers the bytes that were on the card, for the
         * process that asked, and nothing near them. */
        const wa_consent_pending_t *approved = s_consent_executing;
        if (entry != approved->entry || ids.proc != approved->asker_proc ||
            ids.uid != approved->asker_uid ||
            !s_streq(v->name, approved->verb) ||
            arg_len != approved->arg_len ||
            memcmp(arg, approved->arg, arg_len) != 0) return -1;
    }
    if (restart)
        return entry == WA_VERB_ENTRY_DIRECT &&
               wayagent_service_name_ok(arg, arg_len) ? 0 : -1;
    if (v->risk_class >= WAYAGENT_RISK_SYSTEM &&
        !s_consent_preflight && !s_consent_executing) return -1;
    if (ids.uid == 0u) return 0;
    if (v->risk_class == WAYAGENT_RISK_OBSERVE)
        return 0;
    /* An ordinary requester borrows no other effect.  The old verb-by-verb
     * rules (a scratch file of the requester's own, a signal judged with the
     * requester's credentials) return here with their handlers; the routes
     * not carried (runbook, tool, planner) stay closed until then too. */
    return -1;
}

/* Audit the authority decision separately from the semantic dispatch event.
 * This names the trustworthy requester while making clear that the rights
 * belong to the effective wayagent process. */
static void wa_authority_audit(wa_verb_entry_t entry, const verb_t *v,
                               uint32_t caps, int caps_valid,
                               int32_t status, uint32_t provenance)
{
    char val[160];
    snprintf(val, sizeof(val),
             "entry=%s verb=%s requester_pid=%d authority=effective-agent "
             "caps=%lx required=%lx provenance=%s status=%d",
             wa_entry_name(entry), v ? v->name : "<unknown>",
             (int)s_current_requester_pid,
             (unsigned long)(caps_valid ? caps : 0),
             (unsigned long)(v ? v->required_rights : 0),
             wayagent_provenance_name(provenance), (int)status);
    way_audit_emit(WAUD_POLICY,
                   status == WAYAGENT_OK ? WAUD_INFO : WAUD_WARN,
                   "wayagent.authority", val);
    way_log("authority %s", val);
}

/* An OBSERVE read for a non-root asker is judged on the object wayagent
 * opened, with the asker's own credentials.  The asker reads through
 * wayagent only what it could open itself; autonomous agent work is
 * unchanged. */
int wayagent_observe_fd_admit(int fd)
{
    way_peer_t ids;
    if (!s_serving_request)
        return 0;
    if (fd < 0 || wa_asker(&ids) != 0 || ids.pid <= 1)
        return -1;
    return way_peer_may_read(&ids, fd) == 1 ? 0 : -1;
}

/* The sole handler execution seam.  In this order: the owner's setup switch;
 * the verb must be registered and must explicitly opt into brokered
 * authority; the agent's own rights must resolve and cover the verb; the
 * caller's risk budget must cover it; the requester rules; policy; and for a
 * request that needs consent, a stop here before any handler.  Every refusal
 * occurs before the handler, and every outcome leaves an authority record. */
int32_t wayagent_execute_verb(wa_verb_entry_t entry,
                              const char *verb, const char *arg,
                              uint32_t arg_len, uint32_t budget,
                              uint32_t provenance,
                              verb_result_t *out)
{
    const verb_t *v = verb_registry_find(verb);
    uint32_t caps = 0;
    int caps_valid = 0;
    if (!out) return WAYAGENT_ERR_INTERNAL;
    memset(out, 0, sizeof(*out));
    uint32_t setup = wa_setup_answers();
    const char *off = s_streq(verb, "llm.chat")
        ? ((setup & WA_SETUP_AI_DISABLED) ? "ai=disabled" : 0)
        : ((setup & WA_SETUP_AGENTS_DISABLED) ? "agents=disabled" : 0);
    if (off) {
        wa_result_error(out, WAYAGENT_ERR_DISABLED, off);
        wa_authority_audit(entry, v, 0, 0, out->status, provenance);
        return out->status;
    }
    if (!v) {
        wa_result_error(out, WAYAGENT_ERR_UNKNOWN_VERB,
                        "verb not registered");
        wa_authority_audit(entry, 0, 0, 0, out->status, provenance);
        return out->status;
    }
    if (v->authority != VERB_AUTHORITY_EFFECTIVE_AGENT || !v->handler) {
        wa_result_error(out, WAYAGENT_ERR_CAP_DENIED,
                        verb_linux_refusal(v->name));
        wa_authority_audit(entry, v, 0, 0, out->status, provenance);
        return out->status;
    }
    caps_valid = wayagent_effective_rights(&caps) == 0;
    if (!caps_valid || (v->required_rights & caps) != v->required_rights) {
        wa_result_error(out, WAYAGENT_ERR_CAP_DENIED,
                        caps_valid ? "missing effective-agent capability"
                                   : "effective-agent capabilities unavailable");
        wa_authority_audit(entry, v, caps, caps_valid, out->status, provenance);
        return WAYAGENT_ERR_CAP_DENIED;
    }
    if (budget < v->min_risk_budget) {
        wa_result_error(out, WAYAGENT_ERR_NEEDS_CONFIRM,
                        "risk-budget below verb threshold");
        wa_authority_audit(entry, v, caps, 1, out->status, provenance);
        return out->status;
    }

    if (wa_deputy_route(entry, v, arg, arg_len) < 0) {
        wa_result_error(out, WAYAGENT_ERR_POLICY_DENY,
                        "requester may not borrow agent authority");
        wa_authority_audit(entry, v, caps, 1, out->status, provenance);
        return out->status;
    }

    int gate = wa_policy_gate(v, provenance);
    if (gate == 0) {
        wa_result_error(out, WAYAGENT_ERR_POLICY_DENY,
                        "policy denied verb");
        wa_authority_audit(entry, v, caps, 1, out->status, provenance);
        return out->status;
    }
    if (gate < 0) {
        wa_result_error(out, WAYAGENT_ERR_NEEDS_CONFIRM,
                        "policy requires approval");
        wa_authority_audit(entry, v, caps, 1, out->status, provenance);
        return out->status;
    }

    if (s_consent_preflight) {
        s_consent_preflight_passed = 1;
        wa_result_error(out, WAYAGENT_ERR_NEEDS_CONFIRM,
                        "display approval required before action");
        wa_authority_audit(entry, v, caps, 1, out->status, provenance);
        return out->status;
    }

    /* OBSERVE skips the consent card, but a live request leaves a chained
     * decision before its handler runs.  The first skip record's own
     * sequence names the request; later steps name it as batch_corr.  If the
     * record cannot be written the verb is refused: nothing is observed for
     * a requester without a trace of it. */
    if (v->risk_class == WAYAGENT_RISK_OBSERVE && s_serving_request) {
        char val[160];
        snprintf(val, sizeof(val),
                 "decision=skip entry=%s verb=%s requester_pid=%d batch_corr=%u",
                 wa_entry_name(entry), v->name, (int)s_current_requester_pid,
                 s_observe_batch_corr);
        int corr = way_audit_emit(WAUD_AGENT, WAUD_INFO,
                                  "wayagent.observe.skip", val);
        if (corr < 0) {
            char why[64];
            snprintf(why, sizeof(why), "observe skip audit unavailable (%d)",
                     corr);
            wa_result_error(out, WAYAGENT_ERR_INTERNAL, why);
            wa_authority_audit(entry, v, caps, 1, out->status, provenance);
            return out->status;
        }
        if (!s_observe_batch_corr)
            s_observe_batch_corr = (uint32_t)corr;
    }

    v->handler(arg, arg_len, out);
    wa_authority_audit(entry, v, caps, 1, out->status, provenance);
    return out->status;
}

/* Claim an approved card before its handler.  The plane moves it APPROVED ->
 * RUNNING only for this raiser, its correlation and the bound asker's live
 * poll (the request in hand), so the plane can no longer abandon it while
 * the handler acts.  Returns 0 when claimed.  Otherwise the handler must not
 * run: the asker's outcome is set here from the plane's view of the card,
 * and one wayagent.consent.claim.refused record says why. */
static int32_t wa_consent_claim(wa_consent_pending_t *slot)
{
    consent_begin_req_t begin = { slot->task_id, slot->corr, 0 };
    consent_begin_extra_t claim;
    memset(&claim, 0, sizeof(claim));
    int32_t rc = wa_consent_call(AGENTD_CONSENT_BEGIN, &begin, sizeof(begin),
                                 &claim, sizeof(claim),
                                 way_reply_fd(&s_request->reply));
    if (rc == 0 && claim.state == CS_RUNNING && claim.corr == slot->corr)
        return 0;
    if (rc == 0) rc = -5; /* claimed but answered inconsistently */
    /* A refusal from the plane claimed nothing.  Any other failure may have
     * lost the plane's answer after a claim: close that claim as not run, so
     * the card cannot stay RUNNING for an action that never started. */
    int32_t closed = 1;
    if (rc != CONSENT_BEGIN_E_ACCES && rc != CONSENT_BEGIN_E_AGAIN &&
        rc != CONSENT_BEGIN_E_INVAL && rc != CONSENT_BEGIN_E_ALREADY &&
        rc != CONSENT_BEGIN_E_CANCELED) {
        consent_done_req_t done = { slot->task_id,
                                    WAYAGENT_ERR_CONSENT_UNAVAILABLE };
        closed = wa_consent_call(AGENTD_CONSENT_DONE, &done, sizeof(done), 0, 0,
                                 -1);
    }
    consent_poll_extra_t now;
    memset(&now, 0, sizeof(now));
    int known = wa_consent_call(AGENTD_CONSENT_POLL, &slot->task_id, 4u,
                                &now, sizeof(now), -1) == 0 &&
                now.corr == slot->corr;
    if (rc == CONSENT_BEGIN_E_CANCELED && known) {
        wa_consent_outcome(slot, 1, now.state);
    } else {
        char code[16];
        snprintf(code, sizeof code, "(%d)", (int)rc);
        slot->final_status = WAYAGENT_ERR_CONSENT_UNAVAILABLE;
        wa_final(slot, "not done: approval not claimed ", code);
    }
    char audit[128];
    snprintf(audit, sizeof(audit),
             "corr=%u task=%u rc=%d state=%d closed=%d status=%d",
             slot->corr, slot->task_id, (int)rc, known ? (int)now.state : -1,
             (int)closed, slot->final_status);
    wa_audit_result(WAUD_WARN, "wayagent.consent.claim.refused", audit);
    way_log("consent claim refused: %s; handler not run", audit);
    return rc;
}

static void respond_consent_poll(const wayagent_consent_poll_req_t *req,
                                  wayagent_dispatch_resp_t *resp)
{
    memset(resp, 0, sizeof(*resp));
    fill_resp_hdr(&resp->hdr, &req->hdr, WAYAGENT_REQ_CONSENT_POLL);
    resp->risk_class = WAYAGENT_RISK_SYSTEM;
    resp->status = WAYAGENT_ERR_BAD_REQUEST;
    wa_consent_pending_t *slot = 0;
    for (unsigned i = 0; i < WA_CONSENT_PENDING_MAX; i++)
        if (s_consent_pending[i].used &&
            s_consent_pending[i].task_id == req->task_id &&
            s_consent_pending[i].corr == req->corr) {
            slot = &s_consent_pending[i];
            break;
        }
    if (!slot) {
        s_strncpy(resp->error_msg, "unknown consent request", sizeof(resp->error_msg));
        return;
    }
    resp->risk_class = slot->risk_class;
    way_peer_t asker;
    if (wa_asker(&asker) != 0 || asker.proc != slot->asker_proc ||
        asker.uid != slot->asker_uid) {
        resp->status = WAYAGENT_ERR_POLICY_DENY;
        s_strncpy(resp->error_msg, "consent belongs to another asker",
                  sizeof(resp->error_msg));
        return;
    }
    resp->audit_seq = slot->corr;
    slot->polled_ms = way_clock_ms();
    if (!slot->finished) {
        consent_poll_extra_t result;
        memset(&result, 0, sizeof(result));
        int32_t checked = wa_consent_call(AGENTD_CONSENT_POLL,
                                           &slot->task_id, 4u,
                                           &result, sizeof(result), -1);
        if (checked != 0 || result.corr != slot->corr) {
            wa_consent_outcome(slot, 0, 0);
        } else if (result.state == CS_WAITING
#ifdef WAY_KERNEL
                   || (result.state == CS_APPROVED &&
                       !memcmp(req->token, (uint8_t[16]){0}, 16))
#endif
                  ) {
            resp->status = WAYAGENT_OK;
            resp->hdr.flags = WAYAGENT_REPLY_CONSENT_WAITING;
            resp->consent.task_id = slot->task_id;
            s_strncpy(resp->output, "waiting for display approval",
                      sizeof(resp->output));
            resp->output_len = (uint32_t)s_strlen(resp->output);
            return;
        } else if (result.state == CS_APPROVED && !slot->executed &&
                   wa_consent_claim(slot) != 0) {
            /* The plane refused the claim, so the approval no longer stands
             * for this asker; the handler never runs and wa_consent_claim
             * set the outcome. */
        } else if (result.state == CS_APPROVED && !slot->executed) {
            /* Claimed: the card is RUNNING and the plane will not abandon
             * it; only this handler's DONE (or this daemon's death) finishes
             * it.  Set before the handler: a failed DONE, retry, or second
             * poll cannot perform the approved action again. */
            slot->executed = 1;
            verb_result_t action;
            memset(&action, 0, sizeof(action));
            s_consent_executing = slot;
            int32_t done_status = 0;
#ifdef WAY_KERNEL
            done_status = way_restart_authorize(asker.pidfd, req->token,
                                                slot->arg, slot->task_id);
            if (!done_status)
#endif
                done_status = wayagent_execute_verb(slot->entry, slot->verb,
                    slot->arg, slot->arg_len, slot->budget,
                    slot->provenance, &action);
#ifdef WAY_KERNEL
            way_restart_disarm();
#endif
            s_consent_executing = 0;
            /* Resent until the plane acknowledges it (0), refuses it for
             * good (<0), or it is left pending for the sweep
             * (CONSENT_DONE_PENDING); never runs the handler again. */
            int32_t recorded = wa_consent_done_send(slot, done_status);
            char done_txt[12];
            if (recorded == CONSENT_DONE_PENDING)
                s_strncpy(done_txt, "pending", sizeof(done_txt));
            else
                snprintf(done_txt, sizeof(done_txt), "%d", (int)recorded);
            slot->final_status = done_status;
            if (done_status == WAYAGENT_OK)
                wa_final(slot, "approved: ",
                         action.output_len ? action.output : "action completed");
            else
                wa_final(slot, "failed: ",
                         action.error_msg[0] ? action.error_msg : "action refused");
            char audit[128];
            snprintf(audit, sizeof(audit),
                     "corr=%u task=%u verb=%s arg_hash=%u status=%d done=%s",
                     slot->corr, slot->task_id, slot->verb,
                     fnv1a32(slot->arg, slot->arg_len), done_status, done_txt);
            wa_audit_result(done_status == WAYAGENT_OK ? WAUD_INFO : WAUD_WARN,
                            "wayagent.consent.execute", audit);
            way_log("executed: %s", audit);
        } else {
            wa_consent_outcome(slot, 1, result.state);
        }
        wa_consent_finish(slot);
        way_log("told: corr=%u task=%u outcome=%s status=%d",
                slot->corr, slot->task_id,
                slot->final_status == WAYAGENT_OK ? "approved" :
                slot->final_status == WAYAGENT_ERR_CONSENT_DENIED ? "denied" : "stopped",
                slot->final_status);
    }
    resp->status = slot->final_status;
    s_strncpy(resp->output, slot->final_text, sizeof(resp->output));
    resp->output_len = (uint32_t)s_strlen(resp->output);
}

static void respond_list_verbs(const wayagent_hdr_t *req,
                               wayagent_list_verbs_resp_t *r)
{
    memset(r, 0, sizeof(*r));
    fill_resp_hdr(&r->hdr, req, WAYAGENT_REQ_LIST_VERBS);
    uint32_t total;
    const verb_t *table = verb_registry_get(&total);
    /* The request's `reserved` word is the page cursor. */
    uint32_t start = req->reserved;
    if (start >= total) start = total;
    uint32_t emit = 0;
    for (uint32_t i = start; i < total && emit < WAYAGENT_LIST_PAGE; i++, emit++) {
        s_strncpy(r->names[emit], table[i].name, WAYAGENT_VERB_MAX);
        r->risk[emit] = table[i].risk_class;
    }
    r->status = WAYAGENT_OK;
    r->total_verbs = total;
    r->returned = emit;
    r->start_index = start;
}

/* Fills the frame and returns the bytes of output that follow it. */
static uint32_t respond_dispatch(const wayagent_dispatch_req_t *req,
                                 wayagent_dispatch_resp_t *resp, char *tail)
{
    static verb_result_t result;
    char verb[WAYAGENT_VERB_MAX + 1];
    memset(resp, 0, sizeof(*resp));
    fill_resp_hdr(&resp->hdr, &req->hdr, WAYAGENT_REQ_DISPATCH);
    memcpy(verb, req->verb, WAYAGENT_VERB_MAX);
    verb[WAYAGENT_VERB_MAX] = '\0';

    const verb_t *v = verb_registry_find(verb);
    uint32_t arg_h = fnv1a32(req->arg, req->arg_len);

    if (!v) {
        resp->status = WAYAGENT_ERR_UNKNOWN_VERB;
        s_strncpy(resp->error_msg, "verb not registered",
                  WAYAGENT_ERROR_MSG_MAX);
        resp->audit_seq = audit_emit(req->hdr.req_id, verb,
                                      resp->status, 0, 0, arg_h);
        return 0;
    }
    resp->risk_class = v->risk_class;

    uint32_t budget = hdr_risk_budget(&req->hdr);
    int restart = s_streq(v->name, "service.restart");
    if (restart && !wayagent_service_name_ok(req->arg, req->arg_len)) {
        /* refused before anything is asked: no hidden second action rides
         * behind a card */
        resp->status = WAYAGENT_ERR_BAD_REQUEST;
        s_strncpy(resp->error_msg,
                  "a service name is at most 20 letters, digits, '-' or '_'",
                  WAYAGENT_ERROR_MSG_MAX);
        resp->audit_seq = audit_emit(req->hdr.req_id, verb, resp->status,
                                      v->risk_class, budget, arg_h);
        return 0;
    }
    /* A caller-supplied risk budget never skips the display decision.  The
     * SYSTEM and DESTRUCT actions are put to the display for every asker;
     * MUTATE retains the old requester rule. */
    way_peer_t asker;
    int prompt = wa_asker(&asker) == 0 &&
        (v->risk_class >= WAYAGENT_RISK_SYSTEM || (asker.uid != 0u &&
                     v->risk_class != WAYAGENT_RISK_OBSERVE));
    s_consent_preflight = prompt;
    s_consent_preflight_passed = 0;
    int32_t status = wayagent_execute_verb(WA_VERB_ENTRY_DIRECT, verb,
                                            req->arg, req->arg_len,
                                            budget,
                                            WAYAGENT_PROVENANCE_BUILTIN,
                                            &result);
    s_consent_preflight = 0;
    int asked = 0;
    if (prompt && s_consent_preflight_passed) {
        uint32_t task_id = 0, corr = 0;
        status = wa_consent_raise_registry(v, req->arg, req->arg_len,
                                            budget, WA_VERB_ENTRY_DIRECT,
                                            restart
                                            ? "Restart a service requested by this session"
                                            : "Requested registered action",
                                            req->_pad[0], &task_id, &corr);
        memset(&result, 0, sizeof(result));
        result.status = status;
        if (status == WAYAGENT_OK) {
            asked = 1;
            resp->hdr.flags = WAYAGENT_REPLY_CONSENT_ASKED;
            resp->consent.task_id = task_id;
            resp->audit_seq = corr;
            snprintf(result.output, sizeof(result.output),
                     "approval requested for %s", v->name);
            result.output_len = (uint32_t)s_strlen(result.output);
        } else if (status == WAYAGENT_ERR_CONSENT_BUSY) {
            s_strncpy(result.error_msg, "consent busy; try later",
                      sizeof(result.error_msg));
        } else if (status == WAYAGENT_ERR_CONSENT_UNAVAILABLE) {
            s_strncpy(result.error_msg, "log in at the display to approve",
                      sizeof(result.error_msg));
        } else {
            s_strncpy(result.error_msg, "action cannot be shown for approval",
                      sizeof(result.error_msg));
        }
    }

    resp->status = status;
    resp->output_len = result.output_len;
    uint32_t inl = result.output_len < sizeof(resp->output)
                 ? result.output_len : (uint32_t)sizeof(resp->output) - 1u;
    memcpy(resp->output, result.output, inl);
    uint32_t follows = 0;
    if (result.output_len >= sizeof(resp->output)) {
        /* more than the frame holds: all of it follows the frame */
        memcpy(tail, result.output, result.output_len);
        follows = result.output_len;
        resp->hdr.flags |= WAYAGENT_REPLY_OUTPUT_FOLLOWS;
    }
    if (result.cut)
        resp->hdr.flags |= WAYAGENT_REPLY_CUT_LENGTH;
    s_strncpy(resp->error_msg, result.error_msg, WAYAGENT_ERROR_MSG_MAX);
    uint32_t dispatch_audit = audit_emit(req->hdr.req_id, verb,
                                          resp->status, v->risk_class,
                                          budget, arg_h);
    if (!asked) resp->audit_seq = dispatch_audit;
    return follows;
}

static void bad_request(wayagent_dispatch_resp_t *resp,
                        const wayagent_hdr_t *req, const char *reason)
{
    memset(resp, 0, sizeof(*resp));
    resp->hdr.version = WAYAGENT_VERSION;
    resp->hdr.reserved = WAYAGENT_PROVENANCE_BUILTIN;
    if (req) {
        resp->hdr.type = req->type;
        resp->hdr.req_id = req->req_id;
    }
    resp->status = WAYAGENT_ERR_BAD_REQUEST;
    s_strncpy(resp->error_msg, reason, sizeof(resp->error_msg));
}

uint32_t wayagent_serve(const way_msg_t *msg, uint8_t *reply,
                        uint32_t reply_cap)
{
    /* Every reply is one 240-byte frame; a verb's long output follows it. */
    union {
        wayagent_dispatch_resp_t   dispatch;
        wayagent_list_verbs_resp_t verbs;
    } frame;
    static char tail[VERB_OUTPUT_MAX];
    static union {
        wayagent_hdr_t              hdr;
        wayagent_dispatch_req_t     dispatch;
        wayagent_consent_poll_req_t poll;
    } req;
    uint32_t follows = 0;

    if (reply_cap < sizeof frame + sizeof tail)
        return 0;
    memset(&frame, 0, sizeof frame);
    memset(&req, 0, sizeof req);
    s_request = msg;
    s_current_requester_pid = msg->sender.proc ? (int32_t)msg->sender.pid : -1;
    s_serving_request = 0;
    s_observe_batch_corr = 0;

    if (msg->len < sizeof(wayagent_hdr_t)) {
        bad_request(&frame.dispatch, 0, "truncated request header");
        goto send;
    }
    memcpy(&req, msg->data, msg->len < sizeof req ? msg->len : sizeof req);
    if (req.hdr.version != WAYAGENT_VERSION) {
        bad_request(&frame.dispatch, &req.hdr, "version mismatch");
        goto send;
    }
    s_serving_request = 1;

    switch (req.hdr.type) {
    case WAYAGENT_REQ_PING:
        fill_resp_hdr(&frame.dispatch.hdr, &req.hdr, WAYAGENT_REQ_PING);
        break;
    case WAYAGENT_REQ_LIST_VERBS:
        respond_list_verbs(&req.hdr, &frame.verbs);
        break;
    case WAYAGENT_REQ_DISPATCH:
        if (msg->len < sizeof(wayagent_dispatch_req_t))
            bad_request(&frame.dispatch, &req.hdr, "truncated dispatch request");
        else if (req.dispatch.arg_len > WAYAGENT_ARG_MAX)
            bad_request(&frame.dispatch, &req.hdr, "dispatch argument too long");
        else
            follows = respond_dispatch(&req.dispatch, &frame.dispatch, tail);
        break;
    case WAYAGENT_REQ_CONSENT_POLL:
        if (msg->len < sizeof(wayagent_consent_poll_req_t))
            bad_request(&frame.dispatch, &req.hdr, "truncated consent poll");
        else
            respond_consent_poll(&req.poll, &frame.dispatch);
        break;
    case WAYAGENT_REQ_RUN_BOOK:
    case WAYAGENT_REQ_LIST_BOOKS:
    case WAYAGENT_REQ_RELOAD:
    case WAYAGENT_REQ_LIST_TOOLS:
    case WAYAGENT_REQ_CALL_TOOL:
    case WAYAGENT_REQ_RELOAD_TOOLS:
    case WAYAGENT_REQ_DISPATCH_NL:
    case WAYAGENT_REQ_SHUTDOWN:
        bad_request(&frame.dispatch, &req.hdr, "request type not carried");
        break;
    default:
        bad_request(&frame.dispatch, &req.hdr, "unknown request type");
        break;
    }

send:
    s_serving_request = 0;
    s_request = 0;
    memcpy(reply, &frame, sizeof frame);
    if (follows)
        memcpy(reply + sizeof frame, tail, follows);
    return (uint32_t)sizeof frame + follows;
}
