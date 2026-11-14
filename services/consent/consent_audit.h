/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Origin: userland/lib/consent_audit.h of the old WayOS tree at commit
 * a581659e.  The code is unchanged; only this note and the first comment's
 * references to the old tree were edited.
 */
#ifndef WAYOS_CONSENT_AUDIT_H
#define WAYOS_CONSENT_AUDIT_H

/* The audit policy for consent records.
 *
 * An audit emit can be refused.  The old kernel refused a process past 100
 * records per 10 s, and the two budgets below were sized against that cap;
 * they are kept until the kernel's audit chain states its own admission
 * rule.  Every record names one of four classes, and each class has one
 * rule:
 *
 *   CA_INTENT   written BEFORE the state change it announces.  If it cannot be
 *               written now, the caller makes no change (fail closed) and
 *               tries again later.  An intent never overtakes a deferred
 *               record: the queue is flushed first, and a non-empty queue
 *               refuses the intent.
 *   CA_RESULT   reports something already done that cannot be undone (a
 *               kernel decision's result, a nomination, an effect).  Written
 *               now, or kept in order in the bounded queue and written at the
 *               next flush; with the queue full it is counted in the summary
 *               instead.  Intents refuse while the queue is non-empty, so a
 *               result that follows its intent always finds the queue empty.
 *   CA_REFUSAL  a refused request; no state changes.  Drawn from a per-window
 *               budget so a flood of refused requests cannot spend the
 *               process's kernel cap that intents and results need.  Over the
 *               budget, or with no room in its half of the queue, a refusal is
 *               counted, and the counts are written as one
 *               "<prefix>.audit.unrecorded" summary record at a later flush,
 *               at most once per window so a flood cannot spend the cap
 *               through its summaries either.
 *   CA_OTHER    non-consent traffic of the same process; budgeted and counted
 *               like refusals.
 *
 * Pure apart from the injected emit function, so a test compiles this file
 * as it is. */

#include <stdint.h>

#define CA_INTENT   0u
#define CA_RESULT   1u
#define CA_REFUSAL  2u
#define CA_OTHER    3u
#define CA_CLASSES  4u

#define CA_QUEUE_MAX        24u
#define CA_WINDOW_MS     10000u
#define CA_REFUSAL_BUDGET   25u   /* of the kernel's 100 per 10 s */
#define CA_OTHER_BUDGET     25u   /* leaves at least 50 for intents and results */

#define CA_WRITTEN    1
#define CA_DEFERRED   2
#define CA_COUNTED    3
#define CA_E_REFUSED (-11)        /* intent only: not written, change nothing */

typedef int (*ca_emit_fn)(uint32_t category, uint32_t severity,
                          const char *key, const char *val);

typedef struct {
    uint32_t severity;
    char key[48];
    char val[160];
} ca_rec_t;

typedef struct {
    ca_emit_fn emit;
    uint32_t category;
    char prefix[16];
    ca_rec_t q[CA_QUEUE_MAX];
    uint32_t head, count;
    uint64_t window_start, summary_ms;
    int summarised;
    uint32_t used[CA_CLASSES];
    uint32_t unrecorded[CA_CLASSES];
} ca_state_t;

static inline void ca_copy(char *dst, const char *src, uint32_t cap)
{
    uint32_t i = 0;
    for (; src && src[i] && i + 1 < cap; i++) dst[i] = src[i];
    dst[i] = '\0';
}

static inline void ca_init(ca_state_t *ca, ca_emit_fn emit, uint32_t category,
                           const char *prefix)
{
    uint8_t *p = (uint8_t *)ca;
    for (uint32_t i = 0; i < sizeof(*ca); i++) p[i] = 0;
    ca->emit = emit;
    ca->category = category;
    ca_copy(ca->prefix, prefix, sizeof(ca->prefix));
}

static inline void ca_window(ca_state_t *ca, uint64_t now)
{
    if (now < ca->window_start || now - ca->window_start >= CA_WINDOW_MS) {
        ca->window_start = now;
        for (uint32_t c = 0; c < CA_CLASSES; c++) ca->used[c] = 0;
    }
}

static inline uint32_t ca_unrecorded_total(const ca_state_t *ca)
{
    uint32_t n = 0;
    for (uint32_t c = 0; c < CA_CLASSES; c++) n += ca->unrecorded[c];
    return n;
}

/* Write queued records in order, then (at most once per window) the summary
 * of counted ones.  Returns 1 when the queue is empty, 0 when the kernel
 * refused a queued record.  Counts left for a later summary do not hold the
 * queue: an intent needs only the queue drained. */
static inline int ca_flush(ca_state_t *ca, uint64_t now)
{
    while (ca->count) {
        ca_rec_t *r = &ca->q[ca->head];
        if (ca->emit(ca->category, r->severity, r->key, r->val) < 0) return 0;
        ca->head = (ca->head + 1u) % CA_QUEUE_MAX;
        ca->count--;
    }
    if (!ca_unrecorded_total(ca)) return 1;
    if (ca->summarised && now >= ca->summary_ms &&
        now - ca->summary_ms < CA_WINDOW_MS)
        return 1;
    char key[48], val[160];
    uint32_t k = 0;
    for (const char *s = ca->prefix; *s && k < 30; s++) key[k++] = *s;
    const char *tail = ".audit.unrecorded";
    for (const char *s = tail; *s && k + 1 < sizeof(key); s++) key[k++] = *s;
    key[k] = '\0';
    /* "result=N refusal=N other=N" without a libc dependency */
    static const char *const name[CA_CLASSES] = { "intent", "result", "refusal", "other" };
    uint32_t v = 0;
    for (uint32_t c = 1; c < CA_CLASSES; c++) {
        if (v) val[v++] = ' ';
        for (const char *s = name[c]; *s; s++) val[v++] = *s;
        val[v++] = '=';
        char digits[12];
        uint32_t d = 0, n = ca->unrecorded[c];
        do { digits[d++] = (char)('0' + n % 10u); n /= 10u; } while (n);
        while (d) val[v++] = digits[--d];
    }
    val[v] = '\0';
    if (ca->emit(ca->category, 1u /* WARN */, key, val) < 0) return 1;
    for (uint32_t c = 0; c < CA_CLASSES; c++) ca->unrecorded[c] = 0;
    ca->summarised = 1;
    ca->summary_ms = now;
    return 1;
}

/* One record of class cls.  *seq gets the written record's sequence, or -1.
 * Returns CA_WRITTEN, CA_DEFERRED, CA_COUNTED or (intent only) CA_E_REFUSED. */
static inline int ca_emit(ca_state_t *ca, uint64_t now, uint32_t cls,
                          uint32_t severity, const char *key, const char *val,
                          int64_t *seq)
{
    if (seq) *seq = -1;
    if (cls >= CA_CLASSES) cls = CA_OTHER;
    ca_window(ca, now);
    if (cls == CA_REFUSAL || cls == CA_OTHER) {
        uint32_t budget = cls == CA_REFUSAL ? CA_REFUSAL_BUDGET : CA_OTHER_BUDGET;
        if (ca->used[cls] >= budget) {
            ca->unrecorded[cls]++;
            return CA_COUNTED;
        }
        ca->used[cls]++;
    }
    if (cls == CA_INTENT) {
        if (!ca_flush(ca, now)) return CA_E_REFUSED;
        int rc = ca->emit(ca->category, severity, key, val);
        if (rc < 0) return CA_E_REFUSED;
        if (seq) *seq = rc;
        return CA_WRITTEN;
    }
    if (!ca->count) {
        int rc = ca->emit(ca->category, severity, key, val);
        if (rc >= 0) {
            if (seq) *seq = rc;
            return CA_WRITTEN;
        }
    }
    /* results may fill the queue; refusals and other traffic only its half */
    uint32_t room = cls == CA_RESULT ? CA_QUEUE_MAX : CA_QUEUE_MAX / 2u;
    if (ca->count >= room) {
        ca->unrecorded[cls]++;
        return CA_COUNTED;
    }
    ca_rec_t *r = &ca->q[(ca->head + ca->count) % CA_QUEUE_MAX];
    r->severity = severity;
    ca_copy(r->key, key, sizeof(r->key));
    ca_copy(r->val, val, sizeof(r->val));
    ca->count++;
    return CA_DEFERRED;
}

#endif
