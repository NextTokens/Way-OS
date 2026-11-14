/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The audit policy for consent records (consent_audit.h): an intent is
 * written or the change is not made; a result is never lost out of order; a
 * flood of refusals cannot crowd either out.
 */
#include "../../../services/consent/consent_audit.h"
#include "t_common.h"

#include <string.h>

static int refuse;              /* the emitter refuses while set */
static int next_seq = 1;
static char written[256][48];
static int n_written;

static int emit(uint32_t category, uint32_t severity, const char *key,
                const char *val)
{
    (void)category; (void)severity; (void)val;
    if (refuse)
        return -11;
    if (n_written < 256)
        snprintf(written[n_written++], 48, "%s", key);
    return next_seq++;
}

static void reset(ca_state_t *ca)
{
    refuse = 0;
    next_seq = 1;
    n_written = 0;
    ca_init(ca, emit, 2, "agentd");
}

static void test_intent(void)
{
    ca_state_t ca;
    int64_t seq = 0;
    reset(&ca);
    CHECK_EQ(ca_emit(&ca, 0, CA_INTENT, 0, "k.intent", "v", &seq), CA_WRITTEN);
    CHECK_EQ(seq, 1);
    /* refused: the caller must change nothing, and nothing was queued */
    refuse = 1;
    seq = 0;
    CHECK_EQ(ca_emit(&ca, 1, CA_INTENT, 0, "k.intent", "v", &seq), CA_E_REFUSED);
    CHECK_EQ(seq, -1);
    CHECK_EQ(ca.count, 0);
    CHECK_EQ(n_written, 1);
}

static void test_result_keeps_order(void)
{
    ca_state_t ca;
    reset(&ca);
    refuse = 1;
    CHECK_EQ(ca_emit(&ca, 0, CA_RESULT, 0, "r.one", "v", 0), CA_DEFERRED);
    CHECK_EQ(ca_emit(&ca, 0, CA_RESULT, 0, "r.two", "v", 0), CA_DEFERRED);
    /* an intent never overtakes a deferred record */
    CHECK_EQ(ca_emit(&ca, 0, CA_INTENT, 0, "i.three", "v", 0), CA_E_REFUSED);
    refuse = 0;
    /* a result that arrives while the queue is not empty goes behind it */
    CHECK_EQ(ca_emit(&ca, 0, CA_RESULT, 0, "r.three", "v", 0), CA_DEFERRED);
    CHECK_EQ(ca_emit(&ca, 0, CA_INTENT, 0, "i.four", "v", 0), CA_WRITTEN);
    CHECK_EQ(n_written, 4);
    CHECK(strcmp(written[0], "r.one") == 0);
    CHECK(strcmp(written[1], "r.two") == 0);
    CHECK(strcmp(written[2], "r.three") == 0);
    CHECK(strcmp(written[3], "i.four") == 0);
}

static void test_result_queue_full(void)
{
    ca_state_t ca;
    reset(&ca);
    refuse = 1;
    for (unsigned i = 0; i < CA_QUEUE_MAX; i++)
        CHECK_EQ(ca_emit(&ca, 0, CA_RESULT, 0, "r", "v", 0), CA_DEFERRED);
    CHECK_EQ(ca_emit(&ca, 0, CA_RESULT, 0, "r", "v", 0), CA_COUNTED);
    refuse = 0;
    CHECK_EQ(ca_flush(&ca, 0), 1);
    /* the queue, then one summary of what could not be kept */
    CHECK_EQ(n_written, (int)CA_QUEUE_MAX + 1);
    CHECK(strcmp(written[CA_QUEUE_MAX], "agentd.audit.unrecorded") == 0);
}

static void test_refusal_budget(void)
{
    ca_state_t ca;
    reset(&ca);
    for (unsigned i = 0; i < CA_REFUSAL_BUDGET; i++)
        CHECK_EQ(ca_emit(&ca, 100, CA_REFUSAL, 1, "deny", "v", 0), CA_WRITTEN);
    /* over the budget a refusal is counted, not written ... */
    for (unsigned i = 0; i < 1000; i++)
        CHECK_EQ(ca_emit(&ca, 200, CA_REFUSAL, 1, "deny", "v", 0), CA_COUNTED);
    CHECK_EQ(n_written, (int)CA_REFUSAL_BUDGET);
    /* ... and an intent in the same window is still written */
    CHECK_EQ(ca_emit(&ca, 300, CA_INTENT, 0, "intent", "v", 0), CA_WRITTEN);
    /* the counts become one summary record per window, however many flushes */
    CHECK_EQ(n_written, (int)CA_REFUSAL_BUDGET + 2);
    CHECK(strcmp(written[CA_REFUSAL_BUDGET], "agentd.audit.unrecorded") == 0);
    CHECK_EQ(ca_emit(&ca, 400, CA_REFUSAL, 1, "deny", "v", 0), CA_COUNTED);
    CHECK_EQ(ca_flush(&ca, 500), 1);
    CHECK_EQ(ca_flush(&ca, 600), 1);
    CHECK_EQ(n_written, (int)CA_REFUSAL_BUDGET + 2);
    /* a new window gives the budget back */
    CHECK_EQ(ca_emit(&ca, 100 + CA_WINDOW_MS, CA_REFUSAL, 1, "deny", "v", 0), CA_WRITTEN);
}

static void test_refusals_take_half_the_queue(void)
{
    ca_state_t ca;
    reset(&ca);
    refuse = 1;
    for (unsigned i = 0; i < CA_QUEUE_MAX / 2; i++)
        CHECK_EQ(ca_emit(&ca, 0, CA_REFUSAL, 1, "deny", "v", 0), CA_DEFERRED);
    CHECK_EQ(ca_emit(&ca, 0, CA_REFUSAL, 1, "deny", "v", 0), CA_COUNTED);
    /* the other half is still there for results */
    CHECK_EQ(ca_emit(&ca, 0, CA_RESULT, 0, "r", "v", 0), CA_DEFERRED);
}

int main(void)
{
    test_intent();
    test_result_keeps_order();
    test_result_queue_full();
    test_refusal_budget();
    test_refusals_take_half_the_queue();
    return t_done("consent audit policy");
}
