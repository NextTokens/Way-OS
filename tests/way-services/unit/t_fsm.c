/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The consent card state machine, from outside: its decision tables as the
 * ported headers compute them.  Nine states; every time bound at its edge.
 */
#include "../../../services/consent/agentd_consent_fsm.h"
#include "../../../services/consent/consent_done_retry.h"
#include "t_common.h"

#define G CONSENT_RUN_GRACE_MS
#define D CONSENT_RUN_DONE_MS
#define X CONSENT_RUN_MAX_MS
#define K CONSENT_KEEP_MS

static void test_states_and_bounds(void)
{
    /* the nine states keep their wire numbers */
    CHECK_EQ(CS_WAITING, 0);   CHECK_EQ(CS_APPROVED, 1);  CHECK_EQ(CS_DENIED, 2);
    CHECK_EQ(CS_EXPIRED, 3);   CHECK_EQ(CS_WITHDRAWN, 4); CHECK_EQ(CS_DONE_OK, 5);
    CHECK_EQ(CS_DONE_FAIL, 6); CHECK_EQ(CS_ABANDONED, 7); CHECK_EQ(CS_RUNNING, 8);
    CHECK_EQ(CONSENT_WAIT_MS_MAX, 120000);
    CHECK_EQ(G, 60000); CHECK_EQ(D, 60000); CHECK_EQ(X, 120000); CHECK_EQ(K, 60000);
    CHECK_EQ(CONSENT_MAX_WAITING, 4);
    CHECK_EQ(CONSENT_CARD_MAX, 224);
}

static void test_sweep_waiting(void)
{
    /* args: state, now, deadline, approved, began, decided, bound_live, runner_alive, overdue */
    CHECK_EQ(consent_fsm_sweep(CS_WAITING, 2999, 3000, 0, 0, 0, 1, 1, 0), CONSENT_SWEEP_NONE);
    CHECK_EQ(consent_fsm_sweep(CS_WAITING, 3000, 3000, 0, 0, 0, 1, 1, 0), CONSENT_SWEEP_EXPIRE);
    /* a bound process gone outranks the deadline: the record names the real reason */
    CHECK_EQ(consent_fsm_sweep(CS_WAITING, 1, 3000, 0, 0, 0, 0, 1, 0), CONSENT_SWEEP_WITHDRAW);
    CHECK_EQ(consent_fsm_sweep(CS_WAITING, 9000, 3000, 0, 0, 0, 0, 1, 0), CONSENT_SWEEP_WITHDRAW);
}

static void test_sweep_approved(void)
{
    CHECK_EQ(consent_fsm_sweep(CS_APPROVED, 1000 + G - 1, 0, 1000, 0, 0, 1, 1, 0), CONSENT_SWEEP_NONE);
    CHECK_EQ(consent_fsm_sweep(CS_APPROVED, 1000 + G, 0, 1000, 0, 0, 1, 1, 0), CONSENT_SWEEP_ABANDON);
    CHECK_EQ(consent_fsm_sweep(CS_APPROVED, 1001, 0, 1000, 0, 0, 0, 1, 0), CONSENT_SWEEP_WITHDRAW);
    /* an approved card does not expire by the waiting deadline */
    CHECK_EQ(consent_fsm_sweep(CS_APPROVED, 5000, 3000, 4000, 0, 0, 1, 1, 0), CONSENT_SWEEP_NONE);
}

static void test_sweep_running(void)
{
    /* never withdrawn or abandoned, whoever died */
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + D - 1, 0, 0, 1000, 0, 0, 0, 0), CONSENT_SWEEP_NONE);
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + G + D - 2, 0, 1000, 1000 + G - 1, 0, 0, 0, 0), CONSENT_SWEEP_NONE);
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + D, 0, 0, 1000, 0, 0, 0, 0), CONSENT_SWEEP_RUN_LOST);
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + D, 0, 0, 1000, 0, 0, 0, 1), CONSENT_SWEEP_RUN_LOST);
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + D, 0, 0, 1000, 0, 0, 1, 0), CONSENT_SWEEP_RUN_OVERDUE);
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + D, 0, 0, 1000, 0, 0, 1, 1), CONSENT_SWEEP_NONE);
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + X - 1, 0, 0, 1000, 0, 1, 1, 1), CONSENT_SWEEP_NONE);
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + X, 0, 0, 1000, 0, 1, 1, 1), CONSENT_SWEEP_RUN_EXPIRED);
    /* at the lifetime bound a dead runner's card is expired, not lost */
    CHECK_EQ(consent_fsm_sweep(CS_RUNNING, 1000 + X, 0, 0, 1000, 0, 1, 0, 0), CONSENT_SWEEP_RUN_EXPIRED);
}

static void test_sweep_finished(void)
{
    static const uint32_t ended[] = { CS_DENIED, CS_EXPIRED, CS_WITHDRAWN,
                                      CS_DONE_OK, CS_DONE_FAIL, CS_ABANDONED };
    for (unsigned i = 0; i < sizeof ended / sizeof ended[0]; i++) {
        CHECK_EQ(consent_fsm_sweep(ended[i], 5000 + K - 1, 0, 0, 0, 5000, 0, 0, 0), CONSENT_SWEEP_NONE);
        CHECK_EQ(consent_fsm_sweep(ended[i], 5000 + K, 0, 0, 0, 5000, 0, 0, 0), CONSENT_SWEEP_RECLAIM);
    }
}

static void test_due_and_frozen(void)
{
    CHECK_EQ(consent_fsm_due_state(CONSENT_SWEEP_WITHDRAW), CS_WITHDRAWN);
    CHECK_EQ(consent_fsm_due_state(CONSENT_SWEEP_EXPIRE), CS_EXPIRED);
    CHECK_EQ(consent_fsm_due_state(CONSENT_SWEEP_ABANDON), CS_ABANDONED);
    CHECK_EQ(consent_fsm_due_state(CONSENT_SWEEP_NONE), 0);
    CHECK_EQ(consent_fsm_due_state(CONSENT_SWEEP_RUN_LOST), 0);
    CHECK_EQ(consent_fsm_due_state(CONSENT_SWEEP_RUN_EXPIRED), 0);
    CHECK_EQ(consent_fsm_due_state(CONSENT_SWEEP_RUN_OVERDUE), 0);
    CHECK_EQ(consent_fsm_due_state(CONSENT_SWEEP_RECLAIM), 0);
    CHECK(consent_fsm_frozen(CONSENT_SWEEP_WITHDRAW));
    CHECK(consent_fsm_frozen(CONSENT_SWEEP_EXPIRE));
    CHECK(consent_fsm_frozen(CONSENT_SWEEP_ABANDON));
    CHECK(!consent_fsm_frozen(CONSENT_SWEEP_NONE));
    CHECK(!consent_fsm_frozen(CONSENT_SWEEP_RUN_OVERDUE));
}

static void test_claim(void)
{
    /* only an APPROVED card in its grace, for its raiser and asker */
    CHECK_EQ(consent_fsm_claim(CS_APPROVED, 1000, 1000, 1), 0);
    CHECK_EQ(consent_fsm_claim(CS_APPROVED, 1000 + G - 1, 1000, 1), 0);
    CHECK_EQ(consent_fsm_claim(CS_APPROVED, 1000 + G, 1000, 1), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(consent_fsm_claim(CS_APPROVED, 999, 1000, 1), CONSENT_BEGIN_E_CANCELED);
    /* identity is judged first, whatever the state: a stranger learns nothing */
    for (uint32_t s = CS_WAITING; s <= CS_RUNNING; s++)
        CHECK_EQ(consent_fsm_claim(s, 1000, 1000, 0), CONSENT_BEGIN_E_ACCES);
    /* a claim is used once */
    CHECK_EQ(consent_fsm_claim(CS_RUNNING, 1000, 1000, 1), CONSENT_BEGIN_E_ALREADY);
    CHECK_EQ(consent_fsm_claim(CS_DONE_OK, 1000, 1000, 1), CONSENT_BEGIN_E_ALREADY);
    CHECK_EQ(consent_fsm_claim(CS_DONE_FAIL, 1000, 1000, 1), CONSENT_BEGIN_E_ALREADY);
    /* nothing that was not approved, or no longer is, can be claimed */
    CHECK_EQ(consent_fsm_claim(CS_WAITING, 1000, 1000, 1), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(consent_fsm_claim(CS_DENIED, 1000, 1000, 1), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(consent_fsm_claim(CS_EXPIRED, 1000, 1000, 1), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(consent_fsm_claim(CS_WITHDRAWN, 1000, 1000, 1), CONSENT_BEGIN_E_CANCELED);
    CHECK_EQ(consent_fsm_claim(CS_ABANDONED, 1000, 1000, 1), CONSENT_BEGIN_E_CANCELED);
}

static void test_done(void)
{
    /* args: state, closed_by_agentd, late_recorded, recorded, result */
    CHECK_EQ(consent_fsm_done(CS_RUNNING, 0, 0, 0, 0), CONSENT_DONE_ACCEPT);
    CHECK_EQ(consent_fsm_done(CS_RUNNING, 0, 0, 0, -6), CONSENT_DONE_ACCEPT);
    /* an approved card that was never claimed ran nothing */
    CHECK_EQ(consent_fsm_done(CS_APPROVED, 0, 0, 0, 0), CONSENT_BEGIN_E_INVAL);
    CHECK_EQ(consent_fsm_done(CS_WAITING, 0, 0, 0, 0), CONSENT_BEGIN_E_INVAL);
    CHECK_EQ(consent_fsm_done(CS_ABANDONED, 0, 0, 0, 0), CONSENT_BEGIN_E_INVAL);
    CHECK_EQ(consent_fsm_done(CS_DENIED, 0, 0, 0, 0), CONSENT_BEGIN_E_INVAL);
    /* a repeat of the recorded DONE is acknowledged, a different one refused */
    CHECK_EQ(consent_fsm_done(CS_DONE_OK, 0, 0, 0, 0), CONSENT_DONE_DUPLICATE);
    CHECK_EQ(consent_fsm_done(CS_DONE_OK, 0, 0, 0, -8), CONSENT_BEGIN_E_ALREADY);
    CHECK_EQ(consent_fsm_done(CS_DONE_FAIL, 0, 0, -6, -6), CONSENT_DONE_DUPLICATE);
    /* after the plane closed the card, the first DONE is late, then a repeat */
    CHECK_EQ(consent_fsm_done(CS_DONE_FAIL, 1, 0, CONSENT_RESULT_RUN_EXPIRED, 0), CONSENT_DONE_LATE);
    CHECK_EQ(consent_fsm_done(CS_DONE_FAIL, 1, 1, 0, 0), CONSENT_DONE_DUPLICATE);
    CHECK_EQ(consent_fsm_done(CS_DONE_FAIL, 1, 1, 0, -6), CONSENT_BEGIN_E_ALREADY);
}

static void test_done_retry(void)
{
    CHECK_EQ(consent_done_next(0, 0), CONSENT_DONE_NEXT_ACKED);
    CHECK_EQ(consent_done_next(-13, 0), CONSENT_DONE_NEXT_REFUSED);
    CHECK_EQ(consent_done_next(-22, 0), CONSENT_DONE_NEXT_REFUSED);
    CHECK_EQ(consent_done_next(-114, 0), CONSENT_DONE_NEXT_REFUSED);
    CHECK_EQ(consent_done_next(-11, 0), CONSENT_DONE_NEXT_RETRY);
    CHECK_EQ(consent_done_next(-5, CONSENT_DONE_GIVE_UP_MS - 1), CONSENT_DONE_NEXT_RETRY);
    CHECK_EQ(consent_done_next(-5, CONSENT_DONE_GIVE_UP_MS), CONSENT_DONE_NEXT_GIVE_UP);
    CHECK_EQ(CONSENT_DONE_GIVE_UP_MS, X + K);
    CHECK_EQ(consent_done_backoff(1), 25);
    CHECK_EQ(consent_done_backoff(2), 50);
    CHECK_EQ(consent_done_backoff(8), 2000);
    CHECK_EQ(consent_done_backoff(40), 2000);
    /* a slot whose handler ran and whose asker is not answered, or whose
     * DONE is owed, is neither settled nor reclaimed */
    CHECK(consent_slot_busy(1, 0, 0));
    CHECK(consent_slot_busy(1, 1, 1));
    CHECK(!consent_slot_busy(1, 1, 0));
    CHECK(!consent_slot_busy(0, 0, 0));
    /* the settle pass never closes a RUNNING card */
    CHECK(consent_settle_keeps(1, CS_RUNNING, 1, 0));
    CHECK(consent_settle_keeps(1, CS_WAITING, 0, 0));
    CHECK(consent_settle_keeps(1, CS_APPROVED, 0, 0));
    CHECK(!consent_settle_keeps(1, CS_WAITING, 1, 1));
    CHECK(!consent_settle_keeps(1, CS_DENIED, 0, 1));
    CHECK(consent_settle_keeps(0, 0, 0, 1));
    CHECK(!consent_settle_keeps(0, 0, 0, 0));
}

int main(void)
{
    test_states_and_bounds();
    test_sweep_waiting();
    test_sweep_approved();
    test_sweep_running();
    test_sweep_finished();
    test_due_and_frozen();
    test_claim();
    test_done();
    test_done_retry();
    return t_done("consent state machine");
}
