/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The prompt's decision rules against a consent plane this test plays: what
 * is sent to the plane for each thing a person can do, and what is not.
 */
#include "../../../services/consent/prompt_rules.h"
#include "t_common.h"

#include <string.h>

static struct {
    consent_next_extra_t offer;   /* what the plane offers; task_id 0 = nothing */
    uint64_t now;
    int approves, denies;
    uint32_t last_task;
    int32_t answer;               /* what the plane answers to a decision */
} plane_state;

static int p_next(void *ctx, consent_next_extra_t *offer)
{
    (void)ctx;
    if (!plane_state.offer.task_id)
        return 0;
    *offer = plane_state.offer;
    return 1;
}

static int32_t p_approve(void *ctx, uint32_t task_id)
{
    (void)ctx;
    plane_state.approves++;
    plane_state.last_task = task_id;
    return plane_state.answer;
}

static int32_t p_deny(void *ctx, uint32_t task_id)
{
    (void)ctx;
    plane_state.denies++;
    plane_state.last_task = task_id;
    return plane_state.answer;
}

static uint64_t p_now(void *ctx)
{
    (void)ctx;
    return plane_state.now;
}

static const prompt_plane_t plane = { p_next, p_approve, p_deny, p_now, 0 };

static void offer_card(uint32_t task, uint32_t corr, const char *text)
{
    memset(&plane_state, 0, sizeof plane_state);
    plane_state.now = 10000;
    plane_state.offer.task_id = task;
    plane_state.offer.corr = corr;
    plane_state.offer.asker_uid = 1000;
    plane_state.offer.remaining_ms = 90000;
    plane_state.offer.card_len = (uint32_t)strlen(text);
    memcpy(plane_state.offer.card, text, strlen(text));
}

static const char restart_card[] =
    "WAYOS-CONSENT/1\nRisk: SYSTEM\nVerb: service.restart\nArgs: netd\nReason: because";
static const char write_card[] =
    "WAYOS-CONSENT/1\nRisk: MUTATE\nVerb: fs.write\nArgs: /tmp/x:y\nReason: because";

static void test_open_and_lines(void)
{
    prompt_card_t card;
    char lines[8][80];
    offer_card(7, 31, restart_card);
    CHECK_EQ(prompt_open(&card, &plane), 1);
    CHECK_EQ(card.tier, CONSENT_CARD_SYSTEM);
    CHECK(strcmp(card.noun, "restart") == 0);
    CHECK_EQ(card.armed_at_ms, 10000 + CONSENT_ARM_MS);
    CHECK_EQ(CONSENT_ARM_MS, 600);
    /* the wire version line is not shown; the four that matter are */
    CHECK_EQ(prompt_lines(&card, lines), 4);
    CHECK(strcmp(lines[0], "Risk: SYSTEM") == 0);
    CHECK(strcmp(lines[1], "Verb: service.restart") == 0);
    CHECK(strcmp(lines[2], "Args: netd") == 0);
    CHECK(strcmp(lines[3], "Reason: because") == 0);

    /* nothing offered, or an offer with a hole in it, opens nothing */
    memset(&plane_state, 0, sizeof plane_state);
    CHECK_EQ(prompt_open(&card, &plane), 0);
    offer_card(7, 0, restart_card);
    CHECK_EQ(prompt_open(&card, &plane), 0);
    offer_card(7, 31, restart_card);
    plane_state.offer.remaining_ms = 0;
    CHECK_EQ(prompt_open(&card, &plane), 0);
}

static void test_malformed_card_is_rejected(void)
{
    prompt_card_t card;
    offer_card(9, 40, "WAYOS-CONSENT/1\nRisk: SYSTEM\nVerb: service.restart");
    CHECK_EQ(prompt_open(&card, &plane), -1);
    CHECK_EQ(plane_state.denies, 1);
    CHECK_EQ(plane_state.last_task, 9);
    CHECK_EQ(plane_state.approves, 0);
}

static void test_deny(void)
{
    prompt_card_t card;
    const char *status = 0;
    offer_card(7, 31, restart_card);
    CHECK_EQ(prompt_open(&card, &plane), 1);
    /* deny needs no arming and nothing typed */
    CHECK_EQ(prompt_deny(&card, &plane, &status), PROMPT_DECIDED);
    CHECK_EQ(plane_state.denies, 1);
    CHECK_EQ(plane_state.last_task, 7);
    CHECK(status != 0);
    /* a deny the plane did not record leaves the card up */
    plane_state.answer = -11;
    CHECK_EQ(prompt_deny(&card, &plane, &status), PROMPT_KEEP);
    CHECK_EQ(card.sent_result, -11);
}

static void test_approve_arms_after_600_ms(void)
{
    prompt_card_t card;
    const char *status = 0;
    offer_card(7, 31, write_card);
    CHECK_EQ(prompt_open(&card, &plane), 1);
    CHECK_EQ(card.tier, CONSENT_CARD_MUTATE);
    CHECK(card.noun[0] == 0);
    plane_state.now = 10000 + CONSENT_ARM_MS - 1;
    CHECK_EQ(prompt_approve(&card, &plane, "", &status), PROMPT_KEEP);
    CHECK_EQ(plane_state.approves, 0);
    plane_state.now = 10000 + CONSENT_ARM_MS;
    CHECK_EQ(prompt_approve(&card, &plane, "", &status), PROMPT_DECIDED);
    CHECK_EQ(plane_state.approves, 1);
    CHECK_EQ(plane_state.last_task, 7);
    /* a clock that cannot be read arms nothing */
    offer_card(7, 31, write_card);
    CHECK_EQ(prompt_open(&card, &plane), 1);
    plane_state.now = 0;
    CHECK_EQ(prompt_approve(&card, &plane, "", &status), PROMPT_KEEP);
    CHECK_EQ(plane_state.approves, 0);
}

static void test_noun_for_system_and_destruct(void)
{
    prompt_card_t card;
    const char *status = 0;
    static const char kill_card[] =
        "WAYOS-CONSENT/1\nRisk: DESTRUCT\nVerb: proc.kill\nArgs: 42\nReason: because";
    offer_card(7, 31, restart_card);
    CHECK_EQ(prompt_open(&card, &plane), 1);
    plane_state.now += CONSENT_ARM_MS;
    CHECK_EQ(prompt_approve(&card, &plane, "", &status), PROMPT_KEEP);
    CHECK_EQ(prompt_approve(&card, &plane, 0, &status), PROMPT_KEEP);
    CHECK_EQ(prompt_approve(&card, &plane, "netd", &status), PROMPT_KEEP);
    CHECK_EQ(prompt_approve(&card, &plane, "Restart", &status), PROMPT_KEEP);
    CHECK_EQ(prompt_approve(&card, &plane, "restart ", &status), PROMPT_KEEP);
    CHECK_EQ(prompt_approve(&card, &plane, "service.restart", &status), PROMPT_KEEP);
    CHECK_EQ(plane_state.approves, 0);
    CHECK_EQ(prompt_approve(&card, &plane, "restart", &status), PROMPT_DECIDED);
    CHECK_EQ(plane_state.approves, 1);

    offer_card(8, 32, kill_card);
    CHECK_EQ(prompt_open(&card, &plane), 1);
    CHECK_EQ(card.tier, CONSENT_CARD_DESTRUCT);
    plane_state.now += CONSENT_ARM_MS;
    CHECK_EQ(prompt_approve(&card, &plane, "", &status), PROMPT_KEEP);
    CHECK_EQ(prompt_approve(&card, &plane, "kill", &status), PROMPT_DECIDED);
}

static void test_only_the_card_on_offer(void)
{
    prompt_card_t card;
    const char *status = 0;
    uint32_t remaining = 0;
    offer_card(7, 31, restart_card);
    CHECK_EQ(prompt_open(&card, &plane), 1);
    plane_state.now += CONSENT_ARM_MS;
    CHECK_EQ(prompt_tick(&card, &plane, &remaining), PROMPT_KEEP);
    CHECK_EQ(remaining, 90000);
    /* another card took its place: no approval is sent for either */
    plane_state.offer.task_id = 8;
    CHECK_EQ(prompt_tick(&card, &plane, &remaining), PROMPT_GONE);
    CHECK_EQ(prompt_approve(&card, &plane, "restart", &status), PROMPT_GONE);
    CHECK_EQ(plane_state.approves, 0);
    /* the same task under another correlation is another card */
    plane_state.offer.task_id = 7;
    plane_state.offer.corr = 99;
    CHECK_EQ(prompt_approve(&card, &plane, "restart", &status), PROMPT_GONE);
    /* expired */
    plane_state.offer.task_id = 0;
    CHECK_EQ(prompt_approve(&card, &plane, "restart", &status), PROMPT_GONE);
    CHECK_EQ(plane_state.approves, 0);
    /* an approval the plane refused leaves the card up */
    offer_card(7, 31, restart_card);
    CHECK_EQ(prompt_open(&card, &plane), 1);
    plane_state.now += CONSENT_ARM_MS;
    plane_state.answer = -13;
    CHECK_EQ(prompt_approve(&card, &plane, "restart", &status), PROMPT_KEEP);
    CHECK_EQ(card.sent_result, -13);
}

static void test_legacy_card(void)
{
    prompt_card_t card;
    char lines[8][80];
    const char *status = 0;
    offer_card(5, 20, "approve the demo step");
    CHECK_EQ(prompt_open(&card, &plane), 1);
    CHECK_EQ(card.versioned, 0);
    CHECK_EQ(card.tier, CONSENT_CARD_MUTATE);
    CHECK_EQ(prompt_lines(&card, lines), 1);
    CHECK(strcmp(lines[0], "approve the demo step") == 0);
    plane_state.now += CONSENT_ARM_MS;
    CHECK_EQ(prompt_approve(&card, &plane, "", &status), PROMPT_DECIDED);
}

int main(void)
{
    test_open_and_lines();
    test_malformed_card_is_rejected();
    test_deny();
    test_approve_arms_after_600_ms();
    test_noun_for_system_and_destruct();
    test_only_the_card_on_offer();
    test_legacy_card();
    return t_done("consent prompt rules");
}
