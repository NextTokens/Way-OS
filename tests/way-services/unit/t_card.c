/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The consent card format and its limits: what a raiser may put on a card,
 * and what a prompt will accept as one.
 */
#include "../../../services/consent/consent_card.h"
#include "t_common.h"

#include <string.h>

static int inspect(const char *card, consent_card_info_t *info)
{
    memset(info, 0, sizeof *info);
    return consent_card_inspect(card, (uint32_t)strlen(card), info);
}

static void test_format_round_trip(void)
{
    static const struct { uint8_t tier; const char *risk; } tiers[] = {
        { CONSENT_CARD_MUTATE, "MUTATE" },
        { CONSENT_CARD_SYSTEM, "SYSTEM" },
        { CONSENT_CARD_DESTRUCT, "DESTRUCT" },
    };
    for (unsigned i = 0; i < 3; i++) {
        char card[CONSENT_CARD_MAX], want[CONSENT_CARD_MAX];
        consent_card_info_t info;
        int n = consent_card_format(card, tiers[i].tier, "service.restart",
                                    "netd", "Restart a service");
        snprintf(want, sizeof want,
                 "WAYOS-CONSENT/1\nRisk: %s\nVerb: service.restart\nArgs: netd\n"
                 "Reason: Restart a service", tiers[i].risk);
        CHECK_EQ(n, (int)strlen(want));
        CHECK(n > 0 && memcmp(card, want, (size_t)n) == 0);
        CHECK_EQ(consent_card_inspect(card, (uint32_t)n, &info), 1);
        CHECK_EQ(info.tier, tiers[i].tier);
        CHECK(strcmp(info.verb, "service.restart") == 0);
        /* what the person must type for a SYSTEM or DESTRUCT card */
        CHECK(strcmp(info.noun, "restart") == 0);
    }
}

static void test_format_limits(void)
{
    char card[CONSENT_CARD_MAX];
    char f52[53], f53[54], v32[33], v33[34];
    memset(f52, 'a', 52); f52[52] = 0;
    memset(f53, 'a', 53); f53[53] = 0;
    memset(v32, 'v', 32); v32[1] = '.'; v32[32] = 0;
    memset(v33, 'v', 33); v33[1] = '.'; v33[33] = 0;

    CHECK_EQ(CONSENT_CARD_FIELD_MAX, 52);
    CHECK_EQ(CONSENT_CARD_VERB_MAX, 32);
    /* the longest card the limits allow still fits the 224-byte field */
    int n = consent_card_format(card, CONSENT_CARD_DESTRUCT, v32, f52, f52);
    CHECK(n > 0 && n < (int)CONSENT_CARD_MAX);
    /* nothing is ever shortened to fit: a card that does not show the whole
     * action is refused */
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_MUTATE, "fs.write", f53, "r"), -1);
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_MUTATE, "fs.write", "a", f53), -1);
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_MUTATE, v33, "a", "r"), -1);
    /* empty or unprintable fields */
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_MUTATE, "fs.write", "", "r"), -1);
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_MUTATE, "fs.write", "a", ""), -1);
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_MUTATE, "fs.write", "a\nRisk: X", "r"), -1);
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_MUTATE, "fs.write", "a\tb", "r"), -1);
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_MUTATE, "fs.write", "caf\xc3\xa9", "r"), -1);
    /* an OBSERVE verb never gets a card: it is audited, not asked */
    CHECK_EQ(consent_card_format(card, 0, "fs.read", "/x", "r"), -1);
    CHECK_EQ(consent_card_format(card, 4, "fs.read", "/x", "r"), -1);
    /* a verb needs a noun to type */
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_SYSTEM, "restart", "a", "r"), -1);
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_SYSTEM, "service.", "a", "r"), -1);
    CHECK_EQ(consent_card_format(card, CONSENT_CARD_SYSTEM, "Service.Restart", "a", "r"), -1);
}

static void test_inspect_refuses(void)
{
    consent_card_info_t info;
    /* the structured form, bent */
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: OBSERVE\nVerb: fs.read\nArgs: a\nReason: r", &info), -1);
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: SYSTEM\nVerb: service.restart\nArgs: a", &info), -1);
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: SYSTEM\nVerb: service.restart\nArgs: a\nReason: r\nMore: x", &info), -1);
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: SYSTEM\nArgs: a\nVerb: service.restart\nReason: r", &info), -1);
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: system\nVerb: service.restart\nArgs: a\nReason: r", &info), -1);
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: SYSTEM\nVerb: service restart\nArgs: a\nReason: r", &info), -1);
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: SYSTEM\nVerb: service.restart\nArgs: \nReason: r", &info), -1);
    CHECK_EQ(inspect("WAYOS-CONSENT/1 \nRisk: SYSTEM\nVerb: service.restart\nArgs: a\nReason: r", &info), -1);
    /* a typo in the wire magic must never turn a risk card into a one-step
     * legacy card */
    CHECK_EQ(inspect("WAYOS-CONSENT/2\nRisk: SYSTEM\nVerb: service.restart\nArgs: a\nReason: r", &info), -1);
    CHECK_EQ(inspect("wayos-consent/1 Risk: SYSTEM", &info), -1);
    CHECK_EQ(inspect("  WayOS-Consent restart everything", &info), -1);
    /* a legacy card is one printable line */
    CHECK_EQ(inspect("approve the demo step", &info), 0);
    CHECK_EQ(inspect("two\nlines", &info), -1);
    CHECK_EQ(inspect("bell\a", &info), -1);
    /* sizes */
    CHECK_EQ(consent_card_inspect("x", 0, &info), -1);
    CHECK_EQ(consent_card_inspect(0, 5, &info), -1);
    char big[CONSENT_CARD_MAX + 2];
    memset(big, 'a', sizeof big);
    CHECK_EQ(consent_card_inspect(big, CONSENT_CARD_MAX, &info), 0);
    CHECK_EQ(consent_card_inspect(big, CONSENT_CARD_MAX + 1, &info), -1);
}

static void test_noun(void)
{
    consent_card_info_t info;
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: DESTRUCT\nVerb: proc.kill\nArgs: 42\nReason: r", &info), 1);
    CHECK(strcmp(info.noun, "kill") == 0);
    CHECK_EQ(inspect("WAYOS-CONSENT/1\nRisk: MUTATE\nVerb: a.b.c_d9\nArgs: x\nReason: r", &info), 1);
    CHECK(strcmp(info.noun, "c_d9") == 0);
    CHECK_EQ(info.tier, CONSENT_CARD_MUTATE);
}

int main(void)
{
    test_format_round_trip();
    test_format_limits();
    test_inspect_refuses();
    test_noun();
    return t_done("consent card format");
}
