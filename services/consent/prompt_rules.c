/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Origin and rules: see prompt_rules.h. */
#include "prompt_rules.h"

#include <string.h>

/* The nominee receives a card only for the active display session.  The
 * plane records the first offer before it answers; a missing or changed
 * session yields nothing to show. */
static int pending_card(const prompt_plane_t *plane, consent_next_extra_t *offer)
{
    memset(offer, 0, sizeof *offer);
    if (plane->next(plane->ctx, offer) != 1)
        return 0;
    return offer->task_id != 0 && offer->corr != 0 &&
           offer->remaining_ms != 0 && offer->card_len > 0 &&
           offer->card_len <= CONSENT_CARD_MAX;
}

static int same_card(const prompt_card_t *card, const consent_next_extra_t *now)
{
    return now->task_id == card->offer.task_id && now->corr == card->offer.corr;
}

int prompt_open(prompt_card_t *card, const prompt_plane_t *plane)
{
    consent_card_info_t info;
    memset(card, 0, sizeof *card);
    memset(&info, 0, sizeof info);
    if (!pending_card(plane, &card->offer))
        return 0;
    int version = consent_card_inspect(card->offer.card, card->offer.card_len,
                                       &info);
    if (version < 0) {
        /* A card that claims the structured form and is not one must never
         * turn into a one-step approval. */
        (void)plane->deny(plane->ctx, card->offer.task_id);
        return -1;
    }
    card->versioned = version == 1;
    card->tier = card->versioned ? info.tier : CONSENT_CARD_MUTATE;
    if (card->tier >= CONSENT_CARD_SYSTEM)
        strcpy(card->noun, info.noun);
    card->armed_at_ms = plane->now_ms(plane->ctx) + CONSENT_ARM_MS;
    return 1;
}

unsigned prompt_lines(const prompt_card_t *card, char lines[8][80])
{
    unsigned line = 0, col = 0, start = 0;
    const consent_next_extra_t *o = &card->offer;
    if (card->versioned) {
        while (start < o->card_len && o->card[start] != '\n')
            start++;
        start++; /* hide the wire version; show Risk, Verb, Args and Reason */
    }
    for (unsigned i = start; i < o->card_len && line < 8; i++) {
        char c = o->card[i];
        if (c == '\n') {
            lines[line++][col] = 0;
            col = 0;
        } else if (col < 79) {
            lines[line][col++] = c;
        }
    }
    if (line < 8 && col)
        lines[line++][col] = 0;
    return line;
}

prompt_step_t prompt_deny(prompt_card_t *card, const prompt_plane_t *plane,
                          const char **status)
{
    card->sent_result = plane->deny(plane->ctx, card->offer.task_id);
    if (card->sent_result == 0) {
        *status = "Denied.";
        return PROMPT_DECIDED;
    }
    *status = "DENY could not be recorded; the card will expire";
    return PROMPT_KEEP;
}

prompt_step_t prompt_approve(prompt_card_t *card, const prompt_plane_t *plane,
                             const char *typed, const char **status)
{
    uint64_t now = plane->now_ms(plane->ctx);
    consent_next_extra_t current;
    if (!now || now < card->armed_at_ms) {
        *status = "Wait for the approval to arm";
        return PROMPT_KEEP;
    }
    if (card->tier >= CONSENT_CARD_SYSTEM &&
        strcmp(typed ? typed : "", card->noun) != 0) {
        *status = "No approval sent; type the verb noun to approve.";
        return PROMPT_KEEP;
    }
    if (!pending_card(plane, &current) || !same_card(card, &current)) {
        *status = "This request has expired or changed";
        return PROMPT_GONE;
    }
    card->sent_result = plane->approve(plane->ctx, card->offer.task_id);
    if (card->sent_result != 0) {
        *status = "Approval refused";
        return PROMPT_KEEP;
    }
    *status = "Approved.";
    return PROMPT_DECIDED;
}

prompt_step_t prompt_tick(const prompt_card_t *card, const prompt_plane_t *plane,
                          uint32_t *remaining_ms)
{
    consent_next_extra_t current;
    if (!pending_card(plane, &current) || !same_card(card, &current))
        return PROMPT_GONE;
    *remaining_ms = current.remaining_ms;
    return PROMPT_KEEP;
}
