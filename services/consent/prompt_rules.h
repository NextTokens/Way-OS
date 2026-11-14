/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The consent prompt's decision rules, with no presentation in them.
 *
 * Origin: userland/apps/wayconsent.c of the old WayOS tree at commit
 * a581659e (pending_card, on_deny, on_approve and the offer handling of
 * main).  There the rules were callbacks of a window; here they are functions
 * a presenter calls, so that the terminal presenter of today and a graphical
 * one later decide identically:
 *
 *   - a malformed structured card is rejected and never shown;
 *   - deny is always available and is what a bare Enter means;
 *   - approve is a separate, deliberate action, refused until
 *     CONSENT_ARM_MS after the card was shown, so input that was already on
 *     its way cannot approve a card nobody has read;
 *   - a SYSTEM or DESTRUCT card is approved only with the verb's noun typed;
 *   - an approval is sent only for the card still on offer.
 */
#ifndef WAY_PROMPT_RULES_H
#define WAY_PROMPT_RULES_H

#include <stdint.h>
#include "agentd_consent.h"
#include "consent_card.h"

#define CONSENT_POLL_MS 250u
#define CONSENT_ARM_MS  600u

/* The consent plane as a prompt reaches it.  The plane learns who is calling
 * from the kernel; none of these carries an identity. */
typedef struct {
    /* 1 with *offer filled when a card waits, else 0 */
    int      (*next)(void *ctx, consent_next_extra_t *offer);
    int32_t  (*approve)(void *ctx, uint32_t task_id);
    int32_t  (*deny)(void *ctx, uint32_t task_id);
    uint64_t (*now_ms)(void *ctx);
    void      *ctx;
} prompt_plane_t;

typedef struct {
    consent_next_extra_t offer;
    int      versioned;
    uint8_t  tier;                            /* CONSENT_CARD_* */
    char     noun[CONSENT_CARD_VERB_MAX + 1]; /* what must be typed; "" for none */
    uint64_t armed_at_ms;
    int32_t  sent_result;                     /* the plane's answer to the last decision sent */
} prompt_card_t;

typedef enum {
    PROMPT_KEEP = 0,     /* nothing was sent; the card stays up */
    PROMPT_DECIDED,      /* the decision is recorded; take the card down */
    PROMPT_GONE,         /* the card expired or changed; take it down */
} prompt_step_t;

/* Look for a card.  1: *card is ready to show.  0: nothing to show.  -1: a
 * malformed structured card was offered and has been rejected. */
int prompt_open(prompt_card_t *card, const prompt_plane_t *plane);

/* The lines to show: the card without its wire version line.  Returns the
 * number of lines written (each NUL-terminated, at most 79 bytes). */
unsigned prompt_lines(const prompt_card_t *card, char lines[8][80]);

/* Each sets *status to a sentence for the person (never NULL). */
prompt_step_t prompt_deny(prompt_card_t *card, const prompt_plane_t *plane,
                          const char **status);
prompt_step_t prompt_approve(prompt_card_t *card, const prompt_plane_t *plane,
                             const char *typed, const char **status);

/* Between inputs: PROMPT_KEEP with *remaining_ms set while the same card is
 * still on offer, else PROMPT_GONE. */
prompt_step_t prompt_tick(const prompt_card_t *card, const prompt_plane_t *plane,
                          uint32_t *remaining_ms);

#endif
