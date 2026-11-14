/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * wayconsent: the consent prompt, presented on a terminal.
 *
 * Origin: userland/apps/wayconsent.c of the old WayOS tree at commit
 * a581659e.  The old program drew a modal window; its decision rules moved to
 * prompt_rules.c unchanged in substance and this file is only a presenter.
 * A graphical presenter will sit beside it and call the same rules.
 *
 * It owns no card and decides nothing by itself: it shows what the consent
 * plane offers to the nominated prompt and sends that person's answer.
 *
 *   Enter (an empty line)      deny
 *   approve                    approve a MUTATE card
 *   approve <noun>             approve a SYSTEM or DESTRUCT card
 *
 * Input that arrives while no card is up is thrown away, as key presses with
 * no window were: a line typed ahead never meets a card it was not typed at.
 * With its input closed nobody can answer, so the program leaves, and the
 * plane withdraws the cards that were waiting for it.
 */
#define _GNU_SOURCE
#include "agentd_consent.h"
#include "prompt_rules.h"
#include "../compat/way_ipc.h"
#include "../compat/way_proc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t stop;

static void on_stop(int sig)
{
    (void)sig;
    stop = 1;
}

/* The plane derives the caller from the connection; the request contains no
 * actor identity supplied by this process. */
static int64_t agentd_call(int32_t type, uint32_t arg, void *reply,
                           uint32_t reply_cap)
{
    struct {
        int32_t  type;
        uint32_t arg;
    } req = { type, arg };
    return way_call(AGENTD_ENDPOINT, &req, sizeof req, reply, reply_cap, -1);
}

static int32_t reply_status(const uint8_t *reply)
{
    int32_t value;
    memcpy(&value, reply, sizeof value);
    return value;
}

static int plane_next(void *ctx, consent_next_extra_t *offer)
{
    uint8_t reply[256] = {0};
    (void)ctx;
    int64_t n = agentd_call(AGENTD_CONSENT_NEXT, 0, reply, sizeof reply);
    if (n < 4 || reply_status(reply) != 0)
        return 0;
    if (n != 4 + (int64_t)sizeof *offer)
        return 0;
    memcpy(offer, reply + 4, sizeof *offer);
    return 1;
}

static int32_t plane_decide(int32_t verb, uint32_t task_id)
{
    uint8_t reply[4] = {0};
    int64_t n = agentd_call(verb, task_id, reply, sizeof reply);
    return n == 4 ? reply_status(reply) : -5;
}

static int32_t plane_approve(void *ctx, uint32_t task_id)
{
    (void)ctx;
    return plane_decide(AGENTD_TASK_APPROVE, task_id);
}

static int32_t plane_deny(void *ctx, uint32_t task_id)
{
    (void)ctx;
    return plane_decide(AGENTD_TASK_REJECT, task_id);
}

static uint64_t plane_now(void *ctx)
{
    (void)ctx;
    return way_clock_ms();
}

static const prompt_plane_t plane = {
    .next = plane_next, .approve = plane_approve, .deny = plane_deny,
    .now_ms = plane_now, .ctx = NULL,
};

/* ---- the terminal ------------------------------------------------------ */

static char line_buf[128];
static size_t line_len;
static int line_overlong, input_closed;

/* Read what the terminal has.  1 with one whole line in `out` (without its
 * newline), 0 when no whole line is there yet. */
static int read_line(char *out, size_t cap)
{
    for (;;) {
        char c;
        ssize_t n = read(STDIN_FILENO, &c, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return 0; /* nothing more for now */
        if (n == 0) {
            input_closed = 1;
            return 0;
        }
        if (c != '\n') {
            if (line_len + 1 < sizeof line_buf)
                line_buf[line_len++] = c;
            else
                line_overlong = 1;
            continue;
        }
        if (line_len && line_buf[line_len - 1] == '\r')
            line_len--;
        line_buf[line_len] = '\0';
        /* a line too long to be an answer is an answer to nothing */
        snprintf(out, cap, "%s", line_overlong ? "?" : line_buf);
        line_len = 0;
        line_overlong = 0;
        return 1;
    }
}

static void discard_input(void)
{
    char scratch[128];
    while (read_line(scratch, sizeof scratch))
        ;
    line_len = 0;
    line_overlong = 0;
}

static void wait_input(unsigned ms)
{
    struct pollfd p = { .fd = STDIN_FILENO, .events = POLLIN };
    (void)poll(&p, 1, (int)ms);
}

static void show(const prompt_card_t *card)
{
    char lines[8][80];
    unsigned n = prompt_lines(card, lines);
    printf("\nConsent corr %u for uid %u\n", card->offer.corr,
           card->offer.asker_uid);
    for (unsigned i = 0; i < n; i++)
        printf("  %s\n", lines[i]);
    if (card->tier >= CONSENT_CARD_SYSTEM)
        printf("Type \"approve %s\" to approve; Enter denies.\n", card->noun);
    else
        printf("Type \"approve\" to approve (it arms after %u ms); Enter denies.\n",
               CONSENT_ARM_MS);
    printf("[wayconsent] prompt task=%u corr=%u uid=%u remaining_ms=%u tier=%u noun=%s\n",
           card->offer.task_id, card->offer.corr, card->offer.asker_uid,
           card->offer.remaining_ms, card->tier, card->noun);
}

/* One answer line.  The line decides nothing by itself: the rules do. */
static prompt_step_t answer(prompt_card_t *card, const char *text)
{
    const char *status = "";
    prompt_step_t step;
    if (text[0] == '\0' || strcmp(text, "deny") == 0) {
        step = prompt_deny(card, &plane, &status);
        printf("[wayconsent] deny task=%u corr=%u result=%d\n",
               card->offer.task_id, card->offer.corr, card->sent_result);
    } else if (strcmp(text, "approve") == 0 || strncmp(text, "approve ", 8) == 0) {
        const char *typed = text[7] ? text + 8 : "";
        /* how long the card had been up when this answer came */
        unsigned long long age = way_clock_ms() + CONSENT_ARM_MS - card->armed_at_ms;
        card->sent_result = 1; /* nothing sent yet */
        step = prompt_approve(card, &plane, typed, &status);
        if (card->sent_result != 1)
            printf("[wayconsent] approve task=%u corr=%u result=%d age_ms=%llu\n",
                   card->offer.task_id, card->offer.corr, card->sent_result, age);
        else
            printf("[wayconsent] approve not sent task=%u corr=%u age_ms=%llu\n",
                   card->offer.task_id, card->offer.corr, age);
    } else {
        status = "Not an answer. Enter denies; \"approve\" approves.";
        step = PROMPT_KEEP;
    }
    printf("%s\n", status);
    return step;
}

static void attend(prompt_card_t *card)
{
    uint32_t shown_s = UINT32_MAX;
    show(card);
    discard_input(); /* typed before the card was on the screen */
    while (!stop && !input_closed) {
        char text[128];
        uint32_t remaining = 0;
        wait_input(CONSENT_POLL_MS);
        while (read_line(text, sizeof text)) {
            prompt_step_t step = answer(card, text);
            if (step != PROMPT_KEEP) {
                if (step == PROMPT_GONE)
                    printf("[wayconsent] gone task=%u corr=%u\n",
                           card->offer.task_id, card->offer.corr);
                return;
            }
        }
        if (prompt_tick(card, &plane, &remaining) == PROMPT_GONE) {
            printf("This request is no longer waiting.\n");
            printf("[wayconsent] gone task=%u corr=%u\n", card->offer.task_id,
                   card->offer.corr);
            return;
        }
        uint32_t left_s = (remaining + 999u) / 1000u;
        if (left_s != shown_s && (left_s % 10u == 0 || left_s <= 5u)) {
            printf("Time left: %u s\n", left_s);
            shown_s = left_s;
        }
    }
}

int main(void)
{
    static prompt_card_t card;
    struct sigaction sa;

    way_log_name("wayconsent");
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    (void)fcntl(STDIN_FILENO, F_SETFL,
                fcntl(STDIN_FILENO, F_GETFL) | O_NONBLOCK);

    printf("[wayconsent] ready pid=%d\n", (int)getpid());
    while (!stop && !input_closed) {
        int offered = prompt_open(&card, &plane);
        if (offered == 1) {
            attend(&card);
            continue;
        }
        if (offered < 0)
            printf("[wayconsent] invalid structured card task=%u corr=%u rejected\n",
                   card.offer.task_id, card.offer.corr);
        discard_input();
        wait_input(CONSENT_POLL_MS);
    }
    if (input_closed)
        printf("[wayconsent] input closed; leaving\n");
    return 0;
}
