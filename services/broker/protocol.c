/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Port of the synchronous answer contract in userland/servers/wayagent/planner.c
 * and userland/libc/include/wayos/wayllm_broker.h at a581659e.  The code is
 * new: it takes no lines from wayllm_broker.h and uses that header's typed
 * errors only through protocol.h. */
#include "protocol.h"
#include "questions.h"
#include "../compat/way_ipc.h"
#include "../compat/way_proc.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void way_ask_error(way_ask_response *r, int status, const char *why)
{
    r->status = status;
    r->text_len = r->flags = r->provenance = 0;
    memset(r->text, 0, sizeof(r->text));
    snprintf(r->error, sizeof(r->error), "%s", why);
}
int way_ask_valid(const way_ask_request *q, unsigned len)
{
    return len >= WAY_ASK_REQUEST_HEAD && q->version == WAY_ASK_VERSION &&
        q->type == WAY_ASK_INVOKE && q->prompt_len > 0 &&
        q->prompt_len <= WAY_ASK_PROMPT_MAX && len == WAY_ASK_REQUEST_HEAD + q->prompt_len &&
        q->temperature_q8 <= 256 && !(q->flags & ~(WAY_ASK_BRIEF | WAY_ASK_COMMAND_REQUEST)) &&
        memchr(q->provider, 0, sizeof(q->provider)) &&
        memchr(q->model, 0, sizeof(q->model)) && !memchr(q->prompt, 0, q->prompt_len) &&
        (!(q->flags & WAY_ASK_COMMAND_REQUEST) || way_local_command(q) != WAY_CMD_NONE);
}
int way_ask_response_valid(const way_ask_request *q, const way_ask_response *r, int len)
{
    return len >= (int)WAY_ASK_RESPONSE_HEAD && r->version == WAY_ASK_VERSION &&
        r->type == q->type && r->req_id == q->req_id && r->text_len <= WAY_ASK_ANSWER_MAX &&
        len == (int)(WAY_ASK_RESPONSE_HEAD + r->text_len) &&
        !(r->flags & ~WAY_ASK_CUT_LENGTH) && memchr(r->error, 0, sizeof(r->error)) &&
        memchr(r->provider, 0, sizeof(r->provider)) && memchr(r->model, 0, sizeof(r->model)) &&
        (r->status < 0 ? r->text_len == 0 && !r->flags && !r->provenance :
         r->status == 0 && r->text_len &&
         ((q->flags & WAY_ASK_COMMAND_REQUEST) ?
          (r->provenance == WAY_ASK_COMMAND_READY && !r->flags && !r->provider[0] &&
           !r->model[0] && !r->error[0] && r->text_len == 1 && r->text[0] == '1') :
          (r->provenance == WAY_ASK_MOCK || r->provenance == WAY_ASK_MODEL ||
          (r->provenance == WAY_ASK_LOCAL_FACT && !q->provider[0] && !q->model[0] &&
           !r->provider[0] && !r->model[0]))));
}
int way_ask_call(const char *endpoint, const way_ask_request *q, way_ask_response *r, int attached)
{
    memset(r, 0, sizeof(*r));
    r->version = WAY_ASK_VERSION; r->type = q->type; r->req_id = q->req_id;
    const char *runtime = getenv("WAY_RUNTIME_DIR");
    if (!runtime || runtime[0] != '/') {
        way_ask_error(r, WAYLLM_ERR_BAD_REQUEST, "answer runtime directory must be absolute");
        return -1;
    }
    uint64_t now = way_clock_ms();
    if (q->deadline_ms <= now) {
        way_ask_error(r, WAYLLM_ERR_TIMEOUT, "wait nearly over on arrival");
        return -1;
    }
    /* The historical -2 report did not retain its transport errno, so a
     * missing listener is unconfirmed. ENOENT from connect means no request
     * was admitted; retry only that case, within the original deadline. */
    uint64_t startup_end = now + 1500;
    if (startup_end > q->deadline_ms) startup_end = q->deadline_ms;
    int n;
    for (;;) {
        now = way_clock_ms();
        uint64_t wait = q->deadline_ms > now ? q->deadline_ms - now + 1000 : 1;
        if (wait > WAY_ASK_WAIT_MS) wait = WAY_ASK_WAIT_MS;
        n = way_call_bounded(endpoint, q, WAY_ASK_REQUEST_HEAD + q->prompt_len,
                             r, sizeof(*r), attached, (uint32_t)wait);
        if (n != -ENOENT || now >= startup_end) break;
        uint64_t after = way_clock_ms();
        if (after >= startup_end) break;
        uint64_t left = startup_end - after;
        way_sleep_ms((uint32_t)(left < 50 ? left : 50));
    }
    if (n < 0) {
        const char *why = n == -ETIMEDOUT ? "time limit reached" :
                          n == -ENOENT && !strcmp(endpoint, "way-ask") ?
                              "answer route unavailable after startup wait" :
                          n == -ENOENT && !strcmp(endpoint, "wayllm-broker") ?
                              "broker unavailable after startup wait" :
                          !strcmp(endpoint, "way-ask") ?
                              "answer route connection failed" :
                          !strcmp(endpoint, "wayllm-broker") ?
                              "broker connection failed" :
                              "answer service connection failed";
        char detail[sizeof(r->error)];
        snprintf(detail, sizeof(detail), "%s (errno=%u)", why,
                 (unsigned)(-(int64_t)n));
        way_ask_error(r, n == -ETIMEDOUT ? WAYLLM_ERR_TIMEOUT : WAYLLM_ERR_PROVIDER,
                      detail);
        return -1;
    }
    if (!way_ask_response_valid(q, r, n)) {
        way_ask_error(r, WAYLLM_ERR_INTERNAL, "invalid answer service response");
        return -1;
    }
    return r->status ? -1 : 0;
}
