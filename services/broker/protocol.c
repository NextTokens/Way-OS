/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Port of the synchronous answer contract in userland/servers/wayagent/planner.c
 * and userland/libc/include/wayos/wayllm_broker.h at a581659e. */
#include "protocol.h"
#include "../compat/way_ipc.h"
#include "../compat/way_proc.h"
#include <errno.h>
#include <stdio.h>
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
        q->temperature_q8 <= 256 && !(q->flags & ~WAY_ASK_BRIEF) &&
        memchr(q->provider, 0, sizeof(q->provider)) &&
        memchr(q->model, 0, sizeof(q->model)) && !memchr(q->prompt, 0, q->prompt_len);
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
         (r->provenance == WAY_ASK_MOCK || r->provenance == WAY_ASK_MODEL));
}
int way_ask_call(const char *endpoint, const way_ask_request *q, way_ask_response *r, int attached)
{
    memset(r, 0, sizeof(*r));
    r->version = WAY_ASK_VERSION; r->type = q->type; r->req_id = q->req_id;
    uint64_t now = way_clock_ms();
    if (q->deadline_ms <= now) {
        way_ask_error(r, WAYLLM_ERR_TIMEOUT, "wait nearly over on arrival");
        return -1;
    }
    uint64_t wait = q->deadline_ms - now + 1000;
    if (wait > WAY_ASK_WAIT_MS) wait = WAY_ASK_WAIT_MS;
    int n = way_call_bounded(endpoint, q, WAY_ASK_REQUEST_HEAD + q->prompt_len,
                            r, sizeof(*r), attached, wait);
    if (n < 0) {
        way_ask_error(r, n == -ETIMEDOUT ? WAYLLM_ERR_TIMEOUT : WAYLLM_ERR_PROVIDER,
                      n == -ETIMEDOUT ? "time limit reached" : "answer service unavailable");
        return -1;
    }
    if (!way_ask_response_valid(q, r, n)) {
        way_ask_error(r, WAYLLM_ERR_INTERNAL, "invalid answer service response");
        return -1;
    }
    return r->status ? -1 : 0;
}
