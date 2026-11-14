/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Port of userland/servers/wayllm-broker/provider_mock.c at a581659e:
 * deterministic reverse and repeated long answers, without embedded test hooks. */
#include "provider.h"
#include <string.h>
void provider_mock(const way_ask_request *q, way_ask_response *r)
{
    unsigned cap = q->flags & WAY_ASK_BRIEF ? 79 : WAY_ASK_ANSWER_MAX;
    if (q->max_tokens > 256) {
        way_ask_error(r, WAYLLM_ERR_QUOTA_EXCEEDED, "requested output tokens exceed provider budget");
        return;
    }
    strcpy(r->provider, "mock"); strcpy(r->model, "mock-reverse");
    strcpy(r->text, "[mock] reverse=");
    unsigned p = strlen(r->text), n = q->prompt_len;
    if (n > cap - p) { n = cap - p; r->flags |= WAY_ASK_CUT_LENGTH; }
    while (n && (q->prompt[n-1] == '\n' || q->prompt[n-1] == ' ')) --n;
    while (n) r->text[p++] = q->prompt[--n];
    if (!(q->flags & WAY_ASK_BRIEF)) {
        unsigned line = p;
        while (p + 1 + line <= cap) {
            r->text[p++] = '\n';
            memcpy(r->text + p, r->text, line); p += line;
        }
    }
    r->text[p] = 0; r->text_len = p; r->provenance = WAY_ASK_MOCK;
}
