/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "questions.h"
#include <string.h>

int way_question_form(const way_ask_request *q, char normalized[WAY_QUESTION_FORM_MAX])
{
    size_t n = q->prompt_len;
    const char *p = q->prompt;
    while (n && p[n - 1] == ' ') n--;
    if (n && p[n - 1] == '.') n--;
    else while (n && (p[n - 1] == '?' || p[n - 1] == '!')) n--;
    while (n && p[n - 1] == ' ') n--;
    size_t used = 0;
    for (size_t i = 0; i < n; ++i) {
        char c = p[i];
        if (c == ' ' && (!used || normalized[used - 1] == ' ')) continue;
        if (used + 1 >= WAY_QUESTION_FORM_MAX) return 0;
        normalized[used++] = (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
    }
    normalized[used] = 0;
    return 1;
}

enum way_local_command way_local_command(const way_ask_request *q)
{
    static const struct { const char *text; enum way_local_command kind; } forms[] = {
        {"show cpu usage", WAY_CMD_CPU}, {"what's my cpu usage", WAY_CMD_CPU}, {"what is my cpu usage", WAY_CMD_CPU},
        {"how busy is my cpu", WAY_CMD_CPU}, {"show current cpu usage", WAY_CMD_CPU},
        {"show me my mounted drives", WAY_CMD_DRIVES}, {"show mounted drives", WAY_CMD_DRIVES}, {"list mounted drives", WAY_CMD_DRIVES},
        {"which drives are mounted", WAY_CMD_DRIVES}, {"what drives are mounted", WAY_CMD_DRIVES},
        {"show resource pressure", WAY_CMD_PRESSURE}, {"why is my computer slow", WAY_CMD_PRESSURE},
        {"diagnose way-w1-harmless", WAY_CMD_DIAGNOSE}, {"diagnose the sample service", WAY_CMD_DIAGNOSE},
    };
    char normalized[WAY_QUESTION_FORM_MAX];
    if (q->provider[0] || q->model[0] || !way_question_form(q, normalized)) return WAY_CMD_NONE;
    for (size_t i = 0; i < sizeof(forms)/sizeof(forms[0]); ++i)
        if (!strcmp(forms[i].text, normalized)) return forms[i].kind;
    return WAY_CMD_NONE;
}
