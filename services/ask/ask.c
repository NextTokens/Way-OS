/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Port of wa_answer_run, userland/servers/wayagent/planner.c:958-1016,
 * at a581659e. One provider chat request; model text never becomes an action. */
#include "../broker/server.h"
static void answer(const way_ask_request *q, way_ask_response *r, way_msg_t *m)
{
    if (m->attached >= 0) {
        way_ask_error(r, WAYLLM_ERR_BAD_REQUEST, "answer request takes no attachment"); return;
    }
    way_ask_call("wayllm-broker", q, r, way_reply_fd(&m->reply));
}
int main(void) { return way_ask_serve("way-ask", answer); }
