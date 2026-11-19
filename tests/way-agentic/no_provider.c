/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest answer-service fixture: no provider and no model work. */
#include "../../services/broker/server.h"
static void answer(const way_ask_request *q, way_ask_response *r, way_msg_t *m)
{
    (void)q; (void)m;
    way_ask_error(r, WAYLLM_ERR_NOT_CONFIGURED,
                  "AI not configured. Set up a provider to ask questions.");
}
int main(void) { return way_ask_serve("wayllm-broker", answer); }
