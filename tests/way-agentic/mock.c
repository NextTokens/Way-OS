/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest fixture: only the production deterministic mock provider. */
#include "../../services/broker/server.h"
#include "../../services/broker/provider.h"
static void answer(const way_ask_request *q, way_ask_response *r, way_msg_t *m)
{ (void)m; provider_mock(q,r); }
int main(void) { return way_ask_serve("wayllm-broker",answer); }
