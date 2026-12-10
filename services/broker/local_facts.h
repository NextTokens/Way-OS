/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WAY_ASK_LOCAL_FACTS_H
#define WAY_ASK_LOCAL_FACTS_H
#include "protocol.h"

/* Return 1 for a local question, including an unavailable local answer. */
int way_ask_local_facts(const way_ask_request *q, way_ask_response *r);
#endif
