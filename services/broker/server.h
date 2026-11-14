/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WAY_ASK_SERVER_H
#define WAY_ASK_SERVER_H
#include "protocol.h"
#include "../compat/way_ipc.h"
typedef void (*way_ask_handler)(const way_ask_request *, way_ask_response *, way_msg_t *);
int way_ask_serve(const char *endpoint, way_ask_handler handler);
#endif
