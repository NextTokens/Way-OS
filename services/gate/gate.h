/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The action gate as the wayagent service drives it.  See gate.c. */
#ifndef WAY_GATE_H
#define WAY_GATE_H

#include <stdint.h>
#include "../compat/way_ipc.h"

/* consent_wait_ms: how long a card raised by the gate may wait for its
 * decision; the consent plane cuts it to its own bound.  setup_file: where
 * the owner's setup answers are read, at every verb. */
void wayagent_gate_init(uint32_t consent_wait_ms, const char *setup_file);

/* Serve one received request.  Writes the reply and returns its length. */
uint32_t wayagent_serve(const way_msg_t *msg, uint8_t *reply,
                        uint32_t reply_cap);

/* Once a second, busy or idle: close cards the consent plane has decided
 * while their askers are silent or gone, and resend a DONE still owed. */
void wayagent_housekeep(void);

#endif
