/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The consent plane: cards, their state machine, the limits, the claim.
 * Ported from the consent part of the old agentd (see consent_plane.c).
 *
 * Every caller is a way_peer_t the kernel filled in.  The steps are exported
 * so that the daemon's dispatch and a test can both drive them; they reach
 * the outside world only through way_proc.h, way_rights.h, way_audit.h and
 * way_ticket.h.
 */
#ifndef WAY_CONSENT_PLANE_H
#define WAY_CONSENT_PLANE_H

#include <stdint.h>
#include "agentd_consent.h"
#include "../compat/way_ipc.h"

void consent_plane_init(void);

/* At least once a second, busy or idle: write deferred audit records and
 * apply every time bound, so a card's lifetime does not depend on traffic. */
void consent_plane_housekeep(void);

/* Serve one received request.  Writes the reply (at least its 4-byte status)
 * and returns its length. */
uint32_t consent_plane_serve(const way_msg_t *msg, uint8_t *reply,
                             uint32_t reply_cap);

/* nominee NULL revokes the nomination. */
int32_t consent_nominate(const way_peer_t *sender, const way_peer_t *nominee);

/* leader is the attached session leader, or NULL when none was attached. */
int32_t consent_session_update(const way_peer_t *sender,
                               const agentd_session_update_t *req,
                               const way_peer_t *leader);

/* asker is the kernel's word about the attached reply handle and asker_rc
 * the result of asking (0, or the reason there is no word).  Returns the new
 * card's task id (> 0) or a negative status. */
int32_t consent_raise(const consent_raise_req_t *req, const way_peer_t *raiser,
                      const way_peer_t *asker, int asker_rc,
                      consent_raise_extra_t *extra);

/* 0 with *out filled, 1 when no card waits, or a negative status. */
int32_t consent_next(const way_peer_t *sender, uint32_t after,
                     consent_next_extra_t *out);

int32_t consent_poll(const way_peer_t *sender, uint32_t task_id,
                     consent_poll_extra_t *out);

int32_t consent_begin(const consent_begin_req_t *req, const way_peer_t *sender,
                      const way_peer_t *asker, int asker_rc,
                      consent_begin_extra_t *out);

int32_t consent_done(const consent_done_req_t *req, const way_peer_t *sender);

int32_t consent_task_approve(uint32_t task_id, const way_peer_t *sender);
int32_t consent_task_reject(uint32_t task_id, const way_peer_t *sender);
int32_t consent_task_cancel(uint32_t task_id, const way_peer_t *sender);

#endif
