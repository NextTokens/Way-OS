/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The stand-in behind way_ticket.h: tickets in this process's memory, with
 * the transitions the kernel object will enforce.  It binds nothing to the
 * verb or the requester; the consent plane's own state machine is the only
 * guard until the kernel's tickets and tokens replace this file.
 */
#include "way_ticket.h"

#include <errno.h>
#include <stddef.h>

enum { T_FREE = 0, T_WAITING, T_APPROVED, T_REDEEMED };

#define TICKET_MAX 16

static struct {
    uint32_t id;
    int      state;
} tickets[TICKET_MAX];
static uint32_t last_id;

static int find(uint32_t id)
{
    for (int i = 0; i < TICKET_MAX; i++)
        if (tickets[i].state != T_FREE && tickets[i].id == id)
            return i;
    return -1;
}

int64_t way_ticket_create(const way_ticket_req_t *req)
{
    if (!req || !req->verb || !req->args || req->requester < 0)
        return -EINVAL;
    for (int i = 0; i < TICKET_MAX; i++) {
        if (tickets[i].state != T_FREE)
            continue;
        if (last_id == UINT32_MAX)
            return -EOVERFLOW;
        tickets[i].id = ++last_id;
        tickets[i].state = T_WAITING;
        return tickets[i].id;
    }
    return -ENOSPC;
}

static int move(uint32_t id, int from, int to)
{
    int i = find(id);
    if (i < 0)
        return -ENOENT;
    if (tickets[i].state != from)
        return -EINVAL;
    tickets[i].state = to;
    return 0;
}

int way_ticket_approve(uint32_t id) { return move(id, T_WAITING, T_APPROVED); }
int way_ticket_reject(uint32_t id)  { return move(id, T_WAITING, T_FREE); }
int way_ticket_cancel(uint32_t id)  { return move(id, T_WAITING, T_FREE); }
int way_ticket_redeem(uint32_t id)  { return move(id, T_APPROVED, T_REDEEMED); }

int way_ticket_close(uint32_t id, int ok, const char *why)
{
    (void)ok;
    (void)why;
    int i = find(id);
    if (i < 0)
        return -ENOENT;
    if (tickets[i].state == T_WAITING)
        return -EINVAL;
    tickets[i].state = T_FREE;
    return 0;
}
