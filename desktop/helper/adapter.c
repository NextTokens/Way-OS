/* SPDX-License-Identifier: GPL-3.0-or-later */
/* C seam to the carried W1 IPC and prompt rules; all framing lives in Rust. */
#define _GNU_SOURCE
#include "../../services/consent/prompt_rules.h"
#include "../../services/compat/way_ipc.h"
#include "../../services/compat/way_kernel.h"
#include "../../services/compat/way_proc.h"
#include <errno.h>
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

struct desktop_card {
    uint32_t task, corr, tier, remaining;
    char noun[33], text[225];
};
static prompt_card_t card;
static int shell_fd = -1;
static uint64_t shell_proc;
static uint32_t shell_uid;
static int64_t call(int type, uint32_t arg, void *reply, unsigned cap)
{
    uint32_t req[2] = {(uint32_t)type, arg};
    return way_call_bounded(AGENTD_ENDPOINT, req, sizeof req, reply, cap, -1, 1000);
}
static int next(void *ctx, consent_next_extra_t *offer)
{
    (void)ctx;
    unsigned char reply[256];
    int32_t status;
    int64_t n = call(AGENTD_CONSENT_NEXT, 0, reply, sizeof reply);
    if (n != 4 + (int64_t)sizeof *offer) return 0;
    memcpy(&status, reply, 4);
    if (status) return 0;
    memcpy(offer, reply + 4, sizeof *offer);
    return 1;
}
static int32_t decide(int type, uint32_t task)
{
    int32_t status = -EIO;
    return call(type, task, &status, sizeof status) == 4 ? status : -EIO;
}
static int32_t approve(void *ctx, uint32_t task) { (void)ctx; return decide(AGENTD_TASK_APPROVE, task); }
static int32_t deny(void *ctx, uint32_t task) { (void)ctx; return decide(AGENTD_TASK_REJECT, task); }
static uint64_t now(void *ctx) { (void)ctx; return way_clock_ms(); }
static const prompt_plane_t plane = {next, approve, deny, now, NULL};

int wd_init(uint32_t pid, uint32_t uid)
{
    int self = way_proc_self();
    struct way_principal p;
    if (self < 0 || way_kernel_peer(self, &p) || p.rights != WAY_RIGHT_CONSENT_PRESENT)
        return -1;
    close(self);
    shell_fd = syscall(SYS_pidfd_open, pid, 0);
    way_peer_t identity;
    if (shell_fd < 0 || way_proc_of_pidfd(shell_fd, &identity)) return -1;
    shell_proc = identity.proc;
    way_proc_drop(identity.pidfd);
    shell_uid = uid;
    return 0;
}
int wd_alive(void) { return way_proc_alive(shell_fd); }
int wd_auth(int fd)
{
    struct ucred cred;
    socklen_t len = sizeof cred;
    int peer = -1;
    socklen_t plen = sizeof peer;
    way_peer_t identity;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) || cred.uid != shell_uid ||
        getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &peer, &plen)) return 0;
    int rc = way_proc_of_pidfd(peer, &identity);
    close(peer);
    if (rc) return 0;
    int same = identity.proc == shell_proc;
    way_proc_drop(identity.pidfd);
    return same && wd_alive();
}
int wd_open(struct desktop_card *out)
{
    int rc = prompt_open(&card, &plane);
    if (rc != 1) return rc;
    memset(out, 0, sizeof *out);
    out->task = card.offer.task_id; out->corr = card.offer.corr;
    out->tier = card.tier; out->remaining = card.offer.remaining_ms;
    memcpy(out->noun, card.noun, sizeof out->noun);
    memcpy(out->text, card.offer.card, card.offer.card_len);
    /* The display acknowledgement, not polling, starts the arming interval. */
    card.armed_at_ms = UINT64_MAX;
    return 1;
}
void wd_shown(void) { card.armed_at_ms = way_clock_ms() + CONSENT_ARM_MS; }
uint64_t wd_age(void) { return card.armed_at_ms == UINT64_MAX ? 0 : way_clock_ms() - (card.armed_at_ms - CONSENT_ARM_MS); }
int wd_armed(void) { return way_clock_ms() >= card.armed_at_ms; }
int wd_tick(void) { uint32_t left; return prompt_tick(&card, &plane, &left); }
int wd_answer(int yes, const char *noun, char *status)
{
    const char *s;
    int rc = yes ? prompt_approve(&card, &plane, noun, &s) : prompt_deny(&card, &plane, &s);
    /* All rule diagnostics are fixed strings smaller than this ABI buffer. */
    snprintf(status, 160, "%s", s);
    return rc;
}
