/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Reuse the desktop's reviewed C seam and the carried prompt rules. */
#include "../helper/adapter.c"
#include <fcntl.h>
#include <pwd.h>
#include <sys/ioctl.h>

/* The plane supplies the card. The kernel supplies the identity of its
 * requester; a card string or the requester's claimed pid/uid never does.
 * user receives the raw account name of acts_for from the account database
 * (at most 63 bytes, "" when there is none); main.rs decides what of it is
 * shown. */
static int ticket_info(uint32_t ticket, struct way_consent_info *info)
{
    memset(info, 0, sizeof *info);
    info->ticket = ticket;
    int fd = open("/dev/way-consent", O_RDWR | O_CLOEXEC);
    int ok = fd >= 0 && ioctl(fd, WAY_CONSENT_IOC_READ, info) == 0;
    if (fd >= 0) close(fd);
    return ok;
}

int wp_open(struct desktop_card *out, uint64_t *principal, uint32_t *acts_for,
            char user[64])
{
    int rc = wd_open(out);
    if (rc != 1) return rc;
    struct way_consent_info info;
    if (!ticket_info(out->task, &info) || info.state != WAY_CONSENT_SHOWN ||
        !(info.requester.flags & WAY_PRINCIPAL_AGENT) ||
        !info.requester.principal || info.requester.acts_for != card.offer.asker_uid) {
        char status[160];
        (void)wd_answer(0, "", status);
        return 0;
    }
    *principal = info.requester.principal;
    *acts_for = info.requester.acts_for;
    user[0] = 0;
    struct passwd account, *found = NULL;
    char storage[1024];
    if (getpwuid_r((uid_t)*acts_for, &account, storage, sizeof storage, &found) == 0 &&
        found && found->pw_name)
        snprintf(user, 64, "%s", found->pw_name);
    return 1;
}

/* 0 while the same card is on offer, with *left_ms the nearer of the plane's
 * and the kernel ticket's deadlines; 1 once the plane has taken it down. */
int wp_tick(uint32_t *left_ms)
{
    uint32_t plane_left;
    if (prompt_tick(&card, &plane, &plane_left) != PROMPT_KEEP) return 1;
    struct way_consent_info info;
    *left_ms = plane_left;
    if (ticket_info(card.offer.task_id, &info) && info.remaining_ms < plane_left)
        *left_ms = info.remaining_ms;
    return 0;
}

/* The kernel's final word on the card's ticket (WAY_CONSENT_*), 0 when it
 * can no longer be read. */
uint32_t wp_final(void)
{
    struct way_consent_info info;
    return ticket_info(card.offer.task_id, &info) ? info.state : 0;
}

int wp_init(void) { return wd_init((uint32_t)getpid(), 61200); }
int wp_auth(int fd)
{
    struct ucred cred;
    socklen_t n = sizeof cred;
    int peer = -1;
    socklen_t pn = sizeof peer;
    struct way_principal p;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &n) || cred.uid != 61200 ||
        getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &peer, &pn)) return 0;
    int rc = way_kernel_peer(peer, &p);
    close(peer);
    return !rc && p.rights == 0;
}
