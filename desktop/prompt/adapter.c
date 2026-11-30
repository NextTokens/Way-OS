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

/* Two plain reads; main.rs (card_state::tick) decides what they mean. The plane:
 * 1 with *left_ms its remaining time while it still offers this card, else 0. */
int wp_plane(uint32_t *left_ms)
{
    return prompt_tick(&card, &plane, left_ms) == PROMPT_KEEP;
}

/* The kernel ticket of this card: 1 with its WAY_CONSENT_* state and remaining
 * time, or 0 when it cannot be read. */
int wp_kernel(uint32_t *state, uint32_t *remaining_ms)
{
    struct way_consent_info info;
    if (!ticket_info(card.offer.task_id, &info)) return 0;
    *state = info.state;
    *remaining_ms = info.remaining_ms;
    return 1;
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
