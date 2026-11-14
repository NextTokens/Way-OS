/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Reuse the desktop's reviewed C seam and the carried prompt rules. */
#include "../helper/adapter.c"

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
