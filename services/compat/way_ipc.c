/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "way_ipc.h"
#include "way_proc.h"
#ifdef WAY_KERNEL
#include "way_kernel.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif

/* A connection that has been accepted but has not sent its request yet is
 * kept here so that a silent client cannot hold the server.  It has this long
 * to send; with the table full the oldest is dropped. */
#define WAY_PENDING_MAX      16
#define WAY_PENDING_WAIT_MS  2000u

struct way_endpoint {
    int  lfd;
    int  lock_fd;
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    struct {
        int      fd;
        uint64_t deadline_ms;
    } pend[WAY_PENDING_MAX];
};

static void peer_nobody(way_peer_t *p)
{
    p->pid = 0;
    p->uid = WAY_ID_NOBODY;
    p->gid = WAY_ID_NOBODY;
    p->proc = 0;
    p->pidfd = -1;
}

void way_peer_close(way_peer_t *peer)
{
    if (peer && peer->pidfd >= 0) {
        close(peer->pidfd);
        peer->pidfd = -1;
    }
}

/* <runtime dir>/<name><suffix>, or a negative errno. */
static int endpoint_path(const char *name, const char *suffix, char *out,
                         size_t cap)
{
    const char *dir = getenv("WAY_RUNTIME_DIR");
    if (!dir || dir[0] != '/')
        return -ENOENT;
    size_t n = name ? strlen(name) : 0;
    if (n == 0 || n > WAY_ENDPOINT_NAME_MAX)
        return -EINVAL;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
              c == '_'))
            return -EINVAL;
    }
    int len = snprintf(out, cap, "%s/%s%s", dir, name, suffix);
    if (len < 0 || (size_t)len >= cap)
        return -ENAMETOOLONG;
    return 0;
}

/* The kernel's record of who is at the other end of a connected socket. */
static int peer_of_socket(int fd, way_peer_t *out)
{
    struct ucred uc;
    socklen_t len = sizeof uc;
    int pfd = -1;
    peer_nobody(out);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &uc, &len) != 0)
        return -errno;
    /* pid 0: a peer this process cannot see (another pid namespace) */
    if (len != sizeof uc || uc.pid <= 0)
        return -ESRCH;
    len = sizeof pfd;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pfd, &len) != 0)
        return errno == ENOPROTOOPT ? -ENOTSUP : -ESRCH;
    way_peer_t held;
    int rc = way_proc_of_pidfd(pfd, &held);
    close(pfd);
    if (rc != 0)
        return rc == -EBADF ? -ENOTSUP : rc;
    out->pid = (uint32_t)uc.pid;
    out->uid = (uint32_t)uc.uid;
    out->gid = (uint32_t)uc.gid;
    out->proc = held.proc;
    out->pidfd = held.pidfd;
#ifdef WAY_KERNEL
    struct way_principal principal;
    rc = way_kernel_peer(held.pidfd, &principal);
    if (rc) { way_peer_close(out); peer_nobody(out); return rc; }
    out->uid = principal.acts_for;
#endif
    return 0;
}

/* This kernel must be able to name a peer process, or no caller could be
 * identified and every check built on identity would be a guess. */
static int identity_supported(void)
{
    int sv[2];
    way_peer_t self;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
        return -errno;
    int rc = peer_of_socket(sv[0], &self);
    way_peer_close(&self);
    close(sv[0]);
    close(sv[1]);
    return rc;
}

int way_endpoint_create(const char *name, way_endpoint_t **out)
{
    struct sockaddr_un addr;
    char lock[sizeof addr.sun_path + 8];
    way_endpoint_t *ep;
    int rc;

    *out = NULL;
    if ((rc = identity_supported()) != 0)
        return rc;
    ep = calloc(1, sizeof *ep);
    if (!ep)
        return -ENOMEM;
    ep->lfd = ep->lock_fd = -1;
    for (int i = 0; i < WAY_PENDING_MAX; i++)
        ep->pend[i].fd = -1;
    if ((rc = endpoint_path(name, ".sock", ep->path, sizeof ep->path)) != 0 ||
        (rc = endpoint_path(name, ".lock", lock, sizeof lock)) != 0)
        goto fail;

    /* The name belongs to whoever holds the lock.  Only its holder may
     * remove a socket file left by an earlier owner that died. */
    ep->lock_fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (ep->lock_fd < 0) {
        rc = -errno;
        goto fail;
    }
    if (flock(ep->lock_fd, LOCK_EX | LOCK_NB) != 0) {
        rc = errno == EWOULDBLOCK ? -EADDRINUSE : -errno;
        goto fail;
    }
    (void)unlink(ep->path);

    ep->lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (ep->lfd < 0) {
        rc = -errno;
        goto fail;
    }
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, ep->path, strlen(ep->path) + 1);
    if (bind(ep->lfd, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        listen(ep->lfd, 32) != 0) {
        rc = -errno;
        goto fail;
    }
    *out = ep;
    return 0;
fail:
    if (ep->lfd >= 0)
        close(ep->lfd);
    if (ep->lock_fd >= 0)
        close(ep->lock_fd);
    free(ep);
    return rc;
}

void way_endpoint_close(way_endpoint_t *ep)
{
    if (!ep)
        return;
    for (int i = 0; i < WAY_PENDING_MAX; i++)
        if (ep->pend[i].fd >= 0)
            close(ep->pend[i].fd);
    if (ep->lfd >= 0) {
        close(ep->lfd);
        (void)unlink(ep->path);
    }
    if (ep->lock_fd >= 0)
        close(ep->lock_fd);
    free(ep);
}

/* Read the one request of an accepted connection.  1 with *msg filled and the
 * connection kept as its reply handle; 0 when the connection gave nothing
 * usable and has been closed. */
static int take_request(int fd, way_msg_t *msg)
{
    union {
        char buf[CMSG_SPACE(4 * sizeof(int))];
        struct cmsghdr align;
    } ctl;
    struct iovec iov = { .iov_base = msg->data, .iov_len = sizeof msg->data };
    struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1,
                         .msg_control = ctl.buf,
                         .msg_controllen = sizeof ctl.buf };
    int fds[4], nfds = 0, bad = 0;

    ssize_t n = recvmsg(fd, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return -1; /* nothing yet: keep waiting */
    for (struct cmsghdr *c = n >= 0 ? CMSG_FIRSTHDR(&mh) : NULL; c;
         c = CMSG_NXTHDR(&mh, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
            continue;
        size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int got;
            memcpy(&got, CMSG_DATA(c) + i * sizeof(int), sizeof got);
            if (nfds < 4)
                fds[nfds++] = got;
            else
                close(got);
        }
    }
    /* an empty read is a caller that left; a cut message or more than one
     * attachment is not a request this interface defines */
    if (n <= 0 || (mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || nfds > 1)
        bad = 1;
    if (!bad && peer_of_socket(fd, &msg->sender) != 0)
        bad = 1;
    if (bad) {
        for (int i = 0; i < nfds; i++)
            close(fds[i]);
        close(fd);
        return 0;
    }
    msg->len = (uint32_t)n;
    msg->reply.fd = fd;
    msg->attached = nfds ? fds[0] : -1;
    return 1;
}

static void pend_add(way_endpoint_t *ep, int fd, uint64_t now)
{
    int slot = -1, oldest = 0;
    for (int i = 0; i < WAY_PENDING_MAX; i++) {
        if (ep->pend[i].fd < 0) {
            slot = i;
            break;
        }
        if (ep->pend[i].deadline_ms < ep->pend[oldest].deadline_ms)
            oldest = i;
    }
    if (slot < 0) {
        close(ep->pend[oldest].fd);
        slot = oldest;
    }
    ep->pend[slot].fd = fd;
    ep->pend[slot].deadline_ms = now + WAY_PENDING_WAIT_MS;
}

int way_receive(way_endpoint_t *ep, way_msg_t *msg, int timeout_ms)
{
    uint64_t start = way_clock_ms();
    uint64_t deadline = start + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);

    msg->len = 0;
    msg->reply.fd = -1;
    msg->attached = -1;
    peer_nobody(&msg->sender);

    for (;;) {
        struct pollfd pf[1 + WAY_PENDING_MAX];
        int slot_of[1 + WAY_PENDING_MAX];
        int count = 1;
        uint64_t now = way_clock_ms();
        uint64_t wake = deadline;

        pf[0].fd = ep->lfd;
        pf[0].events = POLLIN;
        pf[0].revents = 0;
        for (int i = 0; i < WAY_PENDING_MAX; i++) {
            if (ep->pend[i].fd < 0)
                continue;
            if (now >= ep->pend[i].deadline_ms) {
                close(ep->pend[i].fd);
                ep->pend[i].fd = -1;
                continue;
            }
            if (ep->pend[i].deadline_ms < wake)
                wake = ep->pend[i].deadline_ms;
            pf[count].fd = ep->pend[i].fd;
            pf[count].events = POLLIN;
            pf[count].revents = 0;
            slot_of[count++] = i;
        }
        int n = poll(pf, (nfds_t)count, wake > now ? (int)(wake - now) : 0);
        if (n < 0)
            return errno == EINTR ? 0 : -errno;

        for (int k = 1; k < count; k++) {
            if (!pf[k].revents)
                continue;
            int slot = slot_of[k];
            int got = take_request(ep->pend[slot].fd, msg);
            if (got < 0)
                continue;
            ep->pend[slot].fd = -1;
            if (got == 1)
                return 1;
        }
        if (pf[0].revents & POLLIN) {
            for (;;) {
                int fd = accept4(ep->lfd, NULL, NULL,
                                 SOCK_CLOEXEC | SOCK_NONBLOCK);
                if (fd < 0)
                    break;
                pend_add(ep, fd, way_clock_ms());
            }
            continue; /* a request usually follows its connection at once */
        }
        if (way_clock_ms() >= deadline)
            return 0;
    }
}

int way_reply(way_msg_t *msg, const void *buf, uint32_t len)
{
    int fd = msg->reply.fd;
    if (fd < 0)
        return -ESTALE;
    msg->reply.fd = -1;
    int rc = 0;
    if (len > WAY_MSG_MAX)
        rc = -EMSGSIZE;
    else if (send(fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT) != (ssize_t)len)
        rc = -ESTALE; /* the caller is no longer waiting */
    close(fd);
    return rc;
}

void way_msg_done(way_msg_t *msg)
{
    if (msg->reply.fd >= 0) {
        close(msg->reply.fd);
        msg->reply.fd = -1;
    }
    if (msg->attached >= 0) {
        close(msg->attached);
        msg->attached = -1;
    }
    way_peer_close(&msg->sender);
}

int way_reply_fd(const way_reply_t *reply)
{
    return reply ? reply->fd : -1;
}

/* A call has ended once its caller closed the connection. */
static int hung_up(int fd)
{
    struct pollfd p = { .fd = fd, .events = POLLIN | POLLRDHUP };
    int n;
    do {
        n = poll(&p, 1, 0);
    } while (n < 0 && errno == EINTR);
    return n < 0 || (p.revents & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL));
}

int way_reply_live(const way_reply_t *reply)
{
    return reply && reply->fd >= 0 && !hung_up(reply->fd);
}

int way_handle_owner(int handle, way_peer_t *out)
{
    struct sockaddr_un addr;
    socklen_t len;
    int value;

    peer_nobody(out);
    if (handle < 0)
        return -EBADF;
    len = sizeof value;
    if (getsockopt(handle, SOL_SOCKET, SO_DOMAIN, &value, &len) != 0 ||
        value != AF_UNIX)
        return -ENOTSOCK;
    len = sizeof value;
    if (getsockopt(handle, SOL_SOCKET, SO_TYPE, &value, &len) != 0 ||
        value != SOCK_SEQPACKET)
        return -ENOTSOCK;
    /* Peer credentials describe whoever called connect() or listen().  Only
     * on the accepted side of a connection are they the caller's: that side
     * carries the endpoint's bound name and its peer has none.  A socket the
     * sender itself connected to some server names that server as its peer,
     * and such a socket must not pass for a call from that server. */
    len = sizeof addr;
    if (getsockname(handle, (struct sockaddr *)&addr, &len) != 0 ||
        len <= offsetof(struct sockaddr_un, sun_path))
        return -EINVAL;
    len = sizeof addr;
    if (getpeername(handle, (struct sockaddr *)&addr, &len) != 0)
        return -ESTALE;
    if (len > offsetof(struct sockaddr_un, sun_path))
        return -EINVAL;
    if (hung_up(handle))
        return -ESTALE;
    int rc = peer_of_socket(handle, out);
    return rc == -ESRCH ? -ESTALE : rc;
}

int64_t way_call_bounded(const char *name, const void *req, uint32_t req_len,
                         void *reply, uint32_t reply_cap, int attach_fd,
                         uint32_t timeout_ms)
{
    struct sockaddr_un addr;
    uint64_t deadline = way_clock_ms() + timeout_ms;
    int64_t rc;

    if (req_len == 0 || req_len > WAY_MSG_MAX)
        return -EMSGSIZE;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    int prc = endpoint_path(name, ".sock", addr.sun_path, sizeof addr.sun_path);
    if (prc != 0)
        return prc;

    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    /* connect and send wait for a full server no longer than the call may */
    struct timeval tv = { .tv_sec = timeout_ms / 1000u,
                          .tv_usec = (long)(timeout_ms % 1000u) * 1000L };
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        rc = errno == ECONNREFUSED || errno == ENOENT ? -ENOENT :
             errno == EAGAIN || errno == EINPROGRESS ? -ETIMEDOUT : -errno;
        goto out;
    }

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctl;
    struct iovec iov = { .iov_base = (void *)req, .iov_len = req_len };
    struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1 };
    if (attach_fd >= 0) {
        memset(&ctl, 0, sizeof ctl);
        mh.msg_control = ctl.buf;
        mh.msg_controllen = sizeof ctl.buf;
        struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &attach_fd, sizeof(int));
    }
    if (sendmsg(fd, &mh, MSG_NOSIGNAL) != (ssize_t)req_len) {
        rc = errno == EAGAIN ? -ETIMEDOUT : errno == EPIPE ? -EPIPE : -errno;
        goto out;
    }

    for (;;) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        uint64_t now = way_clock_ms();
        int n = poll(&p, 1, deadline > now ? (int)(deadline - now) : 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            rc = -errno;
            goto out;
        }
        if (n == 0) {
            rc = -ETIMEDOUT;
            goto out;
        }
        break;
    }
    uint8_t scratch[WAY_MSG_MAX];
    struct iovec riov = { .iov_base = scratch, .iov_len = sizeof scratch };
    struct msghdr rmh = { .msg_iov = &riov, .msg_iovlen = 1 };
    ssize_t got = recvmsg(fd, &rmh, MSG_DONTWAIT);
    if (got < 0)
        rc = errno == ECONNRESET ? -EPIPE : -errno;
    else if (got == 0)
        rc = -EPIPE; /* the server ended the call without a reply */
    else if ((rmh.msg_flags & MSG_TRUNC) || (uint32_t)got > reply_cap)
        rc = -EMSGSIZE;
    else {
        memcpy(reply, scratch, (size_t)got);
        rc = got;
    }
out:
    close(fd);
    return rc;
}

int64_t way_call(const char *name, const void *req, uint32_t req_len,
                 void *reply, uint32_t reply_cap, int attach_fd)
{
    return way_call_bounded(name, req, req_len, reply, reply_cap, attach_fd,
                            WAY_CALL_TIMEOUT_MS);
}
