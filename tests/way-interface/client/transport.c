/* SPDX-License-Identifier: Apache-2.0 */
/* See transport.h.  System headers only. */
#include "transport.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int address(const char *endpoint, struct sockaddr_un *addr)
{
    const char *dir = getenv("WAY_RUNTIME_DIR");
    if (!dir || dir[0] != '/')
        return -ENOENT;
    memset(addr, 0, sizeof *addr);
    addr->sun_family = AF_UNIX;
    int n = snprintf(addr->sun_path, sizeof addr->sun_path, "%s/%s.sock", dir, endpoint);
    return n > 0 && (size_t)n < sizeof addr->sun_path ? 0 : -ENAMETOOLONG;
}

ssize_t wl_call(const char *endpoint, const void *req, size_t len,
                void *reply, size_t cap, int attach_fd, int timeout_ms)
{
    struct sockaddr_un addr;
    int rc = address(endpoint, &addr);
    if (rc)
        return rc;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    struct iovec iov = { (void *)req, len };
    struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1 };
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } control;
    if (attach_fd >= 0) {
        memset(&control, 0, sizeof control);
        mh.msg_control = control.buf;
        mh.msg_controllen = sizeof control.buf;
        struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &attach_fd, sizeof(int));
    }
    if (sendmsg(fd, &mh, MSG_NOSIGNAL) != (ssize_t)len) {
        rc = -errno;
        close(fd);
        return rc ? rc : -EIO;
    }
    struct pollfd p = { fd, POLLIN, 0 };
    rc = poll(&p, 1, timeout_ms);
    if (rc <= 0) {
        close(fd);
        return rc == 0 ? -ETIMEDOUT : -errno;
    }
    ssize_t n = recv(fd, reply, cap, 0);
    rc = n < 0 ? -errno : 0;
    close(fd);
    if (n == 0)
        return -EPIPE;
    return n < 0 ? rc : n;
}

int wl_listen(const char *endpoint)
{
    struct sockaddr_un addr;
    int rc = address(endpoint, &addr);
    if (rc)
        return rc;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(fd, 4) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    return fd;
}
