/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The setup service's side of one owner request (way-ai-setup serve, image/ai_setup.rs):
 * which live process is asking, on which terminal, and whether that is still so. Linked
 * into the helper. Every refusal here comes before polkit, the lock, any prompt or any
 * provider record (docs/interfaces/way-ai-modes.md, "The setup service").
 *
 * Test builds (-DWAY_AI_SETUP_TEST, tests/way-ask/serve_test.py) read the requester's Way
 * principal from a fixture file instead of the kernel; nothing else differs. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <termios.h>
#include <unistd.h>
#ifndef WAY_AI_SETUP_TEST
#include <linux/lsm.h>
#include <linux/way.h>
#endif

#ifndef SO_PASSPIDFD
#define SO_PASSPIDFD 76
#endif
#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif
#ifndef SCM_PIDFD
#define SCM_PIDFD 0x04
#endif
#ifndef PID_FS_MAGIC
#define PID_FS_MAGIC 0x50494446 /* "PIDF" */
#endif
#define WAY_AI_AGENT_FLAG 1u /* WAY_PRINCIPAL_AGENT */
/* capset(2) version 3, as linux/capability.h has it (that header is not usable from the
 * kernel tree's uapi folder without installation). */
#define WAY_AI_CAP_V3 0x20080522
struct way_ai_cap_header { uint32_t version; int pid; };
struct way_ai_cap_data { uint32_t effective, permitted, inheritable; };

/* The request protocol: the service sends HELLO once its socket options are set, the client
 * answers with exactly one request text and one descriptor, the service ends with one reply
 * ('R', a status digit, a fixed text). Nothing else from the client is ever used: what it sends
 * after its request is read only to be dropped unread (way_ai_reply). */
static const char HELLO[] = "WAYAI1 ready";
static const char *const REQUEST[] = { NULL, "WAYAI1 set", "WAYAI1 replace", "WAYAI1 remove" };

enum {
    E_SOCKET = -1, E_TIMEOUT = -2, E_MALFORMED = -3, E_DESCRIPTORS = -4, E_SENDER = -5,
    E_OWNER = -6, E_AGENT = -7, E_PRINCIPAL = -8, E_TERMINAL = -9, E_FOREGROUND = -10,
    E_GONE = -11, E_CHANGED = -12, E_HANGUP = -13, E_TTY_HANGUP = -14, E_KERNEL = -15,
};

const char *way_ai_refusal(int code)
{
    switch (code) {
    case E_SOCKET: return "not a setup connection";
    case E_TIMEOUT: return "the request did not arrive in time";
    case E_MALFORMED: return "malformed request";
    case E_DESCRIPTORS: return "a request carries exactly one terminal";
    case E_SENDER: return "the request was not sent by the connecting process";
    case E_OWNER: return "only the machine owner can configure AI";
    case E_AGENT: return "an agent cannot configure AI";
    case E_PRINCIPAL: return "the requester's principal is not available";
    case E_TERMINAL: return "the descriptor is not the requester's own controlling terminal";
    case E_FOREGROUND: return "the requester is not in the foreground of its terminal";
    case E_GONE: return "the requester ended";
    case E_CHANGED: return "the requester's identity changed";
    case E_HANGUP: return "the requester disconnected";
    case E_TTY_HANGUP: return "the terminal hung up";
    case E_KERNEL: return "this kernel cannot bind a requester to one process";
    default: return "request refused";
    }
}

/* Shared with image/ai_setup.rs (struct Bound, 56 bytes). */
struct way_ai_bound {
    int32_t sock, pidfd, tty, op;
    int32_t pid;
    uint32_t uid;
    uint64_t start, rdev;
    uint64_t principal_id;
    uint32_t principal_flags, principal_acts_for;
};
_Static_assert(sizeof(struct way_ai_bound) == 56, "struct Bound in ai_setup.rs");

struct proc_facts { uint64_t start; int32_t pgrp, tpgid; uint32_t tty_nr; };

static int alive(int pidfd)
{
    struct pollfd p = { .fd = pidfd, .events = POLLIN };
    for (;;) {
        int n = poll(&p, 1, 0);
        if (n < 0 && errno == EINTR)
            continue;
        return n == 0; /* readable: exited; an error: nothing to trust */
    }
}

/* The identity of a process descriptor: its pidfs inode and the pid it names. */
static int pidfd_identity(int pidfd, uint64_t *ino, int32_t *pid)
{
    struct statfs fs;
    struct stat st;
    char path[64], line[128];
    if (fstatfs(pidfd, &fs) || fs.f_type != PID_FS_MAGIC || fstat(pidfd, &st))
        return E_KERNEL;
    *ino = st.st_ino;
    *pid = -1;
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", pidfd);
    FILE *f = fopen(path, "re");
    if (!f)
        return E_KERNEL;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "Pid:", 4)) {
            *pid = (int32_t)strtol(line + 4, NULL, 10);
            break;
        }
    fclose(f);
    return *pid > 0 ? 0 : E_GONE;
}

static int read_small(const char *path, char *buf, size_t size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, size - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    return 0;
}

/* /proc/<pid>/stat after the command name: field 3 is token 0. */
static int proc_facts(int32_t pid, struct proc_facts *out)
{
    char path[64], buf[1024], *save = NULL;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    if (read_small(path, buf, sizeof buf))
        return E_GONE;
    char *rest = strrchr(buf, ')');
    if (!rest)
        return E_GONE;
    int index = 0;
    for (char *tok = strtok_r(rest + 1, " ", &save); tok; tok = strtok_r(NULL, " ", &save), index++) {
        if (index == 2) out->pgrp = (int32_t)strtol(tok, NULL, 10);
        else if (index == 4) out->tty_nr = (uint32_t)strtoul(tok, NULL, 10);
        else if (index == 5) out->tpgid = (int32_t)strtol(tok, NULL, 10);
        else if (index == 19) { out->start = strtoull(tok, NULL, 10); return 0; }
    }
    return E_GONE;
}

/* Real, effective, saved and file-system uid all the same. */
static int proc_uids(int32_t pid, uint32_t uid)
{
    char path[64], buf[2048];
    unsigned long r, e, s, f;
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    if (read_small(path, buf, sizeof buf))
        return E_GONE;
    char *line = strstr(buf, "\nUid:");
    if (!line || sscanf(line + 5, "%lu %lu %lu %lu", &r, &e, &s, &f) != 4)
        return E_GONE;
    return r == uid && e == uid && s == uid && f == uid ? 0 : E_CHANGED;
}

static int principal_of(int pidfd, uint64_t *id, uint32_t *flags, uint32_t *acts_for)
{
#ifdef WAY_AI_SETUP_TEST
    /* Stand-in for WAY_IOC_PEER: "id flags acts_for" from the fixture file's first line, or
     * from a later line "pid=<pid> id flags acts_for" for that one process. */
    char buf[1024], *save = NULL;
    unsigned long long line_id, use_id = 0;
    unsigned long line_flags, line_for, use_flags = 0, use_for = 0, for_pid;
    uint64_t ino;
    int32_t pid;
    int found = 0;
    const char *path = getenv("WAY_AI_SETUP_TEST_PRINCIPAL");
    if (!path || read_small(path, buf, sizeof buf) || pidfd_identity(pidfd, &ino, &pid))
        return E_PRINCIPAL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (sscanf(line, "pid=%lu %llu %lu %lu", &for_pid, &line_id, &line_flags, &line_for) == 4) {
            if ((int32_t)for_pid != pid)
                continue;
            found = 2;
        } else if (!found && sscanf(line, "%llu %lu %lu", &line_id, &line_flags, &line_for) == 3) {
            found = 1;
        } else {
            continue;
        }
        use_id = line_id, use_flags = line_flags, use_for = line_for;
        if (found == 2)
            break;
    }
    if (!found)
        return E_PRINCIPAL;
    *id = use_id;
    *flags = (uint32_t)use_flags;
    *acts_for = (uint32_t)use_for;
    return 0;
#else
    struct way_peer peer = { .pidfd = pidfd };
    int fd = open("/dev/way", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return E_PRINCIPAL;
    int rc = ioctl(fd, WAY_IOC_PEER, &peer);
    close(fd);
    if (rc)
        return E_PRINCIPAL;
    *id = peer.principal.id;
    *flags = peer.principal.flags;
    *acts_for = peer.principal.acts_for;
    return 0;
#endif
}

/* The tty_nr of /proc/<pid>/stat is the kernel's new_encode_dev of the terminal. */
static int same_device(uint32_t tty_nr, dev_t rdev)
{
    unsigned int major_nr = (tty_nr >> 8) & 0xfff;
    unsigned int minor_nr = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
    return tty_nr && major(rdev) == major_nr && minor(rdev) == minor_nr;
}

/* A pseudo-terminal slave (Unix98, majors 136-143) or a virtual console (4, minors 1-63):
 * never a pty master, a serial line, a pipe or a file. */
static int terminal_kind(dev_t rdev)
{
    unsigned int ma = major(rdev), mi = minor(rdev);
    return (ma >= 136 && ma <= 143) || (ma == 4 && mi >= 1 && mi <= 63);
}

static int check_live(const struct way_ai_bound *b)
{
    struct proc_facts now = { 0 };
    uint64_t id;
    uint32_t flags, acts_for;
    if (!alive(b->pidfd))
        return E_GONE;
    int rc = proc_facts(b->pid, &now);
    if (rc)
        return rc;
    if (now.start != b->start)
        return E_GONE;
    if (!same_device(now.tty_nr, (dev_t)b->rdev))
        return E_TERMINAL;
    if (now.tpgid <= 0 || now.tpgid != now.pgrp)
        return E_FOREGROUND;
    if ((rc = proc_uids(b->pid, b->uid)))
        return rc;
    if ((rc = principal_of(b->pidfd, &id, &flags, &acts_for)))
        return rc;
    if (flags & WAY_AI_AGENT_FLAG)
        return E_AGENT;
    if (id != b->principal_id || flags != b->principal_flags || acts_for != b->principal_acts_for)
        return E_CHANGED;
    /* Alive after the reads: the pid named this process throughout them. */
    return alive(b->pidfd) ? 0 : E_GONE;
}

static int connection_open(int sock)
{
    struct pollfd p = { .fd = sock, .events = POLLIN | POLLRDHUP };
    int n;
    while ((n = poll(&p, 1, 0)) < 0 && errno == EINTR)
        ;
    if (n < 0 || (p.revents & (POLLHUP | POLLRDHUP | POLLERR | POLLNVAL)))
        return E_HANGUP;
    if (p.revents & POLLIN)
        return E_MALFORMED; /* nothing more may come after the request */
    return 0;
}

int way_ai_recheck(const struct way_ai_bound *b)
{
    int rc = connection_open(b->sock);
    return rc ? rc : check_live(b);
}

static void close_all(int *fds, int n)
{
    for (int i = 0; i < n; i++)
        if (fds[i] >= 0)
            close(fds[i]);
}

int way_ai_accept(int sock, uint32_t owner, int timeout_ms, struct way_ai_bound *out)
{
    int domain = 0, type = 0, one = 1, pidfd = -1;
    socklen_t len = sizeof domain;
    struct ucred peer;
    memset(out, 0, sizeof *out);
    out->sock = sock;
    out->pidfd = out->tty = -1;
    if (getsockopt(sock, SOL_SOCKET, SO_DOMAIN, &domain, &len) || domain != AF_UNIX)
        return E_SOCKET;
    len = sizeof type;
    if (getsockopt(sock, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_SEQPACKET)
        return E_SOCKET;
    len = sizeof peer;
    if (getsockopt(sock, SOL_SOCKET, SO_PEERCRED, &peer, &len) || len != sizeof peer || peer.pid <= 0)
        return E_SOCKET;
    /* The UID first: a second user is refused before anything is read from it. */
    if (peer.uid != owner)
        return E_OWNER;
    len = sizeof pidfd;
    if (getsockopt(sock, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &len) || pidfd < 0)
        return errno == ESRCH ? E_GONE : E_KERNEL;
    fcntl(pidfd, F_SETFD, FD_CLOEXEC);
    out->pidfd = pidfd;
    uint64_t peer_ino;
    int32_t peer_pid;
    int rc = pidfd_identity(pidfd, &peer_ino, &peer_pid);
    if (rc)
        return rc;
    if (peer_pid != peer.pid)
        return E_GONE;
    out->pid = peer.pid;
    out->uid = peer.uid;
    if (setsockopt(sock, SOL_SOCKET, SO_PASSCRED, &one, sizeof one) ||
        setsockopt(sock, SOL_SOCKET, SO_PASSPIDFD, &one, sizeof one))
        return E_KERNEL;
    if (send(sock, HELLO, sizeof HELLO - 1, MSG_NOSIGNAL) != (ssize_t)(sizeof HELLO - 1))
        return E_HANGUP;

    struct pollfd p = { .fd = sock, .events = POLLIN };
    int n;
    while ((n = poll(&p, 1, timeout_ms)) < 0 && errno == EINTR)
        ;
    if (n == 0)
        return E_TIMEOUT;
    if (n < 0 || !(p.revents & POLLIN))
        return E_HANGUP;

    char data[64];
    union { char buf[512]; struct cmsghdr align; } control;
    struct iovec iov = { .iov_base = data, .iov_len = sizeof data };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = control.buf, .msg_controllen = sizeof control.buf };
    ssize_t got = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    if (got <= 0)
        return E_HANGUP;
    int fds[64], nfds = 0, rights = 0, creds = 0, pidfds = 0, other = 0, sender_pidfd = -1;
    struct ucred sender = { 0 };
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        size_t payload = c->cmsg_len - CMSG_LEN(0);
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            rights++;
            for (size_t i = 0; i < payload / sizeof(int) && nfds < 64; i++)
                memcpy(&fds[nfds++], CMSG_DATA(c) + i * sizeof(int), sizeof(int));
        } else if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS &&
                   payload == sizeof sender) {
            creds++;
            memcpy(&sender, CMSG_DATA(c), sizeof sender);
        } else if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_PIDFD && payload == sizeof(int)) {
            if (pidfds++)
                close(sender_pidfd);
            memcpy(&sender_pidfd, CMSG_DATA(c), sizeof(int));
        } else {
            other++;
        }
    }
    rc = 0;
    if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC) || other || creds != 1 || pidfds != 1)
        rc = E_MALFORMED;
    else if (rights != 1 || nfds != 1)
        rc = E_DESCRIPTORS;
    if (!rc) {
        rc = E_MALFORMED;
        for (int op = 1; op <= 3; op++)
            if ((size_t)got == strlen(REQUEST[op]) && !memcmp(data, REQUEST[op], (size_t)got)) {
                out->op = op;
                rc = 0;
            }
    }
    if (!rc) {
        uint64_t sender_ino;
        int32_t sender_pid;
        int ident = pidfd_identity(sender_pidfd, &sender_ino, &sender_pid);
        if (ident)
            rc = ident == E_KERNEL ? E_KERNEL : E_SENDER;
        else if (sender_ino != peer_ino || sender_pid != peer.pid || sender.pid != peer.pid ||
                 sender.uid != peer.uid)
            rc = E_SENDER;
    }
    if (sender_pidfd >= 0)
        close(sender_pidfd);
    if (rc) {
        close_all(fds, nfds);
        return rc;
    }
    out->tty = fds[0];

    /* The principal: not an agent, acting for this uid. */
    if ((rc = principal_of(pidfd, &out->principal_id, &out->principal_flags, &out->principal_acts_for)))
        return rc;
    if (out->principal_flags & WAY_AI_AGENT_FLAG)
        return E_AGENT;
    if (out->principal_acts_for != peer.uid)
        return E_PRINCIPAL;

    /* The terminal: the requester's own controlling terminal, a slave it owns, in whose
     * foreground it is. */
    struct proc_facts facts = { 0 };
    struct stat st;
    struct termios t;
    if ((rc = proc_facts(peer.pid, &facts)))
        return rc;
    out->start = facts.start;
    int access = fcntl(out->tty, F_GETFL);
    /* Read and written by the service: a write-only or read-only open of the terminal is refused. */
    if (access < 0 || (access & O_ACCMODE) != O_RDWR)
        return E_TERMINAL;
    if (fstat(out->tty, &st) || !S_ISCHR(st.st_mode) || tcgetattr(out->tty, &t) ||
        !terminal_kind(st.st_rdev) || st.st_uid != peer.uid || !same_device(facts.tty_nr, st.st_rdev))
        return E_TERMINAL;
    out->rdev = (uint64_t)st.st_rdev;
    /* Also still connected, with nothing more sent after the request. */
    return way_ai_recheck(out);
}

/* Wait until fd is readable (1), the timeout passes (0), or the request ends (<0): the
 * connection closes, the requester exits or the terminal hangs up. fd -1 only waits. */
int way_ai_wait(const struct way_ai_bound *b, int fd, int timeout_ms)
{
    struct pollfd p[3] = {
        { .fd = b->sock, .events = POLLIN | POLLRDHUP },
        { .fd = b->pidfd, .events = POLLIN },
        { .fd = fd, .events = POLLIN },
    };
    int n = poll(p, fd >= 0 ? 3 : 2, timeout_ms);
    if (n < 0) /* a signal: the caller looks at its interruption flag */
        return errno == EINTR ? 0 : E_HANGUP;
    if (p[0].revents)
        return p[0].revents & POLLIN && !(p[0].revents & (POLLHUP | POLLRDHUP | POLLERR)) ?
               E_MALFORMED : E_HANGUP;
    if (p[1].revents)
        return E_GONE;
    if (fd >= 0 && p[2].revents & (POLLHUP | POLLERR | POLLNVAL))
        return E_TTY_HANGUP;
    return fd >= 0 && p[2].revents & POLLIN ? 1 : 0;
}

/* The one reply: 'R', a status digit, a fixed text. A gone client is no error.
 * The service ends right after it. A message the client sent after its request (refused as
 * malformed, and never read) would still be in this socket's queue then, and closing a Unix
 * socket with unread data makes the kernel mark the peer with ECONNRESET, which the peer's next
 * read returns before the reply it has not read yet (net/unix/af_unix.c, unix_release_sock). So
 * what is queued is read and discarded first, without waiting: at most WAY_AI_DRAIN messages;
 * descriptors in them are closed by the kernel, never received. What this does not cover can
 * still end in a reset: more than WAY_AI_DRAIN messages, a message sent after the drain, and
 * what follows a message of no bytes (its read returns 0, as at the end of the connection). */
#define WAY_AI_DRAIN 64
int way_ai_reply(int sock, int status, const char *text, size_t len)
{
    char buf[256];
    if (len > sizeof buf - 2)
        len = sizeof buf - 2;
    buf[0] = 'R';
    buf[1] = (char)('0' + (status < 0 || status > 9 ? 1 : status));
    memcpy(buf + 2, text, len);
    int rc = send(sock, buf, len + 2, MSG_NOSIGNAL | MSG_DONTWAIT) < 0 ? -errno : 0;
    for (int i = 0; i < WAY_AI_DRAIN; i++) {
        ssize_t got = recv(sock, buf, sizeof buf, MSG_DONTWAIT);
        if (got > 0 || (got < 0 && errno == EINTR))
            continue;
        break;
    }
    return rc;
}

/* In a child between fork and exec (pkcheck, the configuration validator, systemctl): no Way
 * right, no capability, and no way back to either. Under NO_NEW_PRIVS an exec gains no
 * capability over the (now empty) permitted set, so uid 0 alone gives the child nothing. */
int way_ai_child_strip(void)
{
#ifdef WAY_AI_SETUP_TEST
    if (getenv("WAY_AI_SETUP_TEST_STRIP_FAIL"))
        return -EPERM;
#else
    struct { struct lsm_ctx ctx; struct way_op value; } drop = {
        .ctx = { .id = LSM_ID_WAY, .ctx_len = sizeof(struct way_op) },
        .value = { .op = WAY_OP_DROP, .rights = 0 },
    };
    drop.ctx.len = sizeof drop;
    if (syscall(__NR_lsm_set_self_attr, LSM_ATTR_CURRENT, &drop, sizeof drop, 0))
        return -errno;
#endif
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        return -errno;
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) && errno != EINVAL)
        return -errno;
    struct way_ai_cap_header header = { .version = WAY_AI_CAP_V3, .pid = 0 };
    struct way_ai_cap_data data[2];
    memset(data, 0, sizeof data);
    if (syscall(SYS_capset, &header, data))
        return -errno;
    return 0;
}
