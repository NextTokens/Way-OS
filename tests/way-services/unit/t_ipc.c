/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The shim, with real processes and real sockets: named endpoints, one reply
 * per call, the time bound, and above all who a caller is.  Needs
 * WAY_RUNTIME_DIR to name a private directory.
 */
#define _GNU_SOURCE
#include "../../../services/compat/way_ipc.h"
#include "../../../services/compat/way_proc.h"
#include "t_common.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define EP  "t-ipc"
#define WHO "t-ipc-who"

static way_endpoint_t *ep;
static way_msg_t msg;

typedef struct {
    int32_t  rc;
    uint32_t pid, uid, pad;
    uint64_t proc;
} who_t;

static uint64_t inode_of(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 ? (uint64_t)st.st_ino : 0;
}

static int exited_ok(pid_t pid)
{
    int status = 0;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

/* a child that makes one call and exits 0 when the answer is `want` */
static pid_t caller(const char *text, const char *want, uint32_t bound_ms)
{
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    char reply[64];
    int64_t n = way_call_bounded(EP, text, (uint32_t)strlen(text), reply,
                                 sizeof reply, -1, bound_ms);
    _exit(n == (int64_t)strlen(want) && memcmp(reply, want, (size_t)n) == 0 ? 0 : 1);
}

static void test_names(void)
{
    way_endpoint_t *second = NULL;
    char reply[8];
    CHECK_EQ(way_endpoint_create(EP, &ep), 0);
    /* a name has one live owner */
    CHECK_EQ(way_endpoint_create(EP, &second), -EADDRINUSE);
    CHECK_EQ(way_endpoint_create("../escape", &second), -EINVAL);
    CHECK_EQ(way_endpoint_create("", &second), -EINVAL);
    CHECK_EQ(way_call("t-ipc-nobody", "x", 1, reply, sizeof reply, -1), -ENOENT);
    CHECK_EQ(way_call("no/such", "x", 1, reply, sizeof reply, -1), -EINVAL);
    /* the name is free again once its owner lets go */
    CHECK_EQ(way_endpoint_create("t-ipc-twice", &second), 0);
    way_endpoint_close(second);
    CHECK_EQ(way_endpoint_create("t-ipc-twice", &second), 0);
    way_endpoint_close(second);
}

static void test_identity_and_one_reply(void)
{
    /* the caller writes a false identity into its message; nothing reads it */
    pid_t child = caller("pid=1 uid=0 i am init", "ok", 5000);
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    CHECK(pidfd >= 0);
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    CHECK_EQ(msg.sender.pid, (uint32_t)child);
    CHECK_EQ(msg.sender.uid, (uint32_t)geteuid());
    CHECK_EQ(msg.sender.gid, (uint32_t)getegid());
    CHECK(msg.sender.proc != 0);
    CHECK_EQ(msg.sender.proc, inode_of(pidfd));
    CHECK_EQ(way_proc_alive(msg.sender.pidfd), 1);
    CHECK_EQ(msg.attached, -1);
    CHECK_EQ(way_reply_live(&msg.reply), 1);
    int held = way_proc_hold(msg.sender.pidfd);
    CHECK(held >= 0);
    /* exactly one reply */
    CHECK_EQ(way_reply(&msg, "ok", 2), 0);
    CHECK_EQ(way_reply(&msg, "again", 5), -ESTALE);
    CHECK_EQ(way_reply_live(&msg.reply), 0);
    way_msg_done(&msg);
    CHECK(exited_ok(child));
    /* the held descriptor still names that process, now gone */
    CHECK_EQ(way_proc_alive(held), 0);
    CHECK_EQ(inode_of(held), inode_of(pidfd));
    way_proc_drop(held);
    close(pidfd);
}

static void test_one_name_per_process(void)
{
    uint64_t first, second, other;
    pid_t child = fork();
    if (child == 0) {
        char reply[8];
        int ok = way_call(EP, "one", 3, reply, sizeof reply, -1) == 1 &&
                 way_call(EP, "two", 3, reply, sizeof reply, -1) == 1;
        _exit(ok ? 0 : 1);
    }
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    first = msg.sender.proc;
    CHECK_EQ(way_reply(&msg, "1", 1), 0);
    way_msg_done(&msg);
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    second = msg.sender.proc;
    CHECK_EQ(way_reply(&msg, "2", 1), 0);
    way_msg_done(&msg);
    CHECK(exited_ok(child));

    child = caller("three", "3", 5000);
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    other = msg.sender.proc;
    CHECK_EQ(way_reply(&msg, "3", 1), 0);
    way_msg_done(&msg);
    CHECK(exited_ok(child));
    /* one process, one name, on every connection; another process, another */
    CHECK(first != 0 && first == second);
    CHECK(other != 0 && other != first);
}

static void test_call_is_bounded(void)
{
    CHECK_EQ(WAY_CALL_TIMEOUT_MS, 30000);
    pid_t child = fork();
    if (child == 0) {
        char reply[8];
        uint64_t t0 = way_clock_ms();
        int64_t rc = way_call_bounded(EP, "slow", 4, reply, sizeof reply, -1, 300);
        uint64_t took = way_clock_ms() - t0;
        _exit(rc == -ETIMEDOUT && took >= 290 && took < 3000 ? 0 : 1);
    }
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    CHECK(exited_ok(child));
    /* a reply to a call that has ended reaches nobody, and says so */
    CHECK_EQ(way_reply_live(&msg.reply), 0);
    CHECK_EQ(way_reply(&msg, "late", 4), -ESTALE);
    way_msg_done(&msg);

    /* a request the server drops unanswered fails the call at once */
    child = fork();
    if (child == 0) {
        char reply[8];
        _exit(way_call(EP, "drop", 4, reply, sizeof reply, -1) == -EPIPE ? 0 : 1);
    }
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    way_msg_done(&msg);
    CHECK(exited_ok(child));
}

static void test_sizes(void)
{
    static char big[WAY_MSG_MAX + 1], back[WAY_MSG_MAX];
    char reply[8];
    memset(big, 'm', sizeof big);
    CHECK_EQ(way_call(EP, big, 0, reply, sizeof reply, -1), -EMSGSIZE);
    CHECK_EQ(way_call(EP, big, WAY_MSG_MAX + 1, reply, sizeof reply, -1), -EMSGSIZE);

    pid_t child = fork();
    if (child == 0) {
        /* a full-size message goes both ways */
        int64_t n = way_call(EP, big, WAY_MSG_MAX, back, sizeof back, -1);
        int ok = n == WAY_MSG_MAX && memcmp(back, big, WAY_MSG_MAX) == 0;
        /* a reply larger than the caller has room for is not cut to fit */
        ok = ok && way_call(EP, "tiny", 4, reply, 4, -1) == -EMSGSIZE;
        _exit(ok ? 0 : 1);
    }
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    CHECK_EQ(msg.len, WAY_MSG_MAX);
    CHECK_EQ(way_reply(&msg, msg.data, msg.len), 0);
    way_msg_done(&msg);
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    CHECK_EQ(way_reply(&msg, "eightbyt", 8), 0);
    CHECK_EQ(way_reply(&msg, big, WAY_MSG_MAX + 1), -ESTALE);
    way_msg_done(&msg);
    CHECK(exited_ok(child));
}

static int raw_connect(const char *name, const char *bind_as)
{
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (bind_as) {
        snprintf(addr.sun_path, sizeof addr.sun_path, "%s/%s",
                 getenv("WAY_RUNTIME_DIR"), bind_as);
        unlink(addr.sun_path);
        if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0)
            return -1;
    }
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s/%s.sock",
             getenv("WAY_RUNTIME_DIR"), name);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0)
        return -1;
    return fd;
}

static void test_silent_client_does_not_hold_the_server(void)
{
    /* one client connects and says nothing; another is served meanwhile */
    int silent = raw_connect(EP, NULL);
    CHECK(silent >= 0);
    pid_t child = caller("served", "yes", 5000);
    uint64_t t0 = way_clock_ms();
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);
    CHECK(way_clock_ms() - t0 < 1500);
    CHECK(msg.len == 6 && memcmp(msg.data, "served", 6) == 0);
    CHECK_EQ(way_reply(&msg, "yes", 3), 0);
    way_msg_done(&msg);
    CHECK(exited_ok(child));
    /* nothing arrives from the silent one; receive just reports no message */
    CHECK_EQ(way_receive(ep, &msg, 100), 0);
    close(silent);
}

/* A second service: it is handed an attachment and reports what the kernel
 * says about it, as the consent plane does with an asker's reply handle. */
static void who_server(void)
{
    way_endpoint_t *wep = NULL;
    static way_msg_t m;
    if (way_endpoint_create(WHO, &wep) != 0)
        _exit(2);
    for (;;) {
        if (way_receive(wep, &m, 10000) != 1)
            _exit(3);
        if (m.len == 4 && memcmp(m.data, "quit", 4) == 0) {
            (void)way_reply(&m, "bye", 3);
            way_msg_done(&m);
            way_endpoint_close(wep);
            _exit(0);
        }
        who_t who;
        way_peer_t owner;
        memset(&who, 0, sizeof who);
        who.rc = way_handle_owner(m.attached, &owner);
        who.pid = owner.pid;
        who.uid = owner.uid;
        who.proc = owner.proc;
        way_peer_close(&owner);
        (void)way_reply(&m, &who, sizeof who);
        way_msg_done(&m);
    }
}

static who_t ask_who(int attach)
{
    who_t who;
    int64_t n = 0;
    memset(&who, 0, sizeof who);
    who.rc = -9999;
    for (int tries = 0; tries < 100; tries++) { /* the server may be starting */
        n = way_call(WHO, "who?", 4, &who, sizeof who, attach);
        if (n != -ENOENT)
            break;
        way_sleep_ms(20);
    }
    if (n != (int64_t)sizeof who)
        who.rc = -9999;
    return who;
}

static void test_reply_handle_names_its_caller(void)
{
    pid_t server = fork();
    if (server == 0)
        who_server();

    pid_t asker = caller("please", "done", 20000);
    CHECK_EQ(way_receive(ep, &msg, 5000), 1);

    /* the asker's reply handle, passed on: the kernel names the asker */
    who_t who = ask_who(way_reply_fd(&msg.reply));
    CHECK_EQ(who.rc, 0);
    CHECK_EQ(who.pid, (uint32_t)asker);
    CHECK_EQ(who.uid, (uint32_t)geteuid());
    CHECK_EQ(who.proc, msg.sender.proc);

    /* nothing attached names nobody */
    who = ask_who(-1);
    CHECK_EQ(who.rc, -EBADF);
    CHECK_EQ(who.proc, 0);
    CHECK_EQ(who.uid, WAY_ID_NOBODY);

    /* A socket this process connected to the other service names that
     * service as its peer.  It is not a call from that service, and must not
     * pass for one - with or without a name of its own. */
    int forged = raw_connect(WHO, NULL);
    CHECK(forged >= 0);
    who = ask_who(forged);
    CHECK_EQ(who.rc, -EINVAL);
    CHECK_EQ(who.proc, 0);
    close(forged);
    forged = raw_connect(WHO, "t-ipc-forged.sock");
    CHECK(forged >= 0);
    who = ask_who(forged);
    CHECK_EQ(who.rc, -EINVAL);
    close(forged);

    /* neither does a socket pair, a process descriptor or a plain file */
    int pair[2];
    CHECK_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair), 0);
    who = ask_who(pair[0]);
    CHECK_EQ(who.rc, -EINVAL);
    close(pair[0]);
    close(pair[1]);
    who = ask_who(msg.sender.pidfd);
    CHECK_EQ(who.rc, -ENOTSOCK);
    int file = open("/dev/null", O_RDONLY | O_CLOEXEC);
    who = ask_who(file);
    CHECK_EQ(who.rc, -ENOTSOCK);
    close(file);

    /* once the call has ended its handle names nobody, whoever still holds
     * a copy of it */
    int stale = fcntl(way_reply_fd(&msg.reply), F_DUPFD_CLOEXEC, 3);
    CHECK(stale >= 0);
    CHECK_EQ(way_reply(&msg, "done", 4), 0);
    way_msg_done(&msg);
    CHECK(exited_ok(asker));
    who = ask_who(stale);
    CHECK_EQ(who.rc, -ESTALE);
    CHECK_EQ(who.proc, 0);
    close(stale);

    char bye[8];
    CHECK_EQ(way_call(WHO, "quit", 4, bye, sizeof bye, -1), 3);
    CHECK(exited_ok(server));
}

static void test_process_descriptors(void)
{
    way_peer_t who;
    int fds[2];
    pid_t child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    CHECK(pidfd >= 0);
    CHECK_EQ(way_proc_of_pidfd(pidfd, &who), 0);
    CHECK_EQ(who.pid, (uint32_t)child);
    CHECK_EQ(who.proc, inode_of(pidfd));
    /* a process descriptor carries no credentials */
    CHECK_EQ(who.uid, WAY_ID_NOBODY);
    CHECK_EQ(way_proc_alive(who.pidfd), 1);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    CHECK_EQ(way_proc_alive(who.pidfd), 0);
    way_peer_close(&who);
    close(pidfd);

    /* only a process descriptor is one */
    CHECK_EQ(pipe(fds), 0);
    CHECK_EQ(way_proc_of_pidfd(fds[0], &who), -EBADF);
    CHECK_EQ(who.proc, 0);
    CHECK_EQ(way_proc_of_pidfd(-1, &who), -EBADF);
    CHECK_EQ(way_proc_alive(-1), 0);
    close(fds[0]);
    close(fds[1]);

    int self = way_proc_self();
    CHECK(self >= 0);
    CHECK_EQ(way_proc_alive(self), 1);
    way_proc_drop(self);
}

int main(void)
{
    if (!getenv("WAY_RUNTIME_DIR")) {
        printf("FAIL shim: WAY_RUNTIME_DIR is not set\n");
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    test_names();
    if (!ep)
        return t_done("shim");
    test_identity_and_one_reply();
    test_one_name_per_process();
    test_call_is_bounded();
    test_sizes();
    test_silent_client_does_not_hold_the_server();
    test_reply_handle_names_its_caller();
    test_process_descriptors();
    way_endpoint_close(ep);
    return t_done("shim");
}
