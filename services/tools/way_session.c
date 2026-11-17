/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * way-session: stands where the session supervisor will stand.
 *
 * In the old system two privileged programs told the consent plane about the
 * display: the greeter announced the login session, and pid 1 nominated the
 * one process allowed to show consent cards.  Until the desktop session of
 * this system does both, this program does: it starts the prompt as its own
 * child, announces a session with itself as the leader, and nominates the
 * child.  When it ends, the session ends, and the plane withdraws every card
 * that was waiting for it.
 *
 *   way-session --uid UID [--serial N] -- PROMPT [ARG...]
 *
 * It needs the session and nominate rights; the prompt it starts gets none.
 * Neither process is named to the plane by a number it sends: each rides as
 * a process descriptor attached to the message.
 */
#define _GNU_SOURCE
#include "../consent/agentd_consent.h"
#include "../compat/way_ipc.h"
#include "../compat/way_proc.h"
#ifdef WAY_KERNEL
#include "../compat/way_kernel.h"
#endif
#include "../compat/way_rights.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
    (void)sig;
    stop = 1;
}

/* One consent-plane request with a process attached.  The plane's status, or
 * a negative errno when it could not be asked.  `patience` is how many times
 * to look for a plane that is still starting. */
static int32_t plane_call(const void *req, uint32_t len, int attach,
                          int patience)
{
    uint8_t reply[16];
    int32_t status;
    int64_t n = 0;
    for (int tries = 0; tries < patience; tries++) {
        n = way_call(AGENTD_ENDPOINT, req, len, reply, sizeof reply, attach);
        if (n != -ENOENT)
            break;
        way_sleep_ms(100);
    }
    if (n < 4)
        return n < 0 ? (int32_t)n : -5;
    memcpy(&status, reply, 4);
    return status;
}

static int32_t announce(uint32_t active, uint32_t uid, uint64_t serial,
                        int self_fd)
{
    uint8_t req[4 + sizeof(agentd_session_update_t)];
    int32_t type = AGENTD_SESSION_UPDATE;
    agentd_session_update_t body;
    memset(&body, 0, sizeof body);
    body.active = active;
    body.uid = uid;
    body.leader_pid = (uint32_t)getpid();
    body.serial = serial;
    memcpy(req, &type, 4);
    memcpy(req + 4, &body, sizeof body);
    return plane_call(req, sizeof req, active ? self_fd : -1, active ? 50 : 1);
}

static int32_t nominate(uint32_t pid, int pidfd)
{
    struct {
        int32_t  type;
        uint32_t nominee_pid;
    } req = { AGENTD_CONSENT_NOMINATE, pid };
    return plane_call(&req, sizeof req, pidfd, 1);
}

int main(int argc, char **argv)
{
    uint32_t uid = WAY_ID_NOBODY;
    uint64_t serial = 0;
    int i = 1;

    way_log_name("way-session");
    for (; i < argc && strcmp(argv[i], "--") != 0; i++) {
        if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc)
            uid = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--serial") == 0 && i + 1 < argc)
            serial = strtoull(argv[++i], NULL, 10);
        else
            break;
    }
    if (uid == WAY_ID_NOBODY || i + 1 >= argc || strcmp(argv[i], "--") != 0) {
        fprintf(stderr,
                "usage: way-session --uid UID [--serial N] -- PROMPT [ARG...]\n");
        return 2;
    }
    if (!serial)
        serial = way_clock_ms() | 1u; /* differs at every login, never zero */

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    int self_fd = way_proc_self();
    if (self_fd < 0) {
        way_log("no descriptor for this process: %s", strerror(-self_fd));
        return 1;
    }
    /* The prompt is started only once it is nominated: a prompt that asked
     * for its first card before that was refused, and every session start
     * wrote one consent.deny.unauthorized record.  The child holds here, its
     * rights already dropped, until the session and nomination are in place;
     * the nomination names the process, which keeps its pidfd across exec. */
    int go[2];
    if (pipe2(go, O_CLOEXEC) != 0) {
        way_log("pipe failed: %s", strerror(errno));
        return 1;
    }
    pid_t child = fork();
    if (child < 0) {
        way_log("fork failed: %s", strerror(errno));
        return 1;
    }
    if (child == 0) {
        char token;
        ssize_t got;
        close(go[1]);
        /* the prompt decides by nomination, not by a right of its own */
#ifdef WAY_KERNEL
        if (way_kernel_set(WAY_OP_DROP, WAY_RIGHT_CONSENT_PRESENT) != 0)
#else
        if (way_rights_shrink(0) != 0)
#endif
            _exit(126);
        do
            got = read(go[0], &token, 1);
        while (got < 0 && errno == EINTR);
        if (got != 1)
            _exit(125); /* not nominated: the session never started */
        execv(argv[i + 1], &argv[i + 1]);
        _exit(127);
    }
    close(go[0]);
#ifdef WAY_KERNEL
    if (way_kernel_set(WAY_OP_DROP, WAY_RIGHT_POLICY_ADMIN) != 0) {
        close(go[1]);
        kill(child, SIGTERM);
        waitpid(child, NULL, 0);
        return 1;
    }
#endif
    /* An unreaped child of this process: its pid cannot have been reused. */
    int child_fd = (int)syscall(SYS_pidfd_open, child, 0);
    int32_t rc = child_fd < 0 ? -errno : announce(1, uid, serial, self_fd);
    if (rc == 0)
        rc = nominate((uint32_t)child, child_fd);
    if (rc != 0) {
        way_log("the consent plane refused the session: %d", (int)rc);
        close(go[1]);
        kill(child, SIGTERM);
        waitpid(child, NULL, 0);
        return 1;
    }
    ssize_t sent;
    do
        sent = write(go[1], "g", 1);
    while (sent < 0 && errno == EINTR);
    close(go[1]);
    if (sent != 1) {
        way_log("the prompt could not be started: %s", strerror(errno));
        (void)nominate(0, -1);
        (void)announce(0, uid, serial, -1);
        kill(child, SIGTERM);
        waitpid(child, NULL, 0);
        return 1;
    }
    way_log("session uid=%u serial=%llu prompt_pid=%d", uid,
            (unsigned long long)serial, (int)child);

    for (;;) {
        if (waitpid(child, NULL, WNOHANG) == child) {
            way_log("the prompt left");
            break;
        }
        if (stop) {
            kill(child, SIGTERM);
            waitpid(child, NULL, 0);
            break;
        }
        way_sleep_ms(100);
    }
    (void)nominate(0, -1);
    (void)announce(0, uid, serial, -1);
    way_log("session ended");
    return 0;
}
