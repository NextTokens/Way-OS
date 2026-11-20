/* SPDX-License-Identifier: GPL-3.0-or-later */
/* way-ai-setup set|replace|remove: the machine owner's client of the setup service
 * (way-ai-setup.socket; docs/interfaces/way-ai-modes.md, "The setup service").
 *
 * It hands the service the terminal it was started from (its controlling terminal, found
 * among its standard descriptors) and waits for one answer. It never
 * reads the terminal: the endpoint, the model and the key go from the terminal straight into
 * the service. It keeps the terminal's settings and puts them back if it is interrupted or
 * the service ends without an answer (the service hides the key's echo while it reads it). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

#define SOCKET_PATH "/run/way-ai-setup.sock"

static int tty = -1;
static struct termios saved;

static void restore(void)
{
    if (tty >= 0)
        tcsetattr(tty, TCSANOW, &saved);
}

static void on_signal(int number)
{
    restore();
    signal(number, SIG_DFL);
    raise(number);
}

/* The controlling terminal itself, as one of the standard descriptors: /dev/tty would name
 * only the generic device (5,0), which the service refuses. */
static int own_terminal(void)
{
    char buf[1024];
    int fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);
    if (fd >= 0)
        close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    char *rest = strrchr(buf, ')');
    unsigned long tty_nr = 0;
    if (!rest || sscanf(rest + 1, " %*c %*d %*d %*d %lu", &tty_nr) != 1 || !tty_nr)
        return -1;
    unsigned int ma = (tty_nr >> 8) & 0xfff, mi = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
    for (int candidate = 0; candidate < 3; candidate++) {
        struct stat st;
        int access = fcntl(candidate, F_GETFL);
        if (!fstat(candidate, &st) && S_ISCHR(st.st_mode) && major(st.st_rdev) == ma &&
            minor(st.st_rdev) == mi && isatty(candidate) && access >= 0 &&
            (access & O_ACCMODE) == O_RDWR)
            return fcntl(candidate, F_DUPFD_CLOEXEC, 3);
    }
    return -1;
}

static int say(int status, const char *text)
{
    restore();
    fprintf(status ? stderr : stdout, "%s\n", text);
    return status;
}

static int reply(const char *buf, ssize_t n)
{
    char text[256];
    if (n < 2 || buf[0] != 'R' || buf[1] < '0' || buf[1] > '9')
        return say(1, "way-ai-setup: the setup service sent no valid answer");
    size_t len = (size_t)n - 2 < sizeof text - 1 ? (size_t)n - 2 : sizeof text - 1;
    memcpy(text, buf + 2, len);
    text[len] = 0;
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)text[i] < 0x20 || text[i] == 0x7f)
            text[i] = '?';
    return say(buf[1] - '0', text);
}

int main(int argc, char **argv)
{
    static const char *const ops[] = { "set", "replace", "remove" };
    const char *op = NULL;
    for (unsigned i = 0; argc == 2 && i < 3; i++)
        if (!strcmp(argv[1], ops[i]))
            op = ops[i];
    if (!op) {
        fprintf(stderr, "usage: way-ai-setup set|replace|remove\n");
        return 2;
    }
    const char *path = SOCKET_PATH;
#ifdef WAY_AI_SETUP_TEST
    if (getenv("WAY_AI_SETUP_TEST_SOCKET"))
        path = getenv("WAY_AI_SETUP_TEST_SOCKET");
#endif
    tty = own_terminal();
    if (tty < 0 || tcgetattr(tty, &saved)) {
        tty = -1;
        fprintf(stderr, "way-ai-setup: run it on the terminal of a login session\n");
        return 2;
    }
    if (tcgetpgrp(tty) != getpgrp()) {
        fprintf(stderr, "way-ai-setup: run it in the foreground of its terminal\n");
        return 2;
    }
    int handled[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE };
    for (unsigned i = 0; i < sizeof handled / sizeof handled[0]; i++)
        signal(handled[i], on_signal);
    /* Ctrl+Z must not hand the terminal to the shell while the service reads from it. */
    signal(SIGTSTP, SIG_IGN);
    signal(SIGTTIN, SIG_IGN);
    signal(SIGTTOU, SIG_IGN);

    struct sockaddr_un address = { .sun_family = AF_UNIX };
    if (strlen(path) >= sizeof address.sun_path)
        return say(2, "way-ai-setup: invalid service path");
    strcpy(address.sun_path, path);
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0)
        return say(1, "way-ai-setup: the setup service is not available");
    if (connect(s, (struct sockaddr *)&address, sizeof address)) {
        if (errno == EACCES || errno == EPERM)
            return say(1, "way-ai-setup: only the machine owner can configure AI");
        return say(1, "way-ai-setup: the setup service is not available");
    }
    char buf[256];
    struct pollfd p = { .fd = s, .events = POLLIN };
    if (poll(&p, 1, 30000) <= 0)
        return say(1, "way-ai-setup: the setup service did not answer");
    ssize_t n = recv(s, buf, sizeof buf, 0);
    if (n <= 0)
        return say(1, "way-ai-setup: the setup service ended without an answer");
    if (n != 12 || memcmp(buf, "WAYAI1 ready", 12))
        return reply(buf, n);

    char request[32];
    int len = snprintf(request, sizeof request, "WAYAI1 %s", op);
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } control;
    memset(&control, 0, sizeof control);
    struct iovec iov = { .iov_base = request, .iov_len = (size_t)len };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = control.buf, .msg_controllen = sizeof control.buf };
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &tty, sizeof(int));
    if (sendmsg(s, &msg, MSG_NOSIGNAL) != len)
        return say(1, "way-ai-setup: the setup service ended without an answer");
    for (;;) {
        n = recv(s, buf, sizeof buf, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return say(1, "way-ai-setup: the setup service ended without an answer");
        return reply(buf, n);
    }
}
