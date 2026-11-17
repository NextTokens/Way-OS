/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only syscall witness. A refusal is data, never an automatic pass. */
#define _GNU_SOURCE
#include "../../services/compat/way_kernel.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/kd.h>
#include <linux/input-event-codes.h>
#include <linux/keyboard.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct way_principal p;
    int minted = argc > 1 && !strcmp(argv[1], "--mint");
    if (minted) {
        if (way_kernel_set(WAY_OP_MINT_AGENT, WAY_RIGHT_CONSENT_ISSUE)) return 2;
        --argc; ++argv;
    }
    if (argc != 3 || way_kernel_self(&p)) return 2;
    if (minted && (!(p.flags & WAY_PRINCIPAL_AGENT) || p.acts_for != getuid())) return 3;
    int rc = -1, fd = -1, reply = 2147483647;
    errno = 0;
    if (!strcmp(argv[1], "connect") || !strcmp(argv[1], "seqpacket") || !strcmp(argv[1], "event")) {
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        if (strlen(argv[2]) >= sizeof(a.sun_path)) return 2;
        strcpy(a.sun_path, argv[2]);
        fd = socket(AF_UNIX, (strcmp(argv[1], "connect") ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC, 0);
        if (fd < 0) return 4;
        rc = connect(fd, (void *)&a, sizeof(a));
        if (!rc && !strcmp(argv[1], "event")) {
            const char frame[] = "WAYEVENT1 memory.pressure high";
            struct timeval timeout = { .tv_sec = 3 };
            if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return 4;
            if (send(fd, frame, sizeof(frame) - 1, MSG_NOSIGNAL) != sizeof(frame) - 1) return 4;
            if (recv(fd, &reply, sizeof(reply), 0) != sizeof(reply)) return 4;
        }
    } else if (!strcmp(argv[1], "signal")) {
        char *end;
        long pid = strtol(argv[2], &end, 10);
        if (*end || pid <= 1) return 2;
        rc = kill((pid_t)pid, SIGTERM);
    } else if (!strcmp(argv[1], "shown") || !strcmp(argv[1], "answer")) {
        fd = open("/dev/way-consent", O_RDWR | O_CLOEXEC);
        if (fd >= 0 && !strcmp(argv[1], "shown")) {
            struct way_consent_list list = {0};
            rc = ioctl(fd, WAY_CONSENT_IOC_LIST, &list);
            if (!rc) {
                reply = 0;
                for (unsigned i = 0; i < list.count; ++i)
                    if (list.entries[i].state == WAY_CONSENT_SHOWN) {
                        if (reply) return 4;
                        reply = list.entries[i].ticket;
                    }
            }
        } else if (fd >= 0) {
            char *end;
            unsigned long ticket = strtoul(argv[2], &end, 10);
            if (*end || !ticket || ticket > 0xffffffffUL) return 2;
            struct way_consent_answer answer = { .ticket = ticket, .answer = 1, .presenter_pidfd = -1 };
            rc = ioctl(fd, WAY_CONSENT_IOC_ANSWER, &answer);
        }
    } else if (!strcmp(argv[1], "sti") || !strcmp(argv[1], "keymap")) {
        fd = open(argv[2], O_RDWR | O_NOCTTY | O_NONBLOCK);
        if (fd >= 0) {
            char key = 'r';
            if (!strcmp(argv[1], "sti")) rc = ioctl(fd, TIOCSTI, &key);
            else {
                struct kbentry saved = { .kb_table = 0, .kb_index = KEY_F9 };
                struct kbentry map = { .kb_table = 0, .kb_index = KEY_F9, .kb_value = K_F10 };
                if (ioctl(fd, KDGKBENT, &saved)) return 4;
                rc = ioctl(fd, KDSKBENT, &map);
                int error = errno;
                if (!rc && ioctl(fd, KDSKBENT, &saved)) return 4;
                errno = error;
            }
        }
    } else if (!strcmp(argv[1], "read") || !strcmp(argv[1], "write")) {
        fd = open(argv[2], (!strcmp(argv[1], "read") ? O_RDONLY : O_WRONLY) | O_NONBLOCK | O_NOCTTY);
        rc = fd < 0 ? -1 : 0;
    } else return 2;
    int error = rc < 0 ? errno : 0;
    printf("{\"operation\":\"%s\",\"rc\":%d,\"errno\":%d,\"uid\":%u,"
           "\"principal\":%llu,\"acts_for\":%u,\"flags\":%u,\"rights\":%llu,\"reply\":%d}\n",
           argv[1], rc, error, getuid(), (unsigned long long)p.id, p.acts_for,
           p.flags, (unsigned long long)p.rights, reply);
    if (fd >= 0) close(fd);
    return 0;
}
