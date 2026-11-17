/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only syscall witness. A refusal is data, never an automatic pass. */
#define _GNU_SOURCE
#include "../../services/compat/way_kernel.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/kd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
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
    int rc = -1, fd = -1;
    errno = 0;
    if (!strcmp(argv[1], "connect") || !strcmp(argv[1], "seqpacket")) {
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        if (strlen(argv[2]) >= sizeof(a.sun_path)) return 2;
        strcpy(a.sun_path, argv[2]);
        fd = socket(AF_UNIX, (!strcmp(argv[1], "seqpacket") ? SOCK_SEQPACKET : SOCK_STREAM) | SOCK_CLOEXEC, 0);
        if (fd < 0) return 4;
        rc = connect(fd, (void *)&a, sizeof(a));
    } else if (!strcmp(argv[1], "signal")) {
        char *end;
        long pid = strtol(argv[2], &end, 10);
        if (*end || pid <= 1) return 2;
        rc = kill((pid_t)pid, SIGTERM);
    } else if (!strcmp(argv[1], "sti") || !strcmp(argv[1], "keymap")) {
        fd = open(argv[2], O_RDWR | O_NOCTTY | O_NONBLOCK);
        if (fd >= 0) {
            char key = 'r';
            struct kbentry map = { .kb_table = 0, .kb_index = 68, .kb_value = 0xf10a };
            rc = !strcmp(argv[1], "sti") ? ioctl(fd, TIOCSTI, &key) : ioctl(fd, KDSKBENT, &map);
        }
    } else if (!strcmp(argv[1], "read") || !strcmp(argv[1], "write")) {
        fd = open(argv[2], (!strcmp(argv[1], "read") ? O_RDONLY : O_WRONLY) | O_NONBLOCK | O_NOCTTY);
        rc = fd < 0 ? -1 : 0;
    } else return 2;
    int error = rc < 0 ? errno : 0;
    printf("{\"operation\":\"%s\",\"rc\":%d,\"errno\":%d,\"uid\":%u,"
           "\"principal\":%llu,\"acts_for\":%u,\"flags\":%u,\"rights\":%llu}\n",
           argv[1], rc, error, getuid(), (unsigned long long)p.id, p.acts_for,
           p.flags, (unsigned long long)p.rights);
    if (fd >= 0) close(fd);
    return 0;
}
