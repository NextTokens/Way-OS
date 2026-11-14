/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only attacker, no Landlock or Way confinement for the desktop run. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    if (argc < 3 || (getuid() != 1000 && getuid() != 61111)) return 2;
    for (int i=2; i<argc; i++) {
        int fd, rc;
        if (!strcmp(argv[1], "socket") || !strcmp(argv[1], "reach")) {
            struct sockaddr_un a = {.sun_family=AF_UNIX};
            if (strlen(argv[i]) >= sizeof a.sun_path) return 2;
            strcpy(a.sun_path, argv[i]);
            fd = socket(AF_UNIX, SOCK_STREAM, 0);
            if (fd < 0) return 2;
            rc = connect(fd, (void *)&a, sizeof a);
        } else { fd = open(argv[i], O_RDWR | O_NONBLOCK); rc = fd; }
        int e = errno;
        if (fd >= 0) close(fd);
        if (!strcmp(argv[1], "reach")) {
            if (rc < 0) { perror(argv[i]); return 1; }
            printf("REACHABLE %s\n", argv[i]); continue;
        }
        if (rc >= 0 || (e != EACCES && e != EPERM && e != ENOENT)) {
            fprintf(stderr, "FAILED %s rc=%d errno=%d\n", argv[i], rc, e); return 1;
        }
        printf("DENIED %s errno=%d\n", argv[i], e);
    }
    return 0;
}
