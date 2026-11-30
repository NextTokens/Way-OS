/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only attacker, no Landlock or Way confinement for the desktop run. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    int control = !strcmp(argv[1], "control-socket") || !strcmp(argv[1], "control-device");
    int landlock = !strcmp(argv[1], "landlock-socket") || !strcmp(argv[1], "landlock-device");
    int socket_mode = !strcmp(argv[1], "socket") || !strcmp(argv[1], "reach") ||
                      !strcmp(argv[1], "control-socket") || !strcmp(argv[1], "landlock-socket");
    if (control) {
        if (getuid() || setgroups(0, NULL) || setresgid(61111, 61111, 61111) ||
            setresuid(61111, 61111, 61111)) return 2;
    } else if (getuid() != 1000 && getuid() != 61111) return 2;
    for (int i=2; i<argc; i++) {
        int fd, rc;
        if (socket_mode) {
            struct sockaddr_un a = {.sun_family=AF_UNIX};
            if (strlen(argv[i]) >= sizeof a.sun_path) return 2;
            strcpy(a.sun_path, argv[i]);
            fd = socket(AF_UNIX, SOCK_STREAM, 0);
            if (fd < 0) return 2;
            rc = connect(fd, (void *)&a, sizeof a);
        } else { fd = open(argv[i], O_RDWR | O_NONBLOCK); rc = fd; }
        int e = errno;
        if (fd >= 0) close(fd);
        if (!strcmp(argv[1], "reach") || control) {
            if (rc < 0) { perror(argv[i]); return 1; }
            printf("REACHABLE %s\n", argv[i]); continue;
        }
        if (rc >= 0 || (e != EACCES && e != EPERM && (!landlock && e != ENOENT))) {
            fprintf(stderr, "FAILED %s rc=%d errno=%d\n", argv[i], rc, e); return 1;
        }
        printf("%s %s errno=%d\n", landlock ? "LANDLOCK_DENIED" : "DENIED", argv[i], e);
    }
    return 0;
}
