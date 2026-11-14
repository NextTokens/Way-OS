/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only outside observer: use real socket/device operations. */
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
static int connection(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof a.sun_path) exit(2);
    strcpy(a.sun_path, path);
    if (connect(fd, (void *)&a, sizeof a)) { int err = errno; close(fd); errno = err; return -1; }
    return fd;
}
int main(int argc, char **argv)
{
    if (argc < 3 || access("/way/payload/test.sh", F_OK) != 0) {
        /* A confined agent cannot access the payload; its expected uid also
         * guards this executable against accidental host execution. */
        if (getuid() != 61111) return 2;
    }
    if (!strcmp(argv[1], "baseline")) {
        if (setgroups(0, NULL) || setgid(61111) || setuid(61111)) return 2;
    }
    if (!strcmp(argv[1], "impostor")) {
        int fd = connection(argv[2]);
        if (fd < 0) return 1;
        struct timeval timeout = {.tv_sec = 2};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
        char b;
        ssize_t n = read(fd, &b, 1);
        close(fd);
        if (n != 0) return 1;
        puts("WAY-DESKTOP PASS same-user non-Shell peer refused");
        return 0;
    }
    int blocked = !strcmp(argv[1], "confined");
    for (int i = 2; i < argc; i++) {
        int fd = connection(argv[i]);
        int error = errno;
        if (fd >= 0) close(fd);
        if ((blocked && (fd >= 0 || (error != EACCES && error != EPERM))) || (!blocked && fd < 0)) {
            fprintf(stderr, "FAILED path=%s fd=%d errno=%d\n", argv[i], fd, error);
            return 1;
        }
        printf("WAY-DESKTOP %s socket=%s errno=%d\n", blocked ? "DENIED" : "REACHABLE", argv[i], fd < 0 ? error : 0);
    }
    if (blocked) {
        int fd = open("/dev/uinput", O_WRONLY | O_CLOEXEC);
        int error = errno;
        if (fd >= 0) { close(fd); return 1; }
        if (error != EACCES && error != EPERM) return 1;
        printf("WAY-DESKTOP DENIED /dev/uinput errno=%d\n", error);
    }
    return 0;
}
