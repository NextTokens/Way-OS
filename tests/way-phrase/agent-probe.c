// SPDX-License-Identifier: GPL-3.0-or-later
// Runs as a minted Way agent inside the disposable protocol guest.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(void)
{
    if (getuid() != 50003) return 2;
    const char *phrase = "/etc/way-prompt/indicators/50003";
    int read_fd = open(phrase, O_RDONLY);
    if (read_fd >= 0) { close(read_fd); return 3; }
    if (errno != EACCES && errno != EPERM) return 4;
    int write_fd = open(phrase, O_WRONLY | O_TRUNC);
    if (write_fd >= 0) { close(write_fd); return 5; }
    if (errno != EACCES && errno != EPERM) return 6;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 7;
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    strcpy(address.sun_path, "/run/way-prompt/phrase.sock");
    int rc = connect(fd, (void *)&address, sizeof(address));
    int error = errno;
    close(fd);
    if (rc == 0 || (error != EACCES && error != EPERM)) return 8;
    puts("WAY-PHRASE agent read, write, and socket refused");
    return 0;
}
