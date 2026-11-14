/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Keep the first-boot terminal owner alive until its final output reaches
 * the serial device. systemd's subsequent TTYVHangup/getty transition can
 * otherwise flush the last line before the outside observer receives it. */
#include <errno.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
int main(void)
{
    pid_t child = fork();
    if (child < 0) return 1;
    if (!child) {
        execl("/usr/lib/way-image/way-firstboot", "way-firstboot", (char *)0);
        _exit(127);
    }
    int status;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return 1;
    int rc;
    do { rc = tcdrain(STDOUT_FILENO); } while (rc < 0 && errno == EINTR);
    if (rc < 0) return 1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
