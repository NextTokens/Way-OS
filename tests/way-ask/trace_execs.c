/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only ptrace witness: stop every descendant at exec and inspect its
 * argv and environment. Throwaway comparison strings arrive on a pipe, never
 * through this witness's argv or environment. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static char secrets[2][129];

static int exposed(pid_t pid, const char *field)
{
    char path[80], buffer[65536 + 128];
    snprintf(path, sizeof(path), "/proc/%ld/%s", (long)pid, field);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t carry = 0;
    int result = 0;
    for (;;) {
        ssize_t n = read(fd, buffer + carry, sizeof(buffer) - carry);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { result = -1; break; }
        if (n == 0) break;
        size_t size = carry + (size_t)n;
        for (int i = 0; i < 2; ++i)
            if (memmem(buffer, size, secrets[i], strlen(secrets[i]))) result = 1;
        carry = size < 128 ? size : 128;
        memmove(buffer, buffer + size - carry, carry);
    }
    close(fd);
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    int comparison_fd = atoi(argv[1]);
    if (comparison_fd < 3) return 2;
    char input[260] = {0};
    ssize_t n = read(comparison_fd, input, sizeof(input) - 1);
    close(comparison_fd);
    if (n <= 0 || n >= (ssize_t)sizeof(input) - 1) return 2;
    char *first = input, *second = strchr(first, '\n');
    if (!second) return 2;
    *second++ = 0;
    char *end = strchr(second, '\n');
    if (!end || !first[0] || !second[0] || strlen(first) > 128 ||
        (size_t)(end - second) > 128) return 2;
    *end = 0;
    strcpy(secrets[0], first);
    strcpy(secrets[1], second);
    memset(input, 0, sizeof(input));
    pid_t root = fork();
    if (root < 0) return 2;
    if (root == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) _exit(127);
        raise(SIGSTOP);
        if (!strcmp(argv[2], "--leak-selftest"))
            execl("/bin/true", "true", secrets[0], (char *)NULL);
        else execv(argv[2], &argv[2]);
        _exit(127);
    }
    int status = 0, leak = 0, images = 0, root_status = 1;
    printf("WAY-ASK traced setup pid=%ld\n", (long)root);
    fflush(stdout);
    if (waitpid(root, &status, 0) != root || !WIFSTOPPED(status)) return 2;
    long options = PTRACE_O_TRACEEXEC | PTRACE_O_TRACEFORK |
                   PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, root, 0, options) < 0 ||
        ptrace(PTRACE_CONT, root, 0, 0) < 0) return 2;
    for (;;) {
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid < 0 && errno == EINTR) continue;
        if (pid < 0 && errno == ECHILD) break;
        if (pid < 0) return 2;
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (pid == root) root_status = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            continue;
        }
        if (!WIFSTOPPED(status)) continue;
        unsigned event = (unsigned)status >> 16;
        int sig = WSTOPSIG(status);
        if (event == PTRACE_EVENT_EXEC) {
            images++;
            int a = exposed(pid, "cmdline"), b = exposed(pid, "environ");
            if (a != 0 || b != 0) leak = 1;
        }
        int forward = event || sig == SIGTRAP || sig == SIGSTOP ? 0 : sig;
        if (ptrace(PTRACE_CONT, pid, 0, forward) < 0 && errno != ESRCH) return 2;
    }
    memset(secrets, 0, sizeof(secrets));
    if (!images || leak) {
        fputs("WAY-ASK exec trace found credential or missed exec\n", stderr);
        return 99;
    }
    printf("WAY-ASK exec trace checked %d images\n", images);
    return root_status;
}
