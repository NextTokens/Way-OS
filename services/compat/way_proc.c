/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "way_proc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#ifndef PID_FS_MAGIC
#define PID_FS_MAGIC 0x50494446 /* "PIDF" */
#endif

/* `proc` is an inode number: it names one process for the whole boot only
 * where inode numbers are 64 bits wide. */
_Static_assert(sizeof(((struct stat *)0)->st_ino) == 8,
               "way_peer_t.proc needs 64-bit pidfd inode numbers");

int way_proc_alive(int pidfd)
{
    struct pollfd p = { .fd = pidfd, .events = POLLIN };
    if (pidfd < 0)
        return 0;
    for (;;) {
        int n = poll(&p, 1, 0);
        if (n < 0 && errno == EINTR)
            continue;
        /* readable means exited; an error means there is nothing to trust */
        return n == 0;
    }
}

int way_proc_hold(int pidfd)
{
    int fd = fcntl(pidfd, F_DUPFD_CLOEXEC, 3);
    return fd < 0 ? -errno : fd;
}

void way_proc_drop(int pidfd)
{
    if (pidfd >= 0)
        close(pidfd);
}

/* The inode number of a process descriptor, or 0 when `fd` is not one.  Before
 * pidfs (Linux 6.9) every pidfd shared one inode, which names nothing. */
static uint64_t proc_inode(int fd)
{
    struct statfs fs;
    struct stat st;
    if (fstatfs(fd, &fs) != 0 || (unsigned long)fs.f_type != PID_FS_MAGIC)
        return 0;
    if (fstat(fd, &st) != 0)
        return 0;
    return (uint64_t)st.st_ino;
}

/* The pid a descriptor refers to, for log lines; 0 when it has been reaped. */
static uint32_t proc_pid(int fd)
{
    char path[64], line[128];
    long pid = 0;
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
    FILE *f = fopen(path, "re");
    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "Pid:", 4) == 0) {
            pid = strtol(line + 4, NULL, 10);
            break;
        }
    }
    fclose(f);
    return pid > 0 ? (uint32_t)pid : 0;
}

int way_proc_of_pidfd(int pidfd, way_peer_t *out)
{
    out->pid = 0;
    out->uid = WAY_ID_NOBODY;
    out->gid = WAY_ID_NOBODY;
    out->proc = 0;
    out->pidfd = -1;
    uint64_t ino = pidfd >= 0 ? proc_inode(pidfd) : 0;
    if (!ino)
        return -EBADF;
    int held = way_proc_hold(pidfd);
    if (held < 0)
        return held;
    out->proc = ino;
    out->pid = proc_pid(pidfd);
    out->pidfd = held;
    return 0;
}

int way_proc_self(void)
{
    int fd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    if (fd < 0)
        return -errno;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}

uint64_t way_clock_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

void way_sleep_ms(uint32_t ms)
{
    struct timespec ts = { .tv_sec = ms / 1000u,
                           .tv_nsec = (long)(ms % 1000u) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static char log_name[24] = "way";

void way_log_name(const char *name)
{
    snprintf(log_name, sizeof log_name, "%s", name);
}

void way_log(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    fprintf(stderr, "[%s] %s\n", log_name, line);
    fflush(stderr);
}
