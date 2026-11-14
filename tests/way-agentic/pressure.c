/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Guest-only file-cache churn under a memory cgroup. No host pressure test. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int seconds = atoi(argv[2]);
    if (seconds < 1 || seconds > 180) return 2;
    int fd = open(argv[1], O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return 3;
    const size_t size = 256UL * 1024 * 1024;
    if (posix_fallocate(fd, 0, size)) return 4;
    unsigned char *map = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) return 5;
    if (madvise(map, size, MADV_RANDOM)) return 6;
    int group = open("/sys/fs/cgroup/way-agentic-pressure/cgroup.procs", O_WRONLY);
    if (group < 0) return 7;
    char pid[32];
    int n = snprintf(pid, sizeof pid, "%ld", (long)getpid());
    if (write(group, pid, n) != n) return 8;
    close(group);
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return 9;
    volatile uint64_t sum = 0;
    do {
        for (size_t i = 0; i < size; i += 4096) sum += map[i];
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return 10;
    } while (now.tv_sec - start.tv_sec < seconds);
    munmap(map, size);
    close(fd);
    unlink(argv[1]);
    return (int)(sum & 0); /* keep the reads observable */
}
