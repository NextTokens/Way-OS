/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The stand-in behind way_audit.h: one line per record in
 * $WAY_RUNTIME_DIR/audit.log, numbered from $WAY_RUNTIME_DIR/audit.seq under
 * a file lock so that several services share one sequence.  Nothing here is
 * tamper-evident; the kernel's chain replaces it.
 *
 *   <seq> cat=<n> sev=<n> pid=<emitter> key=<key> val=<value>
 */
#define _GNU_SOURCE
#include "way_audit.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

static int audit_fd = -1, seq_fd = -1;

static int open_in_runtime(const char *file, int flags)
{
    char path[512];
    const char *dir = getenv("WAY_RUNTIME_DIR");
    if (!dir || dir[0] != '/')
        return -ENOENT;
    int n = snprintf(path, sizeof path, "%s/%s", dir, file);
    if (n < 0 || (size_t)n >= sizeof path)
        return -ENAMETOOLONG;
    int fd = open(path, flags | O_CREAT | O_CLOEXEC, 0600);
    return fd < 0 ? -errno : fd;
}

/* Copy `src` as one printable field: no byte that could start a new line or
 * a new field name inside a value. */
static void field(char *dst, size_t cap, const char *src, size_t max)
{
    size_t i = 0;
    for (; src && src[i] && i < max && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = c < 0x20 || c > 0x7e ? '?' : (char)c;
    }
    dst[i] = '\0';
}

static int write_all(int fd, const char *buf, size_t len)
{
    while (len) {
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -EIO;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

int way_audit_emit(uint32_t category, uint32_t severity, const char *key,
                   const char *val)
{
    char k[WAY_AUDIT_KEY_MAX + 1], v[WAY_AUDIT_VAL_MAX + 1];
    char line[WAY_AUDIT_KEY_MAX + WAY_AUDIT_VAL_MAX + 96];
    char digits[24];
    long long seq = 0;
    int rc;

    if (audit_fd < 0) {
        audit_fd = open_in_runtime("audit.log", O_WRONLY | O_APPEND);
        if (audit_fd < 0)
            return audit_fd;
    }
    if (seq_fd < 0) {
        seq_fd = open_in_runtime("audit.seq", O_RDWR);
        if (seq_fd < 0)
            return seq_fd;
    }
    field(k, sizeof k, key, WAY_AUDIT_KEY_MAX);
    field(v, sizeof v, val, WAY_AUDIT_VAL_MAX);

    while (flock(seq_fd, LOCK_EX) != 0)
        if (errno != EINTR)
            return -errno;
    ssize_t got = pread(seq_fd, digits, sizeof digits - 1, 0);
    if (got < 0) {
        rc = -EIO;
        goto unlock;
    }
    digits[got] = '\0';
    seq = strtoll(digits, NULL, 10) + 1;
    if (seq <= 0 || seq > INT_MAX) {
        rc = -EOVERFLOW;
        goto unlock;
    }
    int len = snprintf(line, sizeof line,
                       "%lld cat=%u sev=%u pid=%d key=%s val=%s\n", seq,
                       category, severity, (int)getpid(), k, v);
    /* the number first: a failed write leaves a gap, never a repeated number */
    int dlen = snprintf(digits, sizeof digits, "%lld\n", seq);
    if (pwrite(seq_fd, digits, (size_t)dlen, 0) != dlen)
        rc = -EIO;
    else
        rc = write_all(audit_fd, line, (size_t)len);
unlock:
    (void)flock(seq_fd, LOCK_UN);
    return rc == 0 ? (int)seq : rc;
}
