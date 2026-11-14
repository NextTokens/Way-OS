/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "way_audit.h"
#include <linux/way.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int way_audit_emit(uint32_t category, uint32_t severity, const char *key,
                   const char *value)
{
    /* Stable payload, 236 bytes; the enclosing identity is kernel-stamped. */
    struct { uint32_t version, category, severity; char key[64], value[160]; }
        payload = { .version = htole32(1), .category = htole32(category),
                    .severity = htole32(severity) };
    struct way_audit_emit req = { .len = sizeof payload };
    if (key) memcpy(payload.key, key, strnlen(key, 63));
    if (value) memcpy(payload.value, value, strnlen(value, 159));
    memcpy(req.payload, &payload, sizeof payload);
    int fd = open("/dev/way", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    int rc = ioctl(fd, WAY_IOC_AUDIT_EMIT, &req) < 0 ? -errno : 0;
    close(fd);
    if (rc) return rc;
    /* Existing wire correlations are signed-positive 32 bits: stop rather
     * than truncate or reuse a sequence. A later wire can widen them. */
    return req.seq && req.seq <= INT_MAX ? (int)req.seq : -EOVERFLOW;
}
