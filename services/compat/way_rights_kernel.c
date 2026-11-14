/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "way_kernel.h"
#include "way_rights.h"
#include "way_proc.h"
#include <linux/lsm.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

int way_kernel_peer(int pidfd, struct way_principal *out)
{
    struct way_peer peer = { .pidfd = pidfd };
    memset(out, 0, sizeof *out);
    int fd = open("/dev/way", O_RDWR | O_CLOEXEC);
    if (fd < 0) return -errno;
    int rc = ioctl(fd, WAY_IOC_PEER, &peer) < 0 ? -errno : 0;
    close(fd);
    if (!rc) *out = peer.principal;
    return rc;
}

int way_kernel_set(unsigned op, uint64_t keep)
{
    struct { struct lsm_ctx ctx; struct way_op value; } b = {
        .ctx = { .id = LSM_ID_WAY, .ctx_len = sizeof(struct way_op) },
        .value = { .op = op, .rights = keep },
    };
    b.ctx.len = sizeof b;
    return syscall(__NR_lsm_set_self_attr, LSM_ATTR_CURRENT, &b, sizeof b, 0)
           < 0 ? -errno : 0;
}

/* Self inspection also works when prompt device DAC denies ordinary users
 * access to the cross-process query device. */
int way_kernel_self(struct way_principal *out)
{
    struct { struct lsm_ctx ctx; struct way_principal value; } b = {
        .ctx = { .id = LSM_ID_WAY },
    };
    __u32 size = sizeof b;
    memset(out, 0, sizeof *out);
    long n = syscall(__NR_lsm_get_self_attr, LSM_ATTR_CURRENT, &b, &size, LSM_FLAG_SINGLE);
    if (n < 0) return -errno;
    if (n != 1 || size != sizeof b || b.ctx.id != LSM_ID_WAY ||
        b.ctx.ctx_len != sizeof b.value || b.ctx.len != sizeof b || b.ctx.flags)
        return -EPROTO;
    *out = b.value;
    return 0;
}

int way_rights_of(int pidfd, uint32_t *rights)
{
    struct way_principal p;
    *rights = 0;
    int rc = way_kernel_peer(pidfd, &p);
    if (rc) return rc;
    /* Policy administration owns both session facts. REDEEM identifies the
     * reviewed action broker, not arbitrary filesystem authority. */
    if (p.rights & WAY_RIGHT_POLICY_ADMIN)
        *rights |= WAY_SVC_RIGHT_SESSION | WAY_SVC_RIGHT_NOMINATE;
    if (p.rights & WAY_RIGHT_CONSENT_REDEEM)
        *rights |= WAY_SVC_RIGHT_AGENT | WAY_SVC_RIGHT_FS;
    return 0;
}
int way_rights_self(uint32_t *rights)
{
    int fd = way_proc_self();
    *rights = 0;
    if (fd < 0) return fd;
    int rc = way_rights_of(fd, rights);
    close(fd);
    return rc;
}
int way_rights_shrink(uint32_t keep)
{
    uint64_t kernel = 0;
    if (keep & (WAY_SVC_RIGHT_SESSION | WAY_SVC_RIGHT_NOMINATE))
        kernel |= WAY_RIGHT_POLICY_ADMIN;
    if (keep & (WAY_SVC_RIGHT_AGENT | WAY_SVC_RIGHT_FS))
        kernel |= WAY_RIGHT_CONSENT_REDEEM;
    return way_kernel_set(WAY_OP_DROP, kernel);
}
int way_policy_check(const char *domain, uint32_t risk)
{
    /* W1's installed policy. No file-reading proxy: Linux has no query that
     * can prove another process's Landlock rules permit an open descriptor. */
    return domain && ((!strcmp(domain, "fs.mutate") && risk == 2) ||
                      (!strcmp(domain, "sys.observe") && risk == 0));
}
int way_peer_may_read(const way_peer_t *peer, int fd)
{
    (void)peer; (void)fd;
    return 0;
}
