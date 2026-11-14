/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The Way interface as a program sees it: thin wrappers over the LSM
 * attribute system calls and the /dev/way ioctl. Nothing here knows how the
 * kernel implements them.
 */
#ifndef WAY_SYS_H
#define WAY_SYS_H

#include <errno.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/lsm.h>
#include <linux/way.h>

/* An lsm_ctx header followed by room for the largest Way value. */
struct way_ctx_buf {
	struct lsm_ctx ctx;
	__u8 value[64];
};

static inline long sys_lsm_get_self_attr(unsigned int attr, void *ctx,
					 __u32 *size, __u32 flags)
{
	return syscall(__NR_lsm_get_self_attr, attr, ctx, size, flags);
}

static inline long sys_lsm_set_self_attr(unsigned int attr, void *ctx,
					 __u32 size, __u32 flags)
{
	return syscall(__NR_lsm_set_self_attr, attr, ctx, size, flags);
}

/* The caller's principal. 0, or -1 with errno set and *p zeroed. */
static inline int way_get(struct way_principal *p)
{
	struct way_ctx_buf buf;
	__u32 size = sizeof(buf);

	memset(p, 0, sizeof(*p));
	memset(&buf, 0, sizeof(buf));
	buf.ctx.id = LSM_ID_WAY;
	if (sys_lsm_get_self_attr(LSM_ATTR_CURRENT, &buf, &size,
				  LSM_FLAG_SINGLE) != 1)
		return -1;
	if (buf.ctx.id != LSM_ID_WAY || buf.ctx.ctx_len != sizeof(*p)) {
		errno = EPROTO;
		return -1;
	}
	memcpy(p, buf.value, sizeof(*p));
	return 0;
}

/* One WAY_OP_* on the caller. 0, or -1 with errno set. */
static inline int way_set(__u32 op, __u64 rights)
{
	struct way_ctx_buf buf;
	struct way_op value = { .op = op, .rights = rights };
	__u32 size = sizeof(buf.ctx) + sizeof(value);

	memset(&buf, 0, sizeof(buf));
	buf.ctx.id = LSM_ID_WAY;
	buf.ctx.len = size;
	buf.ctx.ctx_len = sizeof(value);
	memcpy(buf.value, &value, sizeof(value));
	return sys_lsm_set_self_attr(LSM_ATTR_CURRENT, &buf, size, 0);
}

static inline int way_drop(__u64 keep)
{
	return way_set(WAY_OP_DROP, keep);
}

static inline int way_mint_agent(__u64 keep)
{
	return way_set(WAY_OP_MINT_AGENT, keep);
}

/* The principal behind a process descriptor, asked of an open /dev/way. */
static inline int way_peer(int way_fd, int pidfd, struct way_principal *p)
{
	struct way_peer peer = { .pidfd = pidfd };

	memset(p, 0, sizeof(*p));
	if (ioctl(way_fd, WAY_IOC_PEER, &peer) < 0)
		return -1;
	*p = peer.principal;
	return 0;
}

static inline int sys_pidfd_open(pid_t pid)
{
	return syscall(__NR_pidfd_open, pid, 0);
}

#endif /* WAY_SYS_H */
