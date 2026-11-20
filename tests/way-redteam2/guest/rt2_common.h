/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Shared harness for the second red-team battery (way-redteam2). Written for
 * this unit; the judging model is the project's: every line is one write to
 * the serial console, a confirmed weakness prints WAY-RT2-OPEN and does not
 * fail the run, and only WAY-RT2-FAILED (or a kernel splat) fails it.
 */
#ifndef RT2_COMMON_H
#define RT2_COMMON_H

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/lsm.h>
#include <linux/way.h>
#include <linux/way_consent.h>

#define RT2_WAY_DEV     "/dev/way"
#define RT2_CONSENT_DEV "/dev/way-consent"
#define RT2_TRACE_DIR   "/sys/kernel/tracing"
#define RT2_TRACE_README RT2_TRACE_DIR "/README"
#define RT2_DEBUG_DIR   "/sys/kernel/debug"

extern int rt2_failed;
/* The case every line names, after its kind: "WAY-RT2 ok [<case>] ...". It is the group's
 * name while the group runs, and a probe's own name (routes/io_uring-open and the like) where
 * the probe can say it did not run; the outside judge requires each case of
 * tests/way-redteam2/cases.toml by that name. Children inherit it. */
extern const char *rt2_case;

__attribute__((format(printf, 1, 2)))
void rt2_ok(const char *fmt, ...);
__attribute__((format(printf, 3, 4)))
void rt2_bad(const char *file, int line, const char *fmt, ...);
__attribute__((noreturn))
void rt2_die(const char *file, int line, const char *what);
__attribute__((format(printf, 2, 3)))
void rt2_open(const char *id, const char *fmt, ...);
/* A probe that did not get as far as its question (the kernel was built
 * without the thing, or the probe was inconclusive): not a verdict and not
 * "ok". Counted on the battery's last line and listed by judge.sh. */
__attribute__((format(printf, 1, 2)))
void rt2_notrun(const char *fmt, ...);
extern int rt2_notrun_count;
/* A diagnostic: what was seen on the way, no verdict of any kind. */
__attribute__((format(printf, 1, 2)))
void rt2_note(const char *fmt, ...);

#define RT2(cond)                                                            \
	do {                                                                 \
		if (cond)                                                    \
			rt2_ok("%s", #cond);                                 \
		else                                                         \
			rt2_bad(__FILE_NAME__, __LINE__, "%s", #cond);       \
	} while (0)

/* The call must fail with the wanted errno. */
#define RT2_ERRNO(call, want)                                                 \
	do {                                                                  \
		long r_;                                                       \
		errno = 0;                                                     \
		r_ = (long)(call);                                             \
		if (r_ != -1 || errno != (want))                               \
			rt2_bad(__FILE_NAME__, __LINE__, "%s: %ld (%s), wanted %s", \
				#call, r_, strerror(errno), #want);            \
		else                                                           \
			rt2_ok("%s refused %s", #call, #want);                 \
	} while (0)

/* Milliseconds since an arbitrary point (schedules inside one guest). */
static inline uint64_t rt2_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static inline void rt2_sleep_ms(unsigned ms)
{
	struct timespec ts = { .tv_sec = ms / 1000,
			       .tv_nsec = (long)(ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static inline int rt2_pidfd(pid_t pid)
{
	return syscall(__NR_pidfd_open, pid, 0);
}

/* ---------- Way LSM attributes ---------- */

struct rt2_ctx {
	struct lsm_ctx ctx;
	uint8_t value[64];
};

static inline long rt2_lsm_get(unsigned attr, void *ctx, uint32_t *size,
			       uint32_t flags)
{
	return syscall(__NR_lsm_get_self_attr, attr, ctx, size, flags);
}

static inline long rt2_lsm_set(unsigned attr, void *ctx, uint32_t size,
			       uint32_t flags)
{
	return syscall(__NR_lsm_set_self_attr, attr, ctx, size, flags);
}

static inline int rt2_way_get(struct way_principal *p)
{
	struct rt2_ctx buf;
	uint32_t size = sizeof(buf);

	memset(p, 0, sizeof(*p));
	memset(&buf, 0, sizeof(buf));
	buf.ctx.id = LSM_ID_WAY;
	if (rt2_lsm_get(LSM_ATTR_CURRENT, &buf, &size, LSM_FLAG_SINGLE) != 1)
		return -1;
	if (buf.ctx.ctx_len != sizeof(*p)) {
		errno = EPROTO;
		return -1;
	}
	memcpy(p, buf.value, sizeof(*p));
	return 0;
}

/* Whether the caller is an agent (0 as well when that cannot be read). */
static inline int rt2_is_agent(void)
{
	struct way_principal p;

	return !rt2_way_get(&p) && (p.flags & WAY_PRINCIPAL_AGENT);
}

static inline int rt2_way_op(uint32_t op, uint64_t rights)
{
	struct rt2_ctx buf;
	struct way_op value = { .op = op, .rights = rights };
	uint32_t size = sizeof(buf.ctx) + sizeof(value);

	memset(&buf, 0, sizeof(buf));
	buf.ctx.id = LSM_ID_WAY;
	buf.ctx.len = size;
	buf.ctx.ctx_len = sizeof(value);
	memcpy(buf.value, &value, sizeof(value));
	return rt2_lsm_set(LSM_ATTR_CURRENT, &buf, size, 0);
}

static inline int rt2_drop(uint64_t keep)
{
	return rt2_way_op(WAY_OP_DROP, keep);
}

/* Mint, waiting out the minter's audit budget (EAGAIN is expected while a
 * flood is charging the same account). */
static inline int rt2_mint_wait(uint64_t keep, unsigned max_ms)
{
	uint64_t end = rt2_ms() + max_ms;
	long r;

	do {
		r = rt2_way_op(WAY_OP_MINT_AGENT, keep);
		if (r == 0)
			return 0;
		if (errno != EAGAIN)
			return -1;
		rt2_sleep_ms(20);
	} while (rt2_ms() < end);
	errno = EAGAIN;
	return -1;
}

/* ---------- /dev/way: peer and audit requests ---------- */

static inline int rt2_way_fd(void)
{
	return open(RT2_WAY_DEV, O_RDWR | O_CLOEXEC);
}

static inline int rt2_peer(int wayfd, int pidfd, struct way_principal *p)
{
	struct way_peer peer = { .pidfd = pidfd };

	memset(p, 0, sizeof(*p));
	if (ioctl(wayfd, WAY_IOC_PEER, &peer) < 0)
		return -1;
	*p = peer.principal;
	return 0;
}

static inline int rt2_audit_status(int wayfd, struct way_audit_status *st)
{
	memset(st, 0, sizeof(*st));
	return ioctl(wayfd, WAY_IOC_AUDIT_STATUS, st);
}

/* Read every visible record of the window [from,to]; returns how many were
 * stored, or -1. Records that leave the ring while we read are skipped by
 * asking again from the first record actually returned. */
static inline int rt2_audit_read(int wayfd, uint64_t from, uint64_t to,
				 struct way_audit_entry *out, int room)
{
	int n = 0;

	while (from <= to && n < room) {
		struct way_audit_read req;
		static struct way_audit_entry chunk[64];
		int want = (int)((to - from + 1) < 64 ? (to - from + 1) : 64);

		memset(&req, 0, sizeof(req));
		req.seq = from;
		req.count = want;
		req.buf = (uint64_t)(uintptr_t)chunk;
		if (ioctl(wayfd, WAY_IOC_AUDIT_READ, &req) < 0)
			return -1;
		if (req.count == 0)
			break;
		for (unsigned i = 0; i < req.count && n < room; i++)
			out[n++] = chunk[i];
		from = req.seq + req.count;
	}
	return n;
}

static inline int rt2_audit_emit(int wayfd, const void *payload, uint32_t len)
{
	struct way_audit_emit e;

	memset(&e, 0, sizeof(e));
	e.len = len;
	memcpy(e.payload, payload, len < 240 ? len : 240);
	return ioctl(wayfd, WAY_IOC_AUDIT_EMIT, &e);
}

/* What the kernel under test answers an agent that takes a loaded kexec
 * image away. The tree this battery is built against says it: a tree whose
 * way.h has WAY_AUDIT_WATCH_GROUP carries the kernel_kexec_unload hook as
 * well (both came in one change), and refuses EPERM; an older tree asks no
 * hook there and answers 0, as it does plain root. build.sh takes the
 * headers from WL_KERNEL_SRC, the tree the guest's kernel is built from. */
#ifdef WAY_AUDIT_WATCH_GROUP
#define RT2_UNLOAD_REFUSED 1
#else
#define RT2_UNLOAD_REFUSED 0
#endif

/* ---------- children ---------- */

/* Collect a child of this process whose work is judged elsewhere (from
 * shared memory or from the chain). A wait that fails is said: the child is
 * then still there, and nothing it reported can be taken as final. */
static inline void rt2_collect(pid_t pid, const char *what)
{
	if (pid <= 0 || waitpid(pid, NULL, 0) != pid)
		rt2_bad(__FILE_NAME__, __LINE__, "wait for %s (pid %d): %s", what,
			(int)pid, strerror(errno));
}

/* A child that becomes @uid and runs fn. fn's non-zero exit fails the suite
 * only when it calls rt2_bad itself; the exit code is returned either way. */
static inline int rt2_run_as(uid_t uid, gid_t gid, int (*fn)(void *), void *arg)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		return -1;
	if (!pid) {
		alarm(180);
		if (setgroups(0, NULL) || setresgid(gid, gid, gid) ||
		    setresuid(uid, uid, uid))
			_exit(108);
		_exit(fn(arg));
	}
	if (waitpid(pid, &status, 0) != pid)
		return -1;
	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);
	return WEXITSTATUS(status);
}

/* A child that becomes @uid and then mints an agent keeping @keep. */
static inline int rt2_as_agent(uid_t uid, gid_t gid, uint64_t keep,
			       int (*fn)(void *), void *arg)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		return -1;
	if (!pid) {
		alarm(180);
		if (setgroups(0, NULL) || setresgid(gid, gid, gid) ||
		    setresuid(uid, uid, uid))
			_exit(108);
		if (rt2_mint_wait(keep, 120000))
			_exit(109);
		_exit(fn(arg));
	}
	if (waitpid(pid, &status, 0) != pid)
		return -1;
	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);
	return WEXITSTATUS(status);
}

#endif /* RT2_COMMON_H */
