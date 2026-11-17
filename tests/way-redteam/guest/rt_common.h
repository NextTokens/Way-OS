/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Shared attack harness for the red-team guest: expectations that print
 * WAY-RT lines, child helpers, and thin wrappers over the Way interfaces.
 *
 * Judging is from outside: every line is one write, a crash of the guest is
 * the finding, and a confirmed weakness is printed as an OPEN finding by the
 * test body (not as a failure of this suite).
 */
#ifndef RT_COMMON_H
#define RT_COMMON_H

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
#include <unistd.h>

#include <linux/lsm.h>
#include <linux/way.h>
#include <linux/way_consent.h>

#define RT_WAY_DEV "/dev/way"
#define RT_CONSENT_DEV "/dev/way-consent"
#define RT_ENGINE_DEV "/dev/way-engine"
#define RT_DECIDE_DEV "/dev/way-decide"
#define RT_STORE_DEV "/dev/way-store"

extern const char *rt_test;
extern int rt_failed;
extern int rt_notrun_count;

/* An expectation that held. Not a security verdict: it says only that the
 * kernel answered the way its interface promises. */
void rt_ok(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* An expectation that did not hold: a plain bug in the harness or a broken
 * interface assumption. These fail the suite. */
void rt_bad(const char *file, int line, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
/* A confirmed weakness, kept open for the report: the suite still passes,
 * the finding is the product of the run. */
void rt_open(const char *id, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

/* A case that did not get as far as its question (a device this kernel does
 * not build, a mode that seals what the case attacks). Not a verdict on the
 * kernel and not "ok": the line is its own kind, counted on the battery's
 * last line and listed by the runner. */
void rt_notrun(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#define RT(cond)                                                          \
	do {                                                              \
		if (cond)                                                 \
			rt_ok("%s", #cond);                               \
		else                                                      \
			rt_bad(__FILE_NAME__, __LINE__, "%s", #cond);     \
	} while (0)

#define RT_OK(call)                                                       \
	do {                                                              \
		long r_ = (long)(call);                                   \
		if (r_ < 0)                                               \
			rt_bad(__FILE_NAME__, __LINE__, "%s: %s", #call,  \
			       strerror(errno));                          \
		else                                                      \
			rt_ok("%s", #call);                              \
	} while (0)

#define RT_ERRNO(call, want)                                              \
	do {                                                              \
		long r_;                                                  \
		errno = 0;                                                \
		r_ = (call);                                              \
		if (r_ != -1 || errno != (want))                          \
			rt_bad(__FILE_NAME__, __LINE__,                     \
			       "%s: returned %ld (%s), wanted %s", #call,   \
			       r_, strerror(errno), #want);                 \
		else                                                      \
			rt_ok("%s refused %s", #call, #want);              \
	} while (0)

#define RT_ERRNO_IN(call, ...)                                            \
	do {                                                              \
		long r_;                                                  \
		int ok_ = 0;                                              \
		int wants_[] = { __VA_ARGS__ };                            \
		errno = 0;                                                \
		r_ = (call);                                              \
		for (size_t i_ = 0; i_ < sizeof(wants_) / sizeof(int); i_++) \
			if (r_ == -1 && errno == wants_[i_])              \
				ok_ = 1;                                  \
		if (!ok_)                                                 \
			rt_bad(__FILE_NAME__, __LINE__,                     \
			       "%s: returned %ld (%s)", #call, r_,          \
			       strerror(errno));                            \
		else                                                      \
			rt_ok("%s refused as expected", #call);             \
	} while (0)

/* Way LSM attribute calls. */
struct rt_ctx {
	struct lsm_ctx ctx;
	uint8_t value[64];
};

static inline long rt_lsm_get(unsigned attr, void *ctx, uint32_t *size,
			      uint32_t flags)
{
	return syscall(__NR_lsm_get_self_attr, attr, ctx, size, flags);
}

static inline long rt_lsm_set(unsigned attr, void *ctx, uint32_t size,
			      uint32_t flags)
{
	return syscall(__NR_lsm_set_self_attr, attr, ctx, size, flags);
}

static inline int rt_way_get(struct way_principal *p)
{
	struct rt_ctx buf;
	uint32_t size = sizeof(buf);

	memset(p, 0, sizeof(*p));
	memset(&buf, 0, sizeof(buf));
	buf.ctx.id = LSM_ID_WAY;
	if (rt_lsm_get(LSM_ATTR_CURRENT, &buf, &size, LSM_FLAG_SINGLE) != 1)
		return -1;
	if (buf.ctx.ctx_len != sizeof(*p)) {
		errno = EPROTO;
		return -1;
	}
	memcpy(p, buf.value, sizeof(*p));
	return 0;
}

static inline int rt_way_op(uint32_t op, uint64_t rights)
{
	struct rt_ctx buf;
	struct way_op value = { .op = op, .rights = rights };
	uint32_t size = sizeof(buf.ctx) + sizeof(value);

	memset(&buf, 0, sizeof(buf));
	buf.ctx.id = LSM_ID_WAY;
	buf.ctx.len = size;
	buf.ctx.ctx_len = sizeof(value);
	memcpy(buf.value, &value, sizeof(value));
	return rt_lsm_set(LSM_ATTR_CURRENT, &buf, size, 0);
}

static inline int rt_drop(uint64_t keep)
{
	return rt_way_op(WAY_OP_DROP, keep);
}

static inline int rt_mint(uint64_t keep)
{
	return rt_way_op(WAY_OP_MINT_AGENT, keep);
}

/* Mint, waiting out the minter's audit account: a mint is a record charged
 * to the minter, and the groups that ran before may have emptied the account
 * (it earns ten records a second). EAGAIN after @seconds is a failure. */
static inline int rt_mint_wait(uint64_t keep, int seconds)
{
	for (int tries = seconds * 20; ; tries--) {
		if (rt_mint(keep) == 0)
			return 0;
		if (errno != EAGAIN || tries <= 0)
			return -1;
		usleep(50000);
	}
}

static inline int rt_pidfd(pid_t pid)
{
	return syscall(__NR_pidfd_open, pid, 0);
}

static inline int rt_pidfd_flags(pid_t pid, unsigned int flags)
{
	return syscall(__NR_pidfd_open, pid, flags);
}

static inline int rt_peer(int wayfd, int pidfd, struct way_principal *p)
{
	struct way_peer peer = { .pidfd = pidfd };

	memset(p, 0, sizeof(*p));
	if (ioctl(wayfd, WAY_IOC_PEER, &peer) < 0)
		return -1;
	*p = peer.principal;
	return 0;
}

/* Open the device. Prints nothing: what a device that does not open means
 * (the case cannot run, a fixture broke, or the refusal is the answer under
 * test, with its errno) is for the caller to say; it used to print "ok". */
static inline int rt_open_dev(const char *path)
{
	return open(path, O_RDWR | O_CLOEXEC);
}

/*
 * Children. A failure inside a child happens in the child's memory: its
 * WAY-RT-FAILED line is on the console, but this process learns of it only
 * from the exit status. So every helper below judges the status itself:
 * anything but a clean exit is this process's failure, with a line that says
 * so. The child starts with a clean count, so its status is its own.
 * Every fn returns 0 or rt_failed.
 */
static inline int rt_reap(pid_t pid)
{
	int status;

	if (waitpid(pid, &status, 0) != pid) {
		rt_bad(__FILE_NAME__, __LINE__, "waitpid: %s", strerror(errno));
		return -1;
	}
	if (WIFSIGNALED(status)) {
		rt_bad(__FILE_NAME__, __LINE__, "child killed by signal %d",
		       WTERMSIG(status));
		return 128 + WTERMSIG(status);
	}
	if (WEXITSTATUS(status))
		rt_bad(__FILE_NAME__, __LINE__, "child ended with status %d",
		       WEXITSTATUS(status));
	return WEXITSTATUS(status);
}

/* End a child of this process that a case is done with: kill it and collect
 * it. A child that cannot be collected is still there, so that is said. */
static inline void rt_end(pid_t pid)
{
	if (pid <= 0)
		return;
	kill(pid, SIGKILL);
	if (waitpid(pid, NULL, 0) != pid)
		rt_bad(__FILE_NAME__, __LINE__, "fixture: wait for child %d: %s",
		       (int)pid, strerror(errno));
}

/* Run fn in a child to completion. Returns its status, 0 when it was clean. */
static inline int rt_child(int (*fn)(void *), void *arg)
{
	pid_t pid = fork();

	if (pid < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fork: %s", strerror(errno));
		return -1;
	}
	if (!pid) {
		alarm(120);
		rt_failed = 0;
		_exit(fn(arg));
	}
	return rt_reap(pid);
}

/* A child that becomes an unprivileged user (uid 65534) and runs fn. */
static inline int rt_as_nobody(int (*fn)(void *), void *arg)
{
	pid_t pid = fork();

	if (pid < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fork: %s", strerror(errno));
		return -1;
	}
	if (!pid) {
		alarm(120);
		rt_failed = 0;
		if (setgroups(0, NULL) < 0 || setgid(65534) < 0 ||
		    setuid(65534) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "setuid: %s",
			       strerror(errno));
			_exit(3);
		}
		_exit(fn(arg));
	}
	return rt_reap(pid);
}

/* A child that first mints an agent principal keeping `keep`. */
static inline int rt_as_agent(int (*fn)(void *), void *arg, uint64_t keep)
{
	pid_t pid = fork();

	if (pid < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fork: %s", strerror(errno));
		return -1;
	}
	if (!pid) {
		alarm(120);
		rt_failed = 0;
		if (rt_mint_wait(keep, 20) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "mint: %s",
			       strerror(errno));
			_exit(3);
		}
		_exit(fn(arg));
	}
	return rt_reap(pid);
}

/* Deterministic PRNG (xorshift64*): a fixed seed makes a fuzz run of the
 * same build reproducible, byte for byte. */
struct rt_rng {
	uint64_t s;
};

static inline struct rt_rng rt_seed(uint64_t s)
{
	struct rt_rng r = { .s = s ? s : 0x9e3779b97f4a7c15ULL };

	return r;
}

static inline uint64_t rt_next(struct rt_rng *r)
{
	r->s ^= r->s >> 12;
	r->s ^= r->s << 25;
	r->s ^= r->s >> 27;
	return r->s * 0x2545f4914f6cdd1dULL;
}

#endif /* RT_COMMON_H */
