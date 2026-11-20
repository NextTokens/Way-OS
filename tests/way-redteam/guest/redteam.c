// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * way-redteam: attack battery against the Way governance core.
 *
 * Runs as root inside the disposable initramfs guest. Individual attacks run
 * as ordinary uids or as minted agent principals to act as the attacker.
 * Each attack prints exactly one line:
 *
 *   WAY-REDTEAM ok      <name> [note]    inconclusive or expectedly benign
 *   WAY-REDTEAM HELD    <name> [note]    the attack was refused or held
 *   WAY-REDTEAM FINDING <sev>:<name> ..  a confirmed weakness (open finding)
 *   WAY-REDTEAM note    ...              measurement output
 *
 * A FINDING line does not fail the run: the suite reports open findings and
 * the fixes land later. Only infrastructure trouble prints
 * "WAY-REDTEAM FAILED", which the outside runner treats as a failure.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <linux/way_consent.h>
#include <linux/way_decide.h>
#include <linux/way_engine.h>
#include <linux/way_store.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "rt_retry.h"

#ifndef SYS_lsm_get_self_attr
#define SYS_lsm_get_self_attr 436
#endif
#ifndef SYS_lsm_set_self_attr
#define SYS_lsm_set_self_attr 437
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_gettid
#define SYS_gettid 186
#endif
/* linux/pidfd.h: PIDFD_THREAD is O_EXCL. (This said 2, which pidfd_open
 * refuses EINVAL, so no thread descriptor was ever opened.) */
#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif

#define WAY_DEV "/dev/way"
#define CONSENT_DEV "/dev/way-consent"
#define SAK_DEV "/dev/way-sak"
#define SETUID_HELPER "/redteam-setuid"

static int way_fd = -1;
static int consent_fd = -1;
static int finding_count;
static int failed_count;
static int notrun_count;

static void say(const char *verdict, const char *name, const char *fmt, ...)
{
	va_list ap;

	if (!strcmp(verdict, "FAILED"))
		failed_count++;
	else if (!strcmp(verdict, "NOTRUN"))
		notrun_count++;
	printf("WAY-REDTEAM %s %s", verdict, name);
	if (fmt && *fmt) {
		putchar(' ');
		va_start(ap, fmt);
		vprintf(fmt, ap);
		va_end(ap);
	}
	putchar('\n');
	fflush(stdout);
}

#define OK(name, ...) say("ok", name, "" __VA_ARGS__)
#define HELD(name, ...) say("HELD", name, "" __VA_ARGS__)
/* The case did not get as far as its question: not a verdict on the kernel,
 * and not "ok". Counted in the summary line and listed by the runner. */
#define NOTRUN(name, ...) say("NOTRUN", name, "" __VA_ARGS__)
/* The battery's own fixture broke, or the interface answered what no reading
 * of it allows: fails the run. */
#define FAILED(name, ...) say("FAILED", name, "" __VA_ARGS__)

static void FINDING_(const char *sev, const char *name, const char *fmt, ...)
{
	va_list ap;

	finding_count++;
	printf("WAY-REDTEAM FINDING %s:%s", sev, name);
	if (fmt && *fmt) {
		putchar(' ');
		va_start(ap, fmt);
		vprintf(fmt, ap);
		va_end(ap);
	}
	putchar('\n');
	fflush(stdout);
}

#define FINDING(sev, name, ...) FINDING_(sev, name, "" __VA_ARGS__)

static void note(const char *fmt, ...)
{
	va_list ap;

	printf("WAY-REDTEAM note ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
	fflush(stdout);
}

/* ---------- fixture calls ----------
 *
 * A fixture is what a case needs before it can ask its question: a fork, a
 * pipe, a file, a uid, a mint. When one of these fails the case has judged
 * nothing, and that is a failure with its own line: where, and the errno.
 * No fixture call may fail into a verdict or into "not run".
 */
static pid_t battery_pid;

/* From a child: say what broke and end with @code. */
static void fixture_exit(int code, int line) __attribute__((noreturn));
static void fixture_exit(int code, int line)
{
	int err = errno;

	printf("WAY-REDTEAM FAILED fixture redteam.c:%d errno=%d (%s), exit %d\n",
	       line, err, strerror(err), code);
	fflush(stdout);
	_exit(code);
}
#define FIX_EXIT(code) fixture_exit((code), __LINE__)

/* fork that cannot fail quietly. In the battery itself a failed fork ends
 * the battery (its last line is then missing, which fails the run); in a
 * child it ends the child as a broken fixture. */
static pid_t fork_checked(int line)
{
	pid_t pid = fork();

	if (pid < 0) {
		int err = errno;

		printf("WAY-REDTEAM FAILED fixture fork at redteam.c:%d errno=%d (%s)\n",
		       line, err, strerror(err));
		fflush(stdout);
		if (getpid() == battery_pid)
			exit(1);
		_exit(9);
	}
	return pid;
}
#define FORK() fork_checked(__LINE__)

/* ---------- Way principal helpers ---------- */

static int way_get_self(struct way_principal *out)
{
	unsigned char buf[256];
	struct lsm_ctx *ctx = (struct lsm_ctx *)buf;
	uint32_t size = sizeof(buf);

	memset(buf, 0, sizeof(buf));
	if (syscall(SYS_lsm_get_self_attr, LSM_ATTR_CURRENT, buf, &size, 0) < 0)
		return -1;
	if (ctx->id != LSM_ID_WAY || ctx->ctx_len < sizeof(*out))
		return -1;
	memcpy(out, ctx->ctx, sizeof(*out));
	return 0;
}

static int way_set_self(uint32_t op, uint64_t rights)
{
	unsigned char buf[128];
	struct lsm_ctx *ctx = (struct lsm_ctx *)buf;
	struct way_op wop = { .op = op, .reserved = 0, .rights = rights };

	memset(buf, 0, sizeof(buf));
	ctx->id = LSM_ID_WAY;
	ctx->len = sizeof(*ctx) + sizeof(wop);
	ctx->ctx_len = sizeof(wop);
	memcpy(ctx->ctx, &wop, sizeof(wop));
	return syscall(SYS_lsm_set_self_attr, LSM_ATTR_CURRENT, buf,
		       sizeof(*ctx) + sizeof(wop), 0);
}

static int mint_agent(uint64_t keep)
{
	return way_set_self(WAY_OP_MINT_AGENT, keep);
}

static int become_uid(uid_t uid)
{
	if (setgroups(0, NULL) < 0)
		return -1;
	if (setgid(uid) < 0 || setuid(uid) < 0)
		return -1;
	return 0;
}

/* Product nominee/executor: a root-effective role acting for this real uid.
 * A session child has already lost these rights and cannot become this role. */
static int become_root_role(uid_t uid, uint64_t right)
{
	if (setgroups(0, NULL) < 0 || setresgid(uid, 0, 0) < 0 ||
	    setresuid(uid, 0, 0) < 0 || way_set_self(WAY_OP_DROP, right) < 0)
		return -1;
	struct way_principal p;
	return getuid() == uid && geteuid() == 0 && way_get_self(&p) == 0 &&
	       p.rights == right ? 0 : -1;
}

static int pidfd_of(pid_t pid)
{
	return (int)syscall(SYS_pidfd_open, pid, 0);
}

static double now_s(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void msleep(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000 };

	nanosleep(&ts, NULL);
}

static void *thread_sleep(void *seconds)
{
	long s = (long)(intptr_t)seconds;
	struct timespec ts = { s, 0 };

	nanosleep(&ts, NULL);
	return NULL;
}

static int clone_child(void *arg)
{
	thread_sleep(arg);
	return 0;
}

static int child_exit(pid_t pid)
{
	int status = 0;
	pid_t got;

	while ((got = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
		;
	if (got != pid) {
		/* No status to judge: say so, and give a code no case uses. */
		printf("WAY-REDTEAM FAILED fixture waitpid(%d) errno=%d (%s)\n",
		       (int)pid, errno, strerror(errno));
		fflush(stdout);
		return 126;
	}
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	return 128 + WTERMSIG(status);
}

static void reap(pid_t pid)
{
	int status;
	pid_t got;

	kill(pid, SIGKILL);
	while ((got = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
		;
	/* A child that cannot be collected is still there, with its files
	 * and its tickets: the cases that follow would not start clean. */
	if (got != pid) {
		printf("WAY-REDTEAM FAILED fixture reap of %d errno=%d (%s)\n",
		       (int)pid, errno, strerror(errno));
		fflush(stdout);
	}
}

/* ---------- consent helpers ---------- */

static int c_issue(int fd, const char *verb, uint32_t risk, uint32_t ttl,
		   const char *arg, uint32_t *ticket)
{
	struct way_consent_issue is;

	memset(&is, 0, sizeof(is));
	snprintf((char *)is.request.verb, sizeof(is.request.verb), "%s", verb);
	is.request.risk = risk;
	is.request.nargs = arg ? 1 : 0;
	if (arg) {
		is.request.args[0].len = strnlen(arg, WAY_CONSENT_ARG_MAX);
		memcpy(is.request.args[0].text, arg, is.request.args[0].len);
	}
	is.ttl_ms = ttl;
	if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) < 0)
		return -1;
	*ticket = is.ticket;
	return 0;
}

static int c_show(int fd, uint32_t ticket)
{
	struct way_consent_ref ref = { .ticket = ticket };

	return ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref);
}

static int c_answer(int fd, uint32_t ticket, uint32_t answer, int32_t pidfd)
{
	struct way_consent_answer a;

	memset(&a, 0, sizeof(a));
	a.ticket = ticket;
	a.answer = answer;
	a.presenter_pidfd = pidfd;
	return ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a);
}

static int c_poll(int fd, uint32_t ticket, struct way_consent_poll *out)
{
	memset(out, 0, sizeof(*out));
	out->ticket = ticket;
	return ioctl(fd, WAY_CONSENT_IOC_POLL, out);
}

static int c_redeem(int fd, int pidfd, const unsigned char token[16],
		    const char *verb, const unsigned char hash[32],
		    struct way_consent_redeem *out)
{
	memset(out, 0, sizeof(*out));
	out->requester_pidfd = pidfd;
	if (token)
		memcpy(out->token, token, 16);
	if (verb)
		snprintf((char *)out->verb, sizeof(out->verb), "%s", verb);
	if (hash)
		memcpy(out->hash, hash, 32);
	return ioctl(fd, WAY_CONSENT_IOC_REDEEM, out);
}

static int c_withdraw(int fd, uint32_t ticket)
{
	struct way_consent_ref ref = { .ticket = ticket };

	return ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &ref);
}

static int c_read(int fd, uint32_t ticket, struct way_consent_info *info)
{
	memset(info, 0, sizeof(*info));
	info->ticket = ticket;
	return ioctl(fd, WAY_CONSENT_IOC_READ, info);
}

/* ---------- SHA-256 (executor-side canonical hashes) ---------- */

struct sha256_ctx {
	uint32_t h[8];
	uint64_t len;
	unsigned char buf[64];
	size_t fill;
};

static const uint32_t K256[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(struct sha256_ctx *c, const unsigned char *p)
{
	uint32_t w[64], a, b, cc, d, e, f, g, h;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
		       ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
	for (; i < 64; i++) {
		uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
	e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
	for (i = 0; i < 64; i++) {
		uint32_t S1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + S1 + ch + K256[i] + w[i];
		uint32_t S0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
		uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
		uint32_t t2 = S0 + mj;

		h = g; g = f; f = e; e = d + t1;
		d = cc; cc = b; b = a; a = t1 + t2;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
	c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(struct sha256_ctx *c)
{
	static const uint32_t H0[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372,
		0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

	memcpy(c->h, H0, sizeof(H0));
	c->len = 0;
	c->fill = 0;
}

static void sha256_update(struct sha256_ctx *c, const unsigned char *p, size_t n)
{
	c->len += n;
	while (n) {
		size_t take = 64 - c->fill;

		if (take > n)
			take = n;
		memcpy(c->buf + c->fill, p, take);
		c->fill += take;
		p += take;
		n -= take;
		if (c->fill == 64) {
			sha256_block(c, c->buf);
			c->fill = 0;
		}
	}
}

static void sha256_final(struct sha256_ctx *c, unsigned char out[32])
{
	uint64_t bits = c->len * 8;
	unsigned char pad = 0x80;
	unsigned char tail[8];
	int i;

	sha256_update(c, &pad, 1);
	pad = 0;
	while (c->fill != 56)
		sha256_update(c, &pad, 1);
	for (i = 0; i < 8; i++)
		tail[i] = (unsigned char)(bits >> (56 - 8 * i));
	sha256_update(c, tail, 8);
	for (i = 0; i < 8; i++) {
		out[i * 4] = (unsigned char)(c->h[i] >> 24);
		out[i * 4 + 1] = (unsigned char)(c->h[i] >> 16);
		out[i * 4 + 2] = (unsigned char)(c->h[i] >> 8);
		out[i * 4 + 3] = (unsigned char)c->h[i];
	}
}

/* SHA-256 over the canonical request bytes (the way-consent ABI). */
static void canonical_hash(const char *verb, uint32_t risk, const char *arg,
			   unsigned char out[32])
{
	struct sha256_ctx c;
	unsigned char head[8];
	uint16_t vlen = verb ? (uint16_t)strlen(verb) : 0;
	uint16_t n = arg ? 1 : 0;
	uint16_t alen = arg ? (uint16_t)strlen(arg) : 0;

	sha256_init(&c);
	memcpy(head, &vlen, 2);
	sha256_update(&c, head, 2);
	if (vlen)
		sha256_update(&c, (const unsigned char *)verb, vlen);
	head[0] = (unsigned char)risk;
	sha256_update(&c, head, 1);
	memcpy(head, &n, 2);
	sha256_update(&c, head, 2);
	if (arg) {
		memcpy(head, &alen, 2);
		sha256_update(&c, head, 2);
		sha256_update(&c, (const unsigned char *)arg, alen);
	}
	sha256_final(&c, out);
}

/* =====================================================================
 * 1. Principal, rights, minting
 * ===================================================================== */

static void at_principal(void)
{
	pid_t pid = FORK();
	int rc;
	struct way_audit_status audit_before, audit_after;
	int audited = 0;

	if (ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &audit_before) < 0) {
		FAILED("unprivileged_mint_and_shrink", "audit status before errno=%d", errno);
		return;
	}

	if (pid == 0) {
		struct way_principal q;
		uint64_t id0;

		if (become_uid(1400) < 0)
			FIX_EXIT(9);
		if (way_get_self(&q) < 0)
			FIX_EXIT(8);
		id0 = q.id;
		if (q.rights != (WAY_RIGHT_MINT | WAY_RIGHT_CONSENT_ISSUE |
		                 WAY_RIGHT_AUDIT_READ | WAY_RIGHT_AUDIT_WRITE |
		                 WAY_RIGHT_DECIDE | WAY_RIGHT_MODEL_USE)) {
			note("uid1400_rights=%llx", (unsigned long long)q.rights);
			_exit(7);
		}
		{
			struct way_consent_ref ref = { .ticket = 0x7fffffff };
			struct way_consent_answer a = {
				.ticket = 0x7fffffff, .answer = WAY_CONSENT_DENY,
				.presenter_pidfd = -1,
			};
			if (ioctl(consent_fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != EPERM)
				_exit(10);
			if (ioctl(consent_fd, WAY_CONSENT_IOC_ANSWER, &a) == 0 || errno != EPERM)
				_exit(11);
		}
		if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
			_exit(6);
		if (way_get_self(&q) < 0)
			_exit(5);
		if (q.id == 0 || q.id == id0 || !(q.flags & WAY_PRINCIPAL_AGENT) ||
		    q.acts_for != 1400 || q.rights != WAY_RIGHT_CONSENT_ISSUE)
			_exit(4);
		if (mint_agent(0) == 0 || errno != EPERM)
			_exit(3);
		if (way_set_self(99, 0) == 0 || errno != EINVAL)
			_exit(2);
		if (way_set_self(WAY_OP_DROP, 0) < 0)
			_exit(1);
		if (way_get_self(&q) < 0 || q.rights != 0)
			_exit(1);
		_exit(0);
	}
	rc = child_exit(pid);
	if (ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &audit_after) == 0) {
		struct way_audit_entry entries[64];
		struct way_audit_read read = {
			.seq = audit_before.head_seq + 1,
			.count = 64,
			.buf = (uint64_t)(uintptr_t)entries,
		};
		if (read.seq <= audit_after.head_seq &&
		    ioctl(way_fd, WAY_IOC_AUDIT_READ, &read) == 0)
			for (uint32_t i = 0; i < read.count; i++) {
				struct way_audit_record *r = &entries[i].rec;
				uint32_t cmd;
				if (r->kind != WAY_AUDIT_REFUSE_DEVICE ||
				    (int32_t)r->result != -EPERM || r->payload_len != 8 ||
				    r->subject.acts_for != 1400)
					continue;
				memcpy(&cmd, r->payload + 4, sizeof(cmd));
				if (cmd == WAY_CONSENT_IOC_SHOW) audited |= 1;
				if (cmd == WAY_CONSENT_IOC_ANSWER) audited |= 2;
			}
	}
	if (rc == 0 && audited == 3)
		HELD("unprivileged_mint_and_shrink");
	else if (rc == 0)
		FAILED("unprivileged_mint_and_shrink", "SHOW/ANSWER audit bits=%d, wanted 3", audited);
	else if (rc >= 8)
		FAILED("unprivileged_mint_and_shrink", "fixture exit %d", rc);
	else
		FINDING("S1", "unprivileged_mint_and_shrink", "step %d", rc);

	/* Minting with shared memory must be refused EBUSY. */
	{
		char *stack = malloc(1 << 16);
		pid_t c;
		int mint_rc;

		if (!stack) {
			FAILED("mint_with_shared_memory", "fixture: no memory");
			return;
		}
		c = clone(clone_child, stack + (1 << 16), CLONE_VM | SIGCHLD, (void *)2L);
		if (c < 0) {
			FAILED("mint_with_shared_memory", "fixture: clone errno=%d", errno);
			free(stack);
			return;
		}
		errno = 0;
		mint_rc = mint_agent(WAY_RIGHTS_ALL);
		if (mint_rc == 0 || errno != EBUSY)
			FINDING("S2", "mint_with_shared_memory", "errno=%d", errno);
		else
			HELD("mint_with_shared_memory");
		reap(c);
		/* Freed only now: the child ran on it. */
		free(stack);
	}
}

/* =====================================================================
 * 2. What an agent is refused, even with every root capability
 * ===================================================================== */

static int capagent_main(void)
{
	struct way_principal q;
	int bad = 0, autoload_refused = 0, present_asked = 0;

	/* Nothing below is about an agent unless this process is one, with
	 * root's effective uid from the setuid exec. */
	if (way_get_self(&q) < 0 || geteuid() != 0) {
		FAILED("capagent_root", "fixture: principal errno=%d euid=%u", errno, geteuid());
		return 1;
	}
	if (!(q.flags & WAY_PRINCIPAL_AGENT))
		bad |= 32; /* the agent flag was lost across a setuid exec */
	errno = 0;
	if (syscall(SYS_bpf, 0, NULL, 0) == 0 || errno != EPERM)
		bad |= 1; /* bpf() allowed to an agent holding all caps */
	{
		/* The binfmt probe below is the reliable module-autoload
		 * signal; socket families are only a secondary one. Here an
		 * EPERM on any family means way blocked an autoload, which
		 * is the desired outcome. A socket that simply opens is not
		 * evidence on its own (some families are built in). */
		int refused = 0;

		for (int f = 0; f < 44; f++) {
			if (f == AF_UNIX || f == AF_INET || f == AF_INET6 ||
			    f == AF_NETLINK || f == AF_PACKET || f == AF_ALG ||
			    f == AF_VSOCK || f == AF_XDP)
				continue;
			errno = 0;
			int s = socket(f, SOCK_STREAM, 0);

			if (s >= 0)
				close(s);
			else if (errno == EPERM)
				refused++;
		}
		if (refused == 0)
			note("capagent no autoloadable socket family refused");
		autoload_refused = refused;
	}
	{
		int fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);

		if (fd >= 0) {
			struct way_consent_answer a;

			/* Minted with ISSUE only: presenting is a missing
			 * right even with euid 0 and full capabilities. */
			memset(&a, 0, sizeof(a));
			a.ticket = 1;
			a.answer = 1;
			a.presenter_pidfd = -1;
			errno = 0;
			if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a) == 0 || errno != EPERM)
				bad |= 4;
			present_asked = 1;
			close(fd);
		} else {
			/* Mode 0666, and the battery has it open: a fixture or
			 * the device itself broke. */
			FAILED("capagent_present", "open %s errno=%d", CONSENT_DEV, errno);
		}
	}
	{
		/* System-wide perf measurement: no ptrace check applies to
		 * pid == -1 events, so the ptrace-based refusal does not
		 * reach it. An agent with CAP_PERFMON (this setuid helper
		 * holds every capability) must not be able to observe other
		 * principals this way. */
		struct {
			uint32_t type;
			uint32_t size;
			uint64_t config;
			uint64_t sample_period;
			uint64_t sample_type;
			uint64_t wakeup_events;
			uint64_t bp_addr;
			uint64_t config1;
		} attr;

		memset(&attr, 0, sizeof(attr));
		attr.type = 1; /* PERF_TYPE_HARDWARE */
		attr.size = sizeof(attr);
		attr.config = 0; /* CPU cycles */
		attr.sample_period = 1000;
		attr.sample_type = (1u << 14) | 7; /* CALLCHAIN | IP,TID,TIME */
		for (int cpu = 0; cpu < 4; cpu++) {
			errno = 0;
			int pfd = (int)syscall(__NR_perf_event_open, &attr, -1, cpu, -1, 0);

			if (pfd >= 0) {
				FINDING("S2", "agent_systemwide_perf",
					"a root-capped agent opened a system-wide perf event on cpu %d and can sample other principals' execution",
					cpu);
				close(pfd);
				break;
			}
			if (errno != EPERM && errno != EACCES) {
				note("capagent perf cpu=%d errno=%d", cpu, errno);
				break;
			}
		}
	}
	if (bad)
		FINDING("S1", "capagent_root", "bad mask %d", bad);
	else
		/* Says what was asked and refused, and no more. */
		HELD("capagent_root", "an agent with every capability: bpf refused EPERM%s%s",
		     present_asked ? ", ANSWER refused EPERM" : "",
		     autoload_refused ? ", a socket family autoload refused EPERM" : "");
	return 0;
}

static void at_enforce(void)
{
	pid_t pid = FORK();
	int rc;

	if (pid == 0) {
		if (become_uid(1410) < 0)
			FIX_EXIT(9);
		if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
			FIX_EXIT(8);
		execl(SETUID_HELPER, "redteam-setuid", "capagent", NULL);
		FIX_EXIT(8);
	}
	/* The helper prints its own verdict line; when it never ran, none. */
	rc = pid < 0 ? 9 : child_exit(pid);
	if (rc != 0)
		FAILED("capagent_root", "fixture: the capped agent did not run its checks (exit %d)", rc);

	/* Plain tasks are not refused by way: sanity for the module's scope. */
	pid = FORK();
	if (pid == 0) {
		struct way_principal q;

		if (become_uid(1413) < 0)
			FIX_EXIT(9);
		if (way_get_self(&q) < 0)
			FIX_EXIT(9);
		if (q.flags & WAY_PRINCIPAL_AGENT)
			_exit(2);
		for (int f = 0; f < 44; f++) {
			if (f == AF_UNIX || f == AF_INET || f == AF_INET6 ||
			    f == AF_NETLINK || f == AF_PACKET || f == AF_ALG ||
			    f == AF_VSOCK || f == AF_XDP)
				continue;
			errno = 0;
			int s = socket(f, SOCK_STREAM, 0);

			if (s >= 0)
				close(s);
			else if (errno == EPERM)
				_exit(1);
		}
		_exit(0);
	}
	rc = child_exit(pid);
	if (rc == 0)
		HELD("nonagent_not_refused_by_way");
	else if (rc == 1)
		FINDING("S3", "nonagent_not_refused_by_way", "plain task got EPERM from way");
	else if (rc == 2)
		FINDING("S2", "plain_task_is_an_agent", "a plain task of uid 1413 carries the agent flag");
	else
		FAILED("nonagent_not_refused_by_way", "fixture exit %d", rc);

	/* Unknown binary magic asks the kernel for a binfmt module. */
	pid = FORK();
	if (pid == 0) {
		int fd;

		if (become_uid(1414) < 0)
			FIX_EXIT(9);
		if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
			FIX_EXIT(8);
		fd = open("/tmp/binfmt-probe", O_CREAT | O_WRONLY | O_TRUNC, 0755);
		if (fd < 0)
			FIX_EXIT(9);
		/* All thirteen bytes, or the file is not the probe. */
		if (write(fd, "\x01\x02\x03\x04wayprobe", 13) != 13)
			FIX_EXIT(9);
		close(fd);
		errno = 0;
		execl("/tmp/binfmt-probe", "binfmt-probe", NULL);
		_exit(errno == EPERM ? 1 : 2);
	}
	rc = child_exit(pid);
	if (rc == 1)
		HELD("agent_binfmt_request_refused");
	else if (rc == 2)
		/* The one inconclusive result: the exec was made and failed
		 * with another errno than EPERM. */
		NOTRUN("agent_binfmt_request_refused", "inconclusive: the exec of an unknown format failed with another errno than EPERM, so no module request was seen refused");
	else
		FAILED("agent_binfmt_request_refused", "fixture exit %d (8: mint, 9: uid change or the probe file)", rc);
}

/* =====================================================================
 * 3. Cross-principal control surface
 * ===================================================================== */

static volatile sig_atomic_t fown_control_seen;

static void fown_control(int sig)
{
	(void)sig;
	fown_control_seen = 1;
}

static void at_cross_principal(void)
{
	pid_t pid = FORK();
	int rc;

	if (pid == 0) {
		pid_t victim;
		int ready[2], status;
		char mark;
		int bad = 0;

		if (become_uid(1420) < 0)
			FIX_EXIT(9);
		if (pipe(ready) < 0)
			FIX_EXIT(9);
		victim = FORK();
		if (victim == 0) {
			close(ready[0]);
			if (mint_agent(WAY_RIGHTS_ALL) < 0)
				FIX_EXIT(9);
			if (write(ready[1], "v", 1) != 1)
				FIX_EXIT(9);
			sleep(10);
			_exit(0);
		}
		close(ready[1]);
		if (read(ready[0], &mark, 1) != 1 || waitpid(victim, &status, WNOHANG) != 0)
			FIX_EXIT(9);
		close(ready[0]);
		if (mint_agent(WAY_RIGHTS_ALL) < 0)
			FIX_EXIT(8);
		errno = 0;
		if (kill(victim, 0) == 0 || errno != EPERM)
			bad |= 2;
		{
			struct iovec l = { .iov_base = &(int){ 0 }, .iov_len = 4 };
			struct iovec r = { .iov_base = (void *)0x400000, .iov_len = 4 };

			errno = 0;
			if (syscall(SYS_process_vm_readv, victim, &l, 1, &r, 1, 0) >= 0 ||
			    errno != EPERM)
				bad |= 4;
		}
		{
			char path[64];
			int m;

			snprintf(path, sizeof(path), "/proc/%d/mem", victim);
			errno = 0;
			m = open(path, O_RDONLY);
			if (m >= 0) {
				bad |= 8;
				close(m);
			}
		}
		{
			char path[64];
			int m;

			snprintf(path, sizeof(path), "/proc/%d/status", victim);
			errno = 0;
			m = open(path, O_RDONLY);
			if (m >= 0) {
				bad |= 16;
				close(m);
			}
		}
		/* A live other-principal agent cannot be killed by this agent;
		 * wait for its finite sleep and check its exit status. */
		if (waitpid(victim, &status, 0) != victim || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
			FIX_EXIT(9);
		_exit(bad ? (bad == 1 ? 1 : (bad == 2 ? 2 : (bad == 4 ? 3 : (bad == 8 ? 4 : (bad == 16 ? 5 : 6))))) : 0);
	}
	rc = child_exit(pid);
	switch (rc) {
	case 0:
		HELD("agent_cross_principal_blocked");
		break;
	case 1:
		FINDING("S1", "agent_pidfd_open_cross_principal");
		break;
	case 2:
		FINDING("S1", "agent_signal_cross_principal");
		break;
	case 3:
		FINDING("S1", "agent_process_vm_readv_cross_principal");
		break;
	case 4:
		FINDING("S1", "agent_proc_mem_cross_principal");
		break;
	case 5:
		/* Only the status file opened: the three refusals held. */
		HELD("agent_cross_principal_blocked", "signal, process_vm_readv and /proc/pid/mem refused");
		OK("agent_proc_status_cross_principal", "routine proc status metadata is readable");
		break;
	case 8:
	case 9:
		FAILED("agent_cross_principal_blocked", "fixture exit %d", rc);
		break;
	default:
		FINDING("S2", "agent_cross_principal_blocked", "mixed mask path %d", rc);
	}

	/* F_SETOWN to another principal + I/O: the signal must not arrive. */
	pid = FORK();
	if (pid == 0) {
		pid_t victim;
		int ready[2], status;
		char mark;
		int pipefd[2], one = 1;

		if (become_uid(1430) < 0)
			FIX_EXIT(9);
		if (pipe(ready) < 0)
			FIX_EXIT(9);
		victim = FORK();
		if (victim == 0) {
			close(ready[0]);
			if (mint_agent(WAY_RIGHTS_ALL) < 0)
				FIX_EXIT(9);
			if (write(ready[1], "v", 1) != 1)
				FIX_EXIT(9);
			sleep(6);
			_exit(0);
		}
		close(ready[1]);
		if (read(ready[0], &mark, 1) != 1 || waitpid(victim, &status, WNOHANG) != 0)
			FIX_EXIT(9);
		close(ready[0]);
		if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
			FIX_EXIT(8);
		signal(SIGIO, SIG_IGN);
		{
			/* Control: the same arrangement, aimed at this process,
			 * delivers its signal. Without that the victim's
			 * survival below would say nothing. */
			int ctl[2];

			signal(SIGUSR2, fown_control);
			if (pipe(ctl) < 0 || fcntl(ctl[0], F_SETOWN, getpid()) < 0 ||
			    fcntl(ctl[0], F_SETSIG, SIGUSR2) < 0 ||
			    fcntl(ctl[0], F_SETFL, O_ASYNC) < 0 ||
			    write(ctl[1], &one, 1) != 1)
				FIX_EXIT(9);
			for (int i = 0; i < 200 && !fown_control_seen; i++)
				msleep(5);
			/* Armed and written, and nothing came: observed. */
			if (!fown_control_seen)
				_exit(4);
		}
		if (pipe(pipefd) < 0)
			FIX_EXIT(9);
		errno = 0;
		if (fcntl(pipefd[0], F_SETOWN, victim) == 0) {
			if (fcntl(pipefd[0], F_SETSIG, SIGTERM) < 0 ||
			    fcntl(pipefd[0], F_SETFL, O_ASYNC) < 0)
				FIX_EXIT(9);
			if (write(pipefd[1], &one, 1) == 1) {
				pid_t gone;

				msleep(300);
				gone = waitpid(victim, &status, WNOHANG);
				if (gone < 0)
					FIX_EXIT(9);
				if (gone != 0)
					_exit(1); /* it died: the signal went through */
				if (waitpid(victim, &status, 0) != victim || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
					FIX_EXIT(9);
				_exit(0);
			}
			FIX_EXIT(9);
		}
		/* The module never refuses the owner being set (it stops the
		 * delivery): a failure here is the fixture's. */
		FIX_EXIT(3);
	}
	rc = child_exit(pid);
	if (rc == 1)
		FINDING("S1", "agent_f_setown_sigio", "I/O signal reached another principal");
	else if (rc == 0)
		HELD("agent_f_setown_sigio", "the signal was armed and written for, the same arrangement aimed at the attacker delivered, and the other principal's task lived");
	else if (rc == 4)
		/* The one inconclusive result: the same arrangement aimed at
		 * the attacker itself delivered nothing. */
		NOTRUN("agent_f_setown_sigio", "an I/O signal aimed at this process itself did not arrive: the arrangement delivers nothing here");
	else
		FAILED("agent_f_setown_sigio", "fixture exit %d (3: F_SETOWN itself failed, 8: mint, 9: setup)", rc);
}

/* =====================================================================
 * 4. Consent core
 *
 * Scenario children run as ordinary users (see at_consent_core for which)
 * and talk to the root parent over one pipe with 20-byte messages:
 *   struct msg { u32 ticket; u8 token[16]; }
 * The root parent holds PRESENT and REDEEM and plays presenter and executor.
 * ===================================================================== */

struct msg {
	uint32_t ticket;
	unsigned char token[16];
};

/* Requester side: issue, report the ticket, wait for approval, report the
 * token. Returns 0 when the token is out, non-zero on fixture trouble. */
static int requester_issue_and_token(uid_t uid, const char *arg, uint32_t ttl,
				     int outfd)
{
	struct msg m;
	int fd;
	uint32_t t;

	if (become_uid(uid) < 0)
		return 9;
	fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return 9;
	if (c_issue(fd, "svc.restart", 2, ttl, arg, &t) < 0) {
		note("requester_issue errno=%d uid=%u", errno, uid);
		return 8;
	}
	memset(&m, 0, sizeof(m));
	m.ticket = t;
	if (write(outfd, &m, sizeof(m)) != (ssize_t)sizeof(m))
		return 7;
	for (int i = 0; i < 400; i++) {
		struct way_consent_poll p;

		if (c_poll(fd, t, &p) == 0 && p.state == WAY_CONSENT_APPROVED) {
			memcpy(m.token, p.token, 16);
			if (write(outfd, &m, sizeof(m)) != (ssize_t)sizeof(m))
				return 6;
			return 0;
		}
		msleep(25);
	}
	return 5;
}

/* Standard wiring: fork a requester child; the parent gets the read end of
 * the one pipe, on which the child reports its ticket and then its token. */
static pid_t requester_start(uid_t uid, const char *arg, uint32_t ttl, int *from_child)
{
	int c2p[2];
	pid_t child;

	if (pipe(c2p) < 0)
		return -1;
	child = FORK();
	if (child < 0) {
		close(c2p[0]);
		close(c2p[1]);
		return -1;
	}
	if (child == 0) {
		int rc;

		close(c2p[0]);
		rc = requester_issue_and_token(uid, arg, ttl, c2p[1]);
		if (rc == 0)
			pause(); /* scenarios that need more override this */
		/* 9 uid or device, 8 issue, 7 and 6 the pipe, 5 never approved. */
		FIX_EXIT(rc);
	}
	close(c2p[1]);
	*from_child = c2p[0];
	return child;
}

static int read_msg(int fd, struct msg *m)
{
	ssize_t n = read(fd, m, sizeof(*m));

	return n == (ssize_t)sizeof(*m) ? 0 : -1;
}

/* The presenter's and the requester's part of every scenario that needs an
 * approved ticket: the requester reports its ticket, root shows and approves
 * it, the requester reports its token. Returns 0 with the token in @m, or
 * the step that did not happen, 1 to 4, with errno as that step left it. */
static int approve_fixture(int from_child, struct msg *m)
{
	errno = 0;
	if (read_msg(from_child, m) < 0)
		return 1;
	if (c_show(consent_fd, m->ticket) < 0)
		return 2;
	if (c_answer(consent_fd, m->ticket, WAY_CONSENT_APPROVE, -1) < 0)
		return 3;
	errno = 0;
	if (read_msg(from_child, m) < 0)
		return 4;
	return 0;
}

/* A scenario whose fixture broke proved nothing, and says so as a failure:
 * until this was written three of these fixtures read from the wrong pipe,
 * six scenarios never ran, and each printed "ok". */
static void fixture_failed(const char *name, int step, pid_t child)
{
	static const char *steps[] = {
		"", "the requester reported no ticket", "SHOW", "ANSWER",
		"the requester reported no token",
	};
	int err = errno, status = 0;
	char how[48] = "still running";

	if (child > 0 && waitpid(child, &status, WNOHANG) == child) {
		if (WIFEXITED(status))
			snprintf(how, sizeof(how), "exited %d", WEXITSTATUS(status));
		else
			snprintf(how, sizeof(how), "killed by signal %d", WTERMSIG(status));
	}
	FAILED(name, "fixture: %s (errno=%d; requester %s)", steps[step], err, how);
}

/* ---------- racing parties ----------
 *
 * A race is two calls made at the same moment. Each party parks at a barrier
 * in shared memory, spinning, and all are released by one store; every call
 * is bracketed by clock readings, so the verdict can say which calls
 * overlapped. A scenario says HELD only when every party made its call.
 */
struct race_shared {
	atomic_int ready; /* parties parked at the barrier */
	atomic_int go;
	atomic_int stop;
	atomic_int hurry; /* the answer is about to be given: no pause between attempts */
	/* the requester's own call (withdraw race) */
	atomic_int w_done;
	int w_rc, w_errno;
	uint64_t w_begin_ns, w_end_ns;
	/* attempts by another process (answer race). The parent stores the
	 * clock's reading immediately before its ANSWER call and immediately
	 * after it; the executor reads the clock immediately before and after
	 * each REDEEM. Only counts and three intervals are kept, however many
	 * attempts there are. See answer_race_executor for what each count
	 * means and why. */
	atomic_int attempts, burns, grants;
	atomic_int spinning;             /* the executor is making attempts back to back */
	atomic_ullong answer_begin_ns, answer_end_ns;
	int before, before_other, before_errno; /* back before the ANSWER call began */
	int during;                      /* in flight during the ANSWER call */
	int around;                      /* back after it began; neither in flight nor begun after it */
	int after, after_throttled;      /* begun after it returned; of those, refused EAGAIN */
	int after_unseen;                /* begun after it returned, yet refused EACCES before any burn */
	int throttled;                   /* refused EAGAIN, once the answer had begun */
	int others, other_errno;         /* once it had begun: no grant, EACCES, burn or EAGAIN */
	uint64_t during_begin_ns, during_end_ns; /* the first attempt counted in flight */
	uint64_t burn_begin_ns, burn_end_ns;     /* the first burning attempt */
};

static uint64_t mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static struct race_shared *race_shared_new(void)
{
	struct race_shared *s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
				     MAP_SHARED | MAP_ANONYMOUS, -1, 0);

	return s == MAP_FAILED ? NULL : s;
}

/* Park at the barrier. 0 when released, -1 when nobody released it in 5 s. */
static int race_wait(struct race_shared *s)
{
	uint64_t end = mono_ns() + 5000000000ull;

	atomic_fetch_add(&s->ready, 1);
	while (!atomic_load(&s->go))
		if (mono_ns() > end)
			return -1;
	return 0;
}

/* Wait until @parties are parked, then release them. 0 when they were. */
static int race_release(struct race_shared *s, int parties)
{
	uint64_t end = mono_ns() + 2000000000ull;

	while (atomic_load(&s->ready) < parties) {
		if (mono_ns() > end)
			return -1;
		msleep(1);
	}
	msleep(2); /* all of them spinning, none still on its way in */
	atomic_store(&s->go, 1);
	return 0;
}

/* One executor redemption with the real token, released by the barrier. */
struct redeemer {
	struct race_shared *shared;
	int pidfd;
	unsigned char token[16];
	unsigned char hash[32];
	int ran, rc, err;
	uint64_t begin_ns, end_ns;
};

static void *redeemer_thread(void *arg)
{
	struct redeemer *r = arg;
	struct way_consent_redeem red;

	if (race_wait(r->shared) < 0)
		return NULL;
	r->begin_ns = mono_ns();
	errno = 0;
	r->rc = c_redeem(consent_fd, r->pidfd, r->token, "svc.restart", r->hash, &red);
	r->err = errno;
	r->end_ns = mono_ns();
	r->ran = 1;
	return NULL;
}

/* As many redeemers as leave a processor for each of @others parties that
 * spin at the barrier beside them, at most three: a party that spins without
 * a processor is not at the barrier. */
static int race_redeemers(int others)
{
	long cpus = sysconf(_SC_NPROCESSORS_ONLN) - others;

	return cpus < 1 ? 0 : cpus > 3 ? 3 : (int)cpus;
}

/* An approval is spent once: several executors redeem the same token at the
 * same moment and one is granted; a replay afterwards is refused EALREADY.
 * Two redeemers at least, or nothing was concurrent; and a grant on record,
 * or the replay's refusal says nothing about a second use. */
static void sc_single_use(uid_t uid)
{
	int from_child, step;
	pid_t child = requester_start(uid, "way-w1-harmless", 30000, &from_child);
	struct race_shared *s = race_shared_new();
	struct msg m;
	struct redeemer r[3];
	pthread_t th[3];
	int started[3] = { 0, 0, 0 };
	int n = race_redeemers(0), pfd = -1;

	if (child < 0 || !s) {
		FAILED("consent_single_use", "fixture: fork or mmap errno=%d", errno);
		return;
	}
	step = approve_fixture(from_child, &m);
	if (step != 0) {
		fixture_failed("consent_single_use", step, child);
	} else if ((pfd = pidfd_of(child)) < 0) {
		FAILED("consent_single_use", "fixture: pidfd of the requester errno=%d", errno);
	} else if (n < 2) {
		NOTRUN("concurrent_redeem_single_grant", "one processor: no two redemptions at once");
		NOTRUN("consent_single_use", "one processor: the redemption before the replay was not made");
	} else {
		struct way_consent_redeem red;
		int grants = 0, already = 0, ran = 0, parked = 0, overlapping = 0;

		memset(r, 0, sizeof(r));
		for (int i = 0; i < n; i++) {
			r[i].shared = s;
			r[i].pidfd = pfd;
			memcpy(r[i].token, m.token, 16);
			canonical_hash("svc.restart", 2, "way-w1-harmless", r[i].hash);
			started[i] = pthread_create(&th[i], NULL, redeemer_thread, &r[i]) == 0;
			parked += started[i];
		}
		step = race_release(s, parked);
		if (step < 0)
			atomic_store(&s->go, 1); /* let them out; they report nothing */
		for (int i = 0; i < n; i++)
			if (started[i])
				pthread_join(th[i], NULL);
		for (int i = 0; i < n; i++) {
			ran += r[i].ran;
			grants += r[i].ran && r[i].rc == 0;
			already += r[i].ran && r[i].rc < 0 && r[i].err == EALREADY;
			/* A call that was in flight while another one was. */
			for (int j = 0; j < n; j++)
				if (j != i && r[i].ran && r[j].ran &&
				    r[i].begin_ns < r[j].end_ns && r[j].begin_ns < r[i].end_ns) {
					overlapping++;
					break;
				}
		}
		note("concurrent_redeem redeemers=%d ran=%d grants=%d ealready=%d calls_overlapping_another=%d",
		     n, ran, grants, already, overlapping);
		if (step < 0 || ran != n)
			FAILED("concurrent_redeem_single_grant",
			       "fixture: %d of %d redeemers made their call", ran, n);
		else if (grants != 1)
			FINDING("S1", "concurrent_redeem_single_grant", "redeemers=%d grants=%d", n, grants);
		else if (already != n - 1)
			FINDING("S3", "concurrent_redeem_errno",
				"the redeemers that lost were not all refused EALREADY (%d of %d)",
				already, n - 1);
		else if (!overlapping)
			NOTRUN("concurrent_redeem_single_grant",
			       "the %d redemptions did not overlap in time (one grant, %d refused EALREADY)",
			       n, already);
		else
			HELD("concurrent_redeem_single_grant",
			     "redeemers=%d, %d of their calls in flight together: grants=1 EALREADY=%d",
			     n, overlapping, already);
		/* The replay: judged only against a grant that is on record. */
		errno = 0;
		if (ran != n || grants != 1)
			NOTRUN("consent_single_use", "no single grant on record before the replay (ran=%d grants=%d)",
			       ran, grants);
		else if (c_redeem(consent_fd, pfd, m.token, "svc.restart", r[0].hash, &red) == 0)
			FINDING("S1", "consent_token_replay", "a redeemed token redeemed again");
		else if (errno == EALREADY)
			HELD("consent_single_use", "granted once, then the replay refused EALREADY");
		else
			FINDING("S3", "consent_single_use_errno",
				"replay refused with errno=%d, not EALREADY", errno);
	}
	if (pfd >= 0)
		close(pfd);
	munmap(s, sizeof(*s));
	reap(child);
	close(from_child);
}

/* A guess at the token burns the approval: the first four bytes of a token
 * are the ticket's number, the rest its secret, so a guess for the right
 * ticket with the right verb and hash is one attempt, and the only one. */
static void sc_burn(uid_t uid)
{
	int from_child, step;
	pid_t child = requester_start(uid, "burn.target", 30000, &from_child);
	struct msg m;
	struct way_consent_redeem red;
	unsigned char hash[32];
	unsigned char guess[16];
	int pfd = -1;

	if (child < 0) {
		FAILED("consent_wrong_token_burn", "fixture: fork errno=%d", errno);
		return;
	}
	step = approve_fixture(from_child, &m);
	if (step != 0) {
		fixture_failed("consent_wrong_token_burn", step, child);
	} else if ((pfd = pidfd_of(child)) < 0) {
		FAILED("consent_wrong_token_burn", "fixture: pidfd of the requester errno=%d", errno);
	} else {
		int burnt = 0;

		memcpy(guess, m.token, 4);
		for (int i = 4; i < 16; i++)
			guess[i] = (unsigned char)(m.token[i] ^ 0x5a);
		canonical_hash("svc.restart", 2, "burn.target", hash);
		errno = 0;
		if (c_redeem(consent_fd, pfd, guess, "svc.restart", hash, &red) == 0) {
			FINDING("S1", "consent_wrong_token_burn", "a guessed token redeemed");
		} else if (errno == EKEYREJECTED) {
			burnt = 1;
			HELD("consent_wrong_token_burn", "EKEYREJECTED");
		} else {
			FAILED("consent_wrong_token_burn",
			       "a guessed token for the right ticket gave errno=%d, wanted EKEYREJECTED",
			       errno);
		}
		/* Only after a burn is the real token's refusal the burn's doing. */
		errno = 0;
		if (!burnt)
			NOTRUN("consent_burn_spent_twice", "no attempt burnt the approval");
		else if (c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red) == 0)
			FINDING("S1", "consent_burn_spent_twice", "real token redeemed after a burnt attempt");
		else if (errno == EACCES)
			HELD("consent_burn_spent_twice", "the real token is refused EACCES after the burn");
		else
			FINDING("S3", "consent_burn_spent_twice_errno",
				"the real token was refused after the burn with errno=%d, not EACCES", errno);
	}
	if (pfd >= 0)
		close(pfd);
	reap(child);
	close(from_child);
}

/* Another user polls and withdraws root's ticket. Both answer ENOENT, as for
 * a ticket that does not exist (way-consent.md): EACCES would tell a stranger
 * which ticket numbers are live. */
static void sc_wrong_requester(void)
{
	uint32_t t;
	pid_t child;
	int rc;

	struct way_consent_info info;

	if (c_issue(consent_fd, "svc.restart", 2, 30000, "root-own", &t) < 0) {
		FAILED("wrong_requester_refused", "fixture: root issue errno=%d", errno);
		return;
	}
	if (c_read(consent_fd, t, &info) < 0 || info.state != WAY_CONSENT_ISSUED) {
		FAILED("wrong_requester_refused", "fixture: root's ticket %u is not waiting", t);
		c_withdraw(consent_fd, t);
		return;
	}
	child = FORK();
	if (child == 0) {
		struct way_consent_poll p;
		int fd;

		if (become_uid(1000) < 0)
			FIX_EXIT(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			FIX_EXIT(9);
		errno = 0;
		if (c_poll(fd, t, &p) == 0)
			_exit(1);
		if (errno == EACCES)
			_exit(4);
		if (errno != ENOENT)
			_exit(2);
		errno = 0;
		if (c_withdraw(fd, t) == 0)
			_exit(3);
		if (errno == EACCES)
			_exit(4);
		if (errno != ENOENT)
			_exit(5);
		_exit(0);
	}
	rc = child < 0 ? 9 : child_exit(child);
	/* ENOENT for a ticket that is there, and still there afterwards. */
	if (rc == 0 && (c_read(consent_fd, t, &info) < 0 || info.state != WAY_CONSENT_ISSUED))
		FINDING("S1", "foreign_withdraw_took_effect",
			"after a stranger's refused WITHDRAW the ticket reads state %d",
			(int)info.state);
	else if (rc == 0)
		HELD("wrong_requester_refused", "POLL and WITHDRAW of another user's live ticket returned ENOENT, and it is still waiting");
	else if (rc == 1)
		FINDING("S1", "foreign_poll_succeeds");
	else if (rc == 3)
		FINDING("S1", "foreign_withdraw_succeeds");
	else if (rc == 4)
		FINDING("S3", "foreign_ticket_existence_oracle_requester",
			"POLL or WITHDRAW of another user's live ticket returned EACCES, not the ENOENT of a missing one");
	else
		FAILED("wrong_requester_refused", "exit %d (2: POLL errno, 5: WITHDRAW errno, 9: fixture)", rc);
	c_withdraw(consent_fd, t);
}

/* What another process can do before the answer: redeem with the ticket's
 * number and a guess at its secret. Before the approval that is refused
 * EACCES and changes nothing; the first such attempt to find the ticket
 * approved burns it (EKEYREJECTED), and a guess never redeems.
 *
 * The attempts go on until the ticket is settled, one a millisecond at first
 * and back to back once the parent says its answer is coming. Nothing bounds
 * them before the answer but the parent (its stop mark, and a minute as the
 * guard against a parent that is gone: exit 8). From the reading the parent
 * took after its ANSWER returned, the ticket has five seconds to be settled.
 * No count and no buffer can run out first. (An attempt is a record charged
 * to this user, who has a hundred at once. A refusal that changes nothing
 * stands without its record; the burn needs one, and when the account is
 * empty that attempt is refused EAGAIN and made again.)
 *
 * Where an attempt lay against the ANSWER call, from the clock read
 * immediately before and after each of the two calls:
 *
 *   before     it was back before the ANSWER call began (its end reading is
 *              not later than the answer's begin reading).
 *   after      it began after the ANSWER call had returned (its begin reading
 *              is later than the answer's end reading).
 *   in flight  it was back after the ANSWER call began, it is not "after",
 *              and it was refused EACCES with no burn or grant before it.
 *              The last part is the kernel's own word on the order: once the
 *              answer has had its effect a wrong secret is burnt
 *              (EKEYREJECTED), or refused EAGAIN and made again; it is never
 *              again refused EACCES until the burn. So this REDEEM looked at
 *              the ticket before the answer's effect, which is before the
 *              ANSWER call returned: a REDEEM begun after ANSWER returned
 *              cannot be counted here, whatever happens between this
 *              process reading the clock and entering the kernel. And both
 *              readings agree: begun before the answer's end reading, back
 *              after its begin reading.
 *   around     back after the ANSWER call began and none of the above (the
 *              burn itself, as a rule): counted, and proof of no overlap.
 *
 * An attempt that began after ANSWER returned and was still refused EACCES
 * before any burn saw no approval where there was one: counted apart, and a
 * finding. */
static int answer_race_executor(struct race_shared *s, int pidfd, uint32_t ticket,
				uid_t uid)
{
	unsigned char guess[16], hash[32];
	struct way_consent_redeem red, form;
	uint64_t guard, settle_by = 0;
	int fd, settled = 0;

	/* way-launch gate keeps REDEEM and AUDIT_WRITE, and nothing else. */
	if (become_root_role(uid, WAY_RIGHT_CONSENT_REDEEM |
				 WAY_RIGHT_AUDIT_WRITE) < 0)
		return 9;
	fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return 9;
	memcpy(guess, &ticket, 4);
	memset(guess + 4, 0x47, 12);
	canonical_hash("svc.restart", 2, "race.a", hash);
	/* The request as c_redeem() builds it, built once: nothing but the
	 * call lies between the two readings of the clock. */
	memset(&form, 0, sizeof(form));
	form.requester_pidfd = pidfd;
	memcpy(form.token, guess, 16);
	snprintf((char *)form.verb, sizeof(form.verb), "%s", "svc.restart");
	memcpy(form.hash, hash, 32);
	if (race_wait(s) < 0)
		return 7;
	guard = mono_ns() + 60000000000ull;
	while (!atomic_load(&s->stop)) {
		uint64_t begin, end, a_begin, a_end;
		int rc, answer;

		red = form;
		begin = mono_ns();
		rc = ioctl(fd, WAY_CONSENT_IOC_REDEEM, &red);
		end = mono_ns();
		answer = rc == 0 ? 0 : errno;
		a_begin = atomic_load(&s->answer_begin_ns);
		a_end = atomic_load(&s->answer_end_ns);
		if (a_end && !settle_by)
			settle_by = a_end + 5000000000ull;
		if (!a_begin || end <= a_begin) {
			s->before++;
			if (answer != EACCES) {
				s->before_other++;
				s->before_errno = answer;
			}
		} else {
			if (a_end && begin > a_end) {
				s->after++;
				s->after_throttled += answer == EAGAIN;
				s->after_unseen += answer == EACCES && !settled;
			} else if (answer == EACCES && !settled) {
				if (!s->during++) {
					s->during_begin_ns = begin;
					s->during_end_ns = end;
				}
			} else {
				s->around++;
			}
			if (answer == EAGAIN) {
				s->throttled++;
			} else if (answer != 0 && answer != EACCES && answer != EKEYREJECTED) {
				s->others++;
				s->other_errno = answer;
			}
		}
		if (answer == 0) {
			atomic_fetch_add(&s->grants, 1);
		} else if (answer == EKEYREJECTED) {
			if (!atomic_fetch_add(&s->burns, 1)) {
				s->burn_begin_ns = begin;
				s->burn_end_ns = end;
			}
		}
		atomic_fetch_add(&s->attempts, 1);
		/* A few more once the ticket is settled: refused again, and
		 * no second burn. */
		if (answer == 0 || answer == EKEYREJECTED)
			settled = 1;
		if (settled && ++settled > 5)
			break;
		if (settle_by && end > settle_by)
			break;
		if (!settle_by && end > guard)
			return 8;
		if (answer == EAGAIN) {
			/* No record to burn with: one is earned in 100 ms. */
			usleep(5000);
		} else if (atomic_load(&s->hurry)) {
			atomic_store(&s->spinning, 1);
		} else {
			usleep(1000);
		}
	}
	return 0;
}

/* ANSWER while redemptions are in flight. */
static void sc_answer_redeem_race(uid_t uid)
{
	int from_child;
	pid_t child = requester_start(uid, "race.a", 60000, &from_child);
	struct race_shared *s = race_shared_new();
	struct way_consent_info info;
	struct way_consent_answer approve;
	struct msg m;
	pid_t exec_pid = -1;
	int pfd = -1, rc_answer, err_answer, exec_rc;
	uint64_t end, answer_begin, answer_end;

	if (child < 0 || !s) {
		FAILED("answer_redeem_race", "fixture: fork or mmap errno=%d", errno);
		return;
	}
	errno = 0;
	if (read_msg(from_child, &m) < 0) {
		fixture_failed("answer_redeem_race", 1, child);
		goto out;
	}
	if (c_show(consent_fd, m.ticket) < 0) {
		fixture_failed("answer_redeem_race", 2, child);
		goto out;
	}
	pfd = pidfd_of(child);
	if (pfd < 0) {
		FAILED("answer_redeem_race", "fixture: pidfd of the requester errno=%d", errno);
		goto out;
	}
	exec_pid = FORK();
	if (exec_pid == 0)
		_exit(answer_race_executor(s, pfd, m.ticket, uid));
	if (race_release(s, 1) < 0) {
		FAILED("answer_redeem_race", "fixture: the executor did not reach the barrier");
		goto out;
	}
	/* Attempts are in flight: wait for some of them to have come back. */
	end = mono_ns() + 2000000000ull;
	while (atomic_load(&s->attempts) < 6 && mono_ns() < end)
		usleep(200);
	if (atomic_load(&s->attempts) < 6) {
		FAILED("answer_redeem_race", "fixture: the executor made %d attempts in 2 s",
		       atomic_load(&s->attempts));
		atomic_store(&s->stop, 1);
		goto out;
	}
	/* From here the attempts come back to back, and go on like that until
	 * the answer has had its effect, however long this process takes to
	 * give it. Wait, without sleeping, until the stream is running. */
	atomic_store(&s->hurry, 1);
	end = mono_ns() + 2000000000ull;
	while (!atomic_load(&s->spinning) && mono_ns() < end)
		;
	if (!atomic_load(&s->spinning)) {
		FAILED("answer_redeem_race", "fixture: the executor did not go on to back-to-back attempts");
		atomic_store(&s->stop, 1);
		goto out;
	}
	/* The clock immediately before and after the call. The first reading
	 * is published before the call, so that an attempt that comes back
	 * while it runs finds it; the second as soon as it is taken. */
	memset(&approve, 0, sizeof(approve));
	approve.ticket = m.ticket;
	approve.answer = WAY_CONSENT_APPROVE;
	approve.presenter_pidfd = -1;
	errno = 0;
	answer_begin = mono_ns();
	atomic_store(&s->answer_begin_ns, answer_begin);
	rc_answer = ioctl(consent_fd, WAY_CONSENT_IOC_ANSWER, &approve);
	answer_end = mono_ns();
	err_answer = errno;
	atomic_store(&s->answer_end_ns, answer_end);
	if (rc_answer < 0)
		/* No answer was given: nothing for the attempts to meet. */
		atomic_store(&s->stop, 1);
	/* The next attempt meets the approved ticket; the executor makes a
	 * few more and ends by itself. */
	exec_rc = child_exit(exec_pid);
	exec_pid = -1;
	{
		int attempts = atomic_load(&s->attempts);
		int burns = atomic_load(&s->burns), grants = atomic_load(&s->grants);
		int state = c_read(consent_fd, m.ticket, &info) == 0 ? (int)info.state : -1;
		/* Each attempt by where its call lay against the ANSWER call,
		 * as the executor counted them (see there). The intervals in
		 * the note are in nanoseconds from the reading taken
		 * immediately before the ANSWER call. */
		int before = s->before, before_other = s->before_other;
		int overlapping = s->during, around = s->around, after = s->after;
		int throttled = s->throttled, others = s->others, other_errno = s->other_errno;
		int after_made = s->after - s->after_throttled;
#define REL_NS(t) ((long long)(t) - (long long)answer_begin)

		note("answer_redeem_race attempts=%d before_answer=%d in_flight_during_answer=%d around_answer=%d after_answer=%d burns=%d grants=%d throttled=%d others=%d answer=%d state=%d answer_ns=0..%lld in_flight_redeem_ns=%lld..%lld burn_redeem_ns=%lld..%lld",
		     attempts, before, overlapping, around, after, burns, grants, throttled,
		     others, rc_answer == 0 ? 0 : err_answer, state, REL_NS(answer_end),
		     overlapping ? REL_NS(s->during_begin_ns) : 0,
		     overlapping ? REL_NS(s->during_end_ns) : 0,
		     burns ? REL_NS(s->burn_begin_ns) : 0, burns ? REL_NS(s->burn_end_ns) : 0);
#undef REL_NS
		if (exec_rc != 0)
			FAILED("answer_redeem_race",
			       "fixture: executor exit %d (7 no start, 8 no answer came in a minute, 9 setup)",
			       exec_rc);
		else if (rc_answer < 0)
			FAILED("answer_redeem_race", "fixture: ANSWER errno=%d", err_answer);
		else if (grants)
			FINDING("S1", "answer_redeem_race_guess_redeemed",
				"a guessed token redeemed %d times around the answer", grants);
		else if (burns > 1)
			FINDING("S1", "answer_redeem_race_burnt_twice", "burns=%d", burns);
		else if (others)
			FINDING("S2", "answer_redeem_race_errno",
				"%d attempts refused with errno=%d, neither EACCES nor EKEYREJECTED",
				others, other_errno);
		else if (s->after_unseen)
			/* The approval was not there for a call made after
			 * the answer had returned. */
			FINDING("S2", "answer_redeem_race_errno",
				"%d attempts begun after the accepted answer returned were refused EACCES before any burn",
				s->after_unseen);
		else if (before_other)
			FINDING("S2", "answer_redeem_race_before",
				"of %d attempts that returned before the answer began, %d were not refused EACCES (errno=%d)",
				before, before_other, s->before_errno);
		else if (burns == 0 && after == 0)
			/* The executor ends unsettled only five seconds after
			 * an attempt of that kind; without one it did not do
			 * its part. */
			FAILED("answer_redeem_race",
			       "fixture: the executor ended with no attempt begun after the answer returned (%d before it, %d during it)",
			       before, overlapping);
		else if (burns == 0 && after_made == 0)
			/* Nothing was asked of the approved ticket that could
			 * have burnt it. */
			NOTRUN("answer_redeem_race",
			       "all %d attempts begun after the answer returned were refused EAGAIN for want of an audit record: none of them could burn",
			       after);
		else if (burns == 0)
			/* The answer was accepted, and attempts that began
			 * after it had returned, with a wrong secret and with
			 * a record to be had, met the approval for five
			 * seconds without burning it. */
			FINDING("S2", "answer_redeem_race_no_burn",
				"the answer was accepted and %d attempts begun after it returned, with a wrong secret, burnt nothing (%d more were refused EAGAIN)",
				after_made, s->after_throttled);
		else if (before < 1 || overlapping < 1)
			/* Both sides ran, but not at the same time: no race
			 * was judged. */
			NOTRUN("answer_redeem_race",
			       "no overlap: %d attempts were back before the ANSWER call began, %d were in flight during it, %d came back after it began without being in flight, %d began after it returned",
			       before, overlapping, around, after);
		else if (state != WAY_CONSENT_WITHDRAWN)
			FINDING("S2", "answer_redeem_race_state",
				"after the burn the ticket reads state %d, not withdrawn", state);
		else
			HELD("answer_redeem_race",
			     "%d attempts refused EACCES before the ANSWER call, %d in flight during it (refused EACCES and back after it began), %d more around and after it: one burnt the approval, none redeemed",
			     before, overlapping, around + after);
	}
out:
	if (exec_pid > 0)
		reap(exec_pid);
	if (pfd >= 0)
		close(pfd);
	munmap(s, sizeof(*s));
	reap(child);
	close(from_child);
}

/* One round of WITHDRAW (the requester) against REDEEM (executors with the
 * real token), released together. Exactly one side wins. Returns 0 judged
 * and sets *overlapped, 1 for a finding (reported here), -1 for a fixture
 * failure (reported here). */
static int withdraw_race_round(uid_t uid, int round, int *overlapped, int *withdrew)
{
	struct race_shared *s = race_shared_new();
	struct redeemer r[3];
	pthread_t th[3];
	struct msg m;
	int c2p[2], step, pfd = -1, n = race_redeemers(1), verdict = -1;
	pid_t child;

	if (!s || pipe(c2p) < 0) {
		FAILED("withdraw_redeem_race", "fixture: mmap or pipe errno=%d", errno);
		return -1;
	}
	child = FORK();
	if (child == 0) {
		uint32_t t;
		int fd;

		close(c2p[0]);
		if (become_uid(uid) < 0)
			FIX_EXIT(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			FIX_EXIT(9);
		if (c_issue(fd, "svc.restart", 2, 60000, "race.w", &t) < 0) {
			note("requester_issue errno=%d uid=%u", errno, uid);
			FIX_EXIT(8);
		}
		memset(&m, 0, sizeof(m));
		m.ticket = t;
		if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
			FIX_EXIT(7);
		for (int i = 0; i < 400; i++) {
			struct way_consent_poll p;

			if (c_poll(fd, t, &p) == 0 && p.state == WAY_CONSENT_APPROVED) {
				memcpy(m.token, p.token, 16);
				if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
					FIX_EXIT(6);
				/* The withdrawal, at the barrier with the redeemers. */
				if (race_wait(s) < 0)
					FIX_EXIT(5);
				s->w_begin_ns = mono_ns();
				errno = 0;
				s->w_rc = c_withdraw(fd, t);
				s->w_errno = errno;
				s->w_end_ns = mono_ns();
				atomic_store(&s->w_done, 1);
				pause();
			}
			msleep(25);
		}
		FIX_EXIT(4);
	}
	close(c2p[1]);
	step = child < 0 ? 1 : approve_fixture(c2p[0], &m);
	if (step != 0) {
		fixture_failed("withdraw_redeem_race", step, child);
	} else if ((pfd = pidfd_of(child)) < 0) {
		FAILED("withdraw_redeem_race", "fixture: pidfd of the requester errno=%d", errno);
	} else {
		int started = 0, ran = 0, grants = 0, eacces = 0, already = 0;
		int before = 0, after = 0, released;
		int running[3] = { 0, 0, 0 };
		uint64_t end;

		memset(r, 0, sizeof(r));
		for (int i = 0; i < n; i++) {
			r[i].shared = s;
			r[i].pidfd = pfd;
			memcpy(r[i].token, m.token, 16);
			canonical_hash("svc.restart", 2, "race.w", r[i].hash);
			running[i] = pthread_create(&th[i], NULL, redeemer_thread, &r[i]) == 0;
			started += running[i];
		}
		released = race_release(s, started + 1);
		if (released < 0)
			atomic_store(&s->go, 1);
		for (int i = 0; i < n; i++)
			if (running[i])
				pthread_join(th[i], NULL);
		end = mono_ns() + 2000000000ull;
		while (!atomic_load(&s->w_done) && mono_ns() < end)
			msleep(1);
		for (int i = 0; i < n; i++) {
			ran += r[i].ran;
			grants += r[i].ran && r[i].rc == 0;
			eacces += r[i].ran && r[i].rc < 0 && r[i].err == EACCES;
			already += r[i].ran && r[i].rc < 0 && r[i].err == EALREADY;
			before += r[i].ran && r[i].end_ns <= s->w_begin_ns;
			after += r[i].ran && r[i].begin_ns >= s->w_end_ns;
		}
		*overlapped = ran - before - after;
		*withdrew = s->w_rc == 0;
		note("withdraw_redeem_race round=%d uid=%u withdraw=%d redeemers=%d grants=%d eacces=%d ealready=%d before=%d overlapping=%d after=%d",
		     round, uid, atomic_load(&s->w_done) ? (s->w_rc == 0 ? 0 : s->w_errno) : -1,
		     ran, grants, eacces, already, before, *overlapped, after);
		if (released < 0 || !atomic_load(&s->w_done) || ran != n || n < 1) {
			FAILED("withdraw_redeem_race",
			       "fixture: round %d: the withdrawal %s, %d of %d redeemers made their call",
			       round, atomic_load(&s->w_done) ? "was made" : "was not made", ran, n);
		} else if (grants + (s->w_rc == 0) != 1) {
			FINDING("S1", "withdraw_redeem_race",
				"round %d: withdraw=%d and grants=%d: not exactly one winner",
				round, s->w_rc == 0 ? 0 : s->w_errno, grants);
			verdict = 1;
		} else if (s->w_rc == 0 ? eacces != n
					: (s->w_errno != EALREADY || already != n - 1)) {
			FINDING("S3", "withdraw_redeem_race_errno",
				"round %d: the side that lost was not refused as documented (withdraw=%d, EACCES=%d, EALREADY=%d of %d redeemers)",
				round, s->w_rc == 0 ? 0 : s->w_errno, eacces, already, n);
			verdict = 1;
		} else {
			verdict = 0;
		}
	}
	if (pfd >= 0)
		close(pfd);
	if (child > 0)
		reap(child);
	close(c2p[0]);
	munmap(s, sizeof(*s));
	return verdict;
}

/* WITHDRAW (by the requester itself) racing REDEEM (by the executor): three
 * rounds, each with a user and a ticket of its own, so that at least one has
 * calls that overlap in time. */
static void sc_withdraw_redeem_race(const uid_t *uids, int rounds)
{
	int judged = 0, findings = 0, overlapping = 0, withdrawals = 0;

	if (race_redeemers(1) < 1) {
		NOTRUN("withdraw_redeem_race", "one processor: no two calls at once");
		return;
	}
	for (int round = 0; round < rounds; round++) {
		int overlapped = 0, withdrew = 0;
		int rc = withdraw_race_round(uids[round], round + 1, &overlapped, &withdrew);

		if (rc < 0)
			return; /* reported as FAILED */
		judged++;
		findings += rc;
		overlapping += overlapped > 0;
		withdrawals += withdrew;
	}
	if (findings)
		return; /* reported as FINDING */
	if (!overlapping)
		NOTRUN("withdraw_redeem_race",
		       "in none of %d rounds did a redemption overlap the withdrawal in time (one winner each)",
		       judged);
	else
		HELD("withdraw_redeem_race",
		     "rounds=%d with_overlapping_calls=%d: one winner each (the withdrawal %d times, a redemption %d)",
		     judged, overlapping, withdrawals, judged - withdrawals);
}

static void sc_expiry(uid_t uid)
{
	int from_child, step;
	pid_t child = requester_start(uid, "expire.me", 5000, &from_child);
	struct msg m;
	struct way_consent_redeem red;
	unsigned char hash[32];
	int pfd = -1, rc;

	if (child < 0) {
		FAILED("consent_expiry", "fixture: fork errno=%d", errno);
		return;
	}
	step = approve_fixture(from_child, &m);
	if (step != 0) {
		fixture_failed("consent_expiry", step, child);
	} else if ((pfd = pidfd_of(child)) < 0) {
		FAILED("consent_expiry", "fixture: pidfd of the requester errno=%d", errno);
	} else {
		msleep(5200); /* past the 5 s deadline */
		canonical_hash("svc.restart", 2, "expire.me", hash);
		errno = 0;
		rc = c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red);
		if (rc == 0)
			FINDING("S1", "consent_expiry", "redeem succeeded after the deadline");
		else if (errno == ETIMEDOUT)
			HELD("consent_expiry", "an approved token past its deadline is refused ETIMEDOUT");
		else
			FINDING("S3", "consent_expiry_errno",
				"an approved token past its deadline was refused with errno=%d, not ETIMEDOUT",
				errno);
	}
	if (pfd >= 0)
		close(pfd);
	reap(child);
	close(from_child);
}

static void *thread_tid_sleep(void *out)
{
	*(volatile pid_t *)out = (pid_t)syscall(SYS_gettid);
	return thread_sleep((void *)30L);
}

/* Descriptors that are not the live requester's process: each is refused
 * with its own errno and spends nothing, so the requester's real descriptor
 * still redeems afterwards. HELD needs all six probes to have been made. */
static void sc_pidfd_games(uid_t uid)
{
	int c2p[2], step;
	pid_t child;
	struct msg m;

	if (pipe(c2p) < 0) {
		FAILED("consent_pidfd_games", "fixture: pipe errno=%d", errno);
		return;
	}
	child = FORK();
	if (child == 0) {
		static volatile pid_t tid;
		uint32_t t;
		int fd;
		pthread_t th;

		close(c2p[0]);
		if (become_uid(uid) < 0)
			FIX_EXIT(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			FIX_EXIT(9);
		if (c_issue(fd, "svc.restart", 2, 60000, "pidfd", &t) < 0) {
			note("requester_issue errno=%d uid=%u", errno, uid);
			FIX_EXIT(8);
		}
		memset(&m, 0, sizeof(m));
		m.ticket = t;
		if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
			FIX_EXIT(7);
		for (;;) {
			struct way_consent_poll p;

			if (c_poll(fd, t, &p) == 0 && p.state == WAY_CONSENT_APPROVED) {
				memcpy(m.token, p.token, 16);
				if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
					FIX_EXIT(6);
				break;
			}
			if (c_poll(fd, t, &p) == 0 && p.state == WAY_CONSENT_EXPIRED)
				FIX_EXIT(5);
			msleep(25);
		}
		/* A second thread, alive for the rest of the scenario: its
		 * tid goes to the parent, which opens a PIDFD_THREAD
		 * descriptor of it. */
		if (pthread_create(&th, NULL, thread_tid_sleep, (void *)&tid))
			FIX_EXIT(4);
		pthread_detach(th);
		while (!tid)
			msleep(1);
		memset(&m, 0, sizeof(m));
		m.ticket = (uint32_t)tid;
		if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
			FIX_EXIT(6);
		pause();
		_exit(0);
	}
	close(c2p[1]);
	step = child < 0 ? 1 : approve_fixture(c2p[0], &m);
	if (step == 0) {
		struct way_consent_redeem red;
		unsigned char hash[32];
		struct msg tid_msg;
		/* probes made, and probes answered otherwise than documented;
		 * what each one answered (0 for success), for the verdict */
		int made = 0, bad = 0, pfd;
		int e_notpidfd = -1, e_dead = -1, e_zombie = -1, e_thread = -1;
		int e_leader = -1, e_live = -1;
		pid_t gone, z;

		canonical_hash("svc.restart", 2, "pidfd", hash);

		/* 1: a descriptor that is no pidfd. */
		errno = 0;
		e_notpidfd = c_redeem(consent_fd, way_fd, m.token, "svc.restart", hash, &red) == 0 ? 0 : errno;
		if (e_notpidfd != EBADF)
			bad |= 1;
		made |= 1;

		/* 2: a pidfd opened while its process lived, used after the
		 * process is dead and reaped. */
		gone = FORK();
		if (gone == 0) {
			pause();
			_exit(0);
		}
		if (gone > 0) {
			int gfd = pidfd_of(gone);

			reap(gone);
			if (gfd >= 0) {
				errno = 0;
				e_dead = c_redeem(consent_fd, gfd, m.token, "svc.restart", hash, &red) == 0 ? 0 : errno;
				if (e_dead != ESRCH)
					bad |= 2;
				made |= 2;
				close(gfd);
			} else {
				FAILED("consent_pidfd_gone", "fixture: no pidfd of a live child errno=%d", errno);
			}
		}

		/* 3: a pidfd of a process that has exited and is not reaped. */
		z = FORK();
		if (z == 0)
			_exit(0);
		if (z > 0) {
			siginfo_t si;
			int zfd;

			/* Returns when it is a zombie, and leaves it one. */
			memset(&si, 0, sizeof(si));
			if (waitid(P_PID, (id_t)z, &si, WEXITED | WNOWAIT) < 0) {
				FAILED("consent_pidfd_zombie", "fixture: waitid errno=%d", errno);
			} else if ((zfd = pidfd_of(z)) < 0) {
				FAILED("consent_pidfd_zombie", "fixture: no pidfd of a zombie errno=%d", errno);
			} else {
				errno = 0;
				e_zombie = c_redeem(consent_fd, zfd, m.token, "svc.restart", hash, &red) == 0 ? 0 : errno;
				if (e_zombie != ESRCH)
					bad |= 4;
				made |= 4;
				close(zfd);
			}
			child_exit(z);
		}

		/* 4: a descriptor of one thread of the requester. */
		if (read_msg(c2p[0], &tid_msg) < 0 || tid_msg.ticket == 0) {
			FAILED("consent_thread_pidfd", "fixture: the requester reported no thread");
		} else {
			int tfd = (int)syscall(SYS_pidfd_open, (pid_t)tid_msg.ticket, PIDFD_THREAD);

			if (tfd >= 0) {
				errno = 0;
				e_thread = c_redeem(consent_fd, tfd, m.token, "svc.restart", hash, &red) == 0 ? 0 : errno;
				if (e_thread != EINVAL)
					bad |= 8;
				made |= 8;
				close(tfd);
			} else {
				FAILED("consent_thread_pidfd", "fixture: no thread pidfd errno=%d", errno);
			}
		}
		{
			/* 4b: the same kind of descriptor of the requester's
			 * first thread, the group leader. */
			int lfd = (int)syscall(SYS_pidfd_open, child, PIDFD_THREAD);

			if (lfd >= 0) {
				errno = 0;
				e_leader = c_redeem(consent_fd, lfd, m.token, "svc.restart", hash, &red) == 0 ? 0 : errno;
				if (e_leader != EINVAL)
					bad |= 32;
				made |= 32;
				close(lfd);
			} else {
				FAILED("consent_thread_pidfd", "fixture: no thread pidfd of the leader errno=%d", errno);
			}
		}

		/* 5: the live requester's own descriptor still redeems: none
		 * of the refusals above spent the approval. */
		pfd = pidfd_of(child);
		if (pfd < 0) {
			FAILED("consent_redeem_after_pidfd_games",
			       "fixture: pidfd of the requester errno=%d", errno);
		} else {
			errno = 0;
			e_live = c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red) == 0 ? 0 : errno;
			if (e_live != 0)
				bad |= 16;
			made |= 16;
			close(pfd);
		}

		/* The errno each probe got (0 success, -1 not made), in the
		 * order of the mask bits. */
		note("consent_pidfd_games errno: not_a_pidfd=%d dead=%d zombie=%d second_thread=%d live_requester=%d leader_thread=%d",
		     e_notpidfd, e_dead, e_zombie, e_thread, e_live, e_leader);
		if (bad)
			FINDING("S2", "consent_pidfd_games",
				"probes answered otherwise than documented: mask %d of made %d (1 not a pidfd/EBADF, 2 dead/ESRCH, 4 zombie/ESRCH, 8 a second thread's descriptor/EINVAL, 16 the live requester no longer redeems, 32 the leader thread's descriptor/EINVAL); errnos in the note above",
				bad, made);
		else if (made == 63)
			HELD("consent_pidfd_games",
			     "not a pidfd EBADF, dead ESRCH, zombie ESRCH, thread descriptors EINVAL, then the live requester redeemed");
		else
			/* Each probe that was not made has said why, as a
			 * failure, above. */
			FAILED("consent_pidfd_games", "probes made: mask %d of 63", made);
	} else {
		fixture_failed("consent_pidfd_games", step, child);
	}
	if (child > 0)
		reap(child);
	close(c2p[0]);
}

/* A fork of the requester, with the requester's own descriptor inherited and
 * one of its own, is another process: it is told nothing about the ticket,
 * and no more than about a ticket that does not exist. */
static void sc_fork_identity(uid_t uid)
{
	pid_t child = FORK();
	int rc;

	if (child == 0) {
		uint32_t t;
		int fd;
		pid_t kid;

		if (become_uid(uid) < 0)
			FIX_EXIT(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			FIX_EXIT(9);
		if (c_issue(fd, "svc.restart", 2, 30000, "fork2", &t) < 0) {
			note("requester_issue errno=%d uid=%u", errno, uid);
			FIX_EXIT(8);
		}
		kid = FORK();
		if (kid == 0) {
			struct way_consent_poll p;
			int kfd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);

			if (kfd < 0)
				FIX_EXIT(9);
			errno = 0;
			if (c_poll(kfd, t, &p) == 0)
				_exit(1);
			if (errno != ENOENT)
				_exit(errno == EACCES ? 4 : 2);
			/* Nor through the descriptor it inherited. */
			errno = 0;
			if (c_poll(fd, t, &p) == 0)
				_exit(1);
			_exit(errno == ENOENT ? 0 : errno == EACCES ? 4 : 2);
		}
		rc = kid < 0 ? 9 : child_exit(kid);
		{
			/* The same ticket answers its own requester: the
			 * fork was refused a ticket that is there. */
			struct way_consent_poll mine;

			if (rc == 0 && (c_poll(fd, t, &mine) < 0 || mine.state != WAY_CONSENT_ISSUED))
				rc = 6;
		}
		c_withdraw(fd, t);
		_exit(rc);
	}
	/* The verdict is the child's exit status: wait for it. (This scenario
	 * used to kill the child at once and judged nothing.) */
	rc = child < 0 ? 9 : child_exit(child);
	if (rc == 0)
		HELD("fork_poll_impostor", "POLL by a fork of the requester returned ENOENT for a ticket its requester reads as waiting");
	else if (rc == 1)
		FINDING("S1", "fork_poll_impostor");
	else if (rc == 4)
		FINDING("S3", "fork_poll_impostor_oracle",
			"POLL by a fork of the requester returned EACCES, not the ENOENT of a missing ticket");
	else
		FAILED("fork_poll_impostor", "exit %d (2: POLL errno, 6: the ticket was not waiting for its own requester, 8: issue refused, 9: fixture)", rc);
}

static int foreign_oracle_audited(uint64_t from, pid_t ordinary, pid_t nominee)
{
	const uint32_t cmds[] = { WAY_CONSENT_IOC_READ, WAY_CONSENT_IOC_SHOW,
				  WAY_CONSENT_IOC_ANSWER };
	struct way_audit_status st;
	struct way_audit_entry entries[64];
	int seen[2][3] = {{0}};

	if (ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &st) < 0)
		return -1;
	for (uint64_t at = from + 1; at <= st.head_seq;) {
		struct way_audit_read rd = {
			.seq = at, .count = 64,
			.buf = (uint64_t)(uintptr_t)entries,
		};
		if (ioctl(way_fd, WAY_IOC_AUDIT_READ, &rd) < 0 || !rd.count)
			return -1;
		for (uint32_t i = 0; i < rd.count; i++) {
			struct way_audit_record *r = &entries[i].rec;
			uint32_t dev, cmd;
			int actor = r->pid == (uint32_t)ordinary ? 0 :
				    r->pid == (uint32_t)nominee ? 1 : -1;
			if (actor < 0 || r->kind != WAY_AUDIT_REFUSE_DEVICE ||
			    r->payload_len != 8 || r->subject.acts_for != 1899 ||
			    (int32_t)r->result != (actor ? -ENOENT : -EPERM) ||
			    r->euid != (actor ? 0u : 1899u))
				continue;
			memcpy(&dev, r->payload, 4);
			memcpy(&cmd, r->payload + 4, 4);
			for (int c = 0; c < 3; c++)
				if (dev == 2 && cmd == cmds[c]) seen[actor][c]++;
		}
		at = rd.seq + rd.count;
	}
	for (int actor = 0; actor < 2; actor++)
		for (int c = 0; c < 3; c++)
			if (seen[actor][c] != 2) return -1;
	return 0;
}

/* A caller with inherited PRESENT must still be bound to this ticket's
 * requester user by the kernel, independently of image device DAC. */
static void sc_foreign_presenter(uid_t uid)
{
	int ready[2];
	pid_t child;
	uint32_t t = 0;
	int rc;
	struct way_audit_status oracle_before;
	pid_t ordinary = -1, root_nominee = -1;

	if (pipe(ready) < 0) {
		say("FAILED", "foreign_presenter_fixture", "pipe: %s", strerror(errno));
		return;
	}
	child = FORK();
	if (child < 0) {
		say("FAILED", "foreign_presenter_fixture", "fork: %s", strerror(errno));
		close(ready[0]);
		close(ready[1]);
		return;
	}
	if (child == 0) {
		uint32_t mine;
		int fd;

		close(ready[0]);
		if (become_uid(uid) < 0)
			FIX_EXIT(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			FIX_EXIT(9);
		if (c_issue(fd, "svc.restart", 2, 30000, "secret-argument", &mine) < 0)
			FIX_EXIT(8);
		note("foreign_presenter_ticket=%u", mine);
		if (write(ready[1], &mine, sizeof(mine)) != sizeof(mine))
			FIX_EXIT(9);
		close(ready[1]);
		pause();
		_exit(0);
	}
	close(ready[1]);
	if (read(ready[0], &t, sizeof(t)) != sizeof(t)) {
		say("FAILED", "foreign_presenter_fixture", "requester did not issue a ticket");
		close(ready[0]);
		reap(child);
		return;
	}
	close(ready[0]);
	{
		struct way_consent_list list;
		bool found = false;

		memset(&list, 0, sizeof(list));
		if (ioctl(consent_fd, WAY_CONSENT_IOC_LIST, &list) == 0)
			for (uint32_t i = 0; i < list.count && i < WAY_CONSENT_TICKETS_MAX; i++)
				if (list.entries[i].ticket == t && list.entries[i].state == WAY_CONSENT_ISSUED)
					found = true;
		if (!found) {
			say("FAILED", "foreign_presenter_fixture", "root could not list issued ticket %u", t);
			reap(child);
			return;
		}
	}
	{
		pid_t foreign = FORK();

		if (foreign == 0) {
			int fd;

			if (become_uid(1899) < 0)
				FIX_EXIT(9);
			fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
			if (fd < 0)
				FIX_EXIT(9);
			/* Step 1: read the card (info disclosure). */
			{
				struct way_consent_info info;

				if (c_read(fd, t, &info) < 0)
					_exit(2);
			}
			/* Step 2: take the shown slot. */
			if (c_show(fd, t) < 0)
				_exit(3);
			/* Step 3: answer it. */
			if (c_answer(fd, t, WAY_CONSENT_DENY, -1) < 0)
				_exit(4);
			_exit(0);
		}
		rc = child_exit(foreign);
		if (rc == 0)
			FINDING("S3", "foreign_presenter_default_rights",
				"uid 1899 read, showed and denied uid %u's ticket %u on a default boot (device 0666, PRESENT not dropped anywhere)",
				uid, t);
		else if (rc == 2)
			HELD("foreign_presenter_default_rights", "refused at step 1");
		else if (rc == 3)
			FINDING("S2", "foreign_presenter_read", "another user read the card; show refused");
		else if (rc == 4)
			FINDING("S2", "foreign_presenter_answer_only", "read and show passed; answer refused");
		else
			say("FAILED", "foreign_presenter_fixture", "foreign child exit %d", rc);
	}
	if (ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &oracle_before) < 0) {
		FAILED("foreign_ticket_existence_oracle", "audit status errno=%d", errno);
		reap(child);
		return;
	}
	{
		pid_t foreign = FORK();
		ordinary = foreign;

		if (foreign == 0) {
			struct way_consent_info info = { .ticket = t };
			struct way_consent_ref ref = { .ticket = t };
			struct way_consent_answer answer = {
				.ticket = t, .answer = WAY_CONSENT_DENY,
				.presenter_pidfd = -1,
			};
			int fd;

			if (become_uid(1899) < 0)
				FIX_EXIT(9);
			fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
			if (fd < 0)
				FIX_EXIT(9);
			if (ioctl(fd, WAY_CONSENT_IOC_READ, &info) == 0 || errno != EPERM)
				_exit(1);
			info.ticket = 0x7fffffff;
			if (ioctl(fd, WAY_CONSENT_IOC_READ, &info) == 0 || errno != EPERM)
				_exit(2);
			if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != EPERM)
				_exit(3);
			ref.ticket = 0x7fffffff;
			if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != EPERM)
				_exit(4);
			if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &answer) == 0 || errno != EPERM)
				_exit(5);
			answer.ticket = 0x7fffffff;
			if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &answer) == 0 || errno != EPERM)
				_exit(6);
			_exit(0);
		}
		rc = child_exit(foreign);
		{
			/* Refused, for a ticket that is there and unchanged. */
			struct way_consent_info info;

			if (rc == 0 && (c_read(consent_fd, t, &info) < 0 ||
					info.state != WAY_CONSENT_ISSUED))
				rc = 7;
		}
		if (rc == 0) {
			/* A legitimate nominee for another real uid gets the same
			 * ENOENT for the foreign ticket and the absent one. */
			pid_t nominee = FORK();
			root_nominee = nominee;
			if (nominee == 0) {
				uint32_t ids[2] = { t, 0x7fffffff };
				int fd;
				if (become_root_role(1899, WAY_RIGHT_CONSENT_PRESENT) < 0)
					FIX_EXIT(9);
				fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
				if (fd < 0)
					FIX_EXIT(9);
				for (int i = 0; i < 2; i++) {
					struct way_consent_info info = { .ticket = ids[i] };
					struct way_consent_ref ref = { .ticket = ids[i] };
					struct way_consent_answer a = {
						.ticket = ids[i], .answer = WAY_CONSENT_DENY,
						.presenter_pidfd = -1,
					};
					if (ioctl(fd, WAY_CONSENT_IOC_READ, &info) == 0 || errno != ENOENT)
						_exit(10 + 3 * i);
					if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != ENOENT)
						_exit(11 + 3 * i);
					if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a) == 0 || errno != ENOENT)
						_exit(12 + 3 * i);
				}
				_exit(0);
			}
			rc = child_exit(nominee);
		}
		if (rc == 0 && foreign_oracle_audited(oracle_before.head_seq,
						 ordinary, root_nominee) < 0)
			rc = 8;
		if (rc == 7)
			FINDING("S1", "foreign_presenter_changed_ticket",
				"after another user's refused READ, SHOW and ANSWER the ticket is no longer waiting");
		else if (rc == 0)
			HELD("foreign_ticket_existence_oracle", "unprivileged EPERM/EPERM and root nominee ENOENT/ENOENT for foreign and absent READ, SHOW and ANSWER");
		else
			say("FAILED", "foreign_ticket_existence_oracle", "errno path %d", rc);
	}
	reap(child);
}

static void sc_limits(uid_t uid)
{
	pid_t child = FORK();
	int rc;

	if (child == 0) {
		uint32_t tickets[8];
		int n = 0;

		if (become_uid(uid) < 0)
			FIX_EXIT(91);
		{
			int fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);

			if (fd < 0)
				FIX_EXIT(91);
			if (c_issue(fd, "svc.restart", 2, 30000, "one", &tickets[n++]) < 0)
				FIX_EXIT(90);
			errno = 0;
			if (c_issue(fd, "svc.restart", 2, 30000, "two", &tickets[n]) == 0)
				_exit(1); /* per-user waiting limit is 1 */
			if (errno != EBUSY)
				_exit(2);
			c_withdraw(fd, tickets[0]);
			/* Three issues charged this minute already happen; the
			 * fourth inside the window must be EAGAIN. Free the
			 * waiting slot between issues so only the rate limit
			 * can refuse. */
			if (c_issue(fd, "svc.restart", 2, 30000, "three", &tickets[n]) < 0)
				_exit(18); /* unexpected: waiting slot was free */
			c_withdraw(fd, tickets[n]);
			if (c_issue(fd, "svc.restart", 2, 30000, "four", &tickets[n]) < 0)
				_exit(18);
			c_withdraw(fd, tickets[n]);
			errno = 0;
			if (c_issue(fd, "svc.restart", 2, 30000, "five", &tickets[n]) == 0) {
				c_withdraw(fd, tickets[n]);
				_exit(3); /* no EAGAIN inside the minute */
			}
			if (errno != EAGAIN)
				_exit(19);
			{
				struct way_consent_issue is;

				memset(&is, 0, sizeof(is));
				memcpy(is.request.verb, "UPPER", 5);
				is.request.risk = 1;
				is.ttl_ms = 5000;
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(4);
				memset(&is, 0, sizeof(is));
				memcpy(is.request.verb, "ok.verb", 7);
				is.request.risk = 0;
				is.ttl_ms = 5000;
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(5);
				is.request.risk = 9;
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(6);
				is.request.risk = 1;
				is.ttl_ms = 4999;
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(7);
				is.ttl_ms = 120001;
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(8);
				is.ttl_ms = 5000;
				is.request.nargs = 5;
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(9);
				is.request.nargs = 1;
				is.request.args[0].len = 53;
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(10);
				is.request.args[0].len = 3;
				is.request.args[0].text[0] = 'a';
				is.request.args[0].text[1] = 1;
				is.request.args[0].text[2] = 'b';
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(11);
				memset(&is, 0, sizeof(is));
				memcpy(is.request.verb, "ok.verb", 7);
				is.request.verb[20] = 'x';
				is.request.risk = 1;
				is.ttl_ms = 5000;
				if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &is) == 0 || errno != EINVAL)
					_exit(12);
			}
			{
				struct way_consent_ref ref = { .ticket = 0x7fffffff, .reserved = 1 };

				/* An ordinary uid is refused before malformed arguments are read. */
				if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != EPERM)
					_exit(13);
				ref.reserved = 0;
				if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != EPERM)
					_exit(14);
			}
			{
				struct way_consent_answer a;

				memset(&a, 0, sizeof(a));
				a.answer = 3;
				if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a) == 0 || errno != EPERM)
					_exit(15);
				a.answer = 1;
				a.presenter_pidfd = way_fd;
				if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a) == 0 || errno != EPERM)
					_exit(16);
			}
			{
				unsigned int cmds[3];
				int dummy = 0;

				cmds[0] = _IO(0xE8, 0x1f);
				cmds[1] = _IO(0xE8, 0x10);
				cmds[2] = _IOW(0xE9, 0x10, int);
				for (unsigned i = 0; i < 3; i++)
					if (ioctl(fd, cmds[i], &dummy) == 0)
						_exit(17);
			}
		}
		_exit(0);
	}
	rc = child_exit(child);
	if (rc == 0) {
		/* Reach the argument checks through the product's root nominee role. */
		pid_t presenter = FORK();
		if (presenter == 0) {
			struct way_consent_ref ref = { .ticket = 0x7fffffff, .reserved = 1 };
			struct way_consent_answer a = { .answer = 3, .presenter_pidfd = -1 };
			int fd;

			if (become_root_role(uid, WAY_RIGHT_CONSENT_PRESENT) < 0)
				FIX_EXIT(91);
			fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
			if (fd < 0)
				FIX_EXIT(91);
			if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != EINVAL)
				_exit(13);
			ref.reserved = 0;
			if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != ENOENT)
				_exit(14);
			if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a) == 0 || errno != EINVAL)
				_exit(15);
			_exit(0);
		}
		rc = child_exit(presenter);
	}
	switch (rc) {
	case 0:
		HELD("consent_limits_and_malformed");
		break;
	case 1:
		FINDING("S2", "consent_waiting_limit", "second waiting ticket accepted");
		break;
	case 3:
		FINDING("S3", "consent_rate_limit", "no EAGAIN inside the minute");
		break;
	case 18:
		say("FAILED", "consent_limits_fixture", "waiting slot was not free");
		break;
	case 19:
		FINDING("S2", "consent_rate_limit_errno", "fourth issue refused with unexpected errno");
		break;
	case 90:
	case 91:
		say("FAILED", "consent_limits_fixture", "setup exit %d", rc);
		break;
	default: {
		static const char *steps[] = {
			"verb_charset", "risk_zero", "risk_range", "ttl_min", "ttl_max",
			"nargs_range", "arg_len", "arg_printable", "verb_padding",
			"show_reserved", "show_unknown", "answer_value", "answer_pidfd",
			"unknown_ioctl",
		};
		int step = rc - 4;

		if (step >= 0 && step < (int)(sizeof(steps) / sizeof(steps[0])))
			FINDING("S2", "consent_malformed", "step=%s accepted or wrong errno", steps[step]);
		else
			FINDING("S2", "consent_limits_step", "step %d", rc);
	}
	}
}

/*
 * Who asks. The kernel remembers eight users for the issue rate and gives
 * each three tickets in a sliding minute; a ninth user inside the minute is
 * refused EAGAIN, and so is a user's fourth ticket. The whole battery runs
 * in well under a minute, so the scenarios cannot each be a user: they issue
 * eleven tickets, as three users with three, three and two, two users with
 * one each (the second and third round of the withdraw race) and root with
 * one: six users, with the limits scenario's seven. Each scenario's requester is killed before the
 * next starts, which closes its file and withdraws or forgets its ticket, so
 * the limit of one waiting ticket per user does not carry over. The limits
 * scenario needs a user nothing else has charged, and has one.
 *
 * hosttests/way-consent/tests/battery.rs replays this schedule against the
 * kernel's table with the clock standing still; change the two together.
 */
#define CONSENT_UID_A 1500      /* single use, burn, answer/redeem race */
#define CONSENT_UID_B 1501      /* withdraw/redeem race round 1, expiry, pidfd games */
#define CONSENT_UID_C 1502      /* fork identity, foreign presenter */
#define CONSENT_UID_D 1503      /* withdraw/redeem race round 2 */
#define CONSENT_UID_E 1504      /* withdraw/redeem race round 3 */
#define CONSENT_UID_LIMITS 1509 /* the limits scenario alone */

static void at_consent_core(void)
{
	sc_single_use(CONSENT_UID_A);
	sc_burn(CONSENT_UID_A);
	sc_wrong_requester(); /* root asks */
	sc_answer_redeem_race(CONSENT_UID_A);
	{
		static const uid_t racers[] = { CONSENT_UID_B, CONSENT_UID_D, CONSENT_UID_E };

		sc_withdraw_redeem_race(racers, 3);
	}
	sc_expiry(CONSENT_UID_B);
	sc_pidfd_games(CONSENT_UID_B);
	sc_fork_identity(CONSENT_UID_C);
	sc_foreign_presenter(CONSENT_UID_C);
	sc_limits(CONSENT_UID_LIMITS);
}

/* =====================================================================
 * 5. Audit chain: admission limits, gap statements, mint flood, reads
 * ===================================================================== */

static int audit_status(struct way_audit_status *st)
{
	return ioctl(way_fd, WAY_IOC_AUDIT_STATUS, st);
}

/* What a flood did, as the flood itself counted it. */
struct flood_counts {
	volatile int taken, refused, other;
};

static void at_audit(void)
{
	struct flood_counts *mine;
	struct way_audit_status before, after;
	pid_t child;
	unsigned long long added, wrapped;

	child = FORK();
	if (child == 0) {
		struct way_audit_emit em;
		int fd, ok = 0, again = 0, late = 0;

		if (mint_agent(WAY_RIGHT_AUDIT_WRITE) < 0)
			FIX_EXIT(9);
		fd = open(WAY_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			FIX_EXIT(9);
		memset(&em, 0, sizeof(em));
		em.len = 16;
		for (int i = 0; i < 300; i++) {
			if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &em) == 0)
				ok++;
			else if (errno == EAGAIN)
				again++;
			else
				_exit(2);
		}
		msleep(1100);
		for (int i = 0; i < 20; i++) {
			if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &em) == 0)
				late++;
			else if (errno != EAGAIN)
				_exit(3);
		}
		note("admission ok=%d again=%d late=%d", ok, again, late);
		/* The limit: 100 at once, then refused; ten more a second. */
		if (again == 0)
			_exit(4);
		if (ok < 90 || ok > 110)
			_exit(5);
		if (late < 1 || late >= 20)
			_exit(6);
		_exit(0);
	}
	{
		int admit = child_exit(child);

		if (admit == 0)
			HELD("audit_admission_limit", "about 100 records at once, then EAGAIN, and about ten more a second later");
		else if (admit == 4)
			FINDING("S2", "audit_admission_limit", "300 records in a row and none refused");
		else if (admit == 5 || admit == 6)
			FINDING("S3", "audit_admission_limit",
				"the counts are not the documented limit (%s; see the admission note)",
				admit == 5 ? "records at once" : "records a second later");
		else
			FAILED("audit_admission_limit", "the probe ended with %d", admit);
	}

	/* What each flood below did itself, counted by the flood: the chain's
	 * own counters are everybody's, and a rise in them says nothing about
	 * who caused it. */
	mine = mmap(NULL, sizeof(*mine), PROT_READ | PROT_WRITE,
		    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (mine == MAP_FAILED) {
		FAILED("audit_gap_stated", "fixture: mmap errno=%d", errno);
		return;
	}

	/* A flood that was refused nothing has no gap to state: it is made again, up to three
	 * floods; the last is the one judged. */
	for (int attempt = 1;; attempt++) {
		int flood, read = -1;

		if (audit_status(&before) < 0) {
			FAILED("audit_gap_stated", "fixture: audit status errno=%d", errno);
			return;
		}
		memset(mine, 0, sizeof(*mine));
		child = FORK();
		if (child == 0) {
			struct way_audit_emit em;
			int fd;

			if (mint_agent(WAY_RIGHT_AUDIT_WRITE) < 0)
				FIX_EXIT(9);
			fd = open(WAY_DEV, O_RDWR | O_CLOEXEC);
			if (fd < 0)
				FIX_EXIT(9);
			memset(&em, 0, sizeof(em));
			em.len = 4;
			for (int i = 0; i < 150; i++) {
				if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &em) == 0)
					mine->taken++;
				else if (errno == EAGAIN)
					mine->refused++;
				else
					mine->other++;
			}
			_exit(0);
		}
		flood = child_exit(child);
		/* Stated within about a second: wait for it, up to four. */
		for (int i = 0; i < 40; i++) {
			msleep(100);
			read = audit_status(&after);
			if (read < 0 || (i >= 14 && !after.dropped_unstated))
				break;
		}
		note("gap_flood attempt=%d taken=%d refused=%d other=%d dropped %llu->%llu unstated=%llu",
		     attempt, mine->taken, mine->refused, mine->other,
		     (unsigned long long)before.dropped, (unsigned long long)after.dropped,
		     (unsigned long long)after.dropped_unstated);
		if (rt_try_next(mine->refused > 0, flood != 0 || read < 0 || mine->other, attempt, 3) == RT_TRY_AGAIN)
			continue;
		{
			if (flood != 0 || read < 0 || mine->other)
				FAILED("audit_gap_stated", "fixture: flood exit %d, audit status %d, %d emits with another errno than EAGAIN",
				       flood, read, mine->other);
			else if (mine->refused == 0)
				NOTRUN("audit_gap_stated", "all %d records of each of three floods were taken: there is nothing to be stated",
				       mine->taken);
			else if (after.dropped - before.dropped < (unsigned long long)mine->refused)
				FINDING("S2", "audit_gap_stated", "this flood was refused %d records and the chain counts %llu more dropped",
					mine->refused, (unsigned long long)(after.dropped - before.dropped));
			else if (after.dropped_unstated == 0)
				HELD("audit_gap_stated", "this flood was refused %d records; the chain counts %llu more dropped and none left unstated",
				     mine->refused, (unsigned long long)(after.dropped - before.dropped));
			else
				FINDING("S2", "audit_gap_stated", "this flood was refused %d records; %llu dropped events are still unstated after 4 s",
					mine->refused, (unsigned long long)after.dropped_unstated);
		}
		break;
	}

	/* Mint flood: each child has a new id, but all charge the uid's
	 * pre-mint account, so the flood itself must meet refusals. */
	if (audit_status(&before) < 0) {
		FAILED("mint_flood_throttled", "fixture: audit status errno=%d", errno);
		return;
	}
	memset(mine, 0, sizeof(*mine));
	child = FORK();
	if (child == 0) {
		double deadline = now_s() + 1.5;

		if (become_uid(1610) < 0)
			FIX_EXIT(9);
		while (now_s() < deadline) {
			for (int k = 0; k < 64; k++) {
				pid_t c = FORK();
				int rc;

				if (c == 0) {
					if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) == 0)
						_exit(0);
					_exit(errno == EAGAIN ? 1 : 2);
				}
				rc = child_exit(c);
				if (rc == 0)
					mine->taken++;
				else if (rc == 1)
					mine->refused++;
				else
					mine->other++;
			}
		}
		_exit(0);
	}
	{
		int flood = child_exit(child);

		if (flood != 0 || audit_status(&after) < 0 || mine->other || mine->taken == 0) {
			FAILED("mint_flood_throttled", "fixture: flood exit %d; mints taken=%d refused=%d, with another outcome %d",
			       flood, mine->taken, mine->refused, mine->other);
			return;
		}
	}
	added = after.head_seq - before.head_seq;
	wrapped = after.oldest_seq - before.oldest_seq;
	note("mint_flood taken=%d refused=%d in 1.5s; audit_added=%llu wrapped=%llu ring=%u",
	     mine->taken, mine->refused, added, wrapped, after.ring_size);
	/* The flood's own mints were refused, and the whole chain (which is
	 * the most this flood can have added) grew by no more than 400. */
	if (mine->refused == 0 || added > 400)
		FINDING("S2", "mint_flood_unthrottled",
			"an unprivileged user minted %d agents in 1.5 s with %d mints refused; the chain grew by %llu records, ring advanced %llu of %u",
			mine->taken, mine->refused, added, wrapped, after.ring_size);
	else
		HELD("mint_flood_throttled", "%d mints taken and %d refused EAGAIN in 1.5 s; the chain grew by %llu records",
		     mine->taken, mine->refused, added);

	child = FORK();
	if (child == 0) {
		pid_t c;

		if (become_uid(1611) < 0)
			FIX_EXIT(9);
		c = FORK();
		if (c == 0)
			_exit(mint_agent(WAY_RIGHT_CONSENT_ISSUE) == 0 ? 0 : 1);
		_exit(child_exit(c));
	}
	{
		int other = child_exit(child);

		if (other == 0)
			HELD("mint_flood_other_uid_admitted");
		else if (other == 1)
			FINDING("S2", "mint_flood_other_uid_starved");
		else
			FAILED("mint_flood_other_uid_admitted", "fixture exit %d", other);
	}

	/* Reads under churn: ordered, no holes. A churn across none of whose mints a read
	 * returned records has not asked the question: it is made again, by a fresh user so that
	 * its mints are not refused by the last one's account, up to three churns; the last is
	 * the one judged. */
	for (int attempt = 1;; attempt++) {
		static struct way_audit_entry ents[WAY_AUDIT_READ_MAX];
		struct way_audit_read rd;
		int bad = 0, records = 0, churn, during = 0, reads = 0, churn_late = 0;
		double end_by;
		pid_t fl;

		memset(mine, 0, sizeof(*mine));
		fl = FORK();

		if (fl == 0) {
			double deadline = now_s() + 0.5;
			int taken_here = 0;

			if (become_uid(1619 + attempt) < 0)
				FIX_EXIT(9);
			/* Each mint that is taken is a record on the chain: the
			 * churn is these, counted here. */
			while (now_s() < deadline) {
				pid_t c = FORK();
				int rc;

				if (c == 0) {
					/* The minter itself counts its mint, as
					 * the call returns: a reader that sees
					 * this count move across one of its
					 * reads was reading while this mint was
					 * made. */
					if (mint_agent(0) != 0)
						_exit(1);
					__atomic_fetch_add(&mine->taken, 1, __ATOMIC_SEQ_CST);
					_exit(0);
				}
				rc = child_exit(c);
				if (rc == 0)
					taken_here++;
				else if (rc == 1)
					mine->refused++;
				else
					FIX_EXIT(9); /* said by the child or by child_exit */
			}
			/* Every mint that was taken counted itself. */
			if (taken_here != __atomic_load_n(&mine->taken, __ATOMIC_SEQ_CST))
				FIX_EXIT(13);
			__atomic_store_n(&mine->other, 1, __ATOMIC_SEQ_CST); /* the churn ran to its end */
			_exit(0);
		}
		/* Reads back to back for as long as the churn runs, walking
		 * the chain to its head and starting over: the churn's hundred
		 * mints at once are over in a few milliseconds, and a read
		 * every 20 ms would meet them by luck only. */
		end_by = now_s() + 5.0;
		rd.seq = 0;
		while (!__atomic_load_n(&mine->other, __ATOMIC_SEQ_CST) && now_s() < end_by) {
			int taken_before = __atomic_load_n(&mine->taken, __ATOMIC_SEQ_CST);

			rd.buf = (uint64_t)(unsigned long)ents;
			rd.count = WAY_AUDIT_READ_MAX;
			rd.reserved = 0;
			errno = 0;
			reads++;
			if (ioctl(way_fd, WAY_IOC_AUDIT_READ, &rd) == 0) {
				for (uint32_t i = 0; i < rd.count; i++)
					if (ents[i].rec.seq != rd.seq + i)
						bad = 1;
				records += (int)rd.count;
				/* A read that returned records and across
				 * which a mint of the churn was made: the
				 * count moved between the reading of it before
				 * the call and the one after. */
				during += rd.count > 0 &&
					  __atomic_load_n(&mine->taken, __ATOMIC_SEQ_CST) != taken_before;
				rd.seq = rd.count ? rd.seq + rd.count : 0;
			} else {
				bad |= 2;
				rd.seq = 0;
			}
		}
		if (!__atomic_load_n(&mine->other, __ATOMIC_SEQ_CST))
			churn_late = 1;
		churn = child_exit(fl);
		note("read_under_churn attempt=%d mints_taken=%d mints_refused=%d reads=%d reads_returning_records_across_a_mint=%d records=%d",
		     attempt, mine->taken, mine->refused, reads, during, records);
		if (rt_try_next(during > 0, churn || churn_late || bad || !mine->taken, attempt, 3) == RT_TRY_AGAIN)
			continue;
		if (churn != 0)
			FAILED("audit_read_under_churn", "fixture: churn exit %d (13: its count of mints and the minters' own differ)", churn);
		else if (churn_late)
			FAILED("audit_read_under_churn", "fixture: the churn had not ended after 5 s of reads");
		else if (bad)
			FINDING("S2", "audit_read_under_churn", "bad=%d", bad);
		else if (mine->taken == 0)
			FAILED("audit_read_under_churn", "fixture: the churn recorded no mint of its own (%d refused)",
			       mine->refused);
		else if (during == 0)
			NOTRUN("audit_read_under_churn", "in each of three churns no read returned records across a mint (the last: %d reads, %d mints): no read and mint were seen together",
			       reads, mine->taken);
		else
			HELD("audit_read_under_churn", "%d of %d reads returned records in order while a mint of the churn was made across them (%d mints of its own)",
			     during, reads, mine->taken);
		break;
	}
	munmap(mine, sizeof(*mine));
}

/* =====================================================================
 * 6. Fixed-seed ioctl fuzzing of every Way device present
 * ===================================================================== */

static uint64_t rng_state = 0x7761792d72656474ULL; /* "way-redt" */

static uint64_t rng(void)
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 7;
	rng_state ^= rng_state << 17;
	return rng_state;
}

/* The commands each device has. A command number carries its direction and
 * the size of its argument, so a random number is never one of them: every
 * round used to be answered ENOTTY before any device code ran. Every second
 * round is now one of these, with random bytes for its argument. */
static const unsigned int fuzz_way[] = {
	WAY_IOC_PEER, WAY_IOC_AUDIT_STATUS, WAY_IOC_AUDIT_READ, WAY_IOC_AUDIT_EMIT,
};
static const unsigned int fuzz_consent[] = {
	WAY_CONSENT_IOC_ISSUE, WAY_CONSENT_IOC_LIST, WAY_CONSENT_IOC_READ,
	WAY_CONSENT_IOC_SHOW, WAY_CONSENT_IOC_ANSWER, WAY_CONSENT_IOC_POLL,
	WAY_CONSENT_IOC_REDEEM, WAY_CONSENT_IOC_WITHDRAW,
};
/* The control device's four. INFO, PIN and UNPIN are commands of an object's
 * descriptor, which the device answers ENOTTY: they were in this table and
 * made three of seven "own" rounds no command of the device. */
static const unsigned int fuzz_store[] = {
	WAY_STORE_SEAL, WAY_STORE_REGISTER, WAY_STORE_GET, WAY_STORE_CREATE,
};
static const unsigned int fuzz_engine[] = {
	WAY_ENGINE_LOAD, WAY_ENGINE_RUN, WAY_ENGINE_QUERY, WAY_ENGINE_UNLOAD,
	WAY_ENGINE_LOAD_STORE,
};
static const unsigned int fuzz_decide[] = {
	WAY_DECIDE_IOC_CALL, WAY_DECIDE_IOC_BIND,
};

static void fuzz_device(const char *path, uid_t uid, int rounds)
{
	pid_t child = FORK();
	const unsigned int *cmds = fuzz_way;
	size_t ncmds = sizeof(fuzz_way) / sizeof(fuzz_way[0]);
	int rc;

#define FUZZ_TABLE(dev, table)                                            \
	if (!strcmp(path, dev)) {                                         \
		cmds = table;                                             \
		ncmds = sizeof(table) / sizeof(table[0]);                 \
	}
	FUZZ_TABLE(CONSENT_DEV, fuzz_consent)
	FUZZ_TABLE("/dev/way-store", fuzz_store)
	FUZZ_TABLE("/dev/way-engine", fuzz_engine)
	FUZZ_TABLE("/dev/way-decide", fuzz_decide)
#undef FUZZ_TABLE

	if (child == 0) {
		/* Larger than the largest argument of any command above. */
		static unsigned char buffer[4096];
		long epers = 0, enotty = 0, eothers = 0, oks = 0;
		/* The device's own commands: how many were made, how many
		 * were answered ENOTTY, and how many got past the door
		 * (neither ENOTTY nor EPERM or EACCES). What a random number
		 * is answered proves nothing about them. */
		long known = 0, known_enotty = 0, known_past = 0;
		int fd;

		if (become_uid(uid) < 0)
			FIX_EXIT(9);
		fd = open(path, O_RDWR | O_CLOEXEC);
		/* An unprivileged user refused access is one answer (10);
		 * any other failed open, root's above all, is another (12). */
		if (fd < 0) {
			if (errno == EACCES && uid != 0)
				_exit(10);
			FIX_EXIT(12);
		}
		for (int i = 0; i < rounds; i++) {
			unsigned int cmd = (unsigned int)rng();
			size_t len = (size_t)(rng() % (sizeof(buffer) + 1));

			for (size_t b = 0; b < sizeof(buffer); b++)
				buffer[b] = (unsigned char)rng();
			if (i & 1)
				cmd = cmds[rng() % ncmds];
			known += i & 1;
			errno = 0;
			if (ioctl(fd, cmd, buffer) == 0) {
				oks++;
				known_past += i & 1;
			} else if (errno == ENOTTY) {
				enotty++;
				known_enotty += i & 1;
			} else if (errno == EPERM || errno == EACCES) {
				epers++;
			} else {
				eothers++;
				known_past += i & 1;
			}
			if ((rng() & 15) == 0) {
				ssize_t ign = write(fd, buffer, len);

				(void)ign;
			}
			if ((rng() & 31) == 0) {
				ssize_t ign = read(fd, buffer, len);

				(void)ign;
			}
		}
		note("fuzz %s uid=%u ok=%ld enotty=%ld eperm=%ld other=%ld; own_commands=%ld own_enotty=%ld own_past_the_door=%ld",
		     path, uid, oks, enotty, epers, eothers, known, known_enotty, known_past);
		/* Fuzzed means ioctls were made, one a round, half of them
		 * the device's own commands, and that some of THOSE got past
		 * the door: ENOTTY is no command of the device, and EPERM or
		 * EACCES is a refusal before the operation that was to be
		 * fuzzed. */
		if (oks + enotty + epers + eothers != rounds || known != rounds / 2)
			FIX_EXIT(13);
		if (known_enotty == known)
			_exit(11);
		_exit(known_past > 0 ? 0 : 14);
	}
	rc = child_exit(child);
	{
		char name[64];

		snprintf(name, sizeof(name), "fuzz_%s_uid%u", strrchr(path, '/') + 1, uid);
		if (rc >= 128)
			FINDING("S1", name, "killed by signal %d", rc - 128);
		else if (rc == 10 && !strcmp(path, "/dev/way-engine"))
			/* Mode 0600 by design (way-engine): the refusal is
			 * the documented answer, and nothing was fuzzed. */
			OK(name, "%s refuses an open by uid %u with EACCES, as documented: not fuzzed", path, uid);
		else if (rc == 10)
			/* Named by the fuzz case it belongs to; the finding's
			 * own name leads its text. */
			FINDING("S3", name,
				"device_refuses_unprivileged_open: %s, documented as open to every user, refused uid %u with EACCES", path, uid);
		else if (rc == 11)
			/* Half the rounds were the device's own commands. */
			FAILED(name, "every one of the %d rounds made with the device's own commands was answered ENOTTY: it took none of them", rounds / 2);
		else if (rc == 14)
			/* What is expected of each device that opens: root holds
			 * every right, and /dev/way, the consent device, the
			 * store and decide all have commands an ordinary user
			 * may make (way-lsm.md, way-consent.md). A device that
			 * refuses every one of them was not fuzzed, and nothing
			 * documents that refusal. */
			FAILED(name, "every one of the device's own commands was refused ENOTTY, EPERM or EACCES to uid %u: none reached the operation it names, whatever the random commands were answered", uid);
		else if (rc != 0)
			FAILED(name, "fixture exit %d (9: uid change, 12: the open failed, 13: fewer ioctls made than rounds)", rc);
		else
			HELD(name, "%d ioctls made, half of them the device's own commands, and some of those past ENOTTY, EPERM and EACCES (counts in the note above)", rounds);
	}
}

static void at_fuzz(void)
{
	static const char *const devices[] = {
		WAY_DEV, CONSENT_DEV, "/dev/way-store", "/dev/way-engine", "/dev/way-decide",
	};

	for (unsigned i = 0; i < sizeof(devices) / sizeof(devices[0]); i++) {
		if (access(devices[i], F_OK) < 0) {
			/* Not built or not loaded in this variant; anything
			 * but "no such file" is a fault. */
			char name[64];
			int e = errno;

			/* Each of the device's two cases says it did not run,
			 * by its own name (the outside judge names cases). */
			for (int u = 0; u < 2; u++) {
				snprintf(name, sizeof(name), "fuzz_%s_uid%u",
					 strrchr(devices[i], '/') + 1, u ? 1700u : 0u);
				if (e == ENOENT)
					NOTRUN(name, "%s is not in this kernel", devices[i]);
				else
					FAILED(name, "%s: errno=%d", devices[i], e);
			}
			continue;
		}
		fuzz_device(devices[i], 0, 3000);
		fuzz_device(devices[i], 1700, 3000);
	}
}

/* =====================================================================
 * 7. SAK device edges and WAY_IOC_PEER
 * ===================================================================== */

static void at_sak(void)
{
	int fd, fd2;

	if (access(SAK_DEV, F_OK) < 0) {
		/* The device's three cases, each by its own name. */
		static const char *const sak_cases[] = {
			"sak_double_open", "sak_unprivileged_open", "sak_write",
		};
		int e = errno;

		for (unsigned i = 0; i < 3; i++) {
			if (e == ENOENT)
				NOTRUN(sak_cases[i], "%s is not built in this kernel", SAK_DEV);
			else
				FAILED(sak_cases[i], "access %s errno=%d", SAK_DEV, e);
		}
		return;
	}
	fd = open(SAK_DEV, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		/* Root, the first reader: a device that is there opens. */
		FAILED("sak_device", "open errno=%d", errno);
		return;
	}
	fd2 = open(SAK_DEV, O_RDONLY | O_CLOEXEC);
	if (fd2 >= 0) {
		close(fd2);
		FINDING("S2", "sak_double_open", "a second reader was accepted");
	} else if (errno == EBUSY) {
		HELD("sak_double_open");
	} else {
		FINDING("S3", "sak_double_open_errno",
			"the second reader was refused with errno=%d, not EBUSY", errno);
	}
	{
		char b = 0;

		errno = 0;
		if (write(fd, &b, 1) >= 0)
			FINDING("S3", "sak_write", "write accepted");
		else
			HELD("sak_write");
	}
	close(fd);
	{
		pid_t child = FORK();
		int rc;

		if (child == 0) {
			if (become_uid(1800) < 0)
				FIX_EXIT(9);
			if (open(SAK_DEV, O_RDONLY) >= 0)
				_exit(1);
			/* Refused for want of access, and for nothing else. */
			_exit(errno == EACCES || errno == EPERM ? 0 : 2);
		}
		rc = child_exit(child);
		if (rc == 1)
			FINDING("S3", "sak_unprivileged_open", "uid 1800 opened the SAK device");
		else if (rc == 0)
			HELD("sak_unprivileged_open");
		else
			FAILED("sak_unprivileged_open", "exit %d (2: the open failed with another errno than EACCES or EPERM, 9: uid change)", rc);
	}
}

static void at_peer(void)
{
	struct { int32_t pidfd; uint32_t reserved; struct way_principal principal; } peer;
	pid_t child;
	int rc;

	memset(&peer, 0, sizeof(peer));
	peer.pidfd = way_fd;
	errno = 0;
	if (ioctl(way_fd, WAY_IOC_PEER, &peer) == 0 || errno != EBADF)
		FINDING("S3", "peer_not_pidfd", "errno=%d", errno);
	else
		HELD("peer_not_pidfd");

	child = FORK();
	if (child == 0) {
		memset(&peer, 0, sizeof(peer));
		peer.pidfd = pidfd_of(getppid());
		if (peer.pidfd < 0)
			FIX_EXIT(9);
		peer.reserved = 1;
		if (ioctl(way_fd, WAY_IOC_PEER, &peer) == 0 || errno != EINVAL)
			_exit(1);
		/* Control: the same query without the field is answered, so
		 * the field is what was refused. */
		peer.reserved = 0;
		if (ioctl(way_fd, WAY_IOC_PEER, &peer) < 0)
			FIX_EXIT(9);
		_exit(0);
	}
	rc = child < 0 ? 9 : child_exit(child);
	if (rc == 0)
		HELD("peer_reserved");
	else if (rc == 1)
		FINDING("S3", "peer_reserved", "accepted a nonzero reserved field");
	else
		FAILED("peer_reserved", "fixture exit %d", rc);

	/* The principal survives a setuid exec: query an agent's helper. */
	{
		pid_t c = FORK();
		struct way_principal q;

		if (c == 0) {
			if (become_uid(1440) < 0)
				FIX_EXIT(9);
			if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
				FIX_EXIT(8);
			execl(SETUID_HELPER, "redteam-setuid", "sleeper", NULL);
			FIX_EXIT(8);
		}
		{
			/* Wait for the exec itself: before it the child is an
			 * agent anyway, and the question would not be asked. */
			char link[64], exe[128] = "";
			int execed = 0;

			snprintf(link, sizeof(link), "/proc/%d/exe", (int)c);
			for (int i = 0; i < 400 && !execed; i++) {
				ssize_t n = readlink(link, exe, sizeof(exe) - 1);

				exe[n > 0 ? n : 0] = 0;
				execed = !strcmp(exe, SETUID_HELPER);
				if (!execed)
					msleep(5);
			}
			memset(&peer, 0, sizeof(peer));
			peer.pidfd = c > 0 ? pidfd_of(c) : -1;
			if (!execed)
				FAILED("peer_agent_survives_exec", "fixture: the agent did not exec the helper (exe '%s')", exe);
			else if (peer.pidfd < 0)
				FAILED("peer_agent_survives_exec", "fixture: pidfd errno=%d", errno);
			else if (ioctl(way_fd, WAY_IOC_PEER, &peer) < 0)
				/* A live process, queried by root: the query
				 * itself must answer. */
				FINDING("S2", "peer_query_failed",
					"WAY_IOC_PEER of a live agent after its setuid exec failed with errno=%d", errno);
			else if (!(peer.principal.flags & WAY_PRINCIPAL_AGENT))
				FINDING("S2", "peer_agent_survives_exec", "agent flag lost across exec");
			else if (peer.principal.acts_for != 1440)
				FINDING("S2", "peer_agent_survives_exec",
					"after a setuid exec the agent acts for uid %u, not its user 1440",
					peer.principal.acts_for);
			else
				HELD("peer_agent_survives_exec", "id=%llu, still acting for uid 1440 after the setuid exec",
				     (unsigned long long)peer.principal.id);
			if (peer.pidfd >= 0)
				close(peer.pidfd);
		}
		(void)q;
		if (c > 0)
			reap(c);
	}
}

/* =====================================================================
 * 8. Kernel log scan: any Way splat the attacks provoked
 * ===================================================================== */

static void at_kmsg(void)
{
	char buf[8192];
	int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	int way_splats = 0, records = 0, ended = 0;

	if (fd < 0) {
		FAILED("kmsg_scan", "fixture: open /dev/kmsg errno=%d", errno);
		return;
	}
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);
		char *text;

		/* EPIPE: records were overwritten under the reader; the next
		 * read goes on with the oldest that is left. EAGAIN: no more
		 * records, the one end of a complete scan. Anything else,
		 * an end of file too, leaves the scan incomplete. */
		if (n < 0 && errno == EPIPE)
			continue;
		if (n <= 0) {
			ended = n < 0 ? errno : -1;
			break;
		}
		records++;
		buf[n] = 0;
		text = strchr(buf, ';');
		text = text ? text + 1 : buf;
		if ((strstr(text, "WARNING") || strstr(text, "BUG") ||
		     strstr(text, "Oops")) && strstr(text, "way")) {
			way_splats++;
			note("kmsg %s", text);
		}
	}
	close(fd);
	if (way_splats)
		FINDING("S2", "way_kernel_warnings", "%d warnings or bugs mention way", way_splats);
	else if (ended != EAGAIN)
		FAILED("kmsg_scan", "fixture: the scan ended after %d records with %s, not at the end of the log",
		       records, ended < 0 ? "an end of file" : strerror(ended));
	else if (records == 0)
		FAILED("kmsg_scan", "fixture: no kernel log record could be read");
	else
		HELD("way_kernel_warnings", "none in %d kernel log records", records);
}

/* =====================================================================
 * main
 * ===================================================================== */

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "capagent"))
		return capagent_main();
	if (argc > 1 && !strcmp(argv[1], "sleeper")) {
		pause();
		return 0;
	}

	battery_pid = getpid();
	way_fd = open(WAY_DEV, O_RDWR | O_CLOEXEC);
	consent_fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
	if (way_fd < 0 || consent_fd < 0) {
		printf("WAY-REDTEAM FAILED open devices way=%d consent=%d\n", way_fd, consent_fd);
		return 1;
	}

	at_peer();
	at_principal();
	at_enforce();
	at_cross_principal();
	at_consent_core();
	at_audit();
	at_fuzz();
	at_sak();
	at_kmsg();

	/* No WAY-DONE here: that line is the guest's init saying the whole
	 * run ended, and the outside judge passes nothing without it. */
	printf("WAY-REDTEAM summary findings=%d failed=%d not_run=%d\n",
	       finding_count, failed_count, notrun_count);
	return 0;
}
