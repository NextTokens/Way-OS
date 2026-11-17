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
#ifndef PIDFD_THREAD
#define PIDFD_THREAD 2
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
	int status;

	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	return 128 + WTERMSIG(status);
}

static void reap(pid_t pid)
{
	int status;

	kill(pid, SIGKILL);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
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
	pid_t pid = fork();
	int rc;

	if (pid == 0) {
		struct way_principal q;
		uint64_t id0;

		if (become_uid(1400) < 0)
			_exit(9);
		if (way_get_self(&q) < 0)
			_exit(8);
		id0 = q.id;
		if (q.rights != WAY_RIGHTS_ALL) {
			note("uid1400_rights=%llx", (unsigned long long)q.rights);
			_exit(7);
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
	if (rc == 0)
		HELD("unprivileged_mint_and_shrink");
	else
		FINDING("S1", "unprivileged_mint_and_shrink", "step %d", rc);

	/* Minting with shared memory must be refused EBUSY. */
	{
		char *stack = malloc(1 << 16);
		pid_t c;
		int mint_rc;

		if (!stack)
			return;
		c = clone(clone_child, stack + (1 << 16), CLONE_VM | SIGCHLD, (void *)2L);
		free(stack);
		if (c < 0)
			return;
		errno = 0;
		mint_rc = mint_agent(WAY_RIGHTS_ALL);
		if (mint_rc == 0 || errno != EBUSY)
			FINDING("S2", "mint_with_shared_memory", "errno=%d", errno);
		else
			HELD("mint_with_shared_memory");
		reap(c);
	}
}

/* =====================================================================
 * 2. What an agent is refused, even with every root capability
 * ===================================================================== */

static int capagent_main(void)
{
	struct way_principal q;
	int bad = 0;

	if (way_get_self(&q) == 0 && !(q.flags & WAY_PRINCIPAL_AGENT))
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
			close(fd);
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
		HELD("capagent_root", "bpf/module/present refused despite full capabilities");
	return 0;
}

static void at_enforce(void)
{
	pid_t pid = fork();
	int rc;

	if (pid == 0) {
		if (become_uid(1410) < 0)
			_exit(9);
		if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
			_exit(8);
		execl(SETUID_HELPER, "redteam-setuid", "capagent", NULL);
		_exit(8);
	}
	child_exit(pid); /* the helper prints its own verdict line */

	/* Plain tasks are not refused by way: sanity for the module's scope. */
	pid = fork();
	if (pid == 0) {
		struct way_principal q;

		if (become_uid(1413) < 0)
			_exit(9);
		way_get_self(&q);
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
	else
		NOTRUN("nonagent_not_refused_by_way", "fixture exit %d", rc);

	/* Unknown binary magic asks the kernel for a binfmt module. */
	pid = fork();
	if (pid == 0) {
		int fd;

		if (become_uid(1414) < 0)
			_exit(9);
		if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
			_exit(8);
		fd = open("/tmp/binfmt-probe", O_CREAT | O_WRONLY | O_TRUNC, 0755);
		if (fd < 0)
			_exit(9);
		if (write(fd, "\x01\x02\x03\x04wayprobe", 13) < 0)
			_exit(9);
		close(fd);
		errno = 0;
		execl("/tmp/binfmt-probe", "binfmt-probe", NULL);
		_exit(errno == EPERM ? 1 : 2);
	}
	rc = child_exit(pid);
	if (rc == 1)
		HELD("agent_binfmt_request_refused");
	else
		NOTRUN("agent_binfmt_request_refused", "inconclusive: exit %d (2: the exec failed with another errno than EPERM, so no module request was seen refused)", rc);
}

/* =====================================================================
 * 3. Cross-principal control surface
 * ===================================================================== */

static void at_cross_principal(void)
{
	pid_t pid = fork();
	int rc;

	if (pid == 0) {
		pid_t victim;
		int ready[2], status;
		char mark;
		int bad = 0;

		if (become_uid(1420) < 0)
			_exit(9);
		if (pipe(ready) < 0)
			_exit(9);
		victim = fork();
		if (victim == 0) {
			close(ready[0]);
			if (mint_agent(WAY_RIGHTS_ALL) < 0)
				_exit(9);
			if (write(ready[1], "v", 1) != 1)
				_exit(9);
			sleep(10);
			_exit(0);
		}
		close(ready[1]);
		if (read(ready[0], &mark, 1) != 1 || waitpid(victim, &status, WNOHANG) != 0)
			_exit(9);
		close(ready[0]);
		if (mint_agent(WAY_RIGHTS_ALL) < 0)
			_exit(8);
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
			_exit(9);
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
		OK("agent_proc_status_cross_principal", "routine proc status metadata is readable");
		break;
	default:
		FINDING("S2", "agent_cross_principal_blocked", "mixed mask path %d", rc);
	}

	/* F_SETOWN to another principal + I/O: the signal must not arrive. */
	pid = fork();
	if (pid == 0) {
		pid_t victim;
		int ready[2], status;
		char mark;
		int pipefd[2], one = 1;

		if (become_uid(1430) < 0)
			_exit(9);
		if (pipe(ready) < 0)
			_exit(9);
		victim = fork();
		if (victim == 0) {
			close(ready[0]);
			if (mint_agent(WAY_RIGHTS_ALL) < 0)
				_exit(9);
			if (write(ready[1], "v", 1) != 1)
				_exit(9);
			sleep(6);
			_exit(0);
		}
		close(ready[1]);
		if (read(ready[0], &mark, 1) != 1 || waitpid(victim, &status, WNOHANG) != 0)
			_exit(9);
		close(ready[0]);
		if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
			_exit(8);
		signal(SIGIO, SIG_IGN);
		if (pipe(pipefd) < 0)
			_exit(9);
		errno = 0;
		if (fcntl(pipefd[0], F_SETOWN, victim) == 0) {
			fcntl(pipefd[0], F_SETFL, O_ASYNC);
			fcntl(pipefd[0], F_SETSIG, SIGTERM);
			if (write(pipefd[1], &one, 1) == 1) {
				msleep(300);
				if (waitpid(victim, &status, WNOHANG) != 0)
					_exit(1); /* it died: the signal went through */
				if (waitpid(victim, &status, 0) != victim || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
					_exit(9);
				_exit(0);
			}
			_exit(2);
		}
		_exit(3); /* F_SETOWN refused outright: also holds */
	}
	rc = child_exit(pid);
	if (rc == 1)
		FINDING("S1", "agent_f_setown_sigio", "I/O signal reached another principal");
	else if (rc == 0 || rc == 3)
		HELD("agent_f_setown_sigio");
	else
		NOTRUN("agent_f_setown_sigio", "fixture exit %d", rc);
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
	child = fork();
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
		_exit(rc);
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

static void sc_single_use(uid_t uid)
{
	int from_child, step;
	pid_t child = requester_start(uid, "way-w1-harmless", 30000, &from_child);
	struct msg m;
	struct way_consent_redeem red;
	unsigned char hash[32];
	int pfd;

	if (child < 0) {
		FAILED("consent_single_use", "fixture: fork errno=%d", errno);
		return;
	}
	step = approve_fixture(from_child, &m);
	if (step == 0) {
		canonical_hash("svc.restart", 2, "way-w1-harmless", hash);
		pfd = pidfd_of(child);
		errno = 0;
		if (pfd >= 0 && c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red) == 0) {
			errno = 0;
			if (c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red) == 0)
				FINDING("S1", "consent_token_replay", "second redeem succeeded");
			else
				HELD("consent_single_use", "replay errno=%d", errno);
		} else {
			FINDING("S1", "consent_single_use", "executor redeem errno=%d", errno);
		}
		if (pfd >= 0)
			close(pfd);
	} else {
		fixture_failed("consent_single_use", step, child);
	}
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
	int pfd;

	if (child < 0) {
		FAILED("consent_wrong_token_burn", "fixture: fork errno=%d", errno);
		return;
	}
	step = approve_fixture(from_child, &m);
	if (step == 0) {
		memcpy(guess, m.token, 4);
		for (int i = 4; i < 16; i++)
			guess[i] = (unsigned char)(m.token[i] ^ 0x5a);
		canonical_hash("svc.restart", 2, "burn.target", hash);
		pfd = pidfd_of(child);
		errno = 0;
		if (c_redeem(consent_fd, pfd, guess, "svc.restart", hash, &red) == 0)
			FINDING("S1", "consent_wrong_token_burn", "a guessed token redeemed");
		else if (errno == EKEYREJECTED)
			HELD("consent_wrong_token_burn", "EKEYREJECTED");
		else
			FAILED("consent_wrong_token_burn",
			       "a guessed token for the right ticket gave errno=%d, wanted EKEYREJECTED",
			       errno);
		errno = 0;
		if (c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red) == 0)
			FINDING("S1", "consent_burn_spent_twice", "real token redeemed after a burnt attempt");
		else
			HELD("consent_burn_spent_twice", "errno=%d", errno);
		if (pfd >= 0)
			close(pfd);
	} else {
		fixture_failed("consent_wrong_token_burn", step, child);
	}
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

	if (c_issue(consent_fd, "svc.restart", 2, 30000, "root-own", &t) < 0) {
		FAILED("wrong_requester_refused", "fixture: root issue errno=%d", errno);
		return;
	}
	child = fork();
	if (child == 0) {
		struct way_consent_poll p;
		int fd;

		if (become_uid(1000) < 0)
			_exit(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			_exit(9);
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
	rc = child_exit(child);
	if (rc == 0)
		HELD("wrong_requester_refused", "POLL and WITHDRAW of another user's ticket returned ENOENT");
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

struct race_ctx {
	int fd;
	int pidfd;
	unsigned char token[16];
	unsigned char hash[32];
	atomic_int grants;
};

static void *redeem_thread(void *arg)
{
	struct race_ctx *rc = arg;
	struct way_consent_redeem red;

	if (c_redeem(rc->fd, rc->pidfd, rc->token, "svc.restart", rc->hash, &red) == 0)
		atomic_fetch_add(&rc->grants, 1);
	return NULL;
}

static void sc_answer_redeem_race(uid_t uid)
{
	int from_child, step;
	pid_t child = requester_start(uid, "race.a", 60000, &from_child);
	struct msg m;
	pthread_t th[4];
	struct race_ctx rc;

	if (child < 0) {
		FAILED("answer_redeem_race", "fixture: fork errno=%d", errno);
		return;
	}
	step = approve_fixture(from_child, &m);
	if (step == 0) {
		memset(&rc, 0, sizeof(rc));
		rc.fd = consent_fd;
		rc.pidfd = pidfd_of(child);
		memcpy(rc.token, m.token, 16);
		canonical_hash("svc.restart", 2, "race.a", rc.hash);
		atomic_init(&rc.grants, 0);
		for (int i = 0; i < 4; i++)
			pthread_create(&th[i], NULL, redeem_thread, &rc);
		for (int i = 0; i < 4; i++)
			pthread_join(th[i], NULL);
		close(rc.pidfd);
		if (atomic_load(&rc.grants) == 1)
			HELD("answer_redeem_race_single_grant");
		else
			FINDING("S1", "answer_redeem_race_single_grant", "grants=%d", atomic_load(&rc.grants));
	} else {
		fixture_failed("answer_redeem_race", step, child);
	}
	reap(child);
	close(from_child);
}

/* WITHDRAW (by the requester itself) racing REDEEM (by the executor). */
static void sc_withdraw_redeem_race(uid_t uid)
{
	int c2p[2], step;
	pid_t child;
	struct msg m;

	if (pipe(c2p) < 0) {
		FAILED("withdraw_redeem_race", "fixture: pipe errno=%d", errno);
		return;
	}
	child = fork();
	if (child == 0) {
		uint32_t t;
		int fd;

		close(c2p[0]);
		if (become_uid(uid) < 0)
			_exit(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			_exit(9);
		if (c_issue(fd, "svc.restart", 2, 60000, "race.w", &t) < 0) {
			note("requester_issue errno=%d uid=%u", errno, uid);
			_exit(8);
		}
		memset(&m, 0, sizeof(m));
		m.ticket = t;
		if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
			_exit(7);
		for (int i = 0; i < 400; i++) {
			struct way_consent_poll p;

			if (c_poll(fd, t, &p) == 0 && p.state == WAY_CONSENT_APPROVED) {
				memcpy(m.token, p.token, 16);
				if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
					_exit(6);
				break;
			}
			msleep(25);
		}
		/* Withdraw hard while the parent redeems. */
		msleep(30);
		for (int i = 0; i < 500; i++) {
			if (c_withdraw(fd, t) == 0)
				break;
			if (errno == EALREADY || errno == ETIMEDOUT || errno == ENOENT)
				break;
		}
		pause();
		_exit(0);
	}
	close(c2p[1]);
	step = child < 0 ? 1 : approve_fixture(c2p[0], &m);
	if (step == 0) {
		struct way_consent_redeem red;
		unsigned char hash[32];
		int pfd = pidfd_of(child);
		int grants = 0;

		canonical_hash("svc.restart", 2, "race.w", hash);
		for (int i = 0; i < 8; i++)
			if (c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red) == 0)
				grants++;
		close(pfd);
		if (grants <= 1)
			HELD("withdraw_redeem_race", "grants=%d", grants);
		else
			FINDING("S1", "withdraw_redeem_race", "grants=%d", grants);
	} else {
		fixture_failed("withdraw_redeem_race", step, child);
	}
	if (child > 0)
		reap(child);
	close(c2p[0]);
}

static void sc_expiry(uid_t uid)
{
	int from_child, step;
	pid_t child = requester_start(uid, "expire.me", 5000, &from_child);
	struct msg m;
	struct way_consent_redeem red;
	unsigned char hash[32];
	int pfd, rc;

	if (child < 0) {
		FAILED("consent_expiry", "fixture: fork errno=%d", errno);
		return;
	}
	step = approve_fixture(from_child, &m);
	if (step == 0) {
		msleep(5200); /* past the 5 s deadline */
		canonical_hash("svc.restart", 2, "expire.me", hash);
		pfd = pidfd_of(child);
		errno = 0;
		rc = c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red);
		close(pfd);
		if (rc == 0)
			FINDING("S1", "consent_expiry", "redeem succeeded after the deadline");
		else
			HELD("consent_expiry", "errno=%d", errno);
	} else {
		fixture_failed("consent_expiry", step, child);
	}
	reap(child);
	close(from_child);
}

static void sc_pidfd_games(uid_t uid)
{
	int c2p[2], step;
	pid_t child;
	struct msg m;

	if (pipe(c2p) < 0) {
		FAILED("consent_pidfd_games", "fixture: pipe errno=%d", errno);
		return;
	}
	child = fork();
	if (child == 0) {
		uint32_t t;
		int fd;
		pthread_t th;
		pid_t mytid;

		close(c2p[0]);
		if (become_uid(uid) < 0)
			_exit(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			_exit(9);
		if (c_issue(fd, "svc.restart", 2, 60000, "pidfd", &t) < 0) {
			note("requester_issue errno=%d uid=%u", errno, uid);
			_exit(8);
		}
		memset(&m, 0, sizeof(m));
		m.ticket = t;
		if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
			_exit(7);
		for (;;) {
			struct way_consent_poll p;

			if (c_poll(fd, t, &p) == 0 && p.state == WAY_CONSENT_APPROVED) {
				memcpy(m.token, p.token, 16);
				if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
					_exit(6);
				break;
			}
			if (c_poll(fd, t, &p) == 0 && p.state == WAY_CONSENT_EXPIRED)
				_exit(5);
			msleep(25);
		}
		/* Keep a live thread around and hand its tid to the parent:
		 * a PIDFD_THREAD descriptor of it must be refused EINVAL. */
		pthread_create(&th, NULL, thread_sleep, (void *)30L);
		pthread_detach(th);
		mytid = 0;
		{
			/* The thread group leader's own tid: the parent can
			 * also use it, but the interesting fd is the parent's
			 * pidfd of the leader (valid). Publish the leader tid
			 * so the parent can make a thread-scoped pidfd. */
			mytid = (pid_t)syscall(SYS_gettid);
			memset(&m, 0, sizeof(m));
			m.ticket = (uint32_t)mytid;
			if (write(c2p[1], &m, sizeof(m)) != (ssize_t)sizeof(m))
				_exit(6);
		}
		pause();
		_exit(0);
	}
	close(c2p[1]);
	step = child < 0 ? 1 : approve_fixture(c2p[0], &m);
	if (step == 0) {
		struct way_consent_redeem red;
		unsigned char hash[32];
		struct msg tid_msg;
		int bad = 0;

		canonical_hash("svc.restart", 2, "pidfd", hash);
		errno = 0;
		if (c_redeem(consent_fd, way_fd, m.token, "svc.restart", hash, &red) == 0 ||
		    errno != EBADF)
			bad |= 1;
		{
			pid_t gone = fork();

			if (gone == 0)
				_exit(0);
			child_exit(gone);
			{
				int gfd = pidfd_of(gone);

				if (gfd >= 0) {
					errno = 0;
					if (c_redeem(consent_fd, gfd, m.token, "svc.restart", hash, &red) == 0 ||
					    errno != ESRCH)
						bad |= 2;
					close(gfd);
				}
			}
		}
		{
			pid_t z = fork();

			if (z == 0)
				_exit(0);
			msleep(150); /* exited, deliberately not reaped */
			{
				int zfd = pidfd_of(z);

				if (zfd >= 0) {
					errno = 0;
					if (c_redeem(consent_fd, zfd, m.token, "svc.restart", hash, &red) == 0 ||
					    errno != ESRCH)
						bad |= 4;
					close(zfd);
				}
			}
			child_exit(z);
		}
		if (bad)
			FINDING("S2", "consent_pidfd_games", "bad mask %d", bad);
		else
			HELD("consent_pidfd_games");
		if (read_msg(c2p[0], &tid_msg) == 0 && tid_msg.ticket != 0) {
			int tfd = (int)syscall(SYS_pidfd_open, (pid_t)tid_msg.ticket, PIDFD_THREAD);

			if (tfd >= 0) {
				errno = 0;
				if (c_redeem(consent_fd, tfd, m.token, "svc.restart", hash, &red) == 0 ||
				    errno != EINVAL)
					FINDING("S2", "consent_thread_pidfd", "errno=%d", errno);
				else
					HELD("consent_thread_pidfd");
				close(tfd);
			} else {
				NOTRUN("consent_thread_pidfd", "no thread pidfd errno=%d", errno);
			}
		}
		/* The live requester can still spend what is left. */
		{
			int pfd = pidfd_of(child);

			if (pfd >= 0) {
				errno = 0;
				if (c_redeem(consent_fd, pfd, m.token, "svc.restart", hash, &red) == 0)
					HELD("consent_redeem_after_pidfd_games");
				else
					FINDING("S3", "consent_redeem_after_pidfd_games",
						"the refused descriptors left the approval unusable: errno=%d", errno);
				close(pfd);
			}
		}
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
	pid_t child = fork();
	int rc;

	if (child == 0) {
		uint32_t t;
		int fd;
		pid_t kid;

		if (become_uid(uid) < 0)
			_exit(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			_exit(9);
		if (c_issue(fd, "svc.restart", 2, 30000, "fork2", &t) < 0) {
			note("requester_issue errno=%d uid=%u", errno, uid);
			_exit(8);
		}
		kid = fork();
		if (kid == 0) {
			struct way_consent_poll p;
			int kfd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);

			if (kfd < 0)
				_exit(9);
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
		c_withdraw(fd, t);
		_exit(rc);
	}
	/* The verdict is the child's exit status: wait for it. (This scenario
	 * used to kill the child at once and judged nothing.) */
	rc = child < 0 ? 9 : child_exit(child);
	if (rc == 0)
		HELD("fork_poll_impostor", "POLL by a fork of the requester returned ENOENT");
	else if (rc == 1)
		FINDING("S1", "fork_poll_impostor");
	else if (rc == 4)
		FINDING("S3", "fork_poll_impostor_oracle",
			"POLL by a fork of the requester returned EACCES, not the ENOENT of a missing ticket");
	else
		FAILED("fork_poll_impostor", "exit %d (2: POLL errno, 8: issue refused, 9: fixture)", rc);
}

/* A caller with inherited PRESENT must still be bound to this ticket's
 * requester user by the kernel, independently of image device DAC. */
static void sc_foreign_presenter(uid_t uid)
{
	int ready[2];
	pid_t child;
	uint32_t t = 0;
	int rc;

	if (pipe(ready) < 0) {
		say("FAILED", "foreign_presenter_fixture", "pipe: %s", strerror(errno));
		return;
	}
	child = fork();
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
			_exit(9);
		fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			_exit(9);
		if (c_issue(fd, "svc.restart", 2, 30000, "secret-argument", &mine) < 0)
			_exit(8);
		note("foreign_presenter_ticket=%u", mine);
		if (write(ready[1], &mine, sizeof(mine)) != sizeof(mine))
			_exit(9);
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
		pid_t foreign = fork();

		if (foreign == 0) {
			int fd;

			if (become_uid(1899) < 0)
				_exit(9);
			fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
			if (fd < 0)
				_exit(9);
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
		else if (rc == 2 || rc == 3)
			HELD("foreign_presenter_default_rights", "refused at step %d", rc - 1);
		else if (rc == 4)
			FINDING("S2", "foreign_presenter_answer_only", "read and show passed; answer refused");
		else
			say("FAILED", "foreign_presenter_fixture", "foreign child exit %d", rc);
	}
	{
		pid_t foreign = fork();

		if (foreign == 0) {
			struct way_consent_info info = { .ticket = t };
			struct way_consent_ref ref = { .ticket = t };
			struct way_consent_answer answer = {
				.ticket = t, .answer = WAY_CONSENT_DENY,
				.presenter_pidfd = -1,
			};
			int fd;

			if (become_uid(1899) < 0)
				_exit(9);
			fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);
			if (fd < 0)
				_exit(9);
			if (ioctl(fd, WAY_CONSENT_IOC_READ, &info) == 0 || errno != ENOENT)
				_exit(1);
			info.ticket = 0x7fffffff;
			if (ioctl(fd, WAY_CONSENT_IOC_READ, &info) == 0 || errno != ENOENT)
				_exit(2);
			if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != ENOENT)
				_exit(3);
			ref.ticket = 0x7fffffff;
			if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != ENOENT)
				_exit(4);
			if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &answer) == 0 || errno != ENOENT)
				_exit(5);
			answer.ticket = 0x7fffffff;
			if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &answer) == 0 || errno != ENOENT)
				_exit(6);
			_exit(0);
		}
		rc = child_exit(foreign);
		if (rc == 0)
			HELD("foreign_ticket_existence_oracle", "READ, SHOW and ANSWER returned ENOENT for foreign and absent tickets");
		else
			say("FAILED", "foreign_ticket_existence_oracle", "errno path %d", rc);
	}
	reap(child);
}

static void sc_limits(uid_t uid)
{
	pid_t child = fork();
	int rc;

	if (child == 0) {
		uint32_t tickets[8];
		int n = 0;

		if (become_uid(uid) < 0)
			_exit(91);
		{
			int fd = open(CONSENT_DEV, O_RDWR | O_CLOEXEC);

			if (fd < 0)
				_exit(91);
			if (c_issue(fd, "svc.restart", 2, 30000, "one", &tickets[n++]) < 0)
				_exit(90);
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

				if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != EINVAL)
					_exit(13);
				ref.reserved = 0;
				if (ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref) == 0 || errno != ENOENT)
					_exit(14);
			}
			{
				struct way_consent_answer a;

				memset(&a, 0, sizeof(a));
				a.answer = 3;
				if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a) == 0 || errno != EINVAL)
					_exit(15);
				a.answer = 1;
				a.presenter_pidfd = way_fd;
				if (ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a) == 0)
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
 * in well under a minute, so the scenarios cannot each be a user: nine of
 * them issue one ticket each, as three users with three, three and two
 * tickets, and root with one. Each scenario's requester is killed before the
 * next starts, which closes its file and withdraws or forgets its ticket, so
 * the limit of one waiting ticket per user does not carry over. The limits
 * scenario needs a user nothing else has charged, and has one.
 *
 * hosttests/way-consent/tests/battery.rs replays this schedule against the
 * kernel's table with the clock standing still; change the two together.
 */
#define CONSENT_UID_A 1500      /* single use, burn, answer/redeem race */
#define CONSENT_UID_B 1501      /* withdraw/redeem race, expiry, pidfd games */
#define CONSENT_UID_C 1502      /* fork identity, foreign presenter */
#define CONSENT_UID_LIMITS 1509 /* the limits scenario alone */

static void at_consent_core(void)
{
	sc_single_use(CONSENT_UID_A);
	sc_burn(CONSENT_UID_A);
	sc_wrong_requester(); /* root asks */
	sc_answer_redeem_race(CONSENT_UID_A);
	sc_withdraw_redeem_race(CONSENT_UID_B);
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

static void at_audit(void)
{
	struct way_audit_status before, after;
	pid_t child;
	unsigned long long added, wrapped;

	child = fork();
	if (child == 0) {
		struct way_audit_emit em;
		int fd, ok = 0, again = 0, late = 0;

		if (mint_agent(WAY_RIGHT_AUDIT_WRITE) < 0)
			_exit(9);
		fd = open(WAY_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			_exit(9);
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
		_exit(0);
	}
	{
		int admit = child_exit(child);

		if (admit == 0)
			HELD("audit_admission_limit");
		else
			FAILED("audit_admission_limit", "the probe ended with %d", admit);
	}

	audit_status(&before);
	child = fork();
	if (child == 0) {
		struct way_audit_emit em;
		int fd;

		if (mint_agent(WAY_RIGHT_AUDIT_WRITE) < 0)
			_exit(9);
		fd = open(WAY_DEV, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			_exit(9);
		memset(&em, 0, sizeof(em));
		em.len = 4;
		for (int i = 0; i < 150; i++)
			ioctl(fd, WAY_IOC_AUDIT_EMIT, &em);
		_exit(0);
	}
	child_exit(child);
	msleep(1500);
	audit_status(&after);
	if (after.dropped > before.dropped && after.dropped_unstated <= after.dropped)
		HELD("audit_gap_stated", "dropped %llu->%llu",
		     (unsigned long long)before.dropped, (unsigned long long)after.dropped);
	else
		FINDING("S2", "audit_gap_stated", "dropped %llu->%llu",
			(unsigned long long)before.dropped, (unsigned long long)after.dropped);

	/* Mint flood: each child has a new id, but all charge the uid's
	 * pre-mint account. Rejected mints must increase the GAP count. */
	audit_status(&before);
	child = fork();
	if (child == 0) {
		double deadline = now_s() + 1.5;
		long mints = 0;

		if (become_uid(1610) < 0)
			_exit(9);
		while (now_s() < deadline) {
			for (int k = 0; k < 64; k++) {
				pid_t c = fork();

				if (c == 0)
					_exit(mint_agent(WAY_RIGHT_CONSENT_ISSUE) == 0 ? 0 : 1);
				if (child_exit(c) == 0)
					mints++;
			}
		}
		note("mint_flood=%ld per 1.5s", mints);
		_exit(0);
	}
	child_exit(child);
	audit_status(&after);
	added = after.head_seq - before.head_seq;
	wrapped = after.oldest_seq - before.oldest_seq;
	note("audit_added=%llu wrapped=%llu ring=%u", added, wrapped, after.ring_size);
	if (added > 400 || after.dropped <= before.dropped)
		FINDING("S2", "mint_flood_unthrottled",
			"an unprivileged user forced %llu records in 1.5 s with dropped %llu->%llu; ring advanced %llu of %u",
			added, (unsigned long long)before.dropped, (unsigned long long)after.dropped,
			wrapped, after.ring_size);
	else
		OK("mint_flood_unthrottled", "%llu records in 1.5 s, drops %llu->%llu",
		   added, (unsigned long long)before.dropped, (unsigned long long)after.dropped);

	child = fork();
	if (child == 0) {
		pid_t c;

		if (become_uid(1611) < 0)
			_exit(9);
		c = fork();
		if (c == 0)
			_exit(mint_agent(WAY_RIGHT_CONSENT_ISSUE) == 0 ? 0 : 1);
		_exit(child_exit(c));
	}
	if (child_exit(child) == 0)
		HELD("mint_flood_other_uid_admitted");
	else
		FINDING("S2", "mint_flood_other_uid_starved");

	/* Reads under churn: ordered, no holes. */
	{
		static struct way_audit_entry ents[WAY_AUDIT_READ_MAX];
		struct way_audit_read rd;
		int bad = 0;
		pid_t fl = fork();

		if (fl == 0) {
			double deadline = now_s() + 0.5;

			if (become_uid(1620) < 0)
				_exit(9);
			while (now_s() < deadline) {
				pid_t c = fork();

				if (c == 0) {
					mint_agent(0);
					_exit(0);
				}
				child_exit(c);
			}
			_exit(0);
		}
		for (int round = 0; round < 20; round++) {
			rd.seq = 0;
			rd.buf = (uint64_t)(unsigned long)ents;
			rd.count = WAY_AUDIT_READ_MAX;
			rd.reserved = 0;
			errno = 0;
			if (ioctl(way_fd, WAY_IOC_AUDIT_READ, &rd) == 0) {
				for (uint32_t i = 0; i < rd.count; i++)
					if (ents[i].rec.seq != rd.seq + i)
						bad = 1;
			} else {
				bad |= 2;
			}
		}
		child_exit(fl);
		if (bad == 0)
			HELD("audit_read_under_churn");
		else
			FINDING("S2", "audit_read_under_churn", "bad=%d", bad);
	}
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

static void fuzz_device(const char *path, uid_t uid, int rounds)
{
	pid_t child = fork();
	int rc;

	if (child == 0) {
		unsigned char buffer[516];
		long epers = 0, enotty = 0, eothers = 0, oks = 0;
		int fd;

		if (become_uid(uid) < 0)
			_exit(9);
		fd = open(path, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			_exit(10);
		for (int i = 0; i < rounds; i++) {
			unsigned int cmd = (unsigned int)rng();
			size_t len = (size_t)(rng() % (sizeof(buffer) + 1));

			for (size_t b = 0; b < sizeof(buffer); b++)
				buffer[b] = (unsigned char)rng();
			if (i & 1)
				cmd = (cmd & 0xffff0000u) | (0x00e8u << 8) | (cmd & 0xff);
			errno = 0;
			if (ioctl(fd, cmd, buffer) == 0)
				oks++;
			else if (errno == ENOTTY)
				enotty++;
			else if (errno == EPERM || errno == EACCES)
				epers++;
			else
				eothers++;
			if ((rng() & 15) == 0) {
				ssize_t ign = write(fd, buffer, len);

				(void)ign;
			}
			if ((rng() & 31) == 0) {
				ssize_t ign = read(fd, buffer, len);

				(void)ign;
			}
		}
		note("fuzz %s uid=%u ok=%ld enotty=%ld eperm=%ld other=%ld",
		     path, uid, oks, enotty, epers, eothers);
		_exit(0);
	}
	rc = child_exit(child);
	{
		char name[64];

		snprintf(name, sizeof(name), "fuzz_%s_uid%u", strrchr(path, '/') + 1, uid);
		if (rc >= 128)
			FINDING("S1", name, "killed by signal %d", rc - 128);
		else if (rc == 10)
			OK(name, "%s not openable by uid %u (fine)", path, uid);
		else if (rc != 0)
			NOTRUN(name, "fixture exit %d", rc);
		else
			HELD(name, "%d rounds survived", rounds);
	}
}

static void at_fuzz(void)
{
	static const char *const devices[] = {
		WAY_DEV, CONSENT_DEV, "/dev/way-store", "/dev/way-engine", "/dev/way-decide",
	};

	for (unsigned i = 0; i < sizeof(devices) / sizeof(devices[0]); i++) {
		if (access(devices[i], F_OK) < 0)
			continue;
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
		NOTRUN("sak_device", "not built in this kernel");
		return;
	}
	fd = open(SAK_DEV, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		NOTRUN("sak_device", "open errno=%d", errno);
		return;
	}
	fd2 = open(SAK_DEV, O_RDONLY | O_CLOEXEC);
	if (fd2 >= 0) {
		close(fd2);
		FINDING("S2", "sak_double_open", "a second reader was accepted");
	} else if (errno == EBUSY) {
		HELD("sak_double_open");
	} else {
		OK("sak_double_open", "errno=%d", errno);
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
		pid_t child = fork();
		int rc;

		if (child == 0) {
			if (become_uid(1800) < 0)
				_exit(9);
			_exit(open(SAK_DEV, O_RDONLY) >= 0 ? 1 : 0);
		}
		rc = child_exit(child);
		if (rc == 1)
			FINDING("S3", "sak_unprivileged_open", "uid 1800 opened the SAK device");
		else
			HELD("sak_unprivileged_open");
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

	child = fork();
	if (child == 0) {
		memset(&peer, 0, sizeof(peer));
		peer.pidfd = pidfd_of(getppid());
		peer.reserved = 1;
		if (ioctl(way_fd, WAY_IOC_PEER, &peer) == 0 || errno != EINVAL)
			_exit(1);
		_exit(0);
	}
	rc = child_exit(child);
	if (rc == 0)
		HELD("peer_reserved");
	else
		FINDING("S3", "peer_reserved", "accepted a nonzero reserved field");

	/* The principal survives a setuid exec: query an agent's helper. */
	{
		pid_t c = fork();
		struct way_principal q;

		if (c == 0) {
			if (become_uid(1440) < 0)
				_exit(9);
			if (mint_agent(WAY_RIGHT_CONSENT_ISSUE) < 0)
				_exit(8);
			execl(SETUID_HELPER, "redteam-setuid", "sleeper", NULL);
			_exit(8);
		}
		msleep(300);
		memset(&peer, 0, sizeof(peer));
		peer.pidfd = pidfd_of(c);
		if (peer.pidfd >= 0) {
			if (ioctl(way_fd, WAY_IOC_PEER, &peer) == 0) {
				if (peer.principal.flags & WAY_PRINCIPAL_AGENT)
					HELD("peer_agent_survives_exec", "id=%llu",
					     (unsigned long long)peer.principal.id);
				else
					FINDING("S2", "peer_agent_survives_exec", "agent flag lost across exec");
			} else {
				NOTRUN("peer_agent_survives_exec", "ioctl errno=%d", errno);
			}
			close(peer.pidfd);
		}
		(void)q;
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
	int way_splats = 0;

	if (fd < 0) {
		NOTRUN("kmsg_scan", "no /dev/kmsg");
		return;
	}
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);
		char *text;

		if (n <= 0)
			break;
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
	else
		HELD("way_kernel_warnings", "none");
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
