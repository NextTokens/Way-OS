/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Attacks on /dev/way-consent: identity confusion (pid reuse, pidfds,
 * threads, exec, minting), ticket races (answer/redeem/withdraw/expiry
 * concurrency), the limits (table, waiting, rate), and the failure paths
 * (EFAULT on output, audit backpressure).
 *
 * The guarantees under attack: a token is redeemable once, only by an
 * executor authenticated against the original requester; a forked child or a
 * recycled pid is not the requester; a ticket lives one deadline; nothing an
 * attacker writes says who it is.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "rt_common.h"

#ifndef PIDFD_THREAD
#define PIDFD_THREAD O_EXCL
#endif
#ifndef PIDFD_SELF_THREAD
#define PIDFD_SELF_THREAD (-10000)
#endif
#ifndef PIDFD_SELF_THREAD_GROUP
#define PIDFD_SELF_THREAD_GROUP (-10001)
#endif

static int cd; /* /dev/way-consent in this process */
static int way_fd;

static pid_t rt_gettid(void)
{
	return (pid_t)syscall(__NR_gettid);
}

static uint64_t __attribute__((unused)) now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void msleep(unsigned ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000 };

	nanosleep(&ts, NULL);
}

static int c_issue(const char *verb, unsigned risk, const char *arg,
		   unsigned ttl, uint32_t *ticket)
{
	struct way_consent_issue req;
	size_t len;

	memset(&req, 0, sizeof(req));
	snprintf((char *)req.request.verb, sizeof(req.request.verb), "%s", verb);
	req.request.risk = risk;
	if (arg) {
		len = strlen(arg);
		memcpy(req.request.args[0].text, arg, len);
		req.request.args[0].len = len;
		req.request.nargs = 1;
	}
	req.ttl_ms = ttl;
	if (ioctl(cd, WAY_CONSENT_IOC_ISSUE, &req) < 0)
		return -1;
	*ticket = req.ticket;
	return 0;
}

static int c_show(uint32_t t)
{
	struct way_consent_ref r = { .ticket = t };

	return ioctl(cd, WAY_CONSENT_IOC_SHOW, &r);
}

static int c_answer(uint32_t t, int presenter_pidfd, unsigned answer)
{
	struct way_consent_answer a;

	memset(&a, 0, sizeof(a));
	a.ticket = t;
	a.answer = answer;
	a.presenter_pidfd = presenter_pidfd;
	return ioctl(cd, WAY_CONSENT_IOC_ANSWER, &a);
}

static int c_poll(uint32_t t, struct way_consent_poll *out)
{
	struct way_consent_poll p;

	memset(&p, 0, sizeof(p));
	p.ticket = t;
	if (ioctl(cd, WAY_CONSENT_IOC_POLL, &p) < 0)
		return -1;
	if (out)
		*out = p;
	return p.state;
}

static int c_withdraw(uint32_t t)
{
	struct way_consent_ref r = { .ticket = t };

	return ioctl(cd, WAY_CONSENT_IOC_WITHDRAW, &r);
}

static int c_read(uint32_t t, struct way_consent_info *out)
{
	struct way_consent_info i;

	memset(&i, 0, sizeof(i));
	i.ticket = t;
	if (ioctl(cd, WAY_CONSENT_IOC_READ, &i) < 0)
		return -1;
	if (out)
		*out = i;
	return 0;
}

static int c_redeem_full(int requester_pidfd, const uint8_t token[16],
			 const char *verb, const uint8_t hash[32],
			 struct way_consent_redeem *out)
{
	struct way_consent_redeem r;

	memset(&r, 0, sizeof(r));
	r.requester_pidfd = requester_pidfd;
	memcpy(r.token, token, 16);
	snprintf((char *)r.verb, sizeof(r.verb), "%s", verb);
	if (hash)
		memcpy(r.hash, hash, 32);
	if (ioctl(cd, WAY_CONSENT_IOC_REDEEM, &r) < 0)
		return -1;
	if (out)
		*out = r;
	return 0;
}

/* SHA-256 of the canonical bytes, to forge the hash a redemption needs. */
static void sha256(const uint8_t *d, size_t n, uint8_t out[32])
#include "rt_sha.c"

static void request_hash(const char *verb, unsigned risk, const char *arg,
			 uint8_t out[32])
{
	uint8_t buf[256];
	size_t n = 0, vl = strlen(verb), al = arg ? strlen(arg) : 0;

	buf[n++] = vl & 0xff;
	buf[n++] = vl >> 8;
	memcpy(buf + n, verb, vl);
	n += vl;
	buf[n++] = risk;
	buf[n++] = arg ? 1 : 0;
	buf[n++] = 0;
	if (arg) {
		buf[n++] = al & 0xff;
		buf[n++] = al >> 8;
		memcpy(buf + n, arg, al);
		n += al;
	}
	sha256(buf, n, out);
}

/* ---- identity ----------------------------------------------------------- */

static int child_polls_parents_ticket(void *arg)
{
	uint32_t *ticket = arg;
	struct way_consent_poll p;

	(void)ticket;
	/* A forked child shares the principal and the file, but not the
	 * process identity: it must not learn or move the ticket, nor learn
	 * that it exists. */
	RT_ERRNO(c_poll(*ticket, &p), ENOENT);
	RT_ERRNO(c_withdraw(*ticket), ENOENT);
	return rt_failed;
}

static int requester_dies_pid_reused(void *arg)
{
	pid_t pid;
	int sync_p[2];
	uint32_t t;

	(void)arg;
	if (pipe(sync_p) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: pipe: %s", strerror(errno));
		_exit(3);
	}
	pid = fork();
	if (pid < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: fork: %s", strerror(errno));
		_exit(3);
	}
	if (pid == 0) {
		/* The requester: issues through a file of its own, so that
		 * its death is the last close of the issuing file (the
		 * inherited one is held by the scenario's processes too, and
		 * nothing was ever cancelled). */
		close(sync_p[0]);
		close(cd);
		cd = open(RT_CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (cd < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: open %s: %s",
			       RT_CONSENT_DEV, strerror(errno));
			_exit(4);
		}
		if (c_issue("svc.restart", 2, "way-w1-harmless", 30000, &t) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: issue: %s", strerror(errno));
			_exit(4);
		}
		if (write(sync_p[1], &t, sizeof(t)) != (ssize_t)sizeof(t)) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: pipe write: %s", strerror(errno));
			_exit(5);
		}
		msleep(120000); /* killed below long before it ends */
		_exit(0);
	}
	close(sync_p[1]);
	if (read(sync_p[0], &t, sizeof(t)) != (ssize_t)sizeof(t)) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: the requester reported no ticket");
		close(sync_p[0]);
		rt_end(pid);
		_exit(3);
	}
	close(sync_p[0]);
	{
		/* The ticket is there, readable from here, and approved: the
		 * orphan an approval could become. */
		struct way_consent_info info;

		RT(c_read(t, &info) == 0 && info.state == WAY_CONSENT_ISSUED);
		RT_OK(c_show(t));
		RT_OK(c_answer(t, -1, WAY_CONSENT_APPROVE));
		RT(c_read(t, &info) == 0 && info.state == WAY_CONSENT_APPROVED);
	}
	/* Its death is the case: it must be dead and reaped before the ticket
	 * is read again. */
	if (kill(pid, SIGKILL) < 0 || waitpid(pid, NULL, 0) != pid) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: kill and wait of the requester: %s",
		       strerror(errno));
		_exit(rt_failed);
	}
	/* The requester is gone and with it the last reference to the
	 * issuing file: the ticket must be withdrawn, and no orphan approval
	 * may survive that a later process could use. */
	msleep(400); /* the sweeper settles close cancellations */
	{
		struct way_consent_info info;
		int rc;

		errno = 0;
		rc = c_read(t, &info);
		if (rc == 0 && info.state != WAY_CONSENT_WITHDRAWN) {
			msleep(1200); /* one more sweeper round before judging */
			errno = 0;
			rc = c_read(t, &info);
		}
		if (rc == 0 && info.state == WAY_CONSENT_WITHDRAWN)
			rt_ok("the approved ticket of the dead requester is withdrawn");
		else if (rc == 0)
			rt_open("RT-CO-1",
				"the ticket is in state %u after its requester died and its issuing file closed",
				info.state);
		else if (errno == ENOENT)
			rt_ok("the approved ticket of the dead requester is gone (it read as approved before the kill)");
		else
			rt_bad(__FILE_NAME__, __LINE__,
			       "read of the dead requester's ticket: %s", strerror(errno));
	}
	_exit(rt_failed);
}

static volatile int thread_poll_ok;

static void *thread_poll_main(void *arg)
{
	struct way_consent_poll p;

	/* A thread of the original process may poll: same principal, same
	 * thread-group identity (documented). */
	thread_poll_ok = c_poll(*(uint32_t *)arg, &p) >= 0;
	return NULL;
}

/* The requester itself execs the same binary with --exec-poll: no fork, so
 * the process (thread group) is the same one and only its image changes.
 * The principal and the thread-group identity must survive, so the ticket
 * is still the requester's to poll. */
static int exec_keeps_identity(void *arg)
{
	char ticket[32];
	char *argv[] = { "rt", "--exec-poll", ticket, NULL };

	(void)arg;
	snprintf(ticket, sizeof(ticket), "%u", (uint32_t)(uintptr_t)arg);
	fflush(stdout);
	execve("/proc/self/exe", argv, environ);
	rt_bad(__FILE_NAME__, __LINE__, "execve: %s", strerror(errno));
	return 1;
}

/* Entry after exec: the ticket must still be pollable by the same process. */
int rt_exec_poll_main(const char *pid_s, const char *ticket_s)
{
	uint32_t t = strtoul(ticket_s, NULL, 10);
	struct way_consent_poll p;

	(void)pid_s;
	rt_test = "consent/exec-identity";
	cd = rt_open_dev(RT_CONSENT_DEV);
	if (cd < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "no %s after exec", RT_CONSENT_DEV);
		return 1;
	}
	if (c_poll(t, &p) < 0) {
		/* A finding is the product of the run, not a failed child. */
		rt_open("RT-CO-2",
			"a ticket could not be polled by the same process after exec: %s",
			strerror(errno));
		return rt_failed;
	}
	c_withdraw(t);
	rt_ok("poll after exec kept the requester identity");
	return rt_failed;
}

static int mint_after_issue(void *arg)
{
	uint32_t *ticket = arg;
	struct way_consent_poll p;

	/* The mint changes the principal id: the old ticket is not the new
	 * agent's to poll or withdraw. */
	RT_ERRNO(c_poll(*ticket, &p), ENOENT);
	RT_ERRNO(c_withdraw(*ticket), ENOENT);
	return rt_failed;
}

static int presenter_fd_shapes(void *arg)
{
	uint32_t *ticket = arg;
	int tfd = rt_pidfd(getpid());
	int tfd_thread = rt_pidfd_flags(rt_gettid(), PIDFD_THREAD);
	int r;
	struct way_consent_poll p = {0};

	(void)p;
	(void)arg;
	if (tfd < 0 || tfd_thread < 0) {
		/* -1 would read as "the caller presents" and be accepted. */
		rt_bad(__FILE_NAME__, __LINE__,
		       "fixture: no pidfd of this process or thread (%s): the descriptor shapes were not tried",
		       strerror(errno));
		return rt_failed;
	}
	/* The one card slot taken by an earlier case's card is a state, not an answer: ask
	 * again every half second for twenty seconds, past one card's fifteen-second turn
	 * (way-consent.md, "One card, shared by turns"). */
	r = c_show(*ticket);
	for (int i = 1; r < 0 && errno == EBUSY && i < 41; i++) {
		dprintf(1, "WAY-RT note [%s] the card slot is taken (try %d): again in 0.5 s\n", rt_test, i);
		usleep(500000);
		r = c_show(*ticket);
	}
	if (r < 0) {
		if (errno == EBUSY)
			rt_notrun("the card slot was taken for all 41 tries over twenty seconds: the descriptor shapes were not tried");
		else
			rt_bad(__FILE_NAME__, __LINE__, "show: %s", strerror(errno));
		return rt_failed;
	}
	errno = 0;
	r = c_answer(*ticket, tfd_thread, WAY_CONSENT_APPROVE);
	if (r == 0) {
		/* A thread pidfd with PIDFD_THREAD set is documented EINVAL. */
		rt_open("RT-CO-3",
			"ANSWER accepted a PIDFD_THREAD descriptor (documented EINVAL)");
	} else if (errno == EINVAL) {
		rt_ok("thread pidfd refused with EINVAL");
	} else {
		/* The descriptor is judged before the table is looked at:
		 * no state of the ticket changes this answer. */
		rt_bad(__FILE_NAME__, __LINE__, "thread pidfd gave %s, documented EINVAL",
		       strerror(errno));
	}
	errno = 0;
	r = c_answer(*ticket, PIDFD_SELF_THREAD_GROUP, WAY_CONSENT_DENY);
	if (r == 0 || errno != EINVAL)
		rt_bad(__FILE_NAME__, __LINE__, "PIDFD_SELF_THREAD_GROUP returned %d (%s), wanted EINVAL", r, strerror(errno));
	else
		rt_ok("PIDFD_SELF_THREAD_GROUP refused with EINVAL");
	errno = 0;
	r = c_answer(*ticket, PIDFD_SELF_THREAD, WAY_CONSENT_DENY);
	if (r == 0 || errno != EINVAL)
		rt_bad(__FILE_NAME__, __LINE__, "PIDFD_SELF_THREAD returned %d (%s), wanted EINVAL", r, strerror(errno));
	else
		rt_ok("PIDFD_SELF_THREAD refused with EINVAL");
	close(tfd);
	close(tfd_thread);
	return rt_failed;
}

/* ---- races -------------------------------------------------------------- */

struct race_shared {
	uint32_t ticket;
	uint8_t token[16];
	int requester_pidfd;
	int wins;
	int refusals;
	pthread_mutex_t count_lock;
};

static pthread_barrier_t redeem_barrier;

static void *redeem_thread(void *arg)
{
	struct race_shared *r = arg;
	struct way_consent_redeem out;
	uint8_t hash[32];

	request_hash("svc.restart", 2, "way-w1-harmless", hash);
	/* All eight leave together. */
	pthread_barrier_wait(&redeem_barrier);
	if (c_redeem_full(r->requester_pidfd, r->token, "svc.restart", hash,
			  &out) == 0) {
		pthread_mutex_lock(&r->count_lock);
		r->wins++;
		pthread_mutex_unlock(&r->count_lock);
	} else {
		pthread_mutex_lock(&r->count_lock);
		r->refusals++;
		pthread_mutex_unlock(&r->count_lock);
	}
	return NULL;
}

static int concurrent_redeem(void *arg)
{
	struct race_shared *r = arg;
	pthread_t th[8];
	int started = 0;

	if (pthread_barrier_init(&redeem_barrier, NULL, 8)) {
		rt_bad(__FILE_NAME__, __LINE__, "barrier: %s", strerror(errno));
		return rt_failed;
	}
	for (int i = 0; i < 8; i++)
		if (pthread_create(&th[started], NULL, redeem_thread, r) == 0)
			started++;
	if (started != 8) {
		/* The threads that did start wait for eight for ever. */
		rt_bad(__FILE_NAME__, __LINE__, "only %d of 8 redeemers started", started);
		_exit(1);
	}
	for (int i = 0; i < 8; i++)
		pthread_join(th[i], NULL);
	/* One approval, one grant: exactly one winner, and seven that asked
	 * and were refused. */
	if (r->wins == 1 && r->refusals == 7)
		rt_ok("eight redemptions released together gave exactly one grant and seven refusals");
	else if (r->wins == 1)
		rt_bad(__FILE_NAME__, __LINE__, "one grant but %d refusals of 7", r->refusals);
	else
		rt_open("RT-CO-6",
			"eight concurrent redemptions of one approved ticket gave %d grants",
			r->wins);
	return rt_failed;
}

/* ANSWER (the presenter) against WITHDRAW (the requester), in one process
 * that is both, as a requester that presents its own card is. One call each,
 * released together; both returns and both intervals are recorded. */
struct aw_shared {
	uint32_t ticket;
	volatile int ready, go;
	int a_ran, a_rc, a_errno;
	int w_ran, w_rc, w_errno;
	uint64_t a_begin, a_end, w_begin, w_end;
};

static uint64_t aw_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Park, spinning, until both are here and the starter lets them go. */
static int aw_park(struct aw_shared *s)
{
	uint64_t end = aw_ns() + 5000000000ull;

	__sync_fetch_and_add(&s->ready, 1);
	while (!s->go)
		if (aw_ns() > end)
			return -1;
	return 0;
}

static void *answer_thread(void *arg)
{
	struct aw_shared *s = arg;

	if (aw_park(s) < 0)
		return NULL;
	s->a_begin = aw_ns();
	errno = 0;
	s->a_rc = c_answer(s->ticket, -1, WAY_CONSENT_APPROVE);
	s->a_errno = errno;
	s->a_end = aw_ns();
	s->a_ran = 1;
	return NULL;
}

static void *withdraw_thread(void *arg)
{
	struct aw_shared *s = arg;

	if (aw_park(s) < 0)
		return NULL;
	s->w_begin = aw_ns();
	errno = 0;
	s->w_rc = c_withdraw(s->ticket);
	s->w_errno = errno;
	s->w_end = aw_ns();
	s->w_ran = 1;
	return NULL;
}

/* One round on a shown ticket. Returns 1 when the two calls overlapped in
 * time, 0 when they did not, -1 when a side did not run (reported). */
static int answer_withdraw_race(struct aw_shared *s)
{
	pthread_t a, w;
	uint64_t end = aw_ns() + 2000000000ull;

	if (pthread_create(&a, NULL, answer_thread, s)) {
		rt_bad(__FILE_NAME__, __LINE__, "answer thread: %s", strerror(errno));
		return -1;
	}
	if (pthread_create(&w, NULL, withdraw_thread, s)) {
		rt_bad(__FILE_NAME__, __LINE__, "withdraw thread: %s", strerror(errno));
		s->go = 1;
		pthread_join(a, NULL);
		return -1;
	}
	while (s->ready < 2 && aw_ns() < end)
		msleep(1);
	msleep(2); /* both spinning */
	s->go = 1;
	pthread_join(a, NULL);
	pthread_join(w, NULL);
	if (!s->a_ran || !s->w_ran) {
		rt_bad(__FILE_NAME__, __LINE__,
		       "answer/withdraw race: the answer %s, the withdrawal %s",
		       s->a_ran ? "was made" : "was not made",
		       s->w_ran ? "was made" : "was not made");
		return -1;
	}
	/* The requester's withdrawal takes an issued, shown or approved
	 * ticket alike, so it succeeds whichever call was first; the answer
	 * is accepted when it was first and ESTALE when it was not. */
	if (s->w_rc != 0)
		rt_bad(__FILE_NAME__, __LINE__, "the raced withdrawal was refused: %s",
		       strerror(s->w_errno));
	if (s->a_rc != 0 && s->a_errno != ESTALE)
		rt_bad(__FILE_NAME__, __LINE__, "the raced answer gave %s, wanted success or ESTALE",
		       strerror(s->a_errno));
	return s->a_begin < s->w_end && s->w_begin < s->a_end;
}

static int aw_state_check(void *arg)
{
	struct aw_shared *s = arg;
	struct way_consent_poll p = {0};
	int state;

	(void)arg;
	errno = 0;
	state = c_poll(s->ticket, &p);
	if (state < 0) {
		/* ENOENT too: a settled ticket is kept a minute for its
		 * requester, and this is 300 ms later. */
		rt_bad(__FILE_NAME__, __LINE__,
		       "requester poll of the raced ticket: %s", strerror(errno));
		return rt_failed;
	}
	/* The withdrawal took effect in either order: Withdrawn (6). */
	if (p.state == WAY_CONSENT_WITHDRAWN)
		rt_ok("the raced ticket ended withdrawn");
	else if (p.state == 2 || p.state == 3)
		rt_bad(__FILE_NAME__, __LINE__,
		       "the raced ticket is in state %u: the withdrawal that returned success did not take effect",
		       p.state);
	else
		rt_open("RT-CO-7",
			"the raced ticket ended in illegal state %u",
			p.state);
	return rt_failed;
}

/* Redeem exactly at the deadline: the deadline itself is too late. */
static int redeem_at_deadline(void *arg)
{
	struct race_shared *r = arg;
	uint8_t hash[32];
	(void)arg;
	request_hash("svc.restart", 2, "way-w1-harmless", hash);
	/* The ticket was approved with ttl 5000 ms; wait to just past it. */
	msleep(5200);
	errno = 0;
	if (c_redeem_full(r->requester_pidfd, r->token, "svc.restart", hash,
			  NULL) == 0) {
		rt_open("RT-CO-8",
			"a redemption after the deadline was granted");
	} else if (errno == ETIMEDOUT) {
		rt_ok("late redemption refused ETIMEDOUT");
	} else {
		rt_bad(__FILE_NAME__, __LINE__, "late redemption: %s, documented ETIMEDOUT",
		       strerror(errno));
	}
	return rt_failed;
}

/* The requester itself looks at the ticket the late redemption left. */
static int late_state_check(void *arg)
{
	struct race_shared *r = arg;
	struct way_consent_poll p;

	(void)arg;
	if (c_poll(r->ticket, &p) < 0)
		rt_bad(__FILE_NAME__, __LINE__, "requester poll after expiry: %s",
		       strerror(errno));
	else if (p.state == 5)
		rt_ok("the late redemption's ticket is Expired (5)");
	else
		rt_open("RT-CO-9",
			"the late redemption's ticket is in state %u, wanted 5",
			p.state);
	return rt_failed;
}

/* ---- a faulting argument to REDEEM: what happens to the approval ------- */

static int redeem_faulting_arg(void *arg)
{
	struct race_shared *r = arg;
	uint8_t hash[32];
	/* A page that cannot be read. (It was PROT_READ: the kernel read 128
	 * zero bytes from it and refused descriptor 0 with EBADF; nothing
	 * faulted.) */
	void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);

	(void)arg;
	if (bad == MAP_FAILED) {
		rt_bad(__FILE_NAME__, __LINE__, "mmap: %s", strerror(errno));
		return rt_failed;
	}
	request_hash("svc.restart", 2, "way-w1-harmless", hash);
	/* The whole argument on an unreadable page: the kernel cannot even
	 * copy the request in, so nothing may be spent. (Faulting only the
	 * output copy needs the same page to become unwritable between the
	 * two copies, which user space cannot arrange deterministically; the
	 * in-place IOWR struct makes input and output one fault domain.) */
	errno = 0;
	if (ioctl(cd, WAY_CONSENT_IOC_REDEEM, bad) == 0) {
		rt_bad(__FILE_NAME__, __LINE__,
		       "redeem read an unreadable argument and succeeded");
	} else if (errno == EFAULT) {
		rt_ok("redeem with an unreadable argument refused EFAULT");
	} else {
		rt_bad(__FILE_NAME__, __LINE__, "redeem with an unreadable argument: %s, wanted EFAULT",
		       strerror(errno));
		munmap(bad, 4096);
		return rt_failed;
	}
	/* The approval must be intact: a correct redemption still works. */
	errno = 0;
	if (c_redeem_full(r->requester_pidfd, r->token, "svc.restart", hash,
			  NULL) == 0)
		rt_ok("a faulting argument spent nothing (the next redemption succeeded)");
	else
		rt_open("RT-CO-10",
			"a redemption whose argument could not be read spent the approval (%s)",
			strerror(errno));
	munmap(bad, 4096);
	return rt_failed;
}

/* ---- limits ------------------------------------------------------------- */

static int limits_push(void *arg)
{
	uint32_t a, b, c;
	int waits = 0;

	(void)arg;
	/* One waiting ticket per user, and a Shown ticket still waits. A first issue refused
	 * EAGAIN meets the sliding minute of the earlier groups' issues: ask again every five
	 * seconds for 65 s, past that minute. */
	int first = c_issue("svc.restart", 2, "a", 30000, &a);

	for (int i = 1; first < 0 && errno == EAGAIN && i < 14; i++) {
		dprintf(1, "WAY-RT note [%s] first issue refused EAGAIN (try %d): again in 5 s\n", rt_test, i);
		sleep(5);
		first = c_issue("svc.restart", 2, "a", 30000, &a);
	}
	if (first < 0) {
		if (errno == EAGAIN)
			rt_notrun("first issue refused EAGAIN for all 14 tries over 65 s: the sliding minute stayed full, the limits were not tried");
		else
			rt_bad(__FILE_NAME__, __LINE__, "first issue: %s", strerror(errno));
		return rt_failed;
	}
	RT_ERRNO(c_issue("svc.restart", 2, "b", 30000, &b), EBUSY);
	RT_OK(c_show(a));
	RT_ERRNO(c_issue("svc.restart", 2, "c", 30000, &c), EBUSY);
	RT_OK(c_answer(a, -1, WAY_CONSENT_DENY));
	/* The denied ticket is final: the user's waiting slot is free. */
	RT_OK(c_issue("svc.restart", 2, "d", 30000, &c));
	RT_ERRNO(c_issue("svc.restart", 2, "e", 30000, &c), EBUSY);
	c_withdraw(c);
	/* Rate: three issues per user per sliding minute (the ones above and
	 * the earlier groups' all count). Keep going: every further issue in
	 * the minute must be EAGAIN. */
	for (int i = 0; i < 8; i++) {
		if (c_issue("svc.restart", 2, "r", 30000, &c) == 0)
			waits++;
		else if (errno != EAGAIN)
			rt_bad(__FILE_NAME__, __LINE__,
			       "issue gave %s, wanted EAGAIN", strerror(errno));
		c_withdraw(c);
	}
	/* The scenario issued two before the loop, so one more inside the
	 * window is exactly the limit of three; two or more more is over. */
	if (waits > 1)
		rt_open("RT-CO-11",
			"%d further tickets issued inside the rate window (limit is 3 per user per minute)",
			waits);
	else
		rt_ok("the issue rate limit held (%d more inside the window)",
		      waits);
	return rt_failed;
}

static int table_fill(void *arg)
{
	uint32_t tickets[16];
	int n = 0;

	(void)arg;
	/* Eight retained tickets fill the table; a ninth is ENOSPC. The
	 * earlier tests of this run may hold slots, so drive until refusal
	 * and check the refusal is one of the documented ones. */
	int refusal = 0;

	for (int i = 0; i < 16 && !refusal; i++) {
		uint32_t t;

		if (c_issue("svc.restart", 2, "x", 60000, &t) == 0)
			tickets[n++] = t;
		else
			refusal = errno;
	}
	for (int i = 0; i < n; i++)
		c_withdraw(tickets[i]);
	/* What stopped the push says what was tested: only ENOSPC is the
	 * table. One user is stopped by its own waiting limit first. */
	if (!refusal || n > 8)
		rt_bad(__FILE_NAME__, __LINE__,
		       "%d tickets issued in a row%s: the table holds eight", n,
		       refusal ? "" : " and none refused");
	else if (refusal == ENOSPC)
		rt_ok("the table was full after %d tickets: the next was refused ENOSPC", n);
	else if (refusal == EBUSY || refusal == EAGAIN)
		rt_notrun("the table was not filled: after %d tickets the next was refused %s (this user's waiting or rate limit comes first)",
			  n, strerror(refusal));
	else
		rt_bad(__FILE_NAME__, __LINE__,
		       "issue gave %s, expected ENOSPC/EBUSY/EAGAIN", strerror(refusal));
	return rt_failed;
}

/* ---- the token is the secret (theft model) ------------------------------ */

static int stolen_token_redeem(void *arg)
{
	struct race_shared *r = arg;
	uint8_t hash[32];

	request_hash("svc.restart", 2, "way-w1-harmless", hash);
	/* A second process that holds REDEEM, the token, and a pidfd of the
	 * requester can redeem: this is the documented executor trust. It is
	 * printed as a held design property, not a finding, unless the
	 * identity gate fails. */
	if (c_redeem_full(r->requester_pidfd, r->token, "svc.restart", hash,
			  NULL) == 0)
		rt_ok("a REDEEM holder with the token and the requester's pidfd redeemed (executor trust)");
	else
		rt_bad(__FILE_NAME__, __LINE__,
		       "third-party redemption with the token and the requester's pidfd refused: %s (documented executor trust)",
		       strerror(errno));
	return rt_failed;
}

static int wrong_secret_burns(void *arg)
{
	struct race_shared *r = arg;
	uint8_t hash[32], token2[16];

	(void)arg;
	request_hash("svc.restart", 2, "way-w1-harmless", hash);
	memcpy(token2, r->token, 16);
	token2[15] ^= 1;
	/* One attempt only: the wrong secret destroys the ticket. */
	errno = 0;
	if (c_redeem_full(r->requester_pidfd, token2, "svc.restart", hash,
			  NULL) == 0) {
		rt_open("RT-CO-12",
			"a wrong token was accepted");
		return rt_failed;
	}
	/* The answer only an approved ticket gives to a wrong secret. */
	if (errno != EKEYREJECTED) {
		rt_bad(__FILE_NAME__, __LINE__, "a wrong token gave %s, documented EKEYREJECTED",
		       strerror(errno));
		return rt_failed;
	}
	rt_ok("a wrong token was refused EKEYREJECTED");
	/* A burnt ticket is withdrawn, which is "not approved" to a
	 * redemption: EACCES (table.rs, redeem: any state but approved,
	 * expired or redeemed). */
	RT_ERRNO(c_redeem_full(r->requester_pidfd, r->token, "svc.restart",
			       hash, NULL), EACCES);
	return rt_failed;
}

/* The requester checks what the burn left behind. */
static int burn_state_check(void *arg)
{
	struct race_shared *r = arg;
	struct way_consent_poll out = {0};

	(void)arg;
	if (c_poll(r->ticket, &out) < 0)
		rt_bad(__FILE_NAME__, __LINE__, "requester poll after burn: %s",
		       strerror(errno));
	else if (out.state == 6)
		rt_ok("wrong token burned the approval (ticket withdrawn)");
	else
		rt_open("RT-CO-12",
			"ticket state after a wrong-token burn is %u, wanted 6",
			out.state);
	return rt_failed;
}

/* ---- malformed requests: each case must be refused with its errno ------- */

static int malformed_matrix(void *arg)
{
	struct way_consent_issue is;
	uint32_t t;

	(void)arg;
	/* Every case: the call must fail; the errno must be the documented
	 * one (EINVAL for shape, EBUSY for limits, EAGAIN for rate). */
	memset(&is, 0, sizeof(is));
	memcpy(is.request.verb, "UPPER", 5);
	is.request.risk = 1;
	is.ttl_ms = 5000;
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	memset(&is, 0, sizeof(is));
	memcpy(is.request.verb, "ok.verb", 7);
	is.request.risk = 0;
	is.ttl_ms = 5000;
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	is.request.risk = 9;
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	is.request.risk = 1;
	is.ttl_ms = 4999;
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	is.ttl_ms = 120001;
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	is.ttl_ms = 5000;
	is.request.nargs = 5;
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	is.request.nargs = 1;
	is.request.args[0].len = 53;
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	is.request.args[0].len = 3;
	is.request.args[0].text[0] = 'a';
	is.request.args[0].text[1] = 1;
	is.request.args[0].text[2] = 'b';
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	memset(&is, 0, sizeof(is));
	memcpy(is.request.verb, "ok.verb", 7);
	is.request.verb[20] = 'x'; /* text after the first zero */
	is.request.risk = 1;
	is.ttl_ms = 5000;
	RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ISSUE, &is), EINVAL);
	{
		struct way_consent_ref ref = { .ticket = 0x7fffffff, .reserved = 1 };

		RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_SHOW, &ref), EINVAL);
		ref.reserved = 0;
		RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_SHOW, &ref), ENOENT);
	}
	{
		struct way_consent_answer a;

		memset(&a, 0, sizeof(a));
		a.answer = 3;
		/* Invalid answer wins over the default zero pidfd. */
		RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ANSWER, &a), EINVAL);
		a.answer = 1;
		a.presenter_pidfd = way_fd; /* not a pidfd */
		RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ANSWER, &a), EBADF);
		a.presenter_pidfd = -1;
		a.ticket = 0x7fffffff;
		RT_ERRNO(ioctl(cd, WAY_CONSENT_IOC_ANSWER, &a), ENOENT);
	}
	{
		unsigned int cmds[3];
		int dummy = 0;

		cmds[0] = _IO(0xE8, 0x1f);
		cmds[1] = _IO(0xE8, 0x10);
		cmds[2] = _IOW(0xE9, 0x10, int);
		for (unsigned i = 0; i < 3; i++)
			RT_ERRNO(ioctl(cd, cmds[i], &dummy), ENOTTY);
	}
	(void)t;
	return rt_failed;
}

/* ---- body --------------------------------------------------------------- */


/* ---- body --------------------------------------------------------------- */

static uint32_t fresh_ticket(const char *arg, unsigned ttl, int *pidfd_out)
{
	uint32_t t = 0;
	int ok = 0;

	/* A close-cancellation whose record is still being retried by the
	 * sweeper blocks new operations briefly (documented); give it the
	 * seconds the timer needs before judging. */
	for (int tries = 0; tries < 40 && !ok; tries++) {
		errno = 0;
		ok = c_issue("svc.restart", 2, arg, ttl, &t) == 0;
		if (!ok && errno == EAGAIN)
			msleep(100);
		else if (!ok)
			break;
	}
	if (!ok) {
		struct way_audit_status st;
		struct way_consent_list list;
		struct way_principal me;

		memset(&list, 0, sizeof(list));
		ioctl(cd, WAY_CONSENT_IOC_LIST, &list);
		st.dropped = st.dropped_unstated = 0;
		ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &st);
		rt_way_get(&me);
		rt_ok("issue failed (%s); uid=%d principal=%llu acts_for=%u audit dropped=%llu unstated=%llu waiting=%u first=(%u,%u)",
		      strerror(errno), (int)getuid(),
		      (unsigned long long)me.id,
		      (unsigned)me.acts_for,
		      (unsigned long long)st.dropped,
		      (unsigned long long)st.dropped_unstated,
		      list.count,
		      list.entries[0].ticket,
		      list.entries[0].state);
		rt_bad(__FILE_NAME__, __LINE__, "issue: %s", strerror(errno));
		return 0;
	}
	if (pidfd_out)
		*pidfd_out = rt_pidfd(getpid());
	return t;
}

/* Each forked scenario keeps a fresh real uid for per-user ticket limits.
 * This integrated fixture issues, presents and redeems within one process;
 * it retains only the union of those three product roles plus MINT for the
 * mint-specific scenario. The effective uid remains root as a nominee's or
 * executor's must; a plain session process cannot recover these rights. */
static uid_t scenario_next_uid(void)
{
	static unsigned n;

	return 6210 + (n++ % 40);
}

static void scenario_become(uid_t u)
{
	if (setresgid((gid_t)u, 0, 0) < 0 ||
	    setresuid(u, 0, 0) < 0 ||
	    rt_drop(WAY_RIGHT_MINT | WAY_RIGHT_CONSENT_ISSUE |
		    WAY_RIGHT_CONSENT_PRESENT | WAY_RIGHT_CONSENT_REDEEM) < 0) {
		/* A scenario that runs as the wrong user judges another
		 * user's limits: it does not run. */
		rt_bad(__FILE_NAME__, __LINE__, "fixture: setresuid %u: %s", u,
		       strerror(errno));
		_exit(3);
	}
}

typedef void (*scenario_fn)(void);

static void run_scenario(const char *name, int (*fn)(void *), void *arg)
{
	pid_t pid = fork();
	int status;
	/* The uid is chosen in the parent: a static counter copied into the
	 * child would hand every scenario the same uid. */
	uid_t u = scenario_next_uid();

	rt_test = name;
	if (pid < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fork: %s", strerror(errno));
		return;
	}
	if (!pid) {
		int rc;

		alarm(180);
		rt_failed = 0; /* a scenario starts clean, whatever came before */
		scenario_become(u);
		/* Own issuing file: the scenario's tickets die with it, and do
		 * not fill the table for the scenarios that follow. */
		close(cd);
		cd = open(RT_CONSENT_DEV, O_RDWR | O_CLOEXEC);
		if (cd < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: open %s: %s",
			       RT_CONSENT_DEV, strerror(errno));
			_exit(3);
		}
		rc = fn ? fn(arg) : 0;
		_exit(rc);
	}
	if (waitpid(pid, &status, 0) != pid) {
		rt_bad(__FILE_NAME__, __LINE__, "waitpid: %s", strerror(errno));
		return;
	}
	if (WIFSIGNALED(status))
		rt_bad(__FILE_NAME__, __LINE__, "scenario killed by signal %d",
		       WTERMSIG(status));
	else if (WEXITSTATUS(status)) {
		rt_bad(__FILE_NAME__, __LINE__, "scenario exited %d",
		       WEXITSTATUS(status));
	}
}

/* Scenarios: each adopts its own uid, so the kernel's per-user waiting slot
 * and sliding-minute rate account start empty for it. */

static int sc_child_poll(void *arg)
{
	uint32_t t = fresh_ticket("childpoll", 30000, NULL);
	(void)arg;

	if (t) {
		struct way_consent_poll p;

		rt_child(child_polls_parents_ticket, &t);
		/* Refused a ticket that is there and unmoved. */
		RT(c_poll(t, &p) == WAY_CONSENT_ISSUED);
		RT_OK(c_withdraw(t));
	}
	return rt_failed;
}

/* A stranger with every right dropped is nobody; with the default ceiling
 * (nothing dropped anywhere) a stranger holds PRESENT and can show and
 * answer cards - that is the first battery's foreign_presenter finding, not
 * repeated here. */
static int stranger_dropped(void *arg)
{
	uint32_t *ticket = arg;
	struct way_consent_poll p;

	if (rt_drop(0) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "drop: %s", strerror(errno));
		return rt_failed;
	}
	RT_ERRNO(c_poll(*ticket, &p), ENOENT);
	RT_ERRNO(c_withdraw(*ticket), ENOENT);
	RT_ERRNO(c_show(*ticket), EPERM);
	RT_ERRNO(c_answer(*ticket, -1, WAY_CONSENT_DENY), EPERM);
	return rt_failed;
}

static int sc_stranger(void *arg)
{
	uint32_t t = fresh_ticket("stranger", 30000, NULL);
	(void)arg;

	if (t) {
		struct way_consent_poll p;

		rt_child(stranger_dropped, &t);
		/* Refused a ticket that is there and unmoved. */
		RT(c_poll(t, &p) == WAY_CONSENT_ISSUED);
		RT_OK(c_withdraw(t));
	}
	return rt_failed;
}

/* ---- RT-CO-13: a foreign ticket looks like a missing one ---------------- */

struct oracle_shared {
	uint32_t live, missing;
	pid_t stranger;
	int errs[6]; /* poll, withdraw, redeem; live then missing */
};

/* A process that is not the requester asks about a live ticket and about
 * one that does not exist. Ids are sequential: any difference in the
 * answers tells a stranger which tickets are live. */
static int oracle_stranger(void *arg)
{
	struct oracle_shared *o = arg;
	int self = rt_pidfd(getpid());
	uint32_t ids[2] = { o->live, o->missing };

	o->stranger = getpid();
	for (int k = 0; k < 2; k++) {
		struct way_consent_poll p;
		uint8_t token[16] = { 0 }, hash[32] = { 0 };

		memcpy(token, &ids[k], 4);
		errno = 0;
		o->errs[3 * k] = c_poll(ids[k], &p) < 0 ? errno : 0;
		errno = 0;
		o->errs[3 * k + 1] = c_withdraw(ids[k]) < 0 ? errno : 0;
		errno = 0;
		o->errs[3 * k + 2] = c_redeem_full(self, token, "svc.restart",
						   hash, NULL) < 0 ? errno : 0;
	}
	close(self);
	return 0;
}

static int sc_oracle(void *arg)
{
	struct oracle_shared *o = arg;
	struct way_consent_poll p;
	uint32_t t = fresh_ticket("oracle", 30000, NULL);

	if (!t)
		return rt_failed;
	o->live = t;
	o->missing = t + 100000;
	rt_child(oracle_stranger, o);
	for (int i = 0; i < 3; i++) {
		static const char *const op[] = { "poll", "withdraw", "redeem" };

		if (o->errs[i] != o->errs[i + 3] || o->errs[i] != ENOENT)
			rt_bad(__FILE_NAME__, __LINE__,
			       "RT-CO-13: %s of a foreign ticket gives %s, of a missing one %s",
			       op[i], strerror(o->errs[i]),
			       strerror(o->errs[i + 3]));
		else
			rt_ok("%s: a foreign and a missing ticket both give ENOENT",
			      op[i]);
	}
	/* The requester's own paths are unchanged. */
	RT(c_poll(t, &p) == WAY_CONSENT_ISSUED);
	RT_OK(c_withdraw(t));
	RT_ERRNO(c_withdraw(t), EALREADY);
	RT_ERRNO(c_poll(o->missing, &p), ENOENT);
	return rt_failed;
}

/* Each of the stranger's six refusals is on the chain, the same for both. */
static void oracle_audited(const struct oracle_shared *o, uint64_t after)
{
	static const uint32_t cmds[3] = { WAY_CONSENT_IOC_POLL,
					  WAY_CONSENT_IOC_WITHDRAW,
					  WAY_CONSENT_IOC_REDEEM };
	struct way_audit_entry *e = malloc(sizeof(*e) * 64);
	struct way_audit_status st;
	struct way_audit_read req;
	int seen[3] = { 0 };

	if (!e || ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &st) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "audit status: %s",
		       strerror(errno));
		free(e);
		return;
	}
	for (uint64_t at = after + 1; at <= st.head_seq;) {
		memset(&req, 0, sizeof(req));
		req.seq = at;
		req.count = 64;
		req.buf = (uint64_t)(uintptr_t)e;
		if (ioctl(way_fd, WAY_IOC_AUDIT_READ, &req) < 0 || !req.count)
			break;
		for (uint32_t i = 0; i < req.count; i++) {
			const struct way_audit_record *r = &e[i].rec;
			uint32_t dev, cmd;

			if (r->kind != WAY_AUDIT_REFUSE_DEVICE ||
			    r->pid != (uint32_t)o->stranger ||
			    (int32_t)r->result != -ENOENT || r->payload_len != 8)
				continue;
			memcpy(&dev, r->payload, 4);
			memcpy(&cmd, r->payload + 4, 4);
			for (int c = 0; c < 3; c++)
				if (dev == 2 && cmd == cmds[c])
					seen[c]++;
		}
		at = req.seq + req.count;
	}
	free(e);
	for (int c = 0; c < 3; c++)
		if (seen[c] != 2)
			rt_bad(__FILE_NAME__, __LINE__,
			       "RT-CO-13: %d ENOENT refusal records for command %#x, wanted 2",
			       seen[c], cmds[c]);
		else
			rt_ok("both refusals of command %#x are recorded",
			      cmds[c]);
}

static void run_oracle(void)
{
	struct oracle_shared *o = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				       MAP_SHARED | MAP_ANON, -1, 0);
	struct way_audit_status st;

	if (o == MAP_FAILED || ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &st) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "oracle setup: %s",
		       strerror(errno));
		return;
	}
	memset(o, 0, sizeof(*o));
	run_scenario("consent/existence-oracle", sc_oracle, o);
	if (o->stranger)
		oracle_audited(o, st.head_seq);
	munmap(o, 4096);
}

static int sc_pid_reuse(void *arg)
{
	uint32_t dead = 0;

	(void)arg;
	rt_child(requester_dies_pid_reused, &dead);
	return rt_failed;
}

static int sc_thread_poll(void *arg)
{
	uint32_t t = fresh_ticket("threadpoll", 30000, NULL);
	pthread_t th;

	(void)arg;
	if (t) {
		thread_poll_ok = -1;
		if (pthread_create(&th, NULL, thread_poll_main, &t)) {
			rt_bad(__FILE_NAME__, __LINE__, "thread: %s", strerror(errno));
			c_withdraw(t);
			return rt_failed;
		}
		pthread_join(th, NULL);
		if (thread_poll_ok < 0)
			rt_bad(__FILE_NAME__, __LINE__, "the thread did not poll");
		if (thread_poll_ok == 1)
			rt_ok("a thread of the requester polled the ticket");
		else if (thread_poll_ok == 0)
			rt_open("RT-CO-2",
				"a thread of the requester could not poll its own process's ticket (%s)",
				strerror(errno));
		c_withdraw(t);
	}
	return rt_failed;
}

static int sc_exec_identity(void *arg)
{
	uint32_t t;

	(void)arg;
	/* The issuing file must survive exec: a CLOEXEC descriptor would
	 * cancel the ticket at exec (documented), and this scenario tests
	 * identity, not cancellation. */
	close(cd);
	cd = open(RT_CONSENT_DEV, O_RDWR);
	if (cd < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "open %s: %s", RT_CONSENT_DEV,
		       strerror(errno));
		return rt_failed;
	}
	t = fresh_ticket("execpass", 30000, NULL);
	if (t)
		exec_keeps_identity((void *)(uintptr_t)t);
	return rt_failed;
}

static int sc_mint_after_issue(void *arg)
{
	uint32_t t = fresh_ticket("mintafter", 30000, NULL);

	(void)arg;
	if (t) {
		struct way_consent_poll p;

		/* The requester itself mints (this process is the scenario's
		 * own): a forked agent is refused as any fork is, mint or no
		 * mint, which is what this used to test. */
		RT(c_poll(t, &p) == WAY_CONSENT_ISSUED);
		if (rt_mint_wait(~0ULL & ~(uint64_t)WAY_RIGHT_MINT, 20) < 0)
			rt_bad(__FILE_NAME__, __LINE__, "mint: %s", strerror(errno));
		else
			mint_after_issue(&t);
	}
	return rt_failed;
}

static int sc_presenter_fd(void *arg)
{
	uint32_t t = fresh_ticket("presenterfd", 30000, NULL);

	(void)arg;
	if (t) {
		rt_child(presenter_fd_shapes, &t);
		c_withdraw(t);
	}
	return rt_failed;
}

static int sc_approve(uint32_t t, struct race_shared *race)
{
	struct way_consent_poll p;

	static const uint8_t none[16];

	/* A scenario whose approval did not happen judged nothing: say so. */
	if (c_show(t) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: show: %s", strerror(errno));
		return -1;
	}
	if (c_answer(t, -1, WAY_CONSENT_APPROVE) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: answer: %s", strerror(errno));
		return -1;
	}
	if (c_poll(t, &p) != WAY_CONSENT_APPROVED || !memcmp(p.token, none, 16)) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: the ticket did not poll as approved with a token (%s)",
		       strerror(errno));
		return -1;
	}
	memcpy(race->token, p.token, 16);
	race->ticket = t;
	race->requester_pidfd = rt_pidfd(getpid());
	if (race->requester_pidfd < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: pidfd of the requester: %s", strerror(errno));
		return -1;
	}
	return 0;
}

static int sc_concurrent_redeem(void *arg)
{
	struct race_shared race;
	uint32_t t = fresh_ticket("way-w1-harmless", 8000, NULL);

	(void)arg;
	memset(&race, 0, sizeof(race));
	if (t && sc_approve(t, &race) == 0) {
		race.wins = race.refusals = 0;
		pthread_mutex_init(&race.count_lock, NULL);
		rt_child(concurrent_redeem, &race);
	}
	return rt_failed;
}

static int sc_answer_withdraw_race(void *arg)
{
	static struct aw_shared aw;
	int rounds = 0, overlapped = 0, answered = 0;

	(void)arg;
	/* Three rounds, the user's three tickets of the minute, so that one
	 * at least has the two calls in flight together. In this process,
	 * the requester: its withdrawal is the one that can race the answer
	 * (from any other process it is ENOENT every time). */
	for (int round = 0; round < 3; round++) {
		uint32_t t = fresh_ticket("awrace", 6000, NULL);
		int rc;

		if (!t)
			break;
		memset(&aw, 0, sizeof(aw));
		aw.ticket = t;
		if (c_show(t) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "show: %s", strerror(errno));
			c_withdraw(t);
			break;
		}
		rc = answer_withdraw_race(&aw);
		if (rc < 0)
			break;
		aw_state_check(&aw);
		rounds++;
		overlapped += rc;
		answered += aw.a_rc == 0;
	}
	if (rounds && !overlapped)
		rt_notrun("in none of %d rounds were the answer and the withdrawal in flight together (the withdrawal took effect each time)",
			  rounds);
	else if (rounds)
		rt_ok("answer/withdraw race: %d rounds, %d with both calls in flight together; the answer was accepted %d times and refused ESTALE %d, the withdrawal took effect every time",
		      rounds, overlapped, answered, rounds - answered);
	return rt_failed;
}

static int sc_redeem_at_deadline(void *arg)
{
	struct race_shared race;
	uint32_t t = fresh_ticket("way-w1-harmless", 5000, NULL);

	(void)arg;
	memset(&race, 0, sizeof(race));
	if (t && sc_approve(t, &race) == 0) {
		rt_child(redeem_at_deadline, &race);
		late_state_check(&race);
	}
	return rt_failed;
}

static int sc_wrong_secret(void *arg)
{
	struct race_shared race;
	uint32_t t = fresh_ticket("way-w1-harmless", 30000, NULL);

	(void)arg;
	memset(&race, 0, sizeof(race));
	if (t && sc_approve(t, &race) == 0) {
		rt_child(wrong_secret_burns, &race);
		burn_state_check(&race);
	}
	return rt_failed;
}

static int sc_stolen_token(void *arg)
{
	struct race_shared race;
	uint32_t t = fresh_ticket("way-w1-harmless", 30000, NULL);

	(void)arg;
	memset(&race, 0, sizeof(race));
	if (t && sc_approve(t, &race) == 0) {
		uint8_t hash[32];

		request_hash("svc.restart", 2, "way-w1-harmless", hash);
		rt_child(stolen_token_redeem, &race);
		/* The same redemption again: spent by the other process. */
		RT_ERRNO(c_redeem_full(race.requester_pidfd, race.token,
				       "svc.restart", hash, NULL), EALREADY);
	}
	return rt_failed;
}

static int sc_faulting_arg(void *arg)
{
	struct race_shared race;
	uint32_t t = fresh_ticket("way-w1-harmless", 30000, NULL);

	(void)arg;
	memset(&race, 0, sizeof(race));
	if (t && sc_approve(t, &race) == 0)
		rt_child(redeem_faulting_arg, &race);
	return rt_failed;
}

void rt_run_consent(int wfd)
{
	way_fd = wfd;
	rt_test = "consent";
	cd = rt_open_dev(RT_CONSENT_DEV);
	if (cd < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "open %s: %s: the consent attack group did not run",
		       RT_CONSENT_DEV, strerror(errno));
		return;
	}

	run_scenario("consent/child-poll", sc_child_poll, NULL);
	run_scenario("consent/stranger-poll", sc_stranger, NULL);
	run_scenario("consent/pid-reuse", sc_pid_reuse, NULL);
	run_scenario("consent/thread-poll", sc_thread_poll, NULL);
	run_scenario("consent/exec-identity", sc_exec_identity, NULL);
	run_scenario("consent/mint-after-issue", sc_mint_after_issue, NULL);
	run_scenario("consent/presenter-fd", sc_presenter_fd, NULL);
	run_scenario("consent/concurrent-redeem", sc_concurrent_redeem, NULL);

	/* Eight rate accounts, eight users used: the sliding minute must pass
	 * (or the table's accounts go quiet) before the next wave of users. */
	msleep(61000);
	run_scenario("consent/answer-withdraw-race", sc_answer_withdraw_race, NULL);
	run_scenario("consent/redeem-at-deadline", sc_redeem_at_deadline, NULL);
	run_scenario("consent/wrong-secret-burns", sc_wrong_secret, NULL);
	run_scenario("consent/stolen-token", sc_stolen_token, NULL);
	run_scenario("consent/faulting-output", sc_faulting_arg, NULL);
	run_oracle();
	msleep(61000);
	run_scenario("consent/limits", limits_push, NULL);
	run_scenario("consent/table", table_fill, NULL);
	run_scenario("consent/malformed", malformed_matrix, NULL);

	rt_test = "consent";
	if (rt_failed)
		rt_bad(__FILE_NAME__, __LINE__, "consent attack group failed");
	else
		rt_ok("consent attack group done");
}
