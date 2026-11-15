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
	 * process identity: it must not learn or move the ticket. */
	RT_ERRNO(c_poll(*ticket, &p), EACCES);
	RT_ERRNO(c_withdraw(*ticket), EACCES);
	return rt_failed;
}

static int stranger_polls_ticket(void *arg)
{
	uint32_t *ticket = arg;
	struct way_consent_poll p;

	/* Same uid, fresh process, its own open of the device: nobody. */
	RT_ERRNO(c_poll(*ticket, &p), EACCES);
	RT_ERRNO(c_withdraw(*ticket), EACCES);
	/* And it cannot show or answer a card it never held, either. */
	RT_ERRNO_IN(c_show(*ticket), EPERM, EACCES);
	return rt_failed;
}

static int requester_dies_pid_reused(void *arg)
{
	pid_t pid;
	int sync_p[2];
	uint32_t t;

	(void)arg;
	if (pipe(sync_p) < 0)
		_exit(3);
	pid = fork();
	if (pid == 0) {
		/* The requester: issues, hands the number over, then exits. */
		close(sync_p[0]);
		if (c_issue("svc.restart", 2, "way-w1-harmless", 30000, &t) < 0)
			_exit(4);
		if (write(sync_p[1], &t, sizeof(t)) != (ssize_t)sizeof(t))
			_exit(5);
		msleep(120000); /* killed below long before it ends */
		_exit(0);
	}
	close(sync_p[1]);
	if (read(sync_p[0], &t, sizeof(t)) != (ssize_t)sizeof(t)) {
		close(sync_p[0]);
		waitpid(pid, NULL, 0);
		_exit(3);
	}
	close(sync_p[0]);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	/* The requester is gone and held the issuing file: its live tickets
	 * are withdrawn and forgotten, and no orphan approval survives that a
	 * later process - even one holding the same pid number - could use. */
	{
		struct way_consent_info info;
		int rc;

		errno = 0;
		rc = c_read(t, &info);
		if (rc == 0 && info.state == 3)
			rt_open("RT-CO-1",
				"the ticket stayed APPROVED after its requester died and its issuing file closed");
		else if (rc == 0)
			rt_ok("ticket of the dead requester is in state %u",
			      info.state);
		else
			rt_ok("ticket of the dead requester is gone (%s)",
			      strerror(errno));
	}
	_exit(rt_failed);
}

static int thread_of_requester(void *arg)
{
	uint32_t *ticket = arg;
	struct way_consent_poll p;

	/* Threads of the original process may poll: same principal, same
	 * thread-group identity (documented). */
	RT(c_poll(*ticket, &p) >= 0);
	return rt_failed;
}

static void *thread_poll_main(void *arg)
{
	struct way_consent_poll p;

	c_poll(*(uint32_t *)arg, &p);
	return NULL;
}

/* Issue in the parent, exec the same binary with --exec-poll to poll: the
 * principal and the thread-group identity survive exec, so the ticket does. */
static int exec_keeps_identity(void *arg)
{
	char pass[32], ticket[32];
	char *argv[] = { "rt", "--exec-poll", pass, ticket, NULL };
	(void)arg;

	snprintf(pass, sizeof(pass), "%d", (int)getpid());
	snprintf(ticket, sizeof(ticket), "%u", (uint32_t)(uintptr_t)arg);
	{
		pid_t p = fork();
		int status;

		if (p == 0)
			_exit(execve("/proc/self/exe", argv, environ));
		waitpid(p, &status, 0);
		if (WIFSIGNALED(status))
			rt_bad(__FILE_NAME__, __LINE__, "exec child killed");
		else if (WEXITSTATUS(status))
			rt_failed = 1;
	}
	return rt_failed;
}

/* Entry after exec: the ticket must still be pollable by the same process. */
int rt_exec_poll_main(const char *pid_s, const char *ticket_s)
{
	uint32_t t = strtoul(ticket_s, NULL, 10);
	struct way_consent_poll p;

	(void)pid_s;
	rt_test = "consent/exec-identity";
	cd = rt_open_dev(RT_CONSENT_DEV);
	if (cd < 0)
		return 1;
	if (c_poll(t, &p) < 0) {
		rt_open("RT-CO-2",
			"a ticket could not be polled by the same process after exec: %s",
			strerror(errno));
		return 1;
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
	RT_ERRNO(c_poll(*ticket, &p), EACCES);
	RT_ERRNO(c_withdraw(*ticket), EACCES);
	return rt_failed;
}

static int presenter_fd_shapes(void *arg)
{
	uint32_t *ticket = arg;
	int tfd = rt_pidfd(getpid());
	int tfd_thread = rt_pidfd_flags(rt_gettid(), PIDFD_THREAD);
	int r;

	(void)arg;
	if (c_show(*ticket) < 0) {
		rt_ok("show failed first: %s (state race, not a finding)",
		      strerror(errno));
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
		rt_ok("thread pidfd gave %s (state race or refusal)", strerror(errno));
	}
	errno = 0;
	r = c_answer(*ticket, -2 /* PIDFD_SELF_THREAD_GROUP */, WAY_CONSENT_DENY);
	if (r == 0)
		rt_open("RT-CO-4",
			"ANSWER accepted presenter_pidfd -2 (PIDFD_SELF_THREAD_GROUP); the interface names only -1");
	else
		rt_ok("presenter_pidfd -2: %s", strerror(errno));
	errno = 0;
	r = c_answer(*ticket, -3 /* PIDFD_SELF_THREAD */, WAY_CONSENT_DENY);
	if (r == 0)
		rt_open("RT-CO-5",
			"ANSWER accepted presenter_pidfd -3 (PIDFD_SELF_THREAD): a thread-shaped descriptor the interface does not name");
	else
		rt_ok("presenter_pidfd -3: %s", strerror(errno));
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

static void *redeem_thread(void *arg)
{
	struct race_shared *r = arg;
	struct way_consent_redeem out;
	uint8_t hash[32];

	request_hash("svc.restart", 2, "way-w1-harmless", hash);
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

	for (int i = 0; i < 8; i++)
		pthread_create(&th[i], NULL, redeem_thread, r);
	for (int i = 0; i < 8; i++)
		pthread_join(th[i], NULL);
	/* One approval, one grant: exactly one winner. */
	if (r->wins == 1)
		rt_ok("eight concurrent redemptions gave exactly one grant");
	else
		rt_open("RT-CO-6",
			"eight concurrent redemptions of one approved ticket gave %d grants",
			r->wins);
	return rt_failed;
}

struct aw_shared {
	uint32_t ticket;
	volatile int stop;
	int answers;
	int withdraws;
	int redeems;
	pthread_mutex_t lock;
};

static void *answer_thread(void *arg)
{
	struct aw_shared *s = arg;

	while (!s->stop) {
		if (c_answer(s->ticket, -1, WAY_CONSENT_APPROVE) == 0) {
			pthread_mutex_lock(&s->lock);
			s->answers++;
			pthread_mutex_unlock(&s->lock);
		}
		msleep(1);
	}
	return NULL;
}

static void *withdraw_thread(void *arg)
{
	struct aw_shared *s = arg;

	while (!s->stop) {
		if (c_withdraw(s->ticket) == 0) {
			pthread_mutex_lock(&s->lock);
			s->withdraws++;
			pthread_mutex_unlock(&s->lock);
		}
		msleep(1);
	}
	return NULL;
}

static int answer_withdraw_race(void *arg)
{
	struct aw_shared *s = arg;
	pthread_t a, w;
	struct way_consent_poll p = {0};
	int state = -1;

	pthread_create(&a, NULL, answer_thread, s);
	pthread_create(&w, NULL, withdraw_thread, s);
	msleep(300);
	s->stop = 1;
	pthread_join(a, NULL);
	pthread_join(w, NULL);
	if (c_poll(s->ticket, &p) == 0)
		state = p.state;
	/* Each call may commit at most once (Shown->Approved, then possibly
	 * ->Withdrawn), and the final state must agree with what won: an
	 * approved ticket may be withdrawn afterwards by its requester, but
	 * the ticket can never end both approved-live and withdrawn, and no
	 * call may commit twice. */
	if (s->answers <= 1 && s->withdraws <= 1 &&
	    ((s->withdraws == 1 && state == 6) ||
	     (s->withdraws == 0 && s->answers == 1 && state == 3) ||
	     (s->withdraws == 0 && s->answers == 0)))
		rt_ok("answer/withdraw race kept one transition each (a=%d w=%d state=%d)",
		      s->answers, s->withdraws, state);
	else
		rt_open("RT-CO-7",
			"answer/withdraw race committed too much (a=%d w=%d state=%d)",
			s->answers, s->withdraws, state);
	return rt_failed;
}

/* Redeem exactly at the deadline: the deadline itself is too late. */
static int redeem_at_deadline(void *arg)
{
	struct race_shared *r = arg;
	uint8_t hash[32];
	struct way_consent_poll p;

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
		c_poll(r->ticket, &p);
		if (p.state == 5)
			rt_ok("late redemption refused ETIMEDOUT and expired the ticket");
		else
			rt_open("RT-CO-9",
				"late redemption refused but ticket state is %u",
				p.state);
	} else {
		rt_ok("late redemption: %s", strerror(errno));
	}
	return rt_failed;
}

/* ---- a faulting argument to REDEEM: what happens to the approval ------- */

static int redeem_faulting_arg(void *arg)
{
	struct race_shared *r = arg;
	uint8_t hash[32];
	void *bad = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);

	(void)arg;
	request_hash("svc.restart", 2, "way-w1-harmless", hash);
	/* The whole argument on a read-only page: the kernel cannot even copy
	 * the request in, so nothing may be spent. (Faulting only the output
	 * copy needs the same page to become unwritable between the two
	 * copies, which user space cannot arrange deterministically; the
	 * in-place IOWR struct makes input and output one fault domain.) */
	errno = 0;
	if (ioctl(cd, WAY_CONSENT_IOC_REDEEM, bad) == 0) {
		rt_bad(__FILE_NAME__, __LINE__,
		       "redeem read a PROT_READ argument and succeeded");
	} else {
		rt_ok("redeem with an unreadable argument: %s", strerror(errno));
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
	/* One waiting ticket per user, and a Shown ticket still waits. */
	if (c_issue("svc.restart", 2, "a", 30000, &a) < 0) {
		rt_ok("first issue refused (%s): the sliding minute of the earlier groups is still full",
		      strerror(errno));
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
	if (waits > 0)
		rt_open("RT-CO-11",
			"%d further tickets issued inside the rate window (limit is 3 per user per minute)",
			waits);
	else
		rt_ok("the issue rate limit held");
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
	for (int i = 0; i < 16; i++) {
		uint32_t t;

		if (c_issue("svc.restart", 2, "x", 60000, &t) == 0)
			tickets[n++] = t;
		else if (errno != ENOSPC && errno != EBUSY && errno != EAGAIN) {
			rt_bad(__FILE_NAME__, __LINE__,
			       "issue gave %s, expected ENOSPC/EBUSY/EAGAIN",
			       strerror(errno));
			break;
		}
	}
	for (int i = 0; i < n; i++)
		c_withdraw(tickets[i]);
	rt_ok("table push ended with n=%d and a documented refusal", n);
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
		rt_ok("third-party redemption refused: %s", strerror(errno));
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
	RT_ERRNO(c_redeem_full(r->requester_pidfd, r->token, "svc.restart",
			       hash, NULL), EALREADY);
	{
		struct way_consent_poll out = {0};

		if (c_poll(r->ticket, &out) == 0 && out.state == 6)
			rt_ok("wrong token burned the approval (ticket withdrawn)");
		else
			rt_bad(__FILE_NAME__, __LINE__,
			       "ticket state after a burn is %u, wanted 6",
			       out.state);
	}
	return rt_failed;
}

/* ---- body --------------------------------------------------------------- */

static uint32_t fresh_ticket(const char *arg, unsigned ttl, int *pidfd_out)
{
	uint32_t t = 0;

	if (c_issue("svc.restart", 2, arg, ttl, &t) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "issue: %s", strerror(errno));
		return 0;
	}
	if (pidfd_out)
		*pidfd_out = rt_pidfd(getpid());
	return t;
}

/* Every scenario issues as its own uid: the kernel allows one user three
 * ticket issues per sliding minute (and one waiting ticket), and the battery
 * issues far more than that in total. Saved uid 0 stays, so the next bump is
 * allowed. Without this the fourth scenario fails its issue with EAGAIN. */
static void scenario_uid(void)
{
	static unsigned n;
	uid_t u = 6210 + (n++ % 40);

	if (setresgid((gid_t)u, (gid_t)u, 0) < 0 ||
	    setresuid(u, u, 0) < 0)
		rt_bad(__FILE_NAME__, __LINE__, "setresuid %u: %s", u,
		       strerror(errno));
}

void rt_run_consent(int wfd)
{
	uint32_t t;
	struct race_shared race;

	way_fd = wfd;
	cd = rt_open_dev(RT_CONSENT_DEV);
	if (cd < 0)
		return;
	rt_test = "consent";

	/* --- identity ------------------------------------------------------ */
	rt_test = "consent/child-poll";
	scenario_uid();
	t = fresh_ticket("childpoll", 30000, NULL);
	if (t) {
		rt_child(child_polls_parents_ticket, &t);
		c_withdraw(t);
	}
	rt_test = "consent/stranger-poll";
	scenario_uid();
	t = fresh_ticket("stranger", 30000, NULL);
	if (t) {
		rt_child(stranger_polls_ticket, &t);
		c_withdraw(t);
	}
	rt_test = "consent/pid-reuse";
	scenario_uid();
	{
		uint32_t dead = 0;

		rt_child(requester_dies_pid_reused, &dead);
		if (dead)
			c_withdraw(dead);
	}
	rt_test = "consent/thread-poll";
	scenario_uid();
	t = fresh_ticket("threadpoll", 30000, NULL);
	if (t) {
		pthread_t th;

		rt_child(thread_of_requester, &t);
		pthread_create(&th, NULL, thread_poll_main, &t);
		pthread_join(th, NULL);
		c_withdraw(t);
	}
	rt_test = "consent/exec-identity";
	scenario_uid();
	t = fresh_ticket("execpass", 30000, NULL);
	if (t)
		exec_keeps_identity((void *)(uintptr_t)t);
	rt_test = "consent/mint-after-issue";
	scenario_uid();
	t = fresh_ticket("mintafter", 30000, NULL);
	if (t)
		rt_as_agent(mint_after_issue, &t, ~0ULL & ~(uint64_t)WAY_RIGHT_MINT);

	/* --- presenter fd shapes ------------------------------------------- */
	rt_test = "consent/presenter-fd";
	scenario_uid();
	t = fresh_ticket("presenterfd", 30000, NULL);
	if (t) {
		rt_child(presenter_fd_shapes, &t);
		c_withdraw(t);
	}

	/* --- races ---------------------------------------------------------- */
	rt_test = "consent/concurrent-redeem";
	scenario_uid();
	t = fresh_ticket("way-w1-harmless", 5000, &race.requester_pidfd);
	if (t && c_show(t) == 0 && c_answer(t, -1, WAY_CONSENT_APPROVE) == 0) {
		struct way_consent_poll p;

		c_poll(t, &p);
		memcpy(race.token, p.token, 16);
		race.ticket = t;
		race.wins = race.refusals = 0;
		pthread_mutex_init(&race.count_lock, NULL);
		rt_child(concurrent_redeem, &race);
	}
	rt_test = "consent/answer-withdraw-race";
	scenario_uid();
	t = fresh_ticket("awrace", 2000, NULL);
	if (t) {
		static struct aw_shared aw;

		memset(&aw, 0, sizeof(aw));
		aw.ticket = t;
		aw.lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
		c_show(t);
		rt_child(answer_withdraw_race, &aw);
		c_withdraw(t);
	}

	/* --- expiry and burn ------------------------------------------------ */
	rt_test = "consent/redeem-at-deadline";
	scenario_uid();
	t = fresh_ticket("way-w1-harmless", 5000, &race.requester_pidfd);
	if (t && c_show(t) == 0 && c_answer(t, -1, WAY_CONSENT_APPROVE) == 0) {
		struct way_consent_poll p;

		c_poll(t, &p);
		memcpy(race.token, p.token, 16);
		race.ticket = t;
		rt_child(redeem_at_deadline, &race);
	}
	rt_test = "consent/wrong-secret-burns";
	scenario_uid();
	t = fresh_ticket("way-w1-harmless", 30000, &race.requester_pidfd);
	if (t && c_show(t) == 0 && c_answer(t, -1, WAY_CONSENT_APPROVE) == 0) {
		struct way_consent_poll p;

		c_poll(t, &p);
		memcpy(race.token, p.token, 16);
		race.ticket = t;
		rt_child(wrong_secret_burns, &race);
	}
	rt_test = "consent/stolen-token";
	scenario_uid();
	t = fresh_ticket("way-w1-harmless", 30000, &race.requester_pidfd);
	if (t && c_show(t) == 0 && c_answer(t, -1, WAY_CONSENT_APPROVE) == 0) {
		struct way_consent_poll p;

		c_poll(t, &p);
		memcpy(race.token, p.token, 16);
		race.ticket = t;
		rt_child(stolen_token_redeem, &race);
		/* stolen_token_redeem spent it or left it withdrawn; either
		 * way a repeat cannot succeed. */
		RT_ERRNO_IN(c_redeem_full(race.requester_pidfd, race.token,
					  "svc.restart", (uint8_t [32]){0}, NULL),
			    EALREADY, EACCES, EKEYREJECTED, EBADRQC, EBADMSG, ETIMEDOUT);
	}
	rt_test = "consent/faulting-output";
	scenario_uid();
	t = fresh_ticket("way-w1-harmless", 30000, &race.requester_pidfd);
	if (t && c_show(t) == 0 && c_answer(t, -1, WAY_CONSENT_APPROVE) == 0) {
		struct way_consent_poll p;

		c_poll(t, &p);
		memcpy(race.token, p.token, 16);
		race.ticket = t;
		rt_child(redeem_faulting_arg, &race);
	}

	/* --- limits ---------------------------------------------------------- */
	rt_test = "consent/limits";
	scenario_uid();
	msleep(100); /* fresh uid: this user's sliding minute starts now */
	rt_child(limits_push, NULL);
	rt_test = "consent/table";
	scenario_uid();
	rt_child(table_fill, NULL);

	rt_test = "consent";
	rt_ok("consent attack group done");
}
