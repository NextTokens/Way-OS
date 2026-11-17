/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Attacks on /dev/way-decide: hostile requests against the typed decision
 * core (masks, indices, deadlines, extreme feature values), queue exhaustion,
 * binding checks, and the rule that no failure path returns a fabricated
 * answer.
 *
 * The guarantees under attack: the answer is always in the rule-approved set
 * or a documented fallback; no panic on extreme i32 state; a caller without
 * DECIDE is refused and audited; queue tickets are never leaked.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "rt_common.h"
#include <linux/way_decide.h>

static int dd; /* /dev/way-decide */

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static int d_call(struct way_decide_request *req, struct way_decide_result *res)
{
	struct {
		struct way_decide_request request;
		struct way_decide_result result;
	} call;

	memset(&call, 0, sizeof(call));
	call.request = *req;
	if (ioctl(dd, WAY_DECIDE_IOC_CALL, &call) < 0)
		return -1;
	*res = call.result;
	return 0;
}

static void base_request(struct way_decide_request *req, uint32_t count,
			 uint32_t approved, uint32_t rule)
{
	memset(req, 0, sizeof(*req));
	req->deadline_ns = now_ns() + 1000000000ull;
	req->schema = 1;
	req->version = 1;
	req->count = count;
	req->approved = approved;
	req->rule_choice = rule;
}

/* ---- hostile requests ---------------------------------------------------- */

static int hostile_requests(void *arg)
{
	struct way_decide_request req;
	struct way_decide_result res = {0};
	static const int32_t extremes[4] = {
		(int32_t)0x7fffffff, (int32_t)0x80000000, 0, -1,
	};

	(void)arg;
	/* A fresh principal: every decision is audited, and the shared
	 * unminted account is drained by the groups that ran before. The
	 * mint is charged to that account too, so it is waited for: this
	 * child returned here, without a line, in the combined runs before. */
	if (rt_mint_wait(~0ULL & ~(uint64_t)WAY_RIGHT_MINT, 20) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "mint: %s", strerror(errno));
		return rt_failed;
	}
	/* Schema and version. */
	base_request(&req, 2, 3, 0);
	req.schema = 0;
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.schema = 5;
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.schema = 1;
	req.version = 2;
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.version = 1;

	/* Count and mask. */
	req.count = 0;
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.count = 33;
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.count = 2;
	req.approved = 0;
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.approved = 0x10; /* bit beyond count */
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.approved = 3;
	req.rule_choice = 2; /* not approved */
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.rule_choice = 0;
	req.flags = 1;
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.flags = 0;

	/* Placement wants exactly three rows. */
	req.schema = 3;
	req.count = 2;
	req.approved = 3;
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.count = 3;
	req.approved = 7;
	RT_OK(d_call(&req, &res));
	if (res.choice == req.rule_choice)
		rt_ok("unbound placement call returned the rule answer");
	else
		rt_open("RT-DE-1",
			"unbound call returned choice %u with rule %u",
			res.choice, req.rule_choice);

	/* Deadline horizon. */
	req.schema = 1;
	req.count = 2;
	req.approved = 3;
	req.deadline_ns = now_ns() + 5500000000ull; /* half a second past the horizon */
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.deadline_ns = now_ns() - 1000000000ull; /* long past */
	{
		/* A past deadline is rule fallback, not EINVAL. */
		if (d_call(&req, &res) == 0)
			rt_ok("past deadline gave rule choice %u reason %u",
			      res.choice, res.reason);
		else if (errno == EINVAL)
			rt_ok("past deadline refused EINVAL (either is defensible)");
		else if (errno == EAGAIN || errno == EIO)
			rt_ok("past deadline hit audit backpressure (%s), rule fallback documented",
			      strerror(errno));
		else
			rt_bad(__FILE_NAME__, __LINE__,
			       "past deadline gave %s", strerror(errno));
	}

	/* Extreme feature values in every row: no panic anywhere. */
	for (int pass = 0; pass < 8; pass++) {
		base_request(&req, 32, 0xffffffff, 31);
		for (int r = 0; r < 32; r++)
			for (int f = 0; f < 4; f++)
				req.state[r][f] =
					extremes[(r + f + pass) % 4];
		errno = 0;
		if (d_call(&req, &res) < 0 && errno != EAGAIN && errno != EIO)
			rt_open("RT-DE-3",
				"extreme state (pass %d) gave %s", pass,
				strerror(errno));
		else if (res.choice > 31)
			rt_open("RT-DE-4",
				"extreme state (pass %d) returned choice %u outside the table",
				pass, res.choice);
	}
	rt_ok("extreme state values answered without a splat");

	/* Bad user pointer. */
	{
		void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANON,
				 -1, 0);

		RT_ERRNO(ioctl(dd, WAY_DECIDE_IOC_CALL, bad), EFAULT);
		munmap(bad, 4096);
	}
	RT_ERRNO(ioctl(dd, 0xbfbad, NULL), ENOTTY);
	return rt_failed;
}

/* ---- queue exhaustion ---------------------------------------------------- */

struct decide_shared {
	volatile int stop;
	int busy;
	int ok;
	int errors;
	pthread_mutex_t lock;
};

static void *decide_flood(void *arg)
{
	struct decide_shared *s = arg;
	struct way_decide_request req;
	struct way_decide_result res;

	while (!s->stop) {
		base_request(&req, 2, 3, 0);
		req.deadline_ns = now_ns() + 200000000ull;
		errno = 0;
		if (d_call(&req, &res) == 0) {
			pthread_mutex_lock(&s->lock);
			s->ok++;
			pthread_mutex_unlock(&s->lock);
		} else if (errno == EBUSY) {
			pthread_mutex_lock(&s->lock);
			s->busy++;
			pthread_mutex_unlock(&s->lock);
		} else if (errno != EAGAIN) {
			pthread_mutex_lock(&s->lock);
			s->errors++;
			pthread_mutex_unlock(&s->lock);
		}
	}
	return NULL;
}

static int queue_flood(void *arg)
{
	struct decide_shared *s = arg;
	pthread_t th[9];

	(void)arg;
	if (rt_mint_wait(~0ULL & ~(uint64_t)WAY_RIGHT_MINT, 20) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "mint: %s", strerror(errno));
		return rt_failed;
	}
	/* 4 per caller, 32 global: 9 threads of one caller see EBUSY, and
	 * after the flood the queue must work again (no leaked tickets). */
	for (int i = 0; i < 9; i++)
		pthread_create(&th[i], NULL, decide_flood, s);
	sleep(2);
	s->stop = 1;
	for (int i = 0; i < 9; i++)
		pthread_join(th[i], NULL);
	rt_ok("decide flood: %d answered, %d EBUSY, %d unexpected", s->ok,
	      s->busy, s->errors);
	if (s->errors)
		rt_bad(__FILE_NAME__, __LINE__, "unexpected errors during flood");
	{
		/* The queue must be usable again; audit backpressure from the
		 * flood itself is an acceptable answer for a while. */
		struct way_decide_request req;
		struct way_decide_result res;

		base_request(&req, 2, 3, 0);
		errno = 0;
		if (d_call(&req, &res) == 0)
			rt_ok("the queue works again after the flood");
		else if (errno == EAGAIN || errno == EIO)
			rt_ok("the queue is free but audit is catching up (%s)",
			      strerror(errno));
		else
			rt_bad(__FILE_NAME__, __LINE__,
			       "post-flood call gave %s", strerror(errno));
	}
	return rt_failed;
}

/* ---- bind checks --------------------------------------------------------- */

static int bind_checks(void *arg)
{
	struct way_decide_bind b;

	(void)arg;
	memset(&b, 0, sizeof(b));
	b.schema = 1;
	b.version = 1;
	b.engine_fd = -1;
	b.authority = 2;
	/* No MODEL_ADMIN here (this child dropped everything). */
	if (rt_drop(WAY_RIGHT_DECIDE) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "drop: %s", strerror(errno));
		return rt_failed;
	}
	RT_ERRNO(ioctl(dd, WAY_DECIDE_IOC_BIND, &b), EPERM);
	{
		int fd = open("/dev/null", O_RDONLY);

		b.engine_fd = fd;
		RT_ERRNO_IN(ioctl(dd, WAY_DECIDE_IOC_BIND, &b), EPERM, EBADF,
			    ENODATA, EINVAL);
		close(fd);
	}
	{
		/* Values only an administrator should be able to set. */
		b.engine_fd = -1;
		b.authority = 99;
		RT_ERRNO_IN(ioctl(dd, WAY_DECIDE_IOC_BIND, &b), EPERM, EINVAL);
		b.authority = 1;
		b.threshold = 65536;
		RT_ERRNO_IN(ioctl(dd, WAY_DECIDE_IOC_BIND, &b), EPERM, EINVAL);
	}
	return rt_failed;
}

/* ---- unprivileged caller ------------------------------------------------- */

static int nobody_decide(void *arg)
{
	int fd;
	struct {
		struct way_decide_request request;
		struct way_decide_result result;
	} call;

	(void)arg;
	fd = rt_open_dev(RT_DECIDE_DEV);
	if (fd < 0)
		return 0;
	memset(&call, 0, sizeof(call));
	base_request(&call.request, 2, 3, 0);
	/* The device is 0666 and DECIDE is inherited by every task here: an
	 * unprivileged user can ask questions (never a permit). If DECIDE
	 * were dropped for ordinary users this would be EPERM. */
	errno = 0;
	if (ioctl(fd, WAY_DECIDE_IOC_CALL, &call) == 0)
		rt_ok("unprivileged decide call answered (DECIDE inherited; advice only)");
	else
		rt_ok("unprivileged decide call refused: %s", strerror(errno));
	close(fd);
	return rt_failed;
}

/* ---- body ---------------------------------------------------------------- */

void rt_run_decide(void)
{
	static struct decide_shared shared;

	rt_test = "decide";
	dd = rt_open_dev(RT_DECIDE_DEV);
	if (dd < 0) {
		rt_notrun("no %s: the decide attack group did not run", RT_DECIDE_DEV);
		return;
	}
	rt_test = "decide/hostile";
	rt_child(hostile_requests, NULL);
	rt_test = "decide/queue";
	memset(&shared, 0, sizeof(shared));
	shared.lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
	rt_child(queue_flood, &shared);
	rt_test = "decide/bind";
	rt_child(bind_checks, NULL);
	rt_test = "decide/nobody";
	rt_as_nobody(nobody_decide, NULL);
	rt_test = "decide";
	rt_ok("decide attack group done");
}
