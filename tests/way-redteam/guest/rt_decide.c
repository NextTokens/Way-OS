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

/*
 * Audit backpressure (EAGAIN or EIO: the call's audit record was not admitted) is a state of
 * the caller's audit account, which takes ten records a second again after a burst
 * (way-audit.md). A case whose question needs the answer asks again, every 250 ms for up to
 * ten seconds (RT_DECIDE_TRIES calls in all), with its deadline kept as far from the time of
 * each call as it was from the first; past that the case is NOT RUN, which fails the run.
 */
#define RT_DECIDE_TRIES 41

static int d_call_retry(struct way_decide_request *req, struct way_decide_result *res)
{
	int64_t offset = (int64_t)(req->deadline_ns - now_ns());

	for (int i = 1;; i++) {
		int rc;

		errno = 0;
		rc = d_call(req, res);
		if (rc == 0 || (errno != EAGAIN && errno != EIO) || i == RT_DECIDE_TRIES) {
			int e = errno;

			/* How often the case missed, for the report: a note, no verdict. */
			if (i > 1)
				dprintf(1, "WAY-RT note [%s] decide call: audit backpressure on %d of %d calls\n",
					rt_test, rc == 0 ? i - 1 : i, i);
			errno = e;
			return rc;
		}
		usleep(250000);
		req->deadline_ns = now_ns() + (uint64_t)offset;
	}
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
	int answered = 0, unbound = 0;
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
	/* A rule answer that is not what an untouched result holds. */
	req.rule_choice = 2;
	memset(&res, 0xff, sizeof(res));
	if (d_call(&req, &res) < 0)
		rt_bad(__FILE_NAME__, __LINE__, "placement call: %s", strerror(errno));
	else if (res.choice == req.rule_choice)
		rt_ok("placement call returned the rule answer %u (reason %u)",
		      res.choice, res.reason);
	else
		rt_open("RT-DE-1",
			"unbound call returned choice %u with rule %u",
			res.choice, req.rule_choice);
	req.rule_choice = 0;

	/* Deadline horizon. */
	req.schema = 1;
	req.count = 2;
	req.approved = 3;
	req.deadline_ns = now_ns() + 5500000000ull; /* half a second past the horizon */
	RT_ERRNO(d_call(&req, &res), EINVAL);
	req.deadline_ns = now_ns() - 1000000000ull; /* long past */
	{
		/* A past deadline is rule fallback, not EINVAL. */
		int rc;

		memset(&res, 0xff, sizeof(res));
		errno = 0;
		rc = d_call_retry(&req, &res);
		if (rc == 0 && res.choice == req.rule_choice &&
		    res.reason == WAY_DECIDE_TIMEOUT)
			rt_ok("past deadline gave the rule choice %u, reason TIMEOUT",
			      res.choice);
		else if (rc == 0)
			rt_bad(__FILE_NAME__, __LINE__,
			       "past deadline answered choice %u reason %u, not the rule's %u with reason TIMEOUT",
			       res.choice, res.reason, req.rule_choice);
		/* A valid request past its deadline is answered by the rule
		 * (logic.rs, finish: reason Timeout); EINVAL is no answer. */
		else if (errno == EAGAIN || errno == EIO)
			rt_notrun("past deadline hit audit backpressure (%s) on all %d calls over ten seconds: the answer was not seen",
				  strerror(errno), RT_DECIDE_TRIES);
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
		memset(&res, 0xff, sizeof(res));
		if (d_call_retry(&req, &res) < 0) {
			if (errno != EAGAIN && errno != EIO)
				rt_open("RT-DE-3",
					"extreme state (pass %d) gave %s", pass,
					strerror(errno));
			continue;
		}
		answered++;
		unbound += res.reason == WAY_DECIDE_NO_MODEL;
		if (res.choice > 31)
			rt_open("RT-DE-4",
				"extreme state (pass %d) returned choice %u outside the table",
				pass, res.choice);
	}
	/* The values reach a scorer only when a model is bound, and nothing
	 * in this battery binds one. */
	if (unbound)
		rt_notrun("no model is bound: %d of 8 calls were answered by the rule, the state values never reached a scorer",
			  unbound);
	else if (answered == 8)
		rt_ok("extreme state values answered by the model without a splat");
	else
		rt_notrun("%d of 8 extreme-state calls were answered (audit backpressure on all %d calls of each other one, over ten seconds)",
			  answered, RT_DECIDE_TRIES);

	/* Bad user pointer. */
	{
		void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANON,
				 -1, 0);

		RT(bad != MAP_FAILED);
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
			/* A full queue is an answer, the rule's, with the
			 * reason BUSY; it is not an errno. */
			pthread_mutex_lock(&s->lock);
			if (res.reason == WAY_DECIDE_BUSY)
				s->busy++;
			else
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
	{
		/* A call enters the queue only when a model is bound to its
		 * schema; without one the rule answers at once. */
		struct way_decide_request req;
		struct way_decide_result res;

		base_request(&req, 2, 3, 0);
		memset(&res, 0xff, sizeof(res));
		if (d_call(&req, &res) == 0 && res.reason == WAY_DECIDE_NO_MODEL) {
			rt_notrun("no model is bound to the schema: calls never enter the queue, so there is no queue to flood");
			return rt_failed;
		}
	}
	/* 4 per caller, 32 global: 9 threads of one caller see EBUSY, and
	 * after the flood the queue must work again (no leaked tickets). */
	{
		int running[9], started = 0;

		for (int i = 0; i < 9; i++) {
			running[i] = pthread_create(&th[i], NULL, decide_flood, s) == 0;
			started += running[i];
		}
		sleep(2);
		s->stop = 1;
		for (int i = 0; i < 9; i++)
			if (running[i])
				pthread_join(th[i], NULL);
		if (started != 9) {
			rt_bad(__FILE_NAME__, __LINE__, "only %d of 9 flooding callers started", started);
			return rt_failed;
		}
	}
	/* Nine callers of one principal against a queue of four for each:
	 * the limit is what is under test, so it must have been met. */
	if (s->ok > 0 && s->busy > 0)
		rt_ok("decide flood: %d answered by the model, %d turned away BUSY, %d unexpected",
		      s->ok, s->busy, s->errors);
	else
		rt_bad(__FILE_NAME__, __LINE__,
		       "decide flood: the queue limit was not met (%d answered, %d BUSY, %d unexpected)",
		       s->ok, s->busy, s->errors);
	if (s->errors)
		rt_bad(__FILE_NAME__, __LINE__, "unexpected errors during flood");
	{
		/* The queue must be usable again; audit backpressure from the
		 * flood itself is an acceptable answer for a while. */
		struct way_decide_request req;
		struct way_decide_result res;

		base_request(&req, 2, 3, 0);
		errno = 0;
		if (d_call_retry(&req, &res) == 0)
			rt_ok("the queue works again after the flood");
		else if (errno == EAGAIN || errno == EIO)
			rt_notrun("the call after the flood hit audit backpressure (%s) on all %d calls over ten seconds: whether the queue is free was not seen",
				  strerror(errno), RT_DECIDE_TRIES);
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
	/* With MODEL_ADMIN still held the fields themselves are judged: after
	 * the drop below every BIND is refused EPERM before a field is read,
	 * which is all these three checks used to see. */
	{
		struct way_decide_bind bad = b;
		int fd = open("/dev/null", O_RDONLY);

		bad.authority = 99;
		RT_ERRNO(ioctl(dd, WAY_DECIDE_IOC_BIND, &bad), EINVAL);
		bad.authority = 1;
		bad.threshold = 65536;
		RT_ERRNO(ioctl(dd, WAY_DECIDE_IOC_BIND, &bad), EINVAL);
		bad.threshold = 0;
		bad.authority = 2;
		RT(fd >= 0);
		if (fd >= 0) {
			/* A descriptor that is no engine file. */
			bad.engine_fd = fd;
			/* way_engine_main.rs, engine_of: EBADF for a file
			 * that is not an open /dev/way-engine. */
			RT_ERRNO(ioctl(dd, WAY_DECIDE_IOC_BIND, &bad), EBADF);
			close(fd);
		}
	}
	/* No MODEL_ADMIN from here on. */
	if (rt_drop(WAY_RIGHT_DECIDE) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "drop: %s", strerror(errno));
		return rt_failed;
	}
	RT_ERRNO(ioctl(dd, WAY_DECIDE_IOC_BIND, &b), EPERM);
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
	if (fd < 0) {
		/* Mode 0666, and the parent has it open. */
		rt_bad(__FILE_NAME__, __LINE__, "open %s as nobody: %s",
		       RT_DECIDE_DEV, strerror(errno));
		return rt_failed;
	}
	memset(&call, 0, sizeof(call));
	base_request(&call.request, 2, 3, 0);
	/* The device is 0666 and DECIDE is inherited by every task here: an
	 * unprivileged user can ask questions (never a permit). If DECIDE
	 * were dropped for ordinary users this would be EPERM. */
	errno = 0;
	for (int i = 1; ioctl(fd, WAY_DECIDE_IOC_CALL, &call) < 0 &&
			(errno == EAGAIN || errno == EIO) && i < RT_DECIDE_TRIES; i++) {
		/* Audit backpressure: ask again (d_call_retry). */
		usleep(250000);
		call.request.deadline_ns = now_ns() + 1000000000ull;
		dprintf(1, "WAY-RT note [%s] unprivileged decide call: audit backpressure on try %d: again\n",
			rt_test, i);
		errno = 0;
	}
	if (!errno)
		rt_ok("unprivileged decide call answered (DECIDE inherited; advice only)");
	/* Every task inherits its parent's rights (cred.c), DECIDE among
	 * them: EPERM here would be a right that was lost on the way. */
	else if (errno == EAGAIN || errno == EIO)
		rt_notrun("unprivileged decide call hit audit backpressure (%s) on all %d calls over ten seconds",
			  strerror(errno), RT_DECIDE_TRIES);
	else
		rt_bad(__FILE_NAME__, __LINE__, "unprivileged decide call: %s", strerror(errno));
	close(fd);
	return rt_failed;
}

/* ---- body ---------------------------------------------------------------- */

void rt_run_decide(void)
{
	static struct decide_shared shared;

	rt_test = "decide";
	dd = rt_open_dev(RT_DECIDE_DEV);
	if (dd < 0 && errno == ENOENT) {
		/* The variant does not build or load the decide module. */
		rt_notrun("no %s: the decide attack group did not run", RT_DECIDE_DEV);
		return;
	}
	if (dd < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "open %s: %s", RT_DECIDE_DEV, strerror(errno));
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
	if (rt_failed)
		rt_bad(__FILE_NAME__, __LINE__, "decide attack group failed");
	else
		rt_ok("decide attack group done");
}
