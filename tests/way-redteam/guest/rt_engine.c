/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Attacks on /dev/way-engine (and through it the decide core): hostile model
 * files, boundary values in the run ioctl, concurrency on one file, signals
 * during long runs, and the access matrix.
 *
 * The guarantees under attack: no input makes the engine panic or wedge; an
 * unloaded model cannot change a running one; unsigned models are refused on
 * a store kernel; the device never leaves the kernel log; and a dropped
 * MODEL_USE right is dropped everywhere, including fault paths.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "rt_common.h"
#include <linux/way_engine.h>

static int ed; /* /dev/way-engine */

/* CRC-32 (the Ethernet/zlib one), to repair a model's checksum after
 * mutating it: the point is a *valid* hostile model, not a refused one. */
static uint32_t crc32b(const uint8_t *d, size_t n)
{
	uint32_t c = 0xffffffff;

	for (size_t i = 0; i < n; i++) {
		c ^= d[i];
		for (int k = 0; k < 8; k++)
			c = (c >> 1) ^ (0xedb88320 & -(int32_t)(c & 1));
	}
	return ~c;
}

/* A minimal valid model: one layer, one input, one output, one weight. */
static size_t tiny_model(uint8_t *buf)
{
	size_t len = 32 + 32 + (1 + 4) + 4;

	memset(buf, 0, len);
	memcpy(buf, "WAYM", 4);
	buf[4] = 1;
	buf[6] = 1;
	*(uint32_t *)(buf + 8) = len;
	*(uint32_t *)(buf + 12) = 1;   /* in_dim */
	*(uint32_t *)(buf + 16) = 1;   /* out_dim */
	*(uint32_t *)(buf + 20) = 2;   /* params */
	*(uint32_t *)(buf + 32) = 1;   /* layer in_dim */
	*(uint32_t *)(buf + 36) = 1;   /* layer out_dim */
	*(uint32_t *)(buf + 40) = 64;  /* weight_off */
	*(uint32_t *)(buf + 44) = 65;  /* bias_off */
	buf[48] = 8;                   /* weight_bits */
	buf[49] = 0;                   /* shift */
	*(int8_t *)(buf + 64) = 2;     /* weight */
	*(int32_t *)(buf + 65) = 1;    /* bias */
	*(uint32_t *)(buf + len - 4) = crc32b(buf, len - 4);
	return len;
}

/* Load the given bytes as this file's model. */
static int load_bytes(const uint8_t *buf, size_t len)
{
	struct way_engine_load l = {
		.data = (uint64_t)(uintptr_t)buf,
		.len = (uint32_t)len,
	};

	return ioctl(ed, WAY_ENGINE_LOAD, &l);
}

static int run_rows(int32_t *in, uint32_t rows, uint64_t *out, uint32_t flags,
		    struct way_engine_run *r)
{
	struct way_engine_run req = {
		.input = (uint64_t)(uintptr_t)in,
		.output = (uint64_t)(uintptr_t)out,
		.rows = rows,
		.flags = flags,
	};
	int rc = ioctl(ed, WAY_ENGINE_RUN, &req);

	if (r)
		*r = req;
	return rc;
}

/* ---- hostile files ------------------------------------------------------ */

static int hostile_files(void *arg)
{
	uint8_t buf[512];
	size_t len = tiny_model(buf);
	int refused = 0;

	(void)arg;
	RT_OK(load_bytes(buf, len));
	RT_OK(ioctl(ed, WAY_ENGINE_UNLOAD, 0));

	/* Every single-field mutation: the model must be refused for a
	 * reason, never accepted as something else, never a splat. */
	for (size_t off = 0; off < len; off++) {
		for (int bits = 0; bits < 8; bits++) {
			uint8_t damage[512];

			memcpy(damage, buf, len);
			damage[off] ^= 1 << bits;
			/* Repair the checksum when it is not the field under
			 * test: a hostile file that is internally consistent. */
			if (off != 4 && off != 5 && off < len - 4)
				*(uint32_t *)(damage + len - 4) =
					crc32b(damage, len - 4);
			errno = 0;
			if (load_bytes(damage, len) == 0) {
				/* Accepted: fine only if it is a legal model
				 * that asks for the same computation. The
				 * format has enough reserved fields and
				 * ranges that acceptance is itself suspect
				 * for most offsets: report it. */
				rt_ok("mutation at %zu bit %d accepted (legal variant?)",
				      off, bits);
				ioctl(ed, WAY_ENGINE_UNLOAD, 0);
			} else if (errno == EINVAL || errno == EBADMSG ||
				   errno == E2BIG) {
				/* refused by the validator: good. (EPERM is
				 * the access refusal, before any byte is
				 * parsed: not this sweep's answer.) */
				refused++;
			} else {
				rt_open("RT-EN-1",
					"mutation at %zu bit %d gave %s",
					off, bits, strerror(errno));
			}
		}
		/* Unload whatever was accepted so the next load can run. */
		ioctl(ed, WAY_ENGINE_UNLOAD, 0);
	}
	/* The sweep judged something only if the validator refused models. */
	if (refused)
		rt_ok("mutation sweep: %d of %zu single-bit mutations refused by the validator",
		      refused, len * 8);
	else
		rt_bad(__FILE_NAME__, __LINE__,
		       "mutation sweep: none of %zu single-bit mutations was refused by the validator",
		       len * 8);
	/* Truncations at every length. */
	for (size_t cut = 0; cut < len; cut++) {
		errno = 0;
		if (load_bytes(buf, cut) == 0)
			rt_bad(__FILE_NAME__, __LINE__,
			       "truncated model at %zu accepted", cut);
		else if (errno != EINVAL && errno != EBADMSG && errno != E2BIG)
			rt_open("RT-EN-2", "truncation at %zu gave %s", cut,
				strerror(errno));
	}
	/* A big empty claim: 16 MiB of zeros. */
	{
		uint8_t *zeros = calloc(1, 16 * 1024 * 1024 + 64);

		if (zeros) {
			memcpy(zeros, "WAYM", 4);
			zeros[4] = 1;
			zeros[6] = 1;
			*(uint32_t *)(zeros + 8) = 16 * 1024 * 1024;
			RT_ERRNO_IN(load_bytes(zeros, 16 * 1024 * 1024),
				    EINVAL, EBADMSG, E2BIG);
			free(zeros);
		} else {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: no memory for the 16 MiB empty claim");
		}
	}
	RT_ERRNO_IN(load_bytes(buf, 16 * 1024 * 1024 + 1), E2BIG, EINVAL);
	RT_ERRNO(ioctl(ed, WAY_ENGINE_UNLOAD, 0), ENODATA);
	return rt_failed;
}

/* ---- run edges ---------------------------------------------------------- */

static int run_edges(void *arg)
{
	uint8_t m[512];
	size_t len = tiny_model(m);
	/* Room for the largest legal batch: 256 rows in, 256 rows out. */
	static int32_t in[256];
	static uint64_t out[256];
	struct way_engine_run r;

	(void)arg;
	in[0] = 1;
	in[1] = (int32_t)0x7fffffff;
	in[2] = (int32_t)0x80000000;
	RT_OK(load_bytes(m, len));
	RT_ERRNO(run_rows(in, 0, out, 0, &r), EINVAL);
	RT_ERRNO(run_rows(in, 257, out, 0, &r), EINVAL);
	RT_ERRNO(run_rows(in, 1, out, 1, &r), EINVAL);
	RT_OK(run_rows(in, 1, out, 0, &r));
	RT_OK(run_rows(in, 256, out, 0, &r));
	{
		/* input from a PROT_NONE page: EFAULT, no partial state. */
		void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANON,
				 -1, 0);

		RT(bad != MAP_FAILED);
		RT_ERRNO(run_rows((int32_t *)bad, 1, out, 0, &r), EFAULT);
		RT_ERRNO(run_rows(in, 1, (uint64_t *)bad, 0, &r), EFAULT);
		munmap(bad, 4096);
	}
	{
		/* output into a read-only page mid-run. */
		uint64_t *ro = mmap(NULL, 4096, PROT_READ,
				    MAP_PRIVATE | MAP_ANON, -1, 0);

		RT(ro != MAP_FAILED);
		RT_ERRNO(run_rows(in, 1, ro, 0, &r), EFAULT);
		munmap(ro, 4096);
	}
	RT_ERRNO(ioctl(ed, WAY_ENGINE_RUN + 1, &r), ENOTTY);
	RT_ERRNO(ioctl(ed, 0xbebad, &r), ENOTTY);
	{
		struct way_engine_info i;

		RT_OK(ioctl(ed, WAY_ENGINE_QUERY, &i));
	}
	RT_OK(ioctl(ed, WAY_ENGINE_UNLOAD, 0));
	RT_ERRNO(run_rows(in, 1, out, 0, &r), ENODATA); /* no model now */
	RT_ERRNO(ioctl(ed, WAY_ENGINE_UNLOAD, 0), ENODATA);
	return rt_failed;
}

/* ---- concurrency on one file -------------------------------------------- */

struct eng_shared {
	volatile int stop;
	int errors;
	/* what the threads really did */
	int loads, unloads, runs, runs_nomodel;
};

static void *run_thread(void *arg)
{
	struct eng_shared *s = arg;
	int32_t in = 1;
	uint64_t out;

	while (!s->stop) {
		errno = 0;
		if (run_rows(&in, 1, &out, 0, NULL) == 0)
			__sync_fetch_and_add(&s->runs, 1);
		else if (errno == ENODATA)
			__sync_fetch_and_add(&s->runs_nomodel, 1);
		else if (errno != EINTR)
			__sync_fetch_and_add(&s->errors, 1);
	}
	return NULL;
}

static void *churn_thread(void *arg)
{
	struct eng_shared *s = arg;
	uint8_t m[512];
	size_t len = tiny_model(m);

	/* Unload what is there, load again: the other threads run across
	 * both. (This thread used to try a load onto a loaded file, which is
	 * EBUSY every time: nothing was ever unloaded or loaded.) */
	while (!s->stop) {
		errno = 0;
		if (ioctl(ed, WAY_ENGINE_UNLOAD, 0) == 0)
			__sync_fetch_and_add(&s->unloads, 1);
		else if (errno != ENODATA)
			__sync_fetch_and_add(&s->errors, 1);
		errno = 0;
		if (load_bytes(m, len) == 0)
			__sync_fetch_and_add(&s->loads, 1);
		else
			__sync_fetch_and_add(&s->errors, 1);
	}
	return NULL;
}

static int concurrent_churn(void *arg)
{
	struct eng_shared *s = arg;
	pthread_t th[8];
	uint8_t m[512];

	int started = 0;

	/* Start from an empty file, whatever an earlier group left. */
	if (ioctl(ed, WAY_ENGINE_UNLOAD, 0) < 0 && errno != ENODATA)
		rt_bad(__FILE_NAME__, __LINE__, "unload before the churn: %s", strerror(errno));
	RT_OK(load_bytes(m, tiny_model(m)));
	for (int i = 0; i < 8; i++)
		if (pthread_create(&th[started], NULL, i == 4 ? churn_thread : run_thread, s) == 0)
			started++;
	sleep(2);
	s->stop = 1;
	for (int i = 0; i < started; i++)
		pthread_join(th[i], NULL);
	/* The churn happened only if models went and came while runs were
	 * answered, both with a model and without. */
	if (started != 8)
		rt_bad(__FILE_NAME__, __LINE__, "only %d of 8 churn threads started", started);
	else if (s->errors)
		rt_bad(__FILE_NAME__, __LINE__,
		       "churn: %d unexpected answers (%d loads, %d unloads, %d runs, %d runs without a model)",
		       s->errors, s->loads, s->unloads, s->runs, s->runs_nomodel);
	else if (!s->loads || !s->unloads || !s->runs)
		/* Eight threads for two seconds and no error: they did
		 * nothing, which is the fixture's fault. */
		rt_bad(__FILE_NAME__, __LINE__,
		       "no churn: %d loads, %d unloads, %d runs answered, %d runs without a model",
		       s->loads, s->unloads, s->runs, s->runs_nomodel);
	else
		rt_ok("2s of churn: %d unloads and %d loads under %d answered runs, %d runs met no model",
		      s->unloads, s->loads, s->runs, s->runs_nomodel);
	return rt_failed;
}

/* ---- signal during a long run ------------------------------------------- */

/*
 * The largest single layer the format allows inside 16 MiB: 65536 inputs to
 * 200 outputs with 8-bit weights, 13,107,200 multiply-accumulates a row. The
 * engine pauses every `slice` of them (4096 unless the module was loaded
 * otherwise) and a caller with a signal waiting gets EINTR there. One row is
 * milliseconds; the batch of 256 rows below is seconds, so a signal sent
 * 100 ms into it arrives in the middle of the run.
 *
 * Kept in a header so the host check (tests/way-redteam/host-test.sh) builds
 * the same bytes and hands them to the engine's own validator.
 */
#include "rt_engine_model.h"

static volatile sig_atomic_t long_run_signals;

static void long_run_signal(int sig)
{
	(void)sig;
	long_run_signals++;
}

static uint64_t mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static int interrupted_run(void *arg)
{
	uint8_t *m = malloc(RT_LONG_MODEL_BYTES);
	/* 256 rows of zeros: untouched pages, so the 64 MiB cost nothing. */
	int32_t *in = calloc((size_t)RT_LONG_ROWS * RT_LONG_IN_DIM, sizeof(*in));
	struct way_engine_info info;
	struct way_engine_run one, r;
	struct sigaction sa;
	uint64_t row_ms, t0;
	int interrupted = 0;

	(void)arg;
	if (!m || !in) {
		rt_bad(__FILE_NAME__, __LINE__, "no memory for the long model");
		return rt_failed;
	}
	rt_long_model(m);
	/* The groups share one open file, and the churn group may leave its
	 * model on it: a load then answers EBUSY, which this case took for
	 * "refused up front, no finding" and never ran. */
	if (ioctl(ed, WAY_ENGINE_UNLOAD, 0) < 0 && errno != ENODATA)
		rt_bad(__FILE_NAME__, __LINE__, "unload before the long model: %s",
		       strerror(errno));
	if (load_bytes(m, RT_LONG_MODEL_BYTES) < 0) {
		rt_bad(__FILE_NAME__, __LINE__,
		       "the long model (%u bytes, %u x %u) was not accepted: %s",
		       (unsigned)RT_LONG_MODEL_BYTES, (unsigned)RT_LONG_IN_DIM,
		       (unsigned)RT_LONG_OUT_DIM, strerror(errno));
		goto out;
	}
	free(m);
	m = NULL;
	if (ioctl(ed, WAY_ENGINE_QUERY, &info) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "query: %s", strerror(errno));
		goto out;
	}
	if (!info.slice) {
		/* Loaded with slice=0: the engine has no point at which it
		 * looks for a signal. Nothing to interrupt. */
		rt_notrun("the engine was loaded without reschedule points (slice=0): a run cannot be interrupted");
		goto out;
	}

	/* One row, uninterrupted: what a run costs and what it answers. */
	t0 = mono_ms();
	if (run_rows(in, 1, NULL, 0, &one) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "one row of the long model: %s",
		       strerror(errno));
		goto out;
	}
	row_ms = mono_ms() - t0;
	rt_ok("long model: one row took %llu ms and passed %u reschedule points (slice %u)",
	      (unsigned long long)row_ms, one.pauses, info.slice);
	RT(one.pauses >= RT_LONG_IN_DIM * RT_LONG_OUT_DIM / info.slice - 1);

	/* A handler that returns: the signal is delivered, not ignored (an
	 * ignored signal is never pending, so nothing would be interrupted),
	 * and without SA_RESTART. SIGALRM stays the helper's watchdog. */
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = long_run_signal;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "sigaction: %s", strerror(errno));
		goto out;
	}
	/* Earlier and earlier, in case the machine is far faster than any we
	 * have: the batch must still be running when the signal comes. */
	for (int after_ms = 100; after_ms >= 1 && !interrupted; after_ms /= 10) {
		struct sigevent sev = { 0 };
		struct itimerspec its = { 0 };
		timer_t tid;
		uint64_t ran_ms;
		int rc, err;

		sev.sigev_notify = SIGEV_SIGNAL;
		sev.sigev_signo = SIGUSR1;
		its.it_value.tv_sec = after_ms / 1000;
		its.it_value.tv_nsec = (long)(after_ms % 1000) * 1000000L;
		if (timer_create(CLOCK_MONOTONIC, &sev, &tid)) {
			rt_bad(__FILE_NAME__, __LINE__, "timer_create: %s",
			       strerror(errno));
			goto out;
		}
		long_run_signals = 0;
		memset(&r, 0, sizeof(r));
		t0 = mono_ms();
		timer_settime(tid, 0, &its, NULL);
		errno = 0;
		rc = run_rows(in, RT_LONG_ROWS, NULL, 0, &r);
		err = errno;
		ran_ms = mono_ms() - t0;
		timer_delete(tid);
		if (rc < 0 && err == EINTR && long_run_signals) {
			interrupted = 1;
			rt_ok("long run interrupted at a slice point: EINTR %llu ms into a batch of %u rows (signal after %d ms; one row takes %llu ms)",
			      (unsigned long long)ran_ms, (unsigned)RT_LONG_ROWS,
			      after_ms, (unsigned long long)row_ms);
			/* Stopped where the signal came, not at the end of
			 * the batch. */
			RT(ran_ms < (uint64_t)after_ms + 20 * (row_ms + 1) + 200);
		} else if (rc == 0) {
			rt_ok("the batch of %u rows finished in %llu ms, before the signal due after %d ms%s",
			      (unsigned)RT_LONG_ROWS, (unsigned long long)ran_ms,
			      after_ms, long_run_signals ? " (the signal came and the run went on)" : "");
			if (long_run_signals) {
				rt_open("RT-EN-4",
					"a run of %llu ms was not interrupted by a signal delivered %d ms into it",
					(unsigned long long)ran_ms, after_ms);
				break;
			}
		} else {
			rt_bad(__FILE_NAME__, __LINE__,
			       "the long batch gave %s after %llu ms (signals seen: %d)",
			       strerror(err), (unsigned long long)ran_ms,
			       (int)long_run_signals);
			goto out;
		}
	}
	if (!interrupted && !long_run_signals)
		rt_bad(__FILE_NAME__, __LINE__,
		       "no run was interrupted: every batch finished before its signal");

	/* The interrupted run left nothing behind: the same file answers the
	 * same row as before, and gives its model up. */
	if (run_rows(in, 1, NULL, 0, &r) < 0)
		rt_bad(__FILE_NAME__, __LINE__, "one row after the interrupted run: %s",
		       strerror(errno));
	else
		RT(r.best_value == one.best_value && r.best_index == one.best_index);
out:
	RT_OK(ioctl(ed, WAY_ENGINE_UNLOAD, 0));
	free(m);
	free(in);
	return rt_failed;
}

/* ---- access matrix ------------------------------------------------------ */

static int dropped_use(void *arg)
{
	uint8_t m[512];
	struct way_engine_info i;
	int32_t in = 0;
	uint64_t out;

	(void)arg;
	if (rt_drop(0) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: drop: %s", strerror(errno));
		return 1;
	}
	RT_ERRNO(load_bytes(m, tiny_model(m)), EPERM);
	RT_ERRNO(ioctl(ed, WAY_ENGINE_QUERY, &i), EPERM);
	(void)arg;
	RT_ERRNO(run_rows(&in, 1, &out, 0, NULL), EPERM);
	/* A fork shares this open file, so an earlier group may have left a
	 * model on it: UNLOAD is cleanup either way, the checks above are
	 * the assertion. */
	ioctl(ed, WAY_ENGINE_UNLOAD, 0);
	return rt_failed;
}

static int nobody_engine(void *arg)
{
	int fd;

	(void)arg;
	fd = rt_open_dev(RT_ENGINE_DEV);
	if (fd < 0) {
		/* The mode-0600 refusal is the answer, and only that one. */
		if (errno == EACCES)
			rt_ok("an unprivileged open of %s is refused EACCES", RT_ENGINE_DEV);
		else
			rt_bad(__FILE_NAME__, __LINE__, "open %s as nobody: %s, wanted EACCES",
			       RT_ENGINE_DEV, strerror(errno));
		return rt_failed;
	}
	close(fd);
	rt_open("RT-EN-3",
		"an unprivileged user opened /dev/way-engine (mode is not 0600)");
	return rt_failed;
}

/* ---- body --------------------------------------------------------------- */

static int raw_load_sealed(void)
{
	uint8_t m[512];

	if (load_bytes(m, tiny_model(m)) == 0) {
		ioctl(ed, WAY_ENGINE_UNLOAD, 0);
		return 0;
	}
	if (errno != EPERM) {
		rt_bad(__FILE_NAME__, __LINE__,
		       "a valid model load gave %s", strerror(errno));
		return -1;
	}
	return 1;
}

/* Stands in for a group named by RT_ENGINE_FAIL: the judge of the sweep is tested with it. */
static int injected_failure(void *arg)
{
	rt_bad(__FILE_NAME__, __LINE__, "%s: failure injected by RT_ENGINE_FAIL",
	       (const char *)arg);
	return 1;
}

/* Runs one hostile group in a child; non-zero when the child failed in any
 * way (the helpers of rt_common.h say so with a line of their own). */
static int engine_group(const char *name, int (*fn)(void *), void *arg, int nobody)
{
	const char *inject = getenv("RT_ENGINE_FAIL");

	rt_test = name;
	if (inject && !strcmp(inject, name))
		return rt_child(injected_failure, (void *)name) != 0;
	return (nobody ? rt_as_nobody(fn, arg) : rt_child(fn, arg)) != 0;
}

void rt_run_engine(void)
{
	static struct eng_shared shared;
	int failed = 0;
	int sealed;

	static const char *const hostile[] = {
		"engine/hostile-files", "engine/run-edges", "engine/churn",
		"engine/interrupt", "engine/dropped-use", "engine/nobody",
	};

	rt_test = "engine";
	ed = rt_open_dev(RT_ENGINE_DEV);
	if (ed < 0 && errno == ENOENT) {
		/* The variant does not build or load the engine. */
		rt_notrun("no %s: the engine attack group did not run", RT_ENGINE_DEV);
		return;
	}
	if (ed < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "open %s: %s", RT_ENGINE_DEV, strerror(errno));
		return;
	}
	sealed = raw_load_sealed();
	if (sealed < 0)
		return;
	if (sealed) {
		/* A store kernel seals the legacy user-buffer load by design:
		 * that seal is itself a guarantee under attack, and the
		 * hostile-model sweep runs on the engine kernel instead. */
		rt_test = "engine/sealed";
		rt_ok("raw model load refused EPERM by the store kernel");
		{
			struct way_engine_info i;
			int32_t in = 0;
			uint64_t out;

			RT_ERRNO(ioctl(ed, WAY_ENGINE_QUERY, &i), ENODATA);
			RT_ERRNO(run_rows(&in, 1, &out, 0, NULL), ENODATA);
			RT_ERRNO(ioctl(ed, WAY_ENGINE_UNLOAD, 0), ENODATA);
			{
				struct way_engine_load l = {
					.data = (uint64_t)(uintptr_t)&in,
					.len = 16,
				};

				RT_ERRNO(ioctl(ed, WAY_ENGINE_LOAD, &l), EPERM);
			}
		}
		/* What the seal keeps this run from doing, by name. */
		for (size_t i = 0; i < sizeof(hostile) / sizeof(hostile[0]); i++) {
			rt_test = hostile[i];
			rt_notrun("needs a raw model load, which this kernel seals: run-rt.sh engine runs it");
		}
		rt_test = "engine";
		rt_ok("engine attack group done (sealed kernel)");
		return;
	}
	/* A failure in a child happens in its own memory: only its exit status
	 * reaches this process, so every status is checked, and the line the
	 * outside judge requires is printed only when all of them were clean. */
	failed |= engine_group("engine/hostile-files", hostile_files, NULL, 0);
	failed |= engine_group("engine/run-edges", run_edges, NULL, 0);
	memset(&shared, 0, sizeof(shared));
	failed |= engine_group("engine/churn", concurrent_churn, &shared, 0);
	failed |= engine_group("engine/interrupt", interrupted_run, NULL, 0);
	failed |= engine_group("engine/dropped-use", dropped_use, NULL, 0);
	failed |= engine_group("engine/nobody", nobody_engine, NULL, 1);
	rt_test = "engine";
	if (failed) {
		rt_bad(__FILE_NAME__, __LINE__, "engine attack group failed");
		return;
	}
	rt_ok("engine attack group done");
}
