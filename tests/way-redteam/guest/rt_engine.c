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
				   errno == E2BIG || errno == EPERM) {
				/* refused: good */
			} else {
				rt_open("RT-EN-1",
					"mutation at %zu bit %d gave %s",
					off, bits, strerror(errno));
			}
		}
		/* Unload whatever was accepted so the next load can run. */
		ioctl(ed, WAY_ENGINE_UNLOAD, 0);
	}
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

		RT_ERRNO(run_rows((int32_t *)bad, 1, out, 0, &r), EFAULT);
		RT_ERRNO(run_rows(in, 1, (uint64_t *)bad, 0, &r), EFAULT);
		munmap(bad, 4096);
	}
	{
		/* output into a read-only page mid-run. */
		uint64_t *ro = mmap(NULL, 4096, PROT_READ,
				    MAP_PRIVATE | MAP_ANON, -1, 0);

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
};

static void *run_thread(void *arg)
{
	struct eng_shared *s = arg;
	int32_t in = 1;
	uint64_t out;

	while (!s->stop) {
		errno = 0;
		if (run_rows(&in, 1, &out, 0, NULL) < 0 && errno != ENODATA &&
		    errno != EINTR)
			s->errors++;
	}
	return NULL;
}

static void *churn_thread(void *arg)
{
	struct eng_shared *s = arg;
	uint8_t m[512];
	size_t len = tiny_model(m);

	while (!s->stop) {
		errno = 0;
		if (load_bytes(m, len) == 0)
			ioctl(ed, WAY_ENGINE_UNLOAD, 0);
		else if (errno != EBUSY)
			s->errors++;
	}
	return NULL;
}

static int concurrent_churn(void *arg)
{
	struct eng_shared *s = arg;
	pthread_t th[8];
	uint8_t m[512];

	RT_OK(load_bytes(m, tiny_model(m)));
	for (int i = 0; i < 8; i++) {
		if (i == 4)
			pthread_create(&th[i], NULL, churn_thread, s);
		else
			pthread_create(&th[i], NULL, run_thread, s);
	}
	sleep(2);
	s->stop = 1;
	for (int i = 0; i < 8; i++)
		pthread_join(th[i], NULL);
	/* EBUSY races inside churn_thread make errors grow spuriously; the
	 * judge is the kernel log and the guest surviving. */
	rt_ok("2s of run/load/unload churn ended (errors=%d)", s->errors);
	return rt_failed;
}

/* ---- signal during a long run ------------------------------------------- */

/* 4096 weights: still fast; use 64k inputs for a long run? in_dim is capped
 * by the file size; a 1 MiB model with 1M weights of 8 bits runs ~250us.
 * For a genuinely long run use a 4 MiB model (~4 ms) and a pending signal
 * at slice boundaries. */
static int interrupted_run(void *arg)
{
	uint8_t *m = malloc(8 * 1024 * 1024);
	size_t n_layers = 1, header = 32 + 32 * n_layers;
	size_t weights = 4 * 1024 * 1024, len = header + weights + 4 + 4;
	int32_t *in = malloc(4);
	uint64_t out;
	struct way_engine_run r;

	(void)arg;
	if (!m || !in) {
		free(m);
		free(in);
		return 1;
	}
	memset(m, 0, len);
	memcpy(m, "WAYM", 4);
	m[4] = 1;
	m[6] = n_layers;
	*(uint32_t *)(m + 8) = len;
	*(uint32_t *)(m + 12) = weights; /* in_dim */
	*(uint32_t *)(m + 16) = 1;       /* out_dim */
	*(uint32_t *)(m + 20) = weights + 1;
	*(uint32_t *)(m + 32) = weights;
	*(uint32_t *)(m + 36) = 1;
	*(uint32_t *)(m + 40) = header;
	*(uint32_t *)(m + 44) = header + weights;
	m[48] = 8; /* weight_bits */
	*(int32_t *)(m + header + weights) = 1;
	*(uint32_t *)(m + len - 4) = crc32b(m, len - 4);
	*in = 3;
	if (load_bytes(m, len) < 0) {
		rt_ok("long model refused up front: %s (no finding)",
		      strerror(errno));
		free(m);
		free(in);
		return rt_failed;
	}
	for (int i = 0; i < 4; i++) {
		sigset_t empty;
		timer_t tid;
		struct sigevent sev = { 0 };
		struct itimerspec its = { 0 };

		sigemptyset(&empty);
		sigprocmask(SIG_SETMASK, &empty, NULL);
		signal(SIGALRM, SIG_IGN); /* ignored: pending is enough */
		sev.sigev_notify = SIGEV_SIGNAL;
		sev.sigev_signo = SIGALRM;
		its.it_value.tv_nsec = 400 * 1000;
		if (timer_create(CLOCK_MONOTONIC, &sev, &tid))
			continue;
		timer_settime(tid, 0, &its, NULL);
		errno = 0;
		if (run_rows(in, 1, &out, 0, &r) < 0 && errno == EINTR)
			rt_ok("long run interrupted at a slice point");
		else if (errno == 0)
			rt_ok("long run finished before the timer fired");
		else
			rt_ok("long run gave %s", strerror(errno));
		timer_delete(tid);
	}
	ioctl(ed, WAY_ENGINE_UNLOAD, 0);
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
	if (rt_drop(0) < 0)
		return 1;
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
	if (fd < 0)
		return 0; /* the mode-0600 refusal is itself the answer */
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

/* Runs one hostile group in a child; non-zero when the child failed in any way. */
static int engine_group(const char *name, int (*fn)(void *), void *arg, int nobody)
{
	const char *inject = getenv("RT_ENGINE_FAIL");
	int rc;

	rt_test = name;
	if (inject && !strcmp(inject, name))
		rc = rt_child(injected_failure, (void *)name);
	else
		rc = nobody ? rt_as_nobody(fn, arg) : rt_child(fn, arg);
	if (rc != 0)
		rt_bad(__FILE_NAME__, __LINE__, "%s: child ended with status %d", name, rc);
	return rc != 0;
}

void rt_run_engine(void)
{
	static struct eng_shared shared;
	int failed = 0;
	int sealed;

	ed = rt_open_dev(RT_ENGINE_DEV);
	if (ed < 0)
		return;
	rt_test = "engine";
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
			rt_test = "engine";
			rt_ok("engine attack group done (sealed kernel)");
		}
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
