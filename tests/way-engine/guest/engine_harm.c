// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The harm measurement of the small-model engine, run inside the guest.
 *
 * One thread sleeps to an absolute deadline every millisecond and records
 * how late it wakes. Meanwhile one thread per processor, each pinned to its
 * own, does one of three things:
 *
 *   idle    nothing: the reference
 *   spin    counts in user space: an ordinary busy processor, for comparison
 *   engine  runs a model through /dev/way-engine as fast as it can, each
 *           thread with its own open file and its own copy of the model
 *
 * The lateness is reported as median, 99th percentile and maximum. Under
 * the "other" policy the measuring thread is an ordinary task; under "fifo"
 * it has real-time priority 50.
 *
 * usage: engine_harm <models-dir> <model> <idle|spin|engine> <other|fifo> <seconds>
 */

#define _GNU_SOURCE
#include "common.h"

#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/prctl.h>

#define PERIOD_NS 1000000ull

enum load { LOAD_IDLE, LOAD_SPIN, LOAD_ENGINE };

struct worker {
	pthread_t thread;
	int cpu;
	enum load load;
	const void *model;
	size_t model_len;
	const int32_t *input;
	unsigned int out_dim;
	uint64_t calls;
};

static atomic_int stop;
static atomic_int ready;
static atomic_int broken;
static atomic_int measuring;

static void *work(void *arg)
{
	struct worker *w = arg;
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(w->cpu, &set);
	if (pthread_setaffinity_np(pthread_self(), sizeof(set), &set))
		atomic_store(&broken, 1);

	if (w->load == LOAD_SPIN) {
		volatile uint64_t counter = 0;

		atomic_fetch_add(&ready, 1);
		while (!atomic_load_explicit(&stop, memory_order_relaxed))
			counter++;
		w->calls = counter;
	} else if (w->load == LOAD_ENGINE) {
		int64_t *out = calloc(w->out_dim, sizeof(*out));
		int fd = engine_open();
		struct way_engine_run run;

		if (!out || engine_load(fd, w->model, w->model_len))
			atomic_store(&broken, 1);
		atomic_fetch_add(&ready, 1);
		while (!atomic_load_explicit(&stop, memory_order_relaxed)) {
			if (engine_run(fd, w->input, 1, out, &run)) {
				atomic_store(&broken, 1);
				break;
			}
			/* Count completions only during the timer measurement. */
			if (atomic_load_explicit(&measuring, memory_order_relaxed))
				w->calls++;
		}
		close(fd);
		free(out);
	} else {
		atomic_fetch_add(&ready, 1);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	const char *dir, *model, *load_name, *policy;
	unsigned int seconds, cpus, params = 0, slice = 0, overruns = 0;
	struct way_engine_info info;
	struct worker *workers;
	struct vectors v;
	struct timespec next;
	enum load load;
	uint64_t *late, n, began, took, calls = 0;
	size_t model_len;
	void *bytes;
	char path[512];
	int fd;

	if (argc != 6) {
		fprintf(stderr,
			"usage: engine_harm <models-dir> <model> <idle|spin|engine> <other|fifo> <seconds>\n");
		return 2;
	}
	dir = argv[1];
	model = argv[2];
	load_name = argv[3];
	policy = argv[4];
	seconds = (unsigned int)atoi(argv[5]);
	load = !strcmp(load_name, "engine") ? LOAD_ENGINE :
	       !strcmp(load_name, "spin") ? LOAD_SPIN : LOAD_IDLE;
	if (seconds < 1 || (strcmp(policy, "other") && strcmp(policy, "fifo")))
		return 2;
	setvbuf(stdout, NULL, _IOLBF, 0);

	snprintf(path, sizeof(path), "%s/%s.wayv", dir, model);
	read_vectors(path, &v);
	snprintf(path, sizeof(path), "%s/%s.waym", dir, model);
	bytes = read_file(path, &model_len);
	fd = engine_open();
	if (engine_load(fd, bytes, model_len) || ioctl(fd, WAY_ENGINE_QUERY, &info))
		die(path);
	params = info.params;
	slice = info.slice;
	close(fd);

	n = (uint64_t)seconds * (1000000000ull / PERIOD_NS);
	late = calloc(n, sizeof(*late));
	cpus = (unsigned int)sysconf(_SC_NPROCESSORS_ONLN);
	workers = calloc(cpus, sizeof(*workers));
	if (!late || !workers)
		die("calloc");

	/* No page fault and no timer slack may be mistaken for the scheduler. */
	if (mlockall(MCL_CURRENT | MCL_FUTURE))
		die("mlockall");
	memset(late, 0, n * sizeof(*late));
	if (prctl(PR_SET_TIMERSLACK, 1UL))
		die("prctl");

	for (unsigned int i = 0; i < cpus; i++) {
		workers[i] = (struct worker){
			.cpu = (int)i,
			.load = load,
			.model = bytes,
			.model_len = model_len,
			.input = v.cases[i % v.count].in,
			.out_dim = v.out_dim,
		};
		if (pthread_create(&workers[i].thread, NULL, work, &workers[i]))
			die("pthread_create");
	}
	while (atomic_load(&ready) < (int)cpus)
		usleep(1000);
	usleep(200000);

	if (!strcmp(policy, "fifo")) {
		struct sched_param param = { .sched_priority = 50 };

		if (sched_setscheduler(0, SCHED_FIFO, &param))
			die("sched_setscheduler");
	}

	began = now_ns();
	atomic_store_explicit(&measuring, 1, memory_order_relaxed);
	clock_gettime(CLOCK_MONOTONIC, &next);
	for (uint64_t i = 0; i < n; i++) {
		uint64_t due, now;

		next.tv_nsec += PERIOD_NS;
		if (next.tv_nsec >= 1000000000) {
			next.tv_nsec -= 1000000000;
			next.tv_sec++;
		}
		due = (uint64_t)next.tv_sec * 1000000000ull + next.tv_nsec;
		while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == EINTR)
			;
		now = now_ns();
		late[i] = now > due ? now - due : 0;
		/* A wake-up later than a whole period: start again from now. */
		if (late[i] >= PERIOD_NS) {
			overruns++;
			clock_gettime(CLOCK_MONOTONIC, &next);
		}
	}
	atomic_store_explicit(&measuring, 0, memory_order_relaxed);
	took = now_ns() - began;

	if (!strcmp(policy, "fifo")) {
		struct sched_param param = { 0 };

		sched_setscheduler(0, SCHED_OTHER, &param);
	}
	atomic_store(&stop, 1);
	for (unsigned int i = 0; i < cpus; i++) {
		pthread_join(workers[i].thread, NULL);
		calls += workers[i].calls;
	}
	if (atomic_load(&broken)) {
		printf("WAY-HARM FAILED a load thread could not run (model=%s load=%s)\n",
		       model, load_name);
		return 1;
	}

	qsort(late, n, sizeof(*late), compare_u64);
	printf("WAY-HARM model=%s params=%u policy=%s load=%s slice=%u cpus=%u samples=%llu p50_ns=%llu p99_ns=%llu max_ns=%llu overruns=%u load_calls_per_s=%llu\n",
	       model, params, policy, load_name, slice, cpus, (unsigned long long)n,
	       (unsigned long long)quantile(late, n, 500),
	       (unsigned long long)quantile(late, n, 990),
	       (unsigned long long)late[n - 1], overruns,
	       load == LOAD_ENGINE ? (unsigned long long)(calls * 1000000000ull / took) : 0ull);
	return 0;
}
