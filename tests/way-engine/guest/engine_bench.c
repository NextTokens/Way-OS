// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Time per inference of the small-model engine, measured inside the guest.
 *
 * Each model is loaded and run in a tight loop through /dev/way-engine. The
 * loop is timed in batches, and the time per call of each batch is one
 * sample. The time includes the system call; the floor line gives the cost
 * of a system call that does no inference (a query), so the two can be told
 * apart.
 *
 * usage: engine_bench <models-dir> <name>[:rows] ...
 */

#define _GNU_SOURCE
#include "common.h"

#define BATCHES 200

static void report(const char *model, unsigned int params, unsigned int rows,
		   unsigned int slice, unsigned int pauses, unsigned int per_batch,
		   uint64_t *samples)
{
	qsort(samples, BATCHES, sizeof(*samples), compare_u64);
	printf("WAY-BENCH model=%s params=%u rows=%u slice=%u pauses=%u calls=%u min_ns=%llu p50_ns=%llu p99_ns=%llu max_ns=%llu\n",
	       model, params, rows, slice, pauses, per_batch * BATCHES,
	       (unsigned long long)samples[0],
	       (unsigned long long)quantile(samples, BATCHES, 500),
	       (unsigned long long)quantile(samples, BATCHES, 990),
	       (unsigned long long)samples[BATCHES - 1]);
}

/* Calls per batch so that a batch lasts about `target_ns`. */
static unsigned int calibrate(uint64_t one_call_ns, uint64_t target_ns)
{
	uint64_t n = target_ns / (one_call_ns ? one_call_ns : 1);

	if (n < 1)
		n = 1;
	if (n > 20000)
		n = 20000;
	return (unsigned int)n;
}

static void bench(const char *dir, const char *spec)
{
	char name[128], path[512];
	unsigned int rows = 1, per_batch, pauses = 0;
	struct way_engine_info info;
	struct way_engine_run run;
	struct vectors v;
	uint64_t samples[BATCHES], start, one;
	int32_t *in;
	int64_t *out;
	int fd;

	if (sscanf(spec, "%127[^:]:%u", name, &rows) < 1 || rows < 1 ||
	    rows > WAY_ENGINE_MAX_ROWS) {
		fprintf(stderr, "fatal: bad model argument %s\n", spec);
		exit(2);
	}
	snprintf(path, sizeof(path), "%s/%s.wayv", dir, name);
	read_vectors(path, &v);
	snprintf(path, sizeof(path), "%s/%s.waym", dir, name);
	fd = engine_open();
	if (engine_load_file(fd, path) || ioctl(fd, WAY_ENGINE_QUERY, &info))
		die(path);

	in = calloc((size_t)rows * v.in_dim, sizeof(*in));
	out = calloc((size_t)rows * v.out_dim, sizeof(*out));
	if (!in || !out)
		die("calloc");
	for (unsigned int r = 0; r < rows; r++)
		memcpy(in + (size_t)r * v.in_dim, v.cases[r % v.count].in,
		       v.in_dim * sizeof(*in));

	/* Warm the caches, then find a batch size. */
	for (int i = 0; i < 3; i++)
		if (engine_run(fd, in, rows, out, &run))
			die("run");
	start = now_ns();
	if (engine_run(fd, in, rows, out, &run))
		die("run");
	one = now_ns() - start;
	pauses = run.pauses;
	per_batch = calibrate(one, 2000000);

	for (int b = 0; b < BATCHES; b++) {
		start = now_ns();
		for (unsigned int i = 0; i < per_batch; i++) {
			run.input = (uintptr_t)in;
			run.output = (uintptr_t)out;
			run.rows = rows;
			run.flags = 0;
			if (ioctl(fd, WAY_ENGINE_RUN, &run))
				die("run");
		}
		samples[b] = (now_ns() - start) / per_batch;
	}
	report(name, info.params, rows, info.slice, pauses, per_batch, samples);

	/* The floor: a call into the same device that runs nothing. */
	if (rows == 1 && info.params < 10) {
		for (int b = 0; b < BATCHES; b++) {
			start = now_ns();
			for (unsigned int i = 0; i < 2000; i++)
				if (ioctl(fd, WAY_ENGINE_QUERY, &info))
					die("query");
			samples[b] = (now_ns() - start) / 2000;
		}
		report("floor-query", 0, 0, info.slice, 0, 2000, samples);
	}

	free(in);
	free(out);
	close(fd);
}

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: engine_bench <models-dir> <name>[:rows] ...\n");
		return 2;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	for (int i = 2; i < argc; i++)
		bench(argv[1], argv[i]);
	return 0;
}
