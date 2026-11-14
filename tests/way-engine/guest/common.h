/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Shared by the guest test programs of the small-model engine: reading model
 * and golden vector files, and the calls to /dev/way-engine.
 */
#ifndef WAY_ENGINE_GUEST_COMMON_H
#define WAY_ENGINE_GUEST_COMMON_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <linux/way_engine.h>

#define ENGINE_DEVICE "/dev/way-engine"

static inline void die(const char *what)
{
	fprintf(stderr, "fatal: %s: %s\n", what, strerror(errno));
	exit(2);
}

static inline void *read_file(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	long size;
	void *data;

	if (!f)
		die(path);
	if (fseek(f, 0, SEEK_END) || (size = ftell(f)) < 0 || fseek(f, 0, SEEK_SET))
		die(path);
	data = malloc(size ? size : 1);
	if (!data || fread(data, 1, size, f) != (size_t)size)
		die(path);
	fclose(f);
	*len = size;
	return data;
}

/* One call of the engine and what it must return. */
struct vec_case {
	unsigned int rows;
	unsigned int best_index;
	long long best_value;
	int32_t *in;	/* rows * in_dim */
	int64_t *out;	/* rows * out_dim */
};

struct vectors {
	unsigned int in_dim;
	unsigned int out_dim;
	unsigned int count;
	struct vec_case *cases;
};

/* Reads a golden vector file (format: hosttests/way-engine/src/vectors.rs). */
static inline void read_vectors(const char *path, struct vectors *v)
{
	FILE *f = fopen(path, "r");
	char word[8];
	unsigned int version;

	if (!f)
		die(path);
	if (fscanf(f, "%7s %u %u %u %u", word, &version, &v->in_dim, &v->out_dim,
		   &v->count) != 5 || strcmp(word, "wayv") || version != 1) {
		fprintf(stderr, "fatal: %s is not a version 1 vector file\n", path);
		exit(2);
	}
	v->cases = calloc(v->count, sizeof(*v->cases));
	if (!v->cases)
		die("calloc");
	for (unsigned int c = 0; c < v->count; c++) {
		struct vec_case *k = &v->cases[c];

		if (fscanf(f, "%7s %u %u %lld", word, &k->rows, &k->best_index,
			   &k->best_value) != 4 || strcmp(word, "case"))
			goto bad;
		k->in = calloc((size_t)k->rows * v->in_dim, sizeof(*k->in));
		k->out = calloc((size_t)k->rows * v->out_dim, sizeof(*k->out));
		if (!k->in || !k->out)
			die("calloc");
		for (unsigned int r = 0; r < k->rows; r++) {
			if (fscanf(f, "%7s", word) != 1 || strcmp(word, "i"))
				goto bad;
			for (unsigned int i = 0; i < v->in_dim; i++) {
				long long value;

				if (fscanf(f, "%lld", &value) != 1)
					goto bad;
				k->in[(size_t)r * v->in_dim + i] = (int32_t)value;
			}
		}
		for (unsigned int r = 0; r < k->rows; r++) {
			if (fscanf(f, "%7s", word) != 1 || strcmp(word, "o"))
				goto bad;
			for (unsigned int i = 0; i < v->out_dim; i++) {
				long long value;

				if (fscanf(f, "%lld", &value) != 1)
					goto bad;
				k->out[(size_t)r * v->out_dim + i] = value;
			}
		}
	}
	fclose(f);
	return;
bad:
	fprintf(stderr, "fatal: %s is damaged\n", path);
	exit(2);
}

static inline int engine_open(void)
{
	int fd = open(ENGINE_DEVICE, O_RDWR | O_CLOEXEC);

	if (fd < 0)
		die(ENGINE_DEVICE);
	return fd;
}

/* Returns 0 or -1 with errno set, like the ioctl. */
static inline int engine_load(int fd, const void *data, size_t len)
{
	struct way_engine_load load = {
		.data = (uintptr_t)data,
		.len = (uint32_t)len,
	};

	return ioctl(fd, WAY_ENGINE_LOAD, &load);
}

static inline int engine_load_file(int fd, const char *path)
{
	size_t len;
	void *data = read_file(path, &len);
	int ret = engine_load(fd, data, len);
	int saved = errno;

	free(data);
	errno = saved;
	return ret;
}

static inline int engine_run(int fd, const int32_t *in, unsigned int rows,
			     int64_t *out, struct way_engine_run *run)
{
	memset(run, 0, sizeof(*run));
	run->input = (uintptr_t)in;
	run->output = (uintptr_t)out;
	run->rows = rows;
	return ioctl(fd, WAY_ENGINE_RUN, run);
}

static inline uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static inline int compare_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return x < y ? -1 : x > y;
}

/* The value at `permille` thousandths of a sorted array. */
static inline uint64_t quantile(const uint64_t *sorted, size_t n, unsigned int permille)
{
	size_t at = (n - 1) * (size_t)permille / 1000;

	return sorted[at];
}

#endif /* WAY_ENGINE_GUEST_COMMON_H */
