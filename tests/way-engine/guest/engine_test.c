// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Functional test of the small-model engine, run as root inside the guest.
 *
 * It judges the engine from outside: through /dev/way-engine, and through
 * /dev/way-engine-test, a test module that calls the engine's in-kernel
 * interface. Every model named in the manifest must give the outputs of its
 * golden vectors bit for bit, every malformed file must be refused with its
 * error, and misuse must come back as an error and nothing else.
 *
 * usage: engine_test <models-dir>
 */

#define _GNU_SOURCE
#include "common.h"

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/time.h>

#include <way_engine_test.h>

#define TEST_DEVICE "/dev/way-engine-test"

static int checks;
static int failures;
static const char *dir;

#define CHECK(cond, ...)						\
	do {								\
		checks++;						\
		if (!(cond)) {						\
			failures++;					\
			printf("FAIL %s:%d: ", __func__, __LINE__);	\
			printf(__VA_ARGS__);				\
			printf("\n");					\
		}							\
	} while (0)

/* The call must fail with exactly this error. */
#define REFUSED(call, want, what)					\
	do {								\
		int ret_, err_;						\
		errno = 0;						\
		ret_ = (call);						\
		err_ = errno;						\
		CHECK(ret_ == -1 && err_ == (want),			\
		      "%s: returned %d, errno %d (%s); want errno %d (%s)", \
		      what, ret_, err_, strerror(err_), want, strerror(want)); \
	} while (0)

#define WORKS(call, what)						\
	do {								\
		int ret_, err_;						\
		errno = 0;						\
		ret_ = (call);						\
		err_ = errno;						\
		CHECK(ret_ == 0, "%s: returned %d, errno %d (%s)", what, ret_, \
		      err_, strerror(err_));				\
	} while (0)

static char *path_of(const char *name, const char *suffix)
{
	static char path[512];

	snprintf(path, sizeof(path), "%s/%s%s", dir, name, suffix);
	return path;
}

static int errno_named(const char *name)
{
	if (!strcmp(name, "EINVAL"))
		return EINVAL;
	if (!strcmp(name, "EBADMSG"))
		return EBADMSG;
	if (!strcmp(name, "E2BIG"))
		return E2BIG;
	fprintf(stderr, "fatal: unknown error name %s in the manifest\n", name);
	exit(2);
}

static int query(int fd, struct way_engine_info *info)
{
	memset(info, 0xAA, sizeof(*info));
	return ioctl(fd, WAY_ENGINE_QUERY, info);
}

/* Runs one case through the in-kernel interface by way of the test module. */
static int kernel_run(int test_fd, int fd, const int32_t *in, unsigned int rows,
		      unsigned int in_len, int64_t *out, unsigned int out_len,
		      struct way_engine_test_run *run)
{
	memset(run, 0, sizeof(*run));
	run->fd = fd;
	run->rows = rows;
	run->input = (uintptr_t)in;
	run->output = (uintptr_t)out;
	run->input_len = in_len;
	run->output_len = out_len;
	return ioctl(test_fd, WAY_ENGINE_TEST_RUN, run);
}

/* ---- misuse of the device ------------------------------------------- */

static void test_misuse(void)
{
	size_t len;
	unsigned char *model = read_file(path_of("sched-handtuned", ".waym"), &len);
	int fd = engine_open();
	int other = engine_open();
	struct way_engine_info info;
	struct way_engine_run run;
	struct way_engine_load load;
	int32_t in[4 * 3] = { 10, 0, 6, 16, 100, 0, 1, 16, 1, 1, 1, 1 };
	int64_t out[3];
	uint32_t stored;
	char *pages;

	/* Nothing is loaded yet. */
	REFUSED(query(fd, &info), ENODATA, "query without a model");
	REFUSED(engine_run(fd, in, 1, out, &run), ENODATA, "run without a model");
	REFUSED(ioctl(fd, WAY_ENGINE_UNLOAD), ENODATA, "unload without a model");
	REFUSED(ioctl(fd, _IO(WAY_ENGINE_IOC_MAGIC, 99)), ENOTTY, "unknown request");
	REFUSED(ioctl(fd, _IOW(WAY_ENGINE_IOC_MAGIC, 1, int), &info), ENOTTY,
		"load request with the wrong size");

	/* Loads that must not happen. */
	load = (struct way_engine_load){ .data = (uintptr_t)model, .len = len, .flags = 1 };
	REFUSED(ioctl(fd, WAY_ENGINE_LOAD, &load), EINVAL, "load with a flag");
	load = (struct way_engine_load){ .data = (uintptr_t)model,
					 .len = WAY_ENGINE_MAX_BYTES + 1 };
	REFUSED(ioctl(fd, WAY_ENGINE_LOAD, &load), E2BIG, "load above the size limit");
	load = (struct way_engine_load){ .data = 0, .len = len };
	REFUSED(ioctl(fd, WAY_ENGINE_LOAD, &load), EFAULT, "load from a null address");
	load = (struct way_engine_load){ .data = (uintptr_t)model, .len = 0 };
	REFUSED(ioctl(fd, WAY_ENGINE_LOAD, &load), EINVAL, "load of nothing");
	REFUSED(ioctl(fd, WAY_ENGINE_LOAD, NULL), EFAULT, "load with a null argument");
	REFUSED(query(fd, &info), ENODATA, "query after refused loads");

	/* A good load, and what the engine says about it. */
	WORKS(engine_load(fd, model, len), "load");
	REFUSED(engine_load(fd, model, len), EBUSY, "second load");
	WORKS(query(fd, &info), "query");
	memcpy(&stored, model + len - 4, 4);
	CHECK(info.format == 1 && info.layers == 1 && info.in_dim == 4 &&
	      info.out_dim == 1 && info.params == 5 && info.bytes == len &&
	      info.checksum == stored,
	      "query: format %u layers %u in %u out %u params %u bytes %u checksum %08x",
	      info.format, info.layers, info.in_dim, info.out_dim, info.params,
	      info.bytes, info.checksum);
	printf("WAY-ENGINE slice=%u\n", info.slice);

	/* The model belongs to the file it was loaded through. */
	REFUSED(query(other, &info), ENODATA, "query through another open file");
	REFUSED(engine_run(other, in, 1, out, &run), ENODATA,
		"run through another open file");

	/* Runs that must not happen. */
	REFUSED(engine_run(fd, in, 0, out, &run), EINVAL, "run of no rows");
	REFUSED(engine_run(fd, in, WAY_ENGINE_MAX_ROWS + 1, out, &run), EINVAL,
		"run of too many rows");
	memset(&run, 0, sizeof(run));
	run.input = (uintptr_t)in;
	run.rows = 1;
	run.flags = 1;
	REFUSED(ioctl(fd, WAY_ENGINE_RUN, &run), EINVAL, "run with a flag");
	REFUSED(engine_run(fd, NULL, 1, out, &run), EFAULT, "run from a null address");
	REFUSED(engine_run(fd, in, 1, (int64_t *)8, &run), EFAULT,
		"run into a bad address");
	REFUSED(ioctl(fd, WAY_ENGINE_RUN, NULL), EFAULT, "run with a null argument");

	/* Input that runs off the end of a mapping. */
	pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pages == MAP_FAILED || munmap(pages + 4096, 4096))
		die("mmap");
	memcpy(pages + 4096 - 16, in, 16);
	WORKS(engine_run(fd, (int32_t *)(pages + 4096 - 16), 1, out, &run),
	      "run from the last bytes of a mapping");
	REFUSED(engine_run(fd, (int32_t *)(pages + 4096 - 16), 2, out, &run), EFAULT,
		"run that reads past a mapping");
	REFUSED(engine_run(fd, in, 2, (int64_t *)(pages + 4096 - 8), &run), EFAULT,
		"run that writes past a mapping");
	munmap(pages, 4096);

	/* A good run with and without an output buffer. */
	WORKS(engine_run(fd, in, 3, out, &run), "run");
	CHECK(out[0] == 10 * -64 + 6 * 192 + 16 * -32 &&
	      out[1] == 100 * -64 + 1 * 192 + 16 * -32 &&
	      out[2] == -64 + 256 + 192 - 32 && run.best_index == 2 &&
	      run.best_value == 352,
	      "run: outputs %lld %lld %lld, best %u = %lld", (long long)out[0],
	      (long long)out[1], (long long)out[2], run.best_index,
	      (long long)run.best_value);
	WORKS(engine_run(fd, in, 2, NULL, &run), "run without an output buffer");
	CHECK(run.best_index == 0 && run.best_value == 0, "best without output: %u = %lld",
	      run.best_index, (long long)run.best_value);

	/* Unload, and the file is as it was at the start. */
	WORKS(ioctl(fd, WAY_ENGINE_UNLOAD), "unload");
	REFUSED(engine_run(fd, in, 1, out, &run), ENODATA, "run after unload");
	REFUSED(ioctl(fd, WAY_ENGINE_UNLOAD), ENODATA, "second unload");
	WORKS(engine_load(fd, model, len), "load after unload");
	WORKS(engine_run(fd, in, 1, out, &run), "run after reload");

	/* Closing a file with a model loaded frees the model. */
	close(fd);
	close(other);
	free(model);
}

/* ---- golden vectors -------------------------------------------------- */

static unsigned int golden_models, golden_cases, golden_mismatches;

static void test_golden(const char *name, unsigned int params, unsigned int in_dim,
			unsigned int out_dim, int test_fd)
{
	struct vectors v;
	struct way_engine_info info;
	int fd = engine_open();
	unsigned int bad = 0;

	read_vectors(path_of(name, ".wayv"), &v);
	WORKS(engine_load_file(fd, path_of(name, ".waym")), name);
	WORKS(query(fd, &info), name);
	CHECK(info.params == params && info.in_dim == in_dim && info.out_dim == out_dim &&
	      v.in_dim == in_dim && v.out_dim == out_dim,
	      "%s: the model, its vectors and the manifest disagree", name);

	for (unsigned int c = 0; c < v.count; c++) {
		struct vec_case *k = &v.cases[c];
		size_t out_len = (size_t)k->rows * out_dim;
		int64_t *out = calloc(out_len, sizeof(*out));
		struct way_engine_run run;
		struct way_engine_test_run trun;
		int ok;

		if (!out)
			die("calloc");

		/* Through the device. */
		ok = engine_run(fd, k->in, k->rows, out, &run) == 0 &&
		     !memcmp(out, k->out, out_len * sizeof(*out)) &&
		     run.best_index == k->best_index && run.best_value == k->best_value;
		if (!ok)
			bad++;
		CHECK(ok, "%s case %u: device run differs from the golden vector", name, c);

		/* The winner alone. */
		ok = engine_run(fd, k->in, k->rows, NULL, &run) == 0 &&
		     run.best_index == k->best_index && run.best_value == k->best_value;
		if (!ok)
			bad++;
		CHECK(ok, "%s case %u: winner differs without an output buffer", name, c);

		/* Through the in-kernel interface. */
		memset(out, 0, out_len * sizeof(*out));
		ok = kernel_run(test_fd, fd, k->in, k->rows, k->rows * in_dim, out,
				out_len, &trun) == 0 &&
		     !memcmp(out, k->out, out_len * sizeof(*out)) &&
		     trun.best_index == k->best_index && trun.best_value == k->best_value;
		if (!ok)
			bad++;
		CHECK(ok, "%s case %u: in-kernel run differs from the golden vector", name, c);

		free(out);
		golden_cases++;
	}
	golden_models++;
	golden_mismatches += bad;
	printf("WAY-ENGINE golden model=%s params=%u cases=%u mismatches=%u\n", name,
	       params, v.count, bad);
	close(fd);
}

/* ---- malformed models ------------------------------------------------ */

static unsigned int bad_files, bad_refused;

static void test_malformed(int fd, const char *file, const char *error)
{
	struct way_engine_info info;
	int want = errno_named(error);
	int ret, err;

	errno = 0;
	ret = engine_load_file(fd, path_of(file, ""));
	err = errno;
	CHECK(ret == -1 && err == want, "%s: load returned %d, errno %d (%s); want %s",
	      file, ret, err, strerror(err), error);
	REFUSED(query(fd, &info), ENODATA, file);
	bad_files++;
	if (ret == -1 && err == want)
		bad_refused++;
}

/* ---- the in-kernel interface, misused -------------------------------- */

static void test_kernel_interface(int test_fd)
{
	int fd = engine_open();
	int null = open("/dev/null", O_RDWR);
	struct way_engine_test_run run;
	struct way_engine_test_query tq;
	struct way_engine_info info;
	int32_t in[4 * 300];
	int64_t out[300];

	for (int i = 0; i < 4 * 300; i++)
		in[i] = i % 97;

	/* Not an engine file, or no file at all. */
	REFUSED(kernel_run(test_fd, null, in, 1, 4, out, 1, &run), EBADF,
		"in-kernel run on /dev/null");
	REFUSED(kernel_run(test_fd, test_fd, in, 1, 4, out, 1, &run), EBADF,
		"in-kernel run on the test device itself");
	REFUSED(kernel_run(test_fd, -1, in, 1, 4, out, 1, &run), EBADF,
		"in-kernel run on no file");
	memset(&tq, 0, sizeof(tq));
	tq.fd = null;
	REFUSED(ioctl(test_fd, WAY_ENGINE_TEST_QUERY, &tq), EBADF,
		"in-kernel query on /dev/null");

	/* An engine file without a model. */
	REFUSED(kernel_run(test_fd, fd, in, 1, 4, out, 1, &run), ENODATA,
		"in-kernel run without a model");
	tq.fd = fd;
	REFUSED(ioctl(test_fd, WAY_ENGINE_TEST_QUERY, &tq), ENODATA,
		"in-kernel query without a model");

	WORKS(engine_load_file(fd, path_of("oom-handtuned", ".waym")), "load");
	WORKS(ioctl(test_fd, WAY_ENGINE_TEST_QUERY, &tq), "in-kernel query");
	WORKS(query(fd, &info), "query");
	CHECK(!memcmp(&tq.info, &info, sizeof(info)),
	      "in-kernel query and device query disagree");

	/* Lengths and row counts that do not fit the model. */
	REFUSED(kernel_run(test_fd, fd, in, 0, 0, out, 0, &run), EINVAL,
		"in-kernel run of no rows");
	REFUSED(kernel_run(test_fd, fd, in, 2, 7, out, 2, &run), EINVAL,
		"in-kernel run with a short input");
	REFUSED(kernel_run(test_fd, fd, in, 2, 9, out, 2, &run), EINVAL,
		"in-kernel run with a long input");
	REFUSED(kernel_run(test_fd, fd, in, 2, 8, out, 1, &run), EINVAL,
		"in-kernel run with a short output");
	REFUSED(kernel_run(test_fd, fd, in, 2, 8, out, 3, &run), EINVAL,
		"in-kernel run with a long output");
	REFUSED(kernel_run(test_fd, fd, in, 257, 4 * 257, out, 257, &run), EINVAL,
		"in-kernel run of too many rows");
	WORKS(kernel_run(test_fd, fd, in, 256, 4 * 256, out, 256, &run),
	      "in-kernel run of the most rows");

	close(null);
	close(fd);
}

/* ---- many callers at once -------------------------------------------- */

struct shared {
	int fd;
	struct vectors *v;
	atomic_int stop;
	atomic_int wrong;
	atomic_int unexpected;
	atomic_long good;
	atomic_long absent;
	int may_be_absent;
};

static void *runner(void *arg)
{
	struct shared *s = arg;
	struct vectors *v = s->v;
	int64_t *out = calloc((size_t)WAY_ENGINE_MAX_ROWS * v->out_dim, sizeof(*out));
	unsigned int c = 0;

	if (!out)
		die("calloc");
	while (!atomic_load(&s->stop)) {
		struct vec_case *k = &v->cases[c++ % v->count];
		struct way_engine_run run;

		if (engine_run(s->fd, k->in, k->rows, out, &run) == 0) {
			if (memcmp(out, k->out, (size_t)k->rows * v->out_dim * sizeof(*out)) ||
			    run.best_index != k->best_index || run.best_value != k->best_value)
				atomic_fetch_add(&s->wrong, 1);
			atomic_fetch_add(&s->good, 1);
		} else if (errno == ENODATA && s->may_be_absent) {
			atomic_fetch_add(&s->absent, 1);
		} else {
			atomic_fetch_add(&s->unexpected, 1);
		}
	}
	free(out);
	return NULL;
}

/*
 * Four threads run one file's model while, in the second round, a fifth
 * keeps unloading and reloading it. A run then either gives the right
 * answer or finds no model; it never sees half of one.
 */
static void test_concurrency(const char *name, int reload)
{
	struct vectors v;
	struct shared s = { .v = &v, .may_be_absent = reload };
	pthread_t threads[4];
	size_t len;
	void *model = read_file(path_of(name, ".waym"), &len);
	uint64_t end;
	long cycles = 0;

	read_vectors(path_of(name, ".wayv"), &v);
	s.fd = engine_open();
	WORKS(engine_load(s.fd, model, len), name);
	for (int i = 0; i < 4; i++)
		if (pthread_create(&threads[i], NULL, runner, &s))
			die("pthread_create");
	end = now_ns() + 700000000ull;
	while (now_ns() < end) {
		if (!reload) {
			usleep(1000);
			continue;
		}
		if (ioctl(s.fd, WAY_ENGINE_UNLOAD) || engine_load(s.fd, model, len))
			atomic_fetch_add(&s.unexpected, 1);
		cycles++;
	}
	atomic_store(&s.stop, 1);
	for (int i = 0; i < 4; i++)
		pthread_join(threads[i], NULL);

	CHECK(atomic_load(&s.wrong) == 0, "%s: %d runs gave wrong outputs", name,
	      atomic_load(&s.wrong));
	CHECK(atomic_load(&s.unexpected) == 0, "%s: %d calls failed unexpectedly", name,
	      atomic_load(&s.unexpected));
	CHECK(atomic_load(&s.good) > 0, "%s: no run succeeded", name);
	printf("WAY-ENGINE concurrent model=%s reload=%d runs=%ld absent=%ld reloads=%ld wrong=%d\n",
	       name, reload, atomic_load(&s.good), atomic_load(&s.absent), cycles,
	       atomic_load(&s.wrong));
	close(s.fd);
	free(model);
}

/* ---- a caller in the kernel does not wait for user space ------------- */

struct long_run {
	int fd;
	const int32_t *in;
	unsigned int rows;
	atomic_int started;
	atomic_int done;
	int ret;
};

static void *long_runner(void *arg)
{
	struct long_run *l = arg;
	struct way_engine_run run;

	atomic_store(&l->started, 1);
	l->ret = engine_run(l->fd, l->in, l->rows, NULL, &run);
	atomic_store(&l->done, 1);
	return NULL;
}

/*
 * One thread starts a run of 256 rows through the device, which holds the
 * file's device buffers for a quarter of a second or more. Runs of the same
 * file's model through the in-kernel interface must finish meanwhile: kernel
 * code that was handed the file is never kept waiting by its owner.
 */
static void test_kernel_does_not_wait(const char *name, int test_fd)
{
	struct vectors v;
	struct long_run l = { .rows = WAY_ENGINE_MAX_ROWS };
	struct way_engine_test_run trun;
	struct vec_case *k;
	pthread_t thread;
	int32_t *in;
	int64_t *out;
	uint64_t start, took;
	int finished_first = 1, right = 1;

	read_vectors(path_of(name, ".wayv"), &v);
	k = &v.cases[0];
	l.fd = engine_open();
	WORKS(engine_load_file(l.fd, path_of(name, ".waym")), name);
	in = calloc((size_t)l.rows * v.in_dim, sizeof(*in));
	out = calloc((size_t)k->rows * v.out_dim, sizeof(*out));
	if (!in || !out)
		die("calloc");
	for (unsigned int r = 0; r < l.rows; r++)
		memcpy(in + (size_t)r * v.in_dim, k->in, v.in_dim * sizeof(*in));
	l.in = in;

	if (pthread_create(&thread, NULL, long_runner, &l))
		die("pthread_create");
	while (!atomic_load(&l.started))
		usleep(100);
	usleep(3000);
	start = now_ns();
	for (int i = 0; i < 5; i++) {
		if (kernel_run(test_fd, l.fd, k->in, k->rows, k->rows * v.in_dim, out,
			       k->rows * v.out_dim, &trun) ||
		    memcmp(out, k->out, (size_t)k->rows * v.out_dim * sizeof(*out)))
			right = 0;
	}
	took = now_ns() - start;
	if (atomic_load(&l.done))
		finished_first = 0;
	pthread_join(thread, NULL);

	CHECK(right, "%s: in-kernel runs beside a device run gave wrong outputs", name);
	CHECK(finished_first, "%s: in-kernel runs waited for the device run (%llu ns)", name,
	      (unsigned long long)took);
	CHECK(l.ret == 0, "%s: the device run failed", name);
	printf("WAY-ENGINE kernel-beside-device model=%s device_rows=%u kernel_runs=5 kernel_ns=%llu finished_first=%d\n",
	       name, l.rows, (unsigned long long)took, finished_first);
	free(in);
	free(out);
	close(l.fd);
}

/* ---- a signal ends a long run ---------------------------------------- */

static void on_alarm(int sig)
{
	(void)sig;
}

static void test_interrupt(const char *name)
{
	struct vectors v;
	struct way_engine_info info;
	struct way_engine_run run;
	struct sigaction sa = { .sa_handler = on_alarm };
	struct itimerval timer = { .it_value = { .tv_usec = 5000 } };
	int fd = engine_open();
	unsigned int rows = 64;
	int32_t *in;
	int64_t *out;
	uint64_t start, whole, cut;
	int ret, err;

	read_vectors(path_of(name, ".wayv"), &v);
	WORKS(engine_load_file(fd, path_of(name, ".waym")), name);
	WORKS(query(fd, &info), name);
	in = calloc((size_t)rows * v.in_dim, sizeof(*in));
	out = calloc((size_t)rows * v.out_dim, sizeof(*out));
	if (!in || !out)
		die("calloc");
	for (unsigned int r = 0; r < rows; r++)
		memcpy(in + (size_t)r * v.in_dim, v.cases[0].in, v.in_dim * sizeof(*in));

	start = now_ns();
	WORKS(engine_run(fd, in, rows, out, &run), "long run");
	whole = now_ns() - start;

	if (info.slice == 0) {
		printf("WAY-ENGINE interrupt skipped: no reschedule points (slice=0)\n");
		goto out;
	}
	sigaction(SIGALRM, &sa, NULL);
	setitimer(ITIMER_REAL, &timer, NULL);
	start = now_ns();
	errno = 0;
	ret = engine_run(fd, in, rows, out, &run);
	err = errno;
	cut = now_ns() - start;
	CHECK(ret == -1 && err == EINTR, "interrupted run returned %d, errno %d (%s)", ret,
	      err, strerror(err));
	CHECK(cut < whole / 2, "interrupted run took %llu ns of %llu",
	      (unsigned long long)cut, (unsigned long long)whole);
	printf("WAY-ENGINE interrupt model=%s rows=%u whole_ns=%llu interrupted_after_ns=%llu\n",
	       name, rows, (unsigned long long)whole, (unsigned long long)cut);

	/* The file is unharmed: the next run is right. */
	WORKS(engine_run(fd, v.cases[0].in, v.cases[0].rows, out, &run), "run after EINTR");
	CHECK(!memcmp(out, v.cases[0].out,
		      (size_t)v.cases[0].rows * v.out_dim * sizeof(*out)),
	      "outputs differ after an interrupted run");
out:
	free(in);
	free(out);
	close(fd);
}

int main(int argc, char **argv)
{
	char line[512], kind[16], a[128], b[128];
	unsigned int params, in_dim, out_dim;
	int test_fd, bad_fd;
	FILE *manifest;

	if (argc != 2) {
		fprintf(stderr, "usage: engine_test <models-dir>\n");
		return 2;
	}
	dir = argv[1];
	setvbuf(stdout, NULL, _IOLBF, 0);

	test_fd = open(TEST_DEVICE, O_RDWR | O_CLOEXEC);
	if (test_fd < 0)
		die(TEST_DEVICE);

	test_misuse();

	manifest = fopen(path_of("manifest", ".txt"), "r");
	if (!manifest)
		die("manifest.txt");
	bad_fd = engine_open();
	while (fgets(line, sizeof(line), manifest)) {
		if (sscanf(line, "%15s", kind) != 1)
			continue;
		if (!strcmp(kind, "model") &&
		    sscanf(line, "%*s %127s %u %u %u", a, &params, &in_dim, &out_dim) == 4) {
			test_golden(a, params, in_dim, out_dim, test_fd);
		} else if (!strcmp(kind, "bad") && sscanf(line, "%*s %127s %127s", a, b) == 2) {
			test_malformed(bad_fd, a, b);
		} else {
			fprintf(stderr, "fatal: manifest line not understood: %s", line);
			return 2;
		}
	}
	fclose(manifest);

	/* After every refusal the same file still takes a good model. */
	WORKS(engine_load_file(bad_fd, path_of("oom-trained", ".waym")),
	      "good load after the malformed ones");
	close(bad_fd);
	printf("WAY-ENGINE golden models=%u cases=%u mismatches=%u\n", golden_models,
	       golden_cases, golden_mismatches);
	printf("WAY-ENGINE malformed files=%u refused=%u\n", bad_files, bad_refused);
	CHECK(golden_models >= 15, "only %u models in the manifest", golden_models);
	CHECK(bad_files >= 45, "only %u malformed files in the manifest", bad_files);

	test_kernel_interface(test_fd);
	test_concurrency("mlp-100k", 0);
	test_concurrency("mlp-3840", 1);
	test_kernel_does_not_wait("mlp-4m", test_fd);
	test_interrupt("mlp-4m");

	if (failures) {
		printf("WAY-ENGINE FAILED checks=%d failures=%d\n", checks, failures);
		return 1;
	}
	printf("WAY-ENGINE passed checks=%d\n", checks);
	return 0;
}
