// SPDX-License-Identifier: GPL-3.0-or-later
/* Runs only in the project's QEMU guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <endian.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/way.h>
#include <linux/way_decide.h>
#include <linux/way_engine.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
	dprintf(1, "WAY-HOOK FAILED line=%d expr=%s errno=%d\n", __LINE__, #x, errno); \
	_exit(1); } } while (0)

static void put(const char *path, const char *value)
{
	int fd = open(path, O_WRONLY);
	CHECK(fd >= 0);
	CHECK(write(fd, value, strlen(value)) == (ssize_t)strlen(value));
	CHECK(close(fd) == 0);
}

static void put_pid(pid_t pid)
{
	char value[32];
	snprintf(value, sizeof(value), "%d", pid);
	put("/sys/fs/cgroup/way-hook/cgroup.procs", value);
}

static void child(int start, int ready, size_t mib, int adj)
{
	char value[32], signal_byte;
	volatile char *memory;
	size_t bytes = mib * 1024 * 1024;

	snprintf(value, sizeof(value), "%d", adj);
	put("/proc/self/oom_score_adj", value);
	CHECK(read(start, &signal_byte, 1) == 1);
	memory = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
		      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(memory != MAP_FAILED);
	for (size_t i = 0; i < bytes; i += 4096)
		memory[i] = 1;
	CHECK(write(ready, "r", 1) == 1);
	for (;;)
		pause();
}

static pid_t spawn(size_t mib, int adj, int start[2], int ready[2])
{
	pid_t pid;
	CHECK(pipe(start) == 0 && pipe(ready) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		close(start[1]);
		close(ready[0]);
		child(start[0], ready[1], mib, adj);
	}
	close(start[0]);
	close(ready[1]);
	put_pid(pid);
	return pid;
}

static void nap(unsigned ms)
{
	struct timespec t = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
	while (nanosleep(&t, &t) && errno == EINTR) { }
}

static uint64_t now_ns(void)
{
	struct timespec t;
	CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
	return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static void race_unbind(void);
static void flood_audit(void);
static void *keep_audit_full(void *unused);
static atomic_bool audit_stop;
static pthread_t audit_thread;

static void capture_shadow_trace(void)
{
	char line[2048];
	FILE *trace;
	int found = 0;

	for (int attempt = 0; attempt < 100 && !found; attempt++) {
		trace = fopen("/sys/kernel/tracing/trace", "r");
		CHECK(trace);
		while (fgets(line, sizeof(line), trace)) {
			if (!strstr(line, "way_hook_oom:"))
				continue;
			dprintf(1, "WAY-HOOK-TRACE %s", line);
			found = 1;
		}
		fclose(trace);
		if (!found)
			nap(10);
	}
	CHECK(found);
}

static void reset_hook(void)
{
	/* Each functional phase starts with a fresh sampling window. */
	CHECK(system("rmmod way_hook_oom && insmod /way/way_hook_oom.ko && "
		     "echo 1 > /sys/kernel/tracing/events/way_hook/way_hook_oom/enable && "
		     ": > /sys/kernel/tracing/trace") == 0);
}

static pid_t run_phase(const char *name, uint64_t *latency_ns,
			void (*after_kill)(void))
{
	int as[2], ar[2], bs[2], br[2], status;
	bool agree = name && !strcmp(name, "bound-agree");
	pid_t a = spawn(agree ? 60 : 52, agree ? 800 : -800, as, ar);
	pid_t b = spawn(agree ? 25 : 40, agree ? -800 : 800, bs, br), killed;
	char ready;

	CHECK(write(as[1], "s", 1) == 1);
	CHECK(read(ar[0], &ready, 1) == 1);
	if (name && !strcmp(name, "audit-full")) {
		flood_audit();
		atomic_store(&audit_stop, false);
		CHECK(pthread_create(&audit_thread, NULL, keep_audit_full, NULL) == 0);
	}
	uint64_t start = now_ns();
	CHECK(write(bs[1], "s", 1) == 1);
	alarm(5);
	killed = waitpid(agree ? a : -1, &status, 0);
	alarm(0);
	CHECK((killed == a || killed == b) && WIFSIGNALED(status) &&
	      WTERMSIG(status) == SIGKILL);
	if (latency_ns)
		*latency_ns = now_ns() - start;
	if (after_kill)
		after_kill();
	if (killed != a) {
		CHECK(kill(a, SIGTERM) == 0);
		CHECK(waitpid(a, &status, 0) == a);
	}
	if (killed != b) {
		CHECK(kill(b, SIGTERM) == 0);
		CHECK(waitpid(b, &status, 0) == b);
	}
	close(as[1]); close(ar[0]); close(bs[1]); close(br[0]);
	if (name) {
		dprintf(1, "WAY-HOOK-ACTION phase=%s pid=%d\n", name, killed);
		if (strcmp(name, "engine-absent")) {
			capture_shadow_trace();
			if (!strcmp(name, "audit-full")) {
				atomic_store(&audit_stop, true);
				CHECK(pthread_join(audit_thread, NULL) == 0);
			}
			reset_hook();
		}
	}
	return killed;
}

static int cmp_u64(const void *left, const void *right)
{
	uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
	return (a > b) - (a < b);
}

static atomic_bool timer_stop;
static uint64_t lateness[30000];
static unsigned lateness_count;

static void *timer_thread(void *unused)
{
	struct timespec next;
	(void)unused;
	CHECK(clock_gettime(CLOCK_MONOTONIC, &next) == 0);
	while (!atomic_load(&timer_stop) && lateness_count < 30000) {
		next.tv_nsec += 1000000;
		if (next.tv_nsec >= 1000000000) {
			next.tv_sec++;
			next.tv_nsec -= 1000000000;
		}
		CHECK(clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL) == 0);
		uint64_t target = (uint64_t)next.tv_sec * 1000000000 + next.tv_nsec;
		uint64_t actual = now_ns();
		lateness[lateness_count++] = actual > target ? actual - target : 0;
	}
	return NULL;
}

static void measure(const char *mode, int pass, int ops)
{
	uint64_t latency[100], begin, elapsed;
	pthread_t thread;
	CHECK(ops > 0 && ops <= 100);
	put("/sys/fs/cgroup/cgroup.subtree_control", "+memory");
	CHECK(mkdir("/sys/fs/cgroup/way-hook", 0755) == 0);
	put("/sys/fs/cgroup/way-hook/memory.max", "83886080");
	put("/sys/fs/cgroup/way-hook/memory.swap.max", "0");
	lateness_count = 0;
	atomic_store(&timer_stop, false);
	CHECK(pthread_create(&thread, NULL, timer_thread, NULL) == 0);
	begin = now_ns();
	for (int i = 0; i < ops; i++) {
		run_phase(NULL, &latency[i], NULL);
		dprintf(1, "WAY-HOOK-OP mode=%s pass=%d op=%d wait_us=%.2f\n",
			mode, pass, i, latency[i] / 1000.0);
	}
	elapsed = now_ns() - begin;
	atomic_store(&timer_stop, true);
	CHECK(pthread_join(thread, NULL) == 0);
	CHECK(lateness_count >= 20);
	qsort(latency, ops, sizeof(latency[0]), cmp_u64);
	qsort(lateness, lateness_count, sizeof(lateness[0]), cmp_u64);
	dprintf(1, "WAY-HOOK-MEASURE mode=%s pass=%d ops=%d op_med_us=%.2f op_p99_us=%.2f wake_med_us=%.2f wake_p99_us=%.2f throughput=%.2f\n",
		mode, pass, ops, latency[ops / 2] / 1000.0,
		latency[(ops * 99 / 100)] / 1000.0,
		lateness[lateness_count / 2] / 1000.0,
		lateness[(lateness_count * 99 / 100)] / 1000.0,
		(double)ops * 1000000000.0 / elapsed);
	CHECK(rmdir("/sys/fs/cgroup/way-hook") == 0);
}

static int engine_model(const char *path)
{
	int file = open(path, O_RDONLY);
	struct stat st;
	void *bytes;
	int engine;
	struct way_engine_load load;

	CHECK(file >= 0 && fstat(file, &st) == 0);
	bytes = malloc(st.st_size);
	CHECK(bytes && read(file, bytes, st.st_size) == st.st_size);
	close(file);
	engine = open("/dev/way-engine", O_RDWR);
	CHECK(engine >= 0);
	load = (struct way_engine_load) { .data = (uintptr_t)bytes, .len = st.st_size };
	CHECK(ioctl(engine, WAY_ENGINE_LOAD, &load) == 0);
	free(bytes);
	return engine;
}

static void bind_model(int decide, int engine, unsigned authority)
{
	struct way_decide_bind bind = {
		.schema = WAY_DECIDE_OOM, .version = 1, .engine_fd = engine,
		.authority = authority, .threshold = 1,
	};
	CHECK(ioctl(decide, WAY_DECIDE_IOC_BIND, &bind) == 0);
}

static int race_decide;

static void race_unbind(void)
{
	/* The two-row stress inference lasts longer than this delay in the guest. */
	nap(2);
	bind_model(race_decide, -1, WAY_DECIDE_ADVISE);
}

static void flood_audit(void)
{
	int fd = open("/dev/way", O_RDWR), hit = 0;
	struct way_audit_emit emit = { .len = 1, .payload = { 42 } };
	CHECK(fd >= 0);
	for (int i = 0; i < 150; i++) {
		if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &emit) < 0) {
			CHECK(errno == EAGAIN);
			hit = 1;
			break;
		}
	}
	CHECK(hit);
	close(fd);
}

static void *keep_audit_full(void *unused)
{
	int fd = open("/dev/way", O_RDWR);
	struct way_audit_emit emit = { .len = 1, .payload = { 42 } };
	(void)unused;
	CHECK(fd >= 0);
	while (!atomic_load(&audit_stop)) {
		if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &emit) < 0)
			CHECK(errno == EAGAIN);
	}
	close(fd);
	return NULL;
}

static void check_audit(void)
{
	int fd = open("/dev/way", O_RDWR), decisions = 0, binds = 0, race_seen = 0;
	uint64_t stress_bind = 0, race_unbind_seq = 0;
	struct way_audit_entry entries[WAY_AUDIT_READ_MAX];
	struct way_audit_read read_request = { .count = WAY_AUDIT_READ_MAX,
		.buf = (uintptr_t)entries };
	CHECK(fd >= 0);
	for (;;) {
		CHECK(ioctl(fd, WAY_IOC_AUDIT_READ, &read_request) == 0);
		if (!read_request.count)
			break;
		for (unsigned i = 0; i < read_request.count; i++) {
			if (le32toh(entries[i].rec.kind) == WAY_AUDIT_DECIDE_BIND) {
				uint32_t fields[8];
				CHECK(le16toh(entries[i].rec.payload_len) == sizeof(fields));
				memcpy(fields, entries[i].rec.payload, sizeof(fields));
				binds++;
				if (binds == 2 && le32toh(fields[7]) == 1)
					stress_bind = le64toh(entries[i].rec.seq);
				if (binds == 3 && le32toh(fields[7]) == 0)
					race_unbind_seq = le64toh(entries[i].rec.seq);
			}
			if (le32toh(entries[i].rec.kind) != WAY_AUDIT_DECISION)
				continue;
			struct way_decide_record record;
			CHECK(le16toh(entries[i].rec.payload_len) == sizeof(record));
			memcpy(&record, entries[i].rec.payload, sizeof(record));
			CHECK(le32toh(record.schema) == WAY_DECIDE_OOM);
			CHECK(le32toh(record.choice) == le32toh(record.rule_choice));
			CHECK(le32toh(record.authority) == WAY_DECIDE_RULE);
			CHECK(le32toh(record.policy) == WAY_DECIDE_SHADOW);
			if (stress_bind && race_unbind_seq &&
			    le64toh(record.model_id) == stress_bind &&
			    le64toh(entries[i].rec.seq) > race_unbind_seq)
				race_seen = 1;
			decisions++;
		}
		read_request.seq += read_request.count;
		read_request.count = WAY_AUDIT_READ_MAX;
	}
	CHECK(decisions == 7 && stress_bind && race_unbind_seq && race_seen);
	dprintf(1, "WAY-HOOK-AUDIT decisions=%d unbind-mid-run=1\n", decisions);
	close(fd);
}

int main(int argc, char **argv)
{
	int decide, engine;
	if (argc > 1 && !strcmp(argv[1], "engine-absent")) {
		put("/sys/fs/cgroup/cgroup.subtree_control", "+memory");
		CHECK(mkdir("/sys/fs/cgroup/way-hook", 0755) == 0);
		put("/sys/fs/cgroup/way-hook/memory.max", "83886080");
		put("/sys/fs/cgroup/way-hook/memory.swap.max", "0");
		run_phase("engine-absent", NULL, NULL);
		CHECK(rmdir("/sys/fs/cgroup/way-hook") == 0);
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "bind")) {
		decide = open("/dev/way-decide", O_RDWR);
		CHECK(decide >= 0);
		engine = engine_model("/way/oom-trained.waym");
		bind_model(decide, engine, WAY_DECIDE_ADVISE);
		close(engine);
		close(decide);
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "unbind")) {
		decide = open("/dev/way-decide", O_RDWR);
		CHECK(decide >= 0);
		bind_model(decide, -1, WAY_DECIDE_ADVISE);
		close(decide);
		return 0;
	}
	if (argc == 5 && !strcmp(argv[1], "measure")) {
		measure(argv[2], atoi(argv[3]), atoi(argv[4]));
		return 0;
	}
	if (argc > 1 && !strcmp(argv[1], "burst")) {
		uint64_t begin;

		put("/sys/fs/cgroup/cgroup.subtree_control", "+memory");
		CHECK(mkdir("/sys/fs/cgroup/way-hook", 0755) == 0);
		put("/sys/fs/cgroup/way-hook/memory.max", "83886080");
		put("/sys/fs/cgroup/way-hook/memory.swap.max", "0");
		begin = now_ns();
		for (int i = 0; i < 4; i++)
			run_phase(NULL, NULL, NULL);
		uint64_t elapsed_us = (now_ns() - begin) / 1000;
		CHECK(rmdir("/sys/fs/cgroup/way-hook") == 0);
		dprintf(1, "WAY-HOOK-BURST ops=4 elapsed_us=%" PRIu64 "\n", elapsed_us);
		return 0;
	}
	put("/sys/fs/cgroup/cgroup.subtree_control", "+memory");
	CHECK(mkdir("/sys/fs/cgroup/way-hook", 0755) == 0);
	put("/sys/fs/cgroup/way-hook/memory.max", "83886080");
	put("/sys/fs/cgroup/way-hook/memory.swap.max", "0");
	decide = open("/dev/way-decide", O_RDWR);
	CHECK(decide >= 0);
	run_phase("unbound", NULL, NULL);
	engine = engine_model("/way/oom-trained.waym");
	bind_model(decide, engine, WAY_DECIDE_ADVISE);
	close(engine);
	run_phase("bound-1", NULL, NULL);
	run_phase("bound-2", NULL, NULL);
	run_phase("bound-3", NULL, NULL);
	run_phase("bound-agree", NULL, NULL);
	engine = engine_model("/way/stress.waym");
	bind_model(decide, engine, WAY_DECIDE_ADVISE);
	close(engine);
	race_decide = decide;
	run_phase("unbind-mid-run", NULL, race_unbind);
	run_phase("unbound-again", NULL, NULL);
	engine = engine_model("/way/oom-trained.waym");
	bind_model(decide, engine, WAY_DECIDE_ADVISE);
	close(engine);
	run_phase("audit-full", NULL, NULL);
	check_audit();
	CHECK(rmdir("/sys/fs/cgroup/way-hook") == 0);
	close(decide);
	dprintf(1, "WAY-HOOK guest PASS\n");
	return 0;
}
