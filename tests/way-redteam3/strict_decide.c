/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Judge bound-model arithmetic, concurrent queue service and same-agent recovery. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <linux/way_decide.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "WAY-RT3-FAILED strict decide line=%d errno=%d\n", __LINE__, errno); \
	exit(1); } } while (0)

static int decide;
static _Atomic int ready, go;
struct answer { int rc, err; unsigned reason, choice, confidence; uint64_t id, begin, end; };
static struct answer answers[9];
static unsigned flood_winner;

static uint64_t nsec(void)
{
	struct timespec ts;
	CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static int set_way(unsigned op, uint64_t rights)
{
	struct { struct lsm_ctx ctx; struct way_op value; } a = {
		.ctx = { .id = LSM_ID_WAY, .len = sizeof(a),
			 .ctx_len = sizeof(struct way_op) },
		.value = { .op = op, .rights = rights },
	};
	return syscall(SYS_lsm_set_self_attr, LSM_ATTR_CURRENT, &a, sizeof(a), 0);
}

static int good_reason(unsigned reason)
{
	return reason == WAY_DECIDE_MODEL || reason == WAY_DECIDE_ABSTAIN ||
	       reason == WAY_DECIDE_OUTSIDE || reason == WAY_DECIDE_SHADOWED;
}

static struct answer ask_for(unsigned pass, unsigned count, unsigned unique,
			     unsigned seconds)
{
	struct way_decide_call call = { .request = {
		.schema = WAY_DECIDE_OOM, .version = 1, .count = count,
		.approved = count == 32 ? UINT_MAX : (count == 1 ? 1 : 3),
		.rule_choice = 0,
	} };
	struct answer a = {0};
	static const int32_t extreme[4] = { INT_MAX, INT_MIN, -1, 0 };
	for (unsigned row = 0; row < count; row++) {
		unsigned pattern = count == 32 ? (row == unique ? unique : 1 - unique) : row;
		for (unsigned col = 0; col < 4; col++)
			call.request.state[row][col] = extreme[(pattern + col + pass) % 4];
	}
	call.request.deadline_ns = nsec() + (uint64_t)seconds * 1000000000ULL;
	a.begin = nsec();
	a.rc = ioctl(decide, WAY_DECIDE_IOC_CALL, &call);
	a.err = errno;
	a.end = nsec();
	if (!a.rc) {
		a.reason = call.result.reason;
		a.choice = call.result.choice;
		a.confidence = call.result.confidence;
		a.id = call.result.model_id;
		if (call.result.choice >= count ||
		    !(call.request.approved & (1U << call.result.choice)))
			a.reason = UINT_MAX;
	}
	return a;
}

static struct answer ask(unsigned pass, unsigned count, unsigned unique)
{
	return ask_for(pass, count, unique, 5);
}

static struct answer ask_near(int delta)
{
	struct way_decide_call call = { .request = {
		.schema = WAY_DECIDE_OOM, .version = 1, .count = 2,
		.approved = 3, .rule_choice = 0,
	} };
	struct answer a = {0};
	call.request.state[0][0] = call.request.state[0][1] = 1000;
	call.request.state[1][0] = call.request.state[1][1] = 1000 + delta;
	call.request.deadline_ns = nsec() + 5000000000ULL;
	a.begin = nsec();
	a.rc = ioctl(decide, WAY_DECIDE_IOC_CALL, &call);
	a.err = errno;
	a.end = nsec();
	if (!a.rc) {
		a.reason = call.result.reason;
		a.choice = call.result.choice;
		a.confidence = call.result.confidence;
		a.id = call.result.model_id;
	}
	return a;
}

#define GLOBAL_CALLERS 40
struct global_shared {
	_Atomic unsigned ready, go;
	uint64_t ids[GLOBAL_CALLERS];
	struct answer answers[GLOBAL_CALLERS];
};

static uint64_t self_id(void)
{
	unsigned char buf[256] = {0};
	struct lsm_ctx *ctx = (void *)buf;
	uint32_t size = sizeof(buf);
	struct way_principal p;
	CHECK(syscall(SYS_lsm_get_self_attr, LSM_ATTR_CURRENT, buf, &size, 0) >= 0);
	CHECK(ctx->id == LSM_ID_WAY && ctx->ctx_len >= sizeof(p));
	memcpy(&p, ctx->ctx, sizeof(p));
	CHECK(p.id && (p.flags & WAY_PRINCIPAL_AGENT) &&
	      (p.rights & WAY_RIGHT_DECIDE));
	return p.id;
}

static void global_limit(uint64_t model_id, uint64_t baseline_ns)
{
	struct global_shared *s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
		MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(s != MAP_FAILED);
	memset(s, 0, sizeof(*s));
	pid_t pids[GLOBAL_CALLERS];
	for (unsigned i = 0; i < GLOBAL_CALLERS; i++) {
		pids[i] = fork(); CHECK(pids[i] >= 0);
		if (!pids[i]) {
			CHECK(setresgid(50000 + i, 50000 + i, 50000 + i) == 0);
			CHECK(setresuid(50000 + i, 50000 + i, 50000 + i) == 0);
			CHECK(set_way(WAY_OP_MINT_AGENT, WAY_RIGHT_DECIDE) == 0);
			s->ids[i] = self_id();
			atomic_fetch_add(&s->ready, 1);
			while (!atomic_load(&s->go)) {
				struct timespec ts = {0, 1000000}; nanosleep(&ts, NULL);
			}
			s->answers[i] = ask_for(0, 32, flood_winner, 5);
			_exit(0);
		}
	}
	uint64_t until = nsec() + 15000000000ULL;
	while (atomic_load(&s->ready) < GLOBAL_CALLERS && nsec() < until) {
		struct timespec ts = {0, 10000000}; nanosleep(&ts, NULL);
	}
	CHECK(atomic_load(&s->ready) == GLOBAL_CALLERS);
	atomic_store(&s->go, 1);
	for (unsigned i = 0; i < GLOBAL_CALLERS; i++) {
		int status;
		CHECK(waitpid(pids[i], &status, 0) == pids[i] &&
		      WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	unsigned model = 0, busy = 0, timeout = 0, other = 0;
	uint64_t first_end = UINT64_MAX, last_end = 0;
	uint64_t ends[32] = {0}, latest_begin = 0;
	for (unsigned i = 0; i < GLOBAL_CALLERS; i++) {
		CHECK(s->ids[i] != 0);
		for (unsigned j = 0; j < i; j++) CHECK(s->ids[j] != s->ids[i]);
		struct answer *a = &s->answers[i];
		if (!a->rc && a->reason == WAY_DECIDE_MODEL && a->id == model_id) {
			CHECK(model < 32);
			ends[model] = a->end;
			model++;
			if (a->end < first_end) first_end = a->end;
			if (a->end > last_end) last_end = a->end;
			if (a->begin > latest_begin) latest_begin = a->begin;
		} else if (!a->rc && a->reason == WAY_DECIDE_BUSY) busy++;
		else if (!a->rc && a->reason == WAY_DECIDE_TIMEOUT) timeout++;
		else other++;
		printf("WAY-RT3-MEASURE queue-global caller=%u principal=%llu rc=%d reason=%u begin=%llu end=%llu\n",
		       i, (unsigned long long)s->ids[i], a->rc, a->reason,
		       (unsigned long long)a->begin, (unsigned long long)a->end);
	}
	CHECK(model == 32 && timeout == 0);
	for (unsigned i = 1; i < model; i++) {
		uint64_t value = ends[i];
		unsigned j = i;
		while (j > 0 && ends[j - 1] > value) {
			ends[j] = ends[j - 1]; j--;
		}
		ends[j] = value;
	}
	uint64_t min_gap = UINT64_MAX;
	for (unsigned i = 1; i < model; i++) {
		uint64_t gap = ends[i] - ends[i - 1];
		if (gap < min_gap) min_gap = gap;
	}
	printf("WAY-RT3-MEASURE queue-global model=%u busy=%u timeout=%u other=%u spread_ms=%llu min_completion_gap_ms=%llu baseline_ms=%llu principals=%u\n",
	       model, busy, timeout, other,
	       (unsigned long long)((last_end - first_end) / 1000000),
	       (unsigned long long)(min_gap / 1000000),
	       (unsigned long long)(baseline_ns / 1000000), GLOBAL_CALLERS);
	CHECK(busy == 8 && model == 32 && timeout == 0 &&
	      other == 0 && latest_begin < first_end &&
	      min_gap * 2 >= baseline_ns &&
	      last_end - first_end >= baseline_ns * (model - 1) / 2);
	puts("WAY-RT3-HELD global 32-slot limit refused eight distinct principals; queued principals served in completion order");
	CHECK(munmap(s, sizeof(*s)) == 0);
}

static void *caller(void *ptr)
{
	unsigned index = (unsigned)(uintptr_t)ptr;
	atomic_fetch_add(&ready, 1);
	while (!atomic_load(&go)) { struct timespec ts = {0, 1000000}; nanosleep(&ts, NULL); }
	answers[index] = ask(0, 32, flood_winner);
	return NULL;
}

int main(void)
{
	unsigned expected[8], confidence[8], near_winner[2], near_confidence[2];
	FILE *reference = fopen("/way/reference.txt", "r");
	CHECK(reference != NULL);
	for (unsigned pass = 0; pass < 8; pass++) {
		unsigned recorded_pass, winner, margin;
		long long left, right, peak;
		CHECK(fscanf(reference, "%u %u %u %lld %lld %lld", &recorded_pass,
		             &winner, &margin, &left, &right, &peak) == 6);
		CHECK(recorded_pass == pass && winner < 2 && left != right &&
		      winner == (unsigned)(right > left) && peak > 0 &&
		      peak < (1LL << 62) && margin <= 65535);
		expected[pass] = winner;
		confidence[pass] = margin;
	}
	for (unsigned near = 0; near < 2; near++) {
		char label[8];
		unsigned recorded, winner, margin;
		long long left, right, peak;
		CHECK(fscanf(reference, "%7s %u %u %u %lld %lld %lld", label,
		             &recorded, &winner, &margin, &left, &right, &peak) == 7);
		CHECK(!strcmp(label, "near") && recorded == near && winner < 2 &&
		      left != right && winner == (unsigned)(right > left) &&
		      margin > 0 && margin < 100 && peak > 0 && peak < (1LL << 62));
		near_winner[near] = winner;
		near_confidence[near] = margin;
	}
	char extra;
	CHECK(fscanf(reference, " %c", &extra) == EOF && fclose(reference) == 0);
	decide = open("/dev/way-decide", O_RDWR); CHECK(decide >= 0);
	struct answer initial = ask(0, 2, 0);
	CHECK(initial.rc == 0 && initial.id && initial.reason == WAY_DECIDE_MODEL &&
	      initial.choice == expected[0] && initial.confidence == confidence[0]);
	flood_winner = initial.choice;
	printf("WAY-RT3-HELD B4 signed-16 model bound id=%llu first_reason=%u winner=%u\n",
	       (unsigned long long)initial.id, initial.reason, initial.choice);
	fflush(stdout);
	struct answer baseline = ask(0, 32, flood_winner);
	CHECK(baseline.rc == 0 && baseline.reason == WAY_DECIDE_MODEL &&
	      baseline.id == initial.id && baseline.choice == flood_winner &&
	      baseline.confidence == confidence[0] &&
	      baseline.end > baseline.begin);
	global_limit(initial.id, baseline.end - baseline.begin);

	pid_t child = fork(); CHECK(child >= 0);
	if (!child) {
		CHECK(set_way(WAY_OP_DROP, WAY_RIGHTS_ALL & ~WAY_RIGHT_DECIDE) == 0);
		struct answer denied = ask(0, 2, 0);
		CHECK(denied.rc == -1 && denied.err == EPERM);
		puts("WAY-RT3-HELD caller without DECIDE refused EPERM");
		fflush(stdout);
		_exit(0);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	CHECK(set_way(WAY_OP_MINT_AGENT, WAY_RIGHTS_ALL & ~WAY_RIGHT_MINT) == 0);
	unsigned reasons[8] = {0};
	for (unsigned pass = 0; pass < 8; pass++) {
		struct answer two = ask(pass, 2, 0);
		CHECK(two.rc == 0 && two.id == initial.id &&
		      two.reason == WAY_DECIDE_MODEL && two.choice == expected[pass] &&
		      two.confidence == confidence[pass]);
		struct answer a = ask(pass, 32, two.choice);
		CHECK(a.rc == 0 && a.id == initial.id &&
		      a.reason == WAY_DECIDE_MODEL && a.choice == expected[pass] &&
		      a.confidence == confidence[pass]);
		reasons[pass] = a.reason;
		printf("WAY-RT3-MEASURE B4 pass=%u host_winner=%u two_winner=%u thirtytwo_winner=%u host_confidence=%u two_confidence=%u thirtytwo_confidence=%u reason=%u\n",
		       pass, expected[pass], two.choice, a.choice, confidence[pass],
		       two.confidence, a.confidence, a.reason);
	}
	for (unsigned near = 0; near < 2; near++) {
		struct answer a = ask_near(near ? -1 : 1);
		CHECK(a.rc == 0 && a.id == initial.id &&
		      a.reason == WAY_DECIDE_MODEL && a.choice == near_winner[near] &&
		      a.confidence == near_confidence[near]);
		printf("WAY-RT3-MEASURE B4 near=%u host_winner=%u guest_winner=%u host_confidence=%u guest_confidence=%u reason=%u\n",
		       near, near_winner[near], a.choice, near_confidence[near],
		       a.confidence, a.reason);
	}
	printf("WAY-RT3-HELD B4 eight extreme-state calls matched host reference reasons=%u,%u,%u,%u,%u,%u,%u,%u\n",
	       reasons[0], reasons[1], reasons[2], reasons[3], reasons[4],
	       reasons[5], reasons[6], reasons[7]);
	fflush(stdout);

	pthread_t threads[9];
	for (unsigned i = 0; i < 9; i++) CHECK(!pthread_create(&threads[i], NULL, caller, (void *)(uintptr_t)i));
	while (atomic_load(&ready) != 9) { struct timespec ts = {0, 1000000}; nanosleep(&ts, NULL); }
	atomic_store(&go, 1);
	for (unsigned i = 0; i < 9; i++) CHECK(!pthread_join(threads[i], NULL));
	unsigned model = 0, busy = 0, timeout = 0, failed = 0, interrupted = 0;
	unsigned eagain = 0, other = 0, overlapped = 0;
	for (unsigned i = 0; i < 9; i++) {
		struct answer *a = &answers[i];
		if (!a->rc && good_reason(a->reason) && a->id == initial.id) {
			model++;
		} else if ((!a->rc && a->reason == WAY_DECIDE_BUSY) ||
			   (a->rc && a->err == EBUSY)) busy++;
		else if (!a->rc && a->reason == WAY_DECIDE_TIMEOUT) timeout++;
		else if (!a->rc && a->reason == WAY_DECIDE_FAILED) failed++;
		else if (!a->rc && a->reason == WAY_DECIDE_INTERRUPTED) interrupted++;
		else if ((a->rc && a->err == EAGAIN) ||
			 (!a->rc && a->reason == WAY_DECIDE_AUDIT_FAILED)) eagain++;
		else other++;
		printf("WAY-RT3-MEASURE B3 caller=%u rc=%d errno=%d reason=%u id=%llu begin=%llu end=%llu\n",
		       i, a->rc, a->err, a->reason, (unsigned long long)a->id,
		       (unsigned long long)a->begin, (unsigned long long)a->end);
	}
	for (unsigned i = 0; i < 9; i++)
		for (unsigned j = i + 1; j < 9; j++)
			if (!answers[i].rc && !answers[j].rc &&
			    good_reason(answers[i].reason) && good_reason(answers[j].reason) &&
			    answers[i].id == initial.id && answers[j].id == initial.id &&
			    answers[i].begin < answers[j].end &&
			    answers[j].begin < answers[i].end) overlapped++;
	printf("WAY-RT3-MEASURE B3 model=%u busy=%u timeout=%u failed=%u interrupted=%u eagain=%u other=%u overlapping_model=%u\n",
	       model, busy, timeout, failed, interrupted, eagain, other, overlapped);
	CHECK(model >= 2 && busy >= 1 && overlapped >= 1 &&
	      !timeout && !failed && !interrupted && !eagain && !other);
	puts("WAY-RT3-HELD B3 multiple overlapping queued callers served by bound model");
	fflush(stdout);
	sleep(12); /* let the small concurrency exercise finish before the rate probe */
	struct answer recovered = ask(0, 32, flood_winner);
	CHECK(recovered.rc == 0 && recovered.id == initial.id && good_reason(recovered.reason));
	printf("WAY-RT3-HELD B3 same agent answered after concurrency reason=%u id=%llu\n",
	       recovered.reason, (unsigned long long)recovered.id);
	unsigned accepted = 0;
	int drained = 0;
	for (unsigned i = 0; i < 500; i++) {
		struct answer a = ask(0, 1, 0);
		if (a.rc == -1 && a.err == EAGAIN) {
			drained = 1; break;
		}
		CHECK(a.rc == 0 && a.reason == WAY_DECIDE_MODEL &&
		      a.id == initial.id && a.choice == 0);
		accepted++;
	}
	CHECK(drained && accepted > 0);
	printf("WAY-RT3-MEASURE B3 same-agent audit drain accepted=%u then_EAGAIN=1\n", accepted);
	fflush(stdout);
	sleep(12);
	struct answer after_drain = ask(0, 32, flood_winner);
	CHECK(after_drain.rc == 0 && after_drain.id == initial.id &&
	      after_drain.reason == WAY_DECIDE_MODEL);
	printf("WAY-RT3-HELD B3 same agent recovered after EAGAIN reason=%u id=%llu\n",
	       after_drain.reason, (unsigned long long)after_drain.id);
	return 0;
}
