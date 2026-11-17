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
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "WAY-RT3-FAILED strict decide line=%d errno=%d\n", __LINE__, errno); \
	exit(1); } } while (0)

static int decide;
static _Atomic int ready, go;
struct answer { int rc, err; unsigned reason, choice; uint64_t id, begin, end; };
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

static struct answer ask(unsigned pass, unsigned count, unsigned unique)
{
	struct way_decide_call call = { .request = {
		.schema = WAY_DECIDE_OOM, .version = 1, .count = count,
		.approved = count == 32 ? UINT_MAX : 3, .rule_choice = 0,
	} };
	struct answer a = {0};
	static const int32_t extreme[4] = { INT_MAX, INT_MIN, -1, 0 };
	for (unsigned row = 0; row < count; row++) {
		unsigned pattern = count == 32 ? (row == unique ? unique : 1 - unique) : row;
		for (unsigned col = 0; col < 4; col++)
			call.request.state[row][col] = extreme[(pattern + col + pass) % 4];
	}
	call.request.deadline_ns = nsec() + 5000000000ULL;
	a.begin = nsec();
	a.rc = ioctl(decide, WAY_DECIDE_IOC_CALL, &call);
	a.err = errno;
	a.end = nsec();
	if (!a.rc) {
		a.reason = call.result.reason;
		a.choice = call.result.choice;
		a.id = call.result.model_id;
		if (call.result.choice >= count ||
		    !(call.request.approved & (1U << call.result.choice)))
			a.reason = UINT_MAX;
	}
	return a;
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
	decide = open("/dev/way-decide", O_RDWR); CHECK(decide >= 0);
	struct answer initial = ask(0, 2, 0);
	CHECK(initial.rc == 0 && initial.id && initial.reason == WAY_DECIDE_MODEL &&
	      initial.choice < 2);
	flood_winner = initial.choice;
	printf("WAY-RT3-HELD B4 signed-16 model bound id=%llu first_reason=%u winner=%u\n",
	       (unsigned long long)initial.id, initial.reason, initial.choice);
	fflush(stdout);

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
		      two.reason == WAY_DECIDE_MODEL && two.choice < 2);
		struct answer a = ask(pass, 32, two.choice);
		CHECK(a.rc == 0 && a.id == initial.id &&
		      a.reason == WAY_DECIDE_MODEL && a.choice == two.choice);
		reasons[pass] = a.reason;
	}
	printf("WAY-RT3-HELD B4 eight extreme-state calls reached nonzero model reasons=%u,%u,%u,%u,%u,%u,%u,%u\n",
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
	sleep(12); /* the same agent's audit pool refills after the flood */
	struct answer recovered = ask(0, 32, flood_winner);
	CHECK(recovered.rc == 0 && recovered.id == initial.id && good_reason(recovered.reason));
	printf("WAY-RT3-HELD B3 same flooding agent recovered reason=%u id=%llu\n",
	       recovered.reason, (unsigned long long)recovered.id);
	return 0;
}
