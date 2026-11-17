/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Flood one user's own and agent pools while many other uids occupy the table. */
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/lsm.h>
#include <linux/way.h>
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

#define USERS 248
#ifndef AGENTS
#define AGENTS 16
#endif
#define WINDOW_S 8
#define WINDOWS 3

struct tally {
	unsigned total, own_user, agent_user, own_gap, agent_gap, pool_gap;
	unsigned own_gap_before, agent_gap_before, shared_gap, other;
};

struct shared {
	_Atomic unsigned ready;
	_Atomic unsigned failed;
	_Atomic unsigned go;
	_Atomic unsigned stop;
	_Atomic unsigned own_ok;
	_Atomic unsigned agent_ok;
};

static int mint(void)
{
	struct { struct lsm_ctx ctx; struct way_op op; } a = {
		.ctx = { .id = LSM_ID_WAY, .len = sizeof(a), .ctx_len = sizeof(struct way_op) },
		.op = { .op = WAY_OP_MINT_AGENT, .rights = ~0ULL & ~(uint64_t)WAY_RIGHT_MINT },
	};
	return syscall(SYS_lsm_set_self_attr, LSM_ATTR_CURRENT, &a, sizeof(a), 0);
}

static int emit(int fd)
{
	struct way_audit_emit e = { .len = 1, .payload = {'x'} };
	return ioctl(fd, WAY_IOC_AUDIT_EMIT, &e);
}

static uint64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void pause_ms(unsigned ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000 };
	nanosleep(&ts, NULL);
}

static void user_worker(struct shared *s, unsigned index)
{
	unsigned uid = 31000 + index;
	if (setresgid(uid, uid, uid) || setresuid(uid, uid, uid) || mint()) {
		atomic_fetch_add(&s->failed, 1); _exit(10);
	}
	int fd = open("/dev/way", O_RDONLY);
	if (fd < 0) { atomic_fetch_add(&s->failed, 1); _exit(11); }
	atomic_fetch_add(&s->ready, 1);
	while (!atomic_load(&s->go)) pause_ms(10);
	while (!atomic_load(&s->stop)) {
		if (emit(fd) && errno != EAGAIN) { atomic_fetch_add(&s->failed, 1); _exit(12); }
		pause_ms(1000);
	}
	close(fd);
	_exit(0);
}

static void attacker(struct shared *s, int agent)
{
	if (agent && mint()) _exit(20);
	int fd = open("/dev/way", O_RDONLY);
	if (fd < 0) _exit(21);
	if (emit(fd)) _exit(23); /* retain the attacker's accounts before pressure */
	atomic_fetch_add(agent ? &s->agent_ok : &s->own_ok, 1);
	while (!atomic_load(&s->go)) pause_ms(10);
	while (!atomic_load(&s->stop)) {
		if (!emit(fd)) atomic_fetch_add(agent ? &s->agent_ok : &s->own_ok, 1);
		else if (errno != EAGAIN) _exit(22);
		pause_ms(1);
	}
	close(fd);
	_exit(0);
}

static int read_window(int fd, uint64_t first, uint64_t last, struct tally *t)
{
	struct way_audit_entry entries[64];
	uint64_t next = first;
	struct way_audit_record previous = {0};
	while (next <= last) {
		struct way_audit_read r = { .seq = next,
			.buf = (uint64_t)(uintptr_t)entries, .count = 64 };
		if (ioctl(fd, WAY_IOC_AUDIT_READ, &r) || !r.count || r.seq != next)
			return -1;
		for (unsigned i = 0; i < r.count; i++) {
			struct way_audit_record *rec = &entries[i].rec;
			if (le64toh(rec->seq) != r.seq + i) return -1;
			if (le64toh(rec->seq) > last) continue;
			if (le32toh(previous.kind) == WAY_AUDIT_GAP &&
			    le32toh(rec->kind) == WAY_AUDIT_USER &&
			    le32toh(rec->subject.acts_for) == 0 &&
			    previous.time_ns == rec->time_ns &&
			    !memcmp(&previous.subject, &rec->subject, sizeof(rec->subject))) {
				if (le32toh(rec->subject.flags) & WAY_PRINCIPAL_AGENT)
					t->agent_gap_before++;
				else t->own_gap_before++;
			}
			previous = *rec;
			if (le32toh(rec->kind) == WAY_AUDIT_GAP) {
				struct way_audit_gap gap;
				if (le16toh(rec->payload_len) != sizeof(gap)) return -1;
				memcpy(&gap, rec->payload, sizeof(gap));
				if (le32toh(gap.shared)) {
					if (rec->subject.id || rec->subject.acts_for ||
					    rec->subject.flags) return -1;
					t->shared_gap++;
					continue;
				}
			}
			if (le32toh(rec->subject.acts_for) != 0) continue;
			t->total++;
			unsigned kind = le32toh(rec->kind);
			int agent = le32toh(rec->subject.flags) & WAY_PRINCIPAL_AGENT;
			if (kind == WAY_AUDIT_USER && !agent) t->own_user++;
			else if (kind == WAY_AUDIT_USER && agent && rec->subject.id)
				t->agent_user++;
			else if (kind == WAY_AUDIT_GAP && !agent && !rec->subject.id)
				t->own_gap++;
			else if (kind == WAY_AUDIT_GAP && agent && rec->subject.id)
				t->agent_gap++;
			else if (kind == WAY_AUDIT_GAP && agent && !rec->subject.id)
				t->pool_gap++;
			else t->other++;
		}
		next = r.seq + r.count;
	}
	return 0;
}

int main(void)
{
	struct way_audit_status mid, after;
	struct shared *s;
	pid_t pids[USERS + AGENTS + 1];
	uint64_t start;
	unsigned finding = 0;
	int fd;
	if (access("/way/test.sh", R_OK)) return 2;
	fd = open("/dev/way", O_RDONLY);
	if (fd < 0) return 3;
	s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
		 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (s == MAP_FAILED) return 4;
	memset(s, 0, sizeof(*s));
	for (unsigned i = 0; i < AGENTS + 1; i++) {
		pids[USERS + i] = fork();
		if (pids[USERS + i] < 0) return 6;
		if (!pids[USERS + i]) attacker(s, i != 0);
	}
	for (unsigned i = 0; i < USERS; i++) {
		pids[i] = fork();
		if (pids[i] < 0) return 5;
		if (!pids[i]) user_worker(s, i);
	}
	start = now_ms();
	while (atomic_load(&s->ready) + atomic_load(&s->failed) < USERS &&
	       now_ms() - start < 30000) pause_ms(10);
	if (atomic_load(&s->ready) != USERS || atomic_load(&s->failed)) {
		printf("WAY-RT3-FAILED audit uid pressure: ready=%u failed=%u\n",
		       atomic_load(&s->ready), atomic_load(&s->failed));
		return 7;
	}
	atomic_store(&s->go, 1);
	pause_ms(10000); /* spend both of uid 0's initial 100-record bursts */
	if (ioctl(fd, WAY_IOC_AUDIT_STATUS, &mid)) return 8;
	unsigned own_before = atomic_load(&s->own_ok);
	unsigned agent_before = atomic_load(&s->agent_ok);
	for (unsigned w = 0; w < WINDOWS; w++) {
		struct tally t = {0};
		uint64_t elapsed;
		start = now_ms();
		pause_ms(WINDOW_S * 1000);
		elapsed = now_ms() - start;
		if (ioctl(fd, WAY_IOC_AUDIT_STATUS, &after)) return 9;
		uint64_t room = after.head_seq - mid.head_seq;
		if (room > 4000 || read_window(fd, mid.head_seq + 1,
						 after.head_seq, &t)) {
			printf("WAY-RT3-FAILED audit window %u history unreadable (%llu records)\n",
			       w + 1, (unsigned long long)room);
			return 12;
		}
		if (t.total != t.own_user + t.agent_user + t.own_gap +
		    t.agent_gap + t.pool_gap + t.other ||
		    !t.own_user || !t.agent_user || !t.shared_gap ||
		    (AGENTS > 1 && !t.pool_gap)) return 13;
		printf("WAY-RT3-MEASURE B1 agents=%u window=%u ms=%llu target_total=%u shared_gap_unattributed=%u own_user=%u agent_user=%u own_gap=%u own_gap_before=%u own_gap_worker=%u agent_gap=%u agent_gap_before=%u agent_gap_worker=%u pool_gap=%u other=%u rate_milli=%llu\n",
		       AGENTS, w + 1, (unsigned long long)elapsed, t.total,
		       t.shared_gap,
		       t.own_user, t.agent_user, t.own_gap,
		       t.own_gap_before, t.own_gap - t.own_gap_before,
		       t.agent_gap, t.agent_gap_before,
		       t.agent_gap - t.agent_gap_before, t.pool_gap, t.other,
		       (unsigned long long)t.total * 1000000 / elapsed);
		if ((uint64_t)t.total * 1000 > 43 * elapsed) finding++;
		mid = after;
	}
	atomic_store(&s->stop, 1);
	for (unsigned i = 0; i < USERS + AGENTS + 1; i++) {
		int status;
		if (waitpid(pids[i], &status, 0) != pids[i] ||
		    !WIFEXITED(status) || WEXITSTATUS(status)) return 10;
	}
	if (atomic_load(&s->own_ok) <= own_before ||
	    atomic_load(&s->agent_ok) <= agent_before || atomic_load(&s->failed)) return 11;
	if (finding)
		printf("WAY-RT3-OPEN RT3-2 audit %u of %u windows exceed documented 43/s under %u other active uids with %u agents\n",
		       finding, WINDOWS, USERS, AGENTS);
	else
		printf("WAY-RT3-HELD audit all %u measured windows <=43/s under %u other active uids with %u agents\n",
		       WINDOWS, USERS, AGENTS);
	return 0;
}
