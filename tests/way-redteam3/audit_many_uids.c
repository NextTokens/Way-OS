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

#define USERS 230
#define AGENTS 16
#define WINDOW_S 8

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

static int read_window(int fd, uint64_t first, uint64_t last,
			unsigned *mine, unsigned *pool_gaps)
{
	struct way_audit_entry entries[64];
	uint64_t next = first;
	while (next <= last) {
		struct way_audit_read r = { .seq = next,
			.buf = (uint64_t)(uintptr_t)entries, .count = 64 };
		if (ioctl(fd, WAY_IOC_AUDIT_READ, &r) || !r.count) return -1;
		for (unsigned i = 0; i < r.count; i++) {
			struct way_audit_record *rec = &entries[i].rec;
			if (le64toh(rec->seq) < first || le64toh(rec->seq) > last) continue;
			if (le32toh(rec->subject.acts_for) != 0) continue;
			(*mine)++;
			if (le32toh(rec->kind) == WAY_AUDIT_GAP &&
			    rec->subject.id == 0 &&
			    (le32toh(rec->subject.flags) & WAY_PRINCIPAL_AGENT))
				(*pool_gaps)++;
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
	unsigned mine = 0, pool_gaps = 0;
	uint64_t start, elapsed;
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
	start = now_ms();
	pause_ms(WINDOW_S * 1000);
	elapsed = now_ms() - start;
	if (ioctl(fd, WAY_IOC_AUDIT_STATUS, &after)) return 9;
	atomic_store(&s->stop, 1);
	for (unsigned i = 0; i < USERS + AGENTS + 1; i++) {
		int status;
		if (waitpid(pids[i], &status, 0) != pids[i] ||
		    !WIFEXITED(status) || WEXITSTATUS(status)) return 10;
	}
	if (atomic_load(&s->own_ok) <= own_before ||
	    atomic_load(&s->agent_ok) <= agent_before || atomic_load(&s->failed)) return 11;
	uint64_t room = after.head_seq - mid.head_seq;
	if (room > 4000 || read_window(fd, mid.head_seq + 1, after.head_seq,
					&mine, &pool_gaps)) {
		printf("WAY-RT3-FAILED audit uid pressure: window history unreadable (%llu records)\n",
		       (unsigned long long)room);
		return 12;
	}
	if (!pool_gaps || mine > ((elapsed + 999) / 1000 + 1) * 43) {
		printf("WAY-RT3-FAILED audit uid pressure: one uid put %u records in %llums with %u pool gaps\n",
		       mine, (unsigned long long)elapsed, pool_gaps);
		return 13;
	}
	printf("WAY-RT3-HELD audit %u other uids occupied accounts; root own and agent pools put %u records in %llums (<=43/s with slack), %u pool GAPs\n",
	       USERS, mine, (unsigned long long)elapsed, pool_gaps);
	return 0;
}
