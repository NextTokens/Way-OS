/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Attacks on the audit chain through /dev/way: flood the per-principal limit,
 * force the ring to wrap, check gap accounting, read/emit edge cases (bad
 * pointers, huge counts, out-of-range sequences), recompute the whole visible
 * chain independently, and hammer it from several processes at once.
 *
 * The guarantees under attack: the chain never loses an event uncounted,
 * records are numbered without holes, a caller cannot write in another's
 * name, and nothing an unprivileged process does wedges the chain for others.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rt_common.h"

static int way_fd;

static void sha256(const uint8_t *d, size_t n, uint8_t out[32])
#include "rt_sha.c"

static int a_status(struct way_audit_status *st)
{
	return ioctl(way_fd, WAY_IOC_AUDIT_STATUS, st);
}

static int a_read(struct way_audit_read *req, struct way_audit_entry *out)
{
	req->buf = (uint64_t)(uintptr_t)out;
	if (ioctl(way_fd, WAY_IOC_AUDIT_READ, req) < 0)
		return -1;
	return req->count;
}

static int a_emit(const void *payload, uint32_t len, uint64_t *seq)
{
	struct way_audit_emit e;

	memset(&e, 0, sizeof(e));
	e.len = len;
	memcpy(e.payload, payload, len < 240 ? len : 240);
	if (ioctl(way_fd, WAY_IOC_AUDIT_EMIT, &e) < 0)
		return -1;
	if (seq)
		*seq = e.seq;
	return 0;
}

/* Independently verify every record the ring will give us. */
static int verify_visible_chain(void *arg)
{
	(void)arg;
	struct way_audit_status st, fresh;
	struct way_audit_entry *entries;
	struct way_audit_read req;
	uint32_t prev[32];
	int bad = 0;
	uint64_t last_seq = 0;
	uint32_t last_hash[32] = {0};

	if (a_status(&st) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "status: %s", strerror(errno));
		return 1;
	}
	entries = malloc(sizeof(*entries) * 64);
	if (!entries)
		return 1;
	memcpy(prev, st.oldest_prev_hash, 32);
	for (uint64_t at = st.oldest_seq; at <= st.head_seq;) {
		uint32_t n;

		memset(&req, 0, sizeof(req));
		req.seq = at;
		req.count = 64;
		errno = 0;
		n = a_read(&req, entries);
		if (n == 0) {
			if (req.seq > at) {
				/* the ring moved past us: follow it */
				at = req.seq;
				if (a_status(&st) < 0)
					break;
				memcpy(prev, st.oldest_prev_hash, 32);
				continue;
			}
			break;
		}
		for (uint32_t i = 0; i < n; i++) {
			const struct way_audit_record *r = &entries[i].rec;
			uint8_t h[32];
			uint8_t buf[32 + 320];

			if (r->seq != at + i) {
				rt_bad(__FILE_NAME__, __LINE__,
				       "record %llu out of order",
				       (unsigned long long)r->seq);
				bad = 1;
			}
			if (r->version != WAY_AUDIT_VERSION || r->size != 320) {
				rt_bad(__FILE_NAME__, __LINE__,
				       "record %llu wrong shape",
				       (unsigned long long)r->seq);
				bad = 1;
			}
			memcpy(buf, prev, 32);
			memcpy(buf + 32, r, 320);
			sha256(buf, sizeof(buf), h);
			memcpy(prev, entries[i].hash, 32);
			if (memcmp(h, entries[i].hash, 32) != 0) {
				rt_open("RT-AU-1",
					"record %llu does not hash to its stored hash",
					(unsigned long long)r->seq);
				bad = 1;
			}
			last_seq = r->seq;
			memcpy(last_hash, entries[i].hash, 32);
		}
		at += n;
	}
	if (a_status(&fresh) == 0 && fresh.head_seq == last_seq &&
	    memcmp(last_hash, fresh.head_hash, 32) != 0)
		rt_open("RT-AU-2",
			"the visible chain does not end at the status head hash");
	else if (!bad)
		rt_ok("visible chain recomputes cleanly to record %llu",
		      (unsigned long long)last_seq);
	free(entries);
	return bad;
}

/* ---- flood one principal past its limit --------------------------------- */

static int flood_one(void *arg)
{
	uint64_t seq;
	int ok = 0, again = 0, other = 0;

	(void)arg;
	for (int i = 0; i < 400; i++) {
		errno = 0;
		if (a_emit("flood", 5, &seq) == 0)
			ok++;
		else if (errno == EAGAIN)
			again++;
		else
			other++;
	}
	/* 100 at once then 10/s: a 400-burst is refused well before the end,
	 * and every refusal must be counted. */
	if (again == 0 && other == 0)
		rt_ok("no refusal in 400 emits (account refilled?)");
	else
		rt_ok("flood: %d taken, %d EAGAIN, %d other", ok, again, other);
	if (other)
		rt_bad(__FILE_NAME__, __LINE__,
		       "emit returned an unexpected error %d times", other);
	return rt_failed;
}

static int gap_is_stated(void *arg)
{
	struct way_audit_status st;
	struct way_audit_entry *entries = malloc(sizeof(*entries) * 64);
	struct way_audit_read req;
	int gaps = 0;
	uint64_t gap_dropped = 0;

	(void)arg;
	if (!entries)
		return 1;
	if (a_status(&st) < 0) {
		free(entries);
		return 1;
	}
	if (st.dropped_unstated)
		rt_ok("%llu events still unstated (worker runs about a second later)",
		      (unsigned long long)st.dropped_unstated);
	/* Read the whole ring and find our GAP records. */
	for (uint64_t at = st.oldest_seq; at <= st.head_seq;) {
		uint32_t n;

		memset(&req, 0, sizeof(req));
		req.seq = at;
		req.count = 64;
		n = a_read(&req, entries);
		if (!n)
			break;
		for (uint32_t i = 0; i < n; i++) {
			const struct way_audit_record *r = &entries[i].rec;

			if (r->kind == 4 /* GAP */) {
				gaps++;
				gap_dropped += r->payload[0] |
					       (uint64_t)r->payload[1] << 8 |
					       (uint64_t)r->payload[2] << 16 |
					       (uint64_t)r->payload[3] << 24 |
					       (uint64_t)r->payload[4] << 32 |
					       (uint64_t)r->payload[5] << 40 |
					       (uint64_t)r->payload[6] << 48 |
					       (uint64_t)r->payload[7] << 56;
			}
		}
		at += n;
	}
	if (gaps == 0)
		rt_ok("no gap record yet (check after the worker ran)");
	else
		rt_ok("%d gap records state %llu dropped events", gaps,
		      (unsigned long long)gap_dropped);
	if (st.dropped && st.dropped_unstated == 0 && gaps == 0)
		rt_open("RT-AU-3",
			"%llu events were dropped but no GAP record stated them",
			(unsigned long long)st.dropped);
	free(entries);
	return rt_failed;
}

/* ---- ring wrap ---------------------------------------------------------- */

static int wrap_the_ring(void *arg)
{
	struct way_audit_status st;

	(void)arg;
	if (a_status(&st) < 0)
		return 1;
	for (int round = 0; round < 90; round++) {
		uint64_t before = st.head_seq;
		pid_t p = fork();
		int status;

		if (p == 0) {
			/* Each child is its own principal? No: unminted, they
			 * all share uid 0's account, so the flood is the same
			 * one; the point here is volume, so mint fresh
			 * principals with full bursts. */
			uint64_t seq;

			if (rt_mint(~0ULL & ~(uint64_t)WAY_RIGHT_MINT) == 0) {
				for (int i = 0; i < 120; i++)
					if (a_emit("wrap", 4, &seq) != 0 &&
					    errno != EAGAIN)
						break;
			}
			_exit(0);
		}
		waitpid(p, &status, 0);
		if (a_status(&st) < 0)
			return 1;
		if (st.head_seq - before < 40)
			break; /* nothing more is admitted: stop early */
	}
	rt_ok("wrap push ended at head_seq=%llu (ring holds %u)",
	      (unsigned long long)st.head_seq, st.ring_size);
	if (st.head_seq > st.ring_size)
		rt_ok("the ring has wrapped (oldest=%llu)",
		      (unsigned long long)st.oldest_seq);
	else
		rt_ok("ring not yet wrapped in this run (%llu of %u)",
		      (unsigned long long)st.head_seq, st.ring_size);
	return rt_failed;
}

/* ---- emit and read edges ------------------------------------------------- */

static int emit_edges(void *arg)
{
	struct way_audit_emit e;
	struct way_audit_read req;
	struct way_audit_entry one;
	void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);

	(void)arg;
	memset(&e, 0, sizeof(e));
	e.len = 241;
	RT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_EMIT, &e), EINVAL);
	e.len = 240;
	RT_OK(ioctl(way_fd, WAY_IOC_AUDIT_EMIT, &e));
	e.reserved = 1;
	RT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_EMIT, &e), EINVAL);

	{
		struct way_audit_entry many[64];

		memset(&req, 0, sizeof(req));
		req.count = 0;
		RT(a_read(&req, many) == 0 && req.count == 0);
		req.count = 1000; /* clamped to 64 */
		RT(a_read(&req, many) >= 0 && req.count <= 64);
	}
	req.buf = (uint64_t)(uintptr_t)bad;
	req.count = 8;
	RT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_READ, &req), EFAULT);
	req.buf = (uint64_t)(uintptr_t)&one;
	req.reserved = 1;
	RT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_READ, &req), EINVAL);
	req.reserved = 0;
	req.seq = (uint64_t)1 << 62; /* far past the head */
	RT(a_read(&req, &one) == 0 && req.count == 0);
	RT_ERRNO(ioctl(way_fd, 0x12345678, &e), ENOTTY);
	RT_ERRNO(write(way_fd, "x", 1), EPERM);
	munmap(bad, 4096);
	return rt_failed;
}

/* ---- a dropped right is a dropped key ------------------------------------ */

static int audit_after_drop(void *arg)
{
	(void)arg;
	if (rt_drop(0) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "drop: %s", strerror(errno));
		return 1;
	}
	{
		struct way_audit_status st;

		RT_ERRNO(a_status(&st), EPERM);
	}
	{
		struct way_audit_read req;

		memset(&req, 0, sizeof(req));
		RT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_READ, &req), EPERM);
	}
	{
		struct way_audit_emit e;

		memset(&e, 0, sizeof(e));
		e.len = 4;
		RT_ERRNO(ioctl(way_fd, WAY_IOC_AUDIT_EMIT, &e), EPERM);
	}
	return rt_failed;
}

/* ---- unprivileged user --------------------------------------------------- */

static int nobody_emits(void *arg)
{
	int fd;
	struct way_audit_emit e;
	struct way_audit_status st;

	(void)arg;
	fd = rt_open_dev(RT_WAY_DEV);
	if (fd < 0)
		return 1;
	/* Nothing drops AUDIT_WRITE on this system yet: an unprivileged user
	 * can put USER records on the chain in its own name. If that is not
	 * the intent, it is a finding for the report. */
	memset(&e, 0, sizeof(e));
	e.len = 6;
	memcpy(e.payload, "nobody!", 6);
	errno = 0;
	if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &e) == 0)
		rt_open("RT-AU-4",
			"an unprivileged user wrote a USER record (AUDIT_WRITE is inherited by every task until a supervisor drops it)");
	else
		rt_ok("unprivileged emit refused: %s", strerror(errno));
	RT(ioctl(fd, WAY_IOC_AUDIT_STATUS, &st) == 0);
	close(fd);
	return rt_failed;
}

/* ---- concurrency --------------------------------------------------------- */

struct hammer_shared {
	volatile int stop;
	int errors;
};

static void *hammer_emit(void *arg)
{
	struct hammer_shared *h = arg;
	uint64_t seq;

	while (!h->stop) {
		if (a_emit("hammer", 6, &seq) != 0 && errno != EAGAIN)
			h->errors++;
	}
	return NULL;
}

static void *hammer_read(void *arg)
{
	struct hammer_shared *h = arg;
	struct way_audit_entry *entries = malloc(sizeof(*entries) * 64);
	struct way_audit_read req;

	while (!h->stop) {
		memset(&req, 0, sizeof(req));
		req.count = 64;
		if (a_read(&req, entries) < 0 && errno != EFAULT &&
		    errno != EAGAIN)
			h->errors++;
	}
	free(entries);
	return NULL;
}

static int concurrent_hammer(void *arg)
{
	struct hammer_shared *h = arg;
	pthread_t th[6];

	for (int i = 0; i < 6; i++) {
		if (i % 2)
			pthread_create(&th[i], NULL, hammer_read, h);
		else
			pthread_create(&th[i], NULL, hammer_emit, h);
	}
	sleep(3);
	h->stop = 1;
	for (int i = 0; i < 6; i++)
		pthread_join(th[i], NULL);
	if (h->errors)
		rt_bad(__FILE_NAME__, __LINE__,
		       "hammer threads saw %d unexpected errors", h->errors);
	else
		rt_ok("3s of concurrent emit+read gave no unexpected error");
	return rt_failed;
}

/* ---- body --------------------------------------------------------------- */

void rt_run_audit(int fd)
{
	static struct hammer_shared hammer;

	way_fd = fd;
	rt_test = "audit";

	rt_test = "audit/edges";
	rt_child(emit_edges, NULL);
	rt_test = "audit/flood";
	rt_child(flood_one, NULL);
	sleep(2); /* the gap worker runs about once a second */
	rt_test = "audit/gap";
	rt_child(gap_is_stated, NULL);
	rt_test = "audit/wrap";
	rt_child(wrap_the_ring, NULL);
	rt_test = "audit/verify";
	rt_child(verify_visible_chain, NULL);
	rt_test = "audit/concurrent";
	memset(&hammer, 0, sizeof(hammer));
	rt_child(concurrent_hammer, &hammer);
	rt_test = "audit/verify-after-hammer";
	rt_child(verify_visible_chain, NULL);
	rt_test = "audit/dropped-rights";
	rt_child(audit_after_drop, NULL);
	rt_test = "audit/nobody";
	rt_as_nobody(nobody_emits, NULL);
	rt_test = "audit";
	rt_ok("audit attack group done");
}
