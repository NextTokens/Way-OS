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
#include <time.h>
#include <unistd.h>

#include "rt_common.h"
#include "rt_retry.h"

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
	int bad = 0, chases = 0;
	uint64_t last_seq = 0, verified = 0;
	uint32_t last_hash[32] = {0};

	if (a_status(&st) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "status: %s", strerror(errno));
		return 1;
	}
	entries = malloc(sizeof(*entries) * 64);
	if (!entries) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: no memory");
		return 1;
	}
	memcpy(prev, st.oldest_prev_hash, 32);
	/* Up to the head, and on to a head that moved meanwhile, until the
	 * walk has caught up with a chain at rest (fifty tries). */
	for (uint64_t at = st.oldest_seq;
	     at <= st.head_seq ||
	     (chases++ < 50 && a_status(&st) == 0 && at <= st.head_seq);) {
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
		verified += n;
	}
	/* A clean walk is one that read records, reached the head, and ends
	 * at the hash the status gives for it. */
	if (a_status(&fresh) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "status after the walk: %s", strerror(errno));
		bad = 1;
	} else if (!verified) {
		rt_bad(__FILE_NAME__, __LINE__, "no record of the visible chain could be read");
		bad = 1;
	} else if (fresh.head_seq != last_seq) {
		rt_notrun("the walk ended at record %llu and the head is %llu: the head hash was not compared",
			  (unsigned long long)last_seq, (unsigned long long)fresh.head_seq);
	} else if (memcmp(last_hash, fresh.head_hash, 32) != 0) {
		rt_open("RT-AU-2",
			"the visible chain does not end at the status head hash");
	} else if (!bad) {
		rt_ok("visible chain of %llu records recomputes cleanly to its head, record %llu",
		      (unsigned long long)verified, (unsigned long long)last_seq);
	}
	free(entries);
	return bad;
}

/* ---- flood one principal past its limit --------------------------------- */

/* What the flood case did, for the gap case that follows it in another
 * process: where the chain stood before it and how many of its own records
 * were refused. The chain's counters are everybody's; these are the flood's. */
struct flood_page {
	uint64_t head_before;
	int refused;
	int valid;
};
static struct flood_page *flood_page;

static int flood_one(void *arg)
{
	struct way_audit_status st;
	uint64_t seq;
	int ok = 0, again = 0, other = 0;

	(void)arg;
	/* An account found empty is the state the earlier floods left it in, not an answer:
	 * the flood is made again once the account has had two seconds to take records again
	 * (ten a second), up to three floods; the last is the one judged. */
	for (int attempt = 1;; attempt++) {
		if (a_status(&st) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: audit status: %s", strerror(errno));
			return rt_failed;
		}
		ok = again = other = 0;
		for (int i = 0; i < 400; i++) {
			errno = 0;
			if (a_emit("flood", 5, &seq) == 0)
				ok++;
			else if (errno == EAGAIN)
				again++;
			else
				other++;
		}
		if (rt_try_next(ok > 0, !again || other || ok > 110, attempt, 3) != RT_TRY_AGAIN)
			break;
		dprintf(1, "WAY-RT note [%s] flood %d of 3 found the account empty (%d EAGAIN): again in 2 s\n",
			rt_test, attempt, again);
		sleep(2);
	}
	/* 100 at once then 10/s: a 400-burst is refused well before the end,
	 * and every refusal must be counted. */
	if (again == 0)
		rt_bad(__FILE_NAME__, __LINE__,
		       "400 emits in a row and none refused (%d taken, %d other)", ok, other);
	else if (ok > 110)
		rt_bad(__FILE_NAME__, __LINE__,
		       "%d of 400 emits taken at once: over the 100 the limit allows", ok);
	else if (ok == 0)
		rt_notrun("the account was empty before each of three floods two seconds apart: %d EAGAIN, none taken", again);
	else
		rt_ok("flood: %d taken, then %d refused EAGAIN, %d other", ok, again, other);
	if (other)
		rt_bad(__FILE_NAME__, __LINE__,
		       "emit returned an unexpected error %d times", other);
	if (flood_page) {
		flood_page->head_before = st.head_seq;
		flood_page->refused = again;
		flood_page->valid = 1;
	}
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
	if (!entries) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: no memory");
		return 1;
	}
	if (a_status(&st) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: audit status: %s", strerror(errno));
		free(entries);
		return 1;
	}
	/* Stated within about a second: wait for it, up to five. */
	for (int i = 0; i < 50 && st.dropped_unstated; i++) {
		usleep(100000);
		if (a_status(&st) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "status: %s", strerror(errno));
			free(entries);
			return rt_failed;
		}
	}
	if (st.dropped_unstated)
		rt_bad(__FILE_NAME__, __LINE__,
		       "%llu dropped events are still unstated after 5 s",
		       (unsigned long long)st.dropped_unstated);
	/* The flood's own refusals, not the chain's totals: the gap records
	 * made since the flood began that name the flood's principal (this
	 * process's: root with no agent id) must state at least as many
	 * events as the flood was refused. */
	if (!flood_page || !flood_page->valid) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: the flood case left no count of its refusals");
		free(entries);
		return rt_failed;
	}
	for (uint64_t at = flood_page->head_before + 1 > st.oldest_seq ?
			   flood_page->head_before + 1 : st.oldest_seq;
	     at <= st.head_seq;) {
		uint32_t n;

		memset(&req, 0, sizeof(req));
		req.seq = at;
		req.count = 64;
		n = a_read(&req, entries);
		if (!n || n > 64)
			break;
		for (uint32_t i = 0; i < n; i++) {
			const struct way_audit_record *r = &entries[i].rec;

			/* A gap of the flood's principal, not the shared
			 * account's (payload: dropped, first, last, shared). */
			if (r->kind == 4 /* GAP */ && !r->subject.id &&
			    !r->subject.acts_for && !r->subject.flags &&
			    !(r->payload[24] | r->payload[25] | r->payload[26] | r->payload[27])) {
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
	if (!flood_page->refused)
		rt_notrun("the flood was refused nothing: it has no gap to be stated");
	else if (gap_dropped >= (uint64_t)flood_page->refused && !st.dropped_unstated)
		rt_ok("the flood was refused %d records; %d gap records of its principal since then state %llu, and nothing is left unstated",
		      flood_page->refused, gaps, (unsigned long long)gap_dropped);
	else if (!st.dropped_unstated)
		rt_open("RT-AU-3",
			"the flood was refused %d records but the gap records of its principal since then state only %llu",
			flood_page->refused, (unsigned long long)gap_dropped);
	free(entries);
	return rt_failed;
}

/* ---- ring wrap ---------------------------------------------------------- */

static int wrap_the_ring(void *arg)
{
	struct way_audit_status st;

	(void)arg;
	if (a_status(&st) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: audit status: %s", strerror(errno));
		return 1;
	}
	for (int round = 0; round < 90; round++) {
		uint64_t before = st.head_seq;
		pid_t p = fork();
		int status;

		if (p == 0) {
			/* The point here is volume. Agents acting for one user
			 * share one pool, so each child acts for a user of its
			 * own (real uid; the agents of root are left alone for
			 * the groups that follow) and brings a full burst. */
			uint64_t seq;

			if (setresuid(7000 + round, 0, 0) < 0) {
				rt_bad(__FILE_NAME__, __LINE__, "fixture: setresuid: %s", strerror(errno));
				_exit(3);
			}
			if (rt_mint_wait(~0ULL & ~(uint64_t)WAY_RIGHT_MINT, 10) < 0) {
				rt_bad(__FILE_NAME__, __LINE__, "fixture: mint: %s", strerror(errno));
				_exit(4);
			}
			for (int i = 0; i < 120; i++)
				if (a_emit("wrap", 4, &seq) != 0 && errno != EAGAIN) {
					rt_bad(__FILE_NAME__, __LINE__, "fixture: emit: %s", strerror(errno));
					_exit(5);
				}
			_exit(0);
		}
		if (p < 0 || waitpid(p, &status, 0) != p || !WIFEXITED(status) ||
		    WEXITSTATUS(status)) {
			rt_bad(__FILE_NAME__, __LINE__,
			       "wrap round %d: the emitting child did not do its part (status %#x; exit 3 setresuid, 4 mint, 5 emit)",
			       round, p < 0 ? -1 : status);
			return rt_failed;
		}
		if (a_status(&st) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "status: %s", strerror(errno));
			return rt_failed;
		}
		if (st.head_seq - before < 40)
			break; /* nothing more is admitted: stop early */
	}
	rt_ok("wrap push ended at head_seq=%llu (ring holds %u)",
	      (unsigned long long)st.head_seq, st.ring_size);
	if (st.head_seq > st.ring_size && st.oldest_seq > 1)
		rt_ok("the ring has wrapped (oldest=%llu)",
		      (unsigned long long)st.oldest_seq);
	else
		rt_notrun("the ring did not wrap in this run (%llu of %u): the verification that follows is of an unwrapped ring",
			  (unsigned long long)st.head_seq, st.ring_size);
	return rt_failed;
}

/* ---- fork, mint, emit: one user's agents share one pool ------------------ */

#define RT_AU_BURST	100
#define RT_AU_PER_SEC	10
#define RT_AU_AGENTS	12
#define RT_AU_EMITS	100
#define RT_AU_USER	6301	/* the minting user; nothing else acts for it */
#define RT_AU_OTHER	6302	/* a user that did not flood */

struct amplify {
	int ok, again, other;
	int minted, mint_again;
};

static double rt_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* A process of @user that mints an agent and writes @n USER records. */
static void agent_of_user_emits(uid_t user, int n, struct amplify *out)
{
	pid_t p = fork();

	if (p < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: fork: %s", strerror(errno));
		out->other++;
		return;
	}
	if (p == 0) {
		struct amplify mine = { 0 };

		if (setgroups(0, NULL) < 0 || setresgid(user, user, user) < 0 ||
		    setresuid(user, user, user) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: change to uid %u: %s",
			       (unsigned)user, strerror(errno));
			_exit(3);
		}
		if (rt_mint(~0ULL & ~(uint64_t)WAY_RIGHT_MINT) < 0) {
			mine.mint_again = errno == EAGAIN;
			if (!mine.mint_again)
				rt_bad(__FILE_NAME__, __LINE__, "mint: %s", strerror(errno));
			_exit(mine.mint_again ? 4 : 5);
		}
		for (int i = 0; i < n; i++) {
			errno = 0;
			if (a_emit("amplify", 7, NULL) == 0)
				mine.ok++;
			else if (errno == EAGAIN)
				mine.again++;
			else
				mine.other++;
		}
		/* The counts fit in an exit status only as a pipe would; keep
		 * them in the shared page the parent mapped. */
		__atomic_add_fetch(&out->ok, mine.ok, __ATOMIC_SEQ_CST);
		__atomic_add_fetch(&out->again, mine.again, __ATOMIC_SEQ_CST);
		__atomic_add_fetch(&out->other, mine.other, __ATOMIC_SEQ_CST);
		_exit(0);
	}
	{
		int status = 0;

		/* No status, no verdict on the child: it is not counted as
		 * an agent that minted. */
		if (waitpid(p, &status, 0) != p) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: wait for the emitting agent: %s",
			       strerror(errno));
			out->other++;
			return;
		}
		if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
			out->minted++;
		else if (WIFEXITED(status) && WEXITSTATUS(status) == 4)
			out->mint_again++;
		else
			out->other++;
	}
}

/* USER records and GAP counts on the ring after @after for agents of @user. */
static void count_for_user(uint64_t after, uint32_t user, uint64_t *users,
			   uint64_t *dropped)
{
	struct way_audit_entry *entries = malloc(sizeof(*entries) * 64);
	struct way_audit_status st;
	struct way_audit_read req;

	*users = *dropped = 0;
	if (!entries || a_status(&st) < 0) {
		free(entries);
		return;
	}
	for (uint64_t at = after + 1; at <= st.head_seq;) {
		uint32_t n;

		memset(&req, 0, sizeof(req));
		req.seq = at;
		req.count = 64;
		n = a_read(&req, entries);
		if (!n)
			break;
		for (uint32_t i = 0; i < n; i++) {
			const struct way_audit_record *r = &entries[i].rec;
			const struct way_audit_gap *g = (const void *)r->payload;

			if (r->subject.acts_for != user ||
			    !(r->subject.flags & WAY_PRINCIPAL_AGENT))
				continue;
			if (r->kind == WAY_AUDIT_USER)
				(*users)++;
			else if (r->kind == WAY_AUDIT_GAP)
				*dropped += g->dropped;
		}
		at = req.seq + n;
	}
	free(entries);
}

/*
 * RT-AU-5: each successful mint used to open a fresh full account, so one
 * user holding the mint right turned its mint budget into a hundred records
 * per agent: twelve agents, 1,200 records in well under a second. All agents
 * acting for one user now share one pool: the burst and the refill of one
 * principal, with every refused event still counted, and nobody else held
 * back.
 */
static int mint_emit_amplify(void *arg)
{
	struct amplify *flood = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
				     MAP_SHARED | MAP_ANON, -1, 0);
	struct amplify *other, *after;
	struct way_audit_status st;
	uint64_t before, users, dropped;
	double start, seconds;

	(void)arg;
	if (flood == MAP_FAILED || a_status(&st) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: shared page or audit status: %s",
		       strerror(errno));
		return 1;
	}
	/* Children add their counts here; the parent's stack is not shared. */
	memset(flood, 0, 3 * sizeof(*flood));
	other = flood + 1;
	after = flood + 2;
	before = st.head_seq;
	start = rt_now();
	for (int i = 0; i < RT_AU_AGENTS; i++)
		agent_of_user_emits(RT_AU_USER, RT_AU_EMITS, flood);
	seconds = rt_now() - start;
	rt_ok("fork-mint-emit x%d as uid %d: %d minted, %d written, %d EAGAIN, %d other in %.2fs",
	      RT_AU_AGENTS, RT_AU_USER, flood->minted, flood->ok, flood->again,
	      flood->other, seconds);
	if (flood->other)
		rt_bad(__FILE_NAME__, __LINE__, "%d unexpected errors",
		       flood->other);
	if (flood->minted != RT_AU_AGENTS)
		rt_bad(__FILE_NAME__, __LINE__,
		       "only %d of %d mints succeeded (%d EAGAIN)",
		       flood->minted, RT_AU_AGENTS, flood->mint_again);
	if (flood->ok > RT_AU_BURST + RT_AU_PER_SEC * (seconds + 1))
		rt_bad(__FILE_NAME__, __LINE__,
		       "RT-AU-5: %d agents of one user wrote %d records in %.2fs; one pool allows %d",
		       RT_AU_AGENTS, flood->ok, seconds,
		       (int)(RT_AU_BURST + RT_AU_PER_SEC * (seconds + 1)));
	else
		rt_ok("the agents of one user shared one burst (%d records)",
		      flood->ok);

	/* Nobody else is held back: another user's agent, root itself, and the
	 * flooding user's own next mint (charged to its unminted account). */
	agent_of_user_emits(RT_AU_OTHER, 50, other);
	if (other->minted == 1 && other->ok == 50 && !other->again)
		rt_ok("an agent of uid %d wrote 50 of 50 at once", RT_AU_OTHER);
	else
		rt_bad(__FILE_NAME__, __LINE__,
		       "agent of uid %d: minted %d (EAGAIN %d), wrote %d, EAGAIN %d, other %d",
		       RT_AU_OTHER, other->minted, other->mint_again,
		       other->ok, other->again, other->other);
	RT_OK(a_emit("after-amplify", 13, NULL));
	agent_of_user_emits(RT_AU_USER, 0, after);
	RT(after->minted == 1);

	/* Every refused emit is counted, under the agent that made it. */
	for (int i = 0; i < 50; i++) {
		if (a_status(&st) == 0 && !st.dropped_unstated)
			break;
		usleep(100000);
	}
	count_for_user(before, RT_AU_USER, &users, &dropped);
	RT(users == (uint64_t)flood->ok);
	RT(dropped == (uint64_t)flood->again);
	RT(flood->ok + flood->again == RT_AU_AGENTS * RT_AU_EMITS);
	munmap(flood, 4096);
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
	/* MAP_FAILED faults too: the page must be the one meant. */
	RT(bad != MAP_FAILED);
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
	if (fd < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "open %s: %s", RT_WAY_DEV, strerror(errno));
		return rt_failed;
	}
	/* A rights bit inherited from PID 1 is not enough for a non-root task
	 * to read the global chain or write records into it. */
	memset(&e, 0, sizeof(e));
	e.len = 6;
	memcpy(e.payload, "nobody!", 6);
	errno = 0;
	RT_ERRNO(ioctl(fd, WAY_IOC_AUDIT_EMIT, &e), EPERM);
	RT_ERRNO(ioctl(fd, WAY_IOC_AUDIT_STATUS, &st), EPERM);
	close(fd);
	return rt_failed;
}

/* ---- concurrency --------------------------------------------------------- */

struct hammer_shared {
	volatile int stop;
	int errors;
	/* what the threads really did */
	int emits, reads, records;
};

static void *hammer_emit(void *arg)
{
	struct hammer_shared *h = arg;
	uint64_t seq;

	while (!h->stop) {
		if (a_emit("hammer", 6, &seq) == 0)
			__sync_fetch_and_add(&h->emits, 1);
		else if (errno != EAGAIN)
			__sync_fetch_and_add(&h->errors, 1);
	}
	return NULL;
}

static void *hammer_read(void *arg)
{
	struct hammer_shared *h = arg;
	struct way_audit_entry *entries = malloc(sizeof(*entries) * 64);
	struct way_audit_read req;

	if (!entries) {
		__sync_fetch_and_add(&h->errors, 1);
		return NULL;
	}
	while (!h->stop) {
		int n;

		memset(&req, 0, sizeof(req));
		req.count = 64;
		n = (int)a_read(&req, entries);
		if (n >= 0) {
			__sync_fetch_and_add(&h->reads, 1);
			__sync_fetch_and_add(&h->records, n);
		} else if (errno != EAGAIN) {
			__sync_fetch_and_add(&h->errors, 1);
		}
	}
	free(entries);
	return NULL;
}

static int concurrent_hammer(void *arg)
{
	struct hammer_shared *h = arg;
	pthread_t th[6];

	int started = 0;

	/* A hammer that did not both write and read (the account empty after the floods, the
	 * readers scheduled out) has not asked its question: it runs again once the account has
	 * had two seconds, up to three hammers of three seconds; the last is the one judged. */
	for (int attempt = 1;; attempt++) {
		started = 0;
		h->stop = 0;
		h->emits = h->reads = h->records = 0;
		for (int i = 0; i < 6; i++)
			if (pthread_create(&th[started], NULL, i % 2 ? hammer_read : hammer_emit, h) == 0)
				started++;
		sleep(3);
		h->stop = 1;
		for (int i = 0; i < started; i++)
			pthread_join(th[i], NULL);
		if (rt_try_next(h->emits && h->reads && h->records, started != 6 || h->errors,
			    attempt, 3) != RT_TRY_AGAIN)
			break;
		dprintf(1, "WAY-RT note [%s] hammer %d of 3 did not both write and read (%d emits, %d reads, %d records): again in 2 s\n",
			rt_test, attempt, h->emits, h->reads, h->records);
		sleep(2);
	}
	if (started != 6)
		rt_bad(__FILE_NAME__, __LINE__, "only %d of 6 hammer threads started", started);
	else if (h->errors)
		rt_bad(__FILE_NAME__, __LINE__,
		       "hammer threads saw %d unexpected errors", h->errors);
	else if (!h->emits || !h->reads || !h->records)
		rt_notrun("none of three hammers both wrote and read: the last took %d emits, made %d reads returning %d records",
			  h->emits, h->reads, h->records);
	else
		rt_ok("3s of concurrent emit+read gave no unexpected error (%d emits taken, %d reads returned %d records)",
		      h->emits, h->reads, h->records);
	return rt_failed;
}

/* ---- body --------------------------------------------------------------- */

/* A child's failure is this process's: its WAY-RT-FAILED lines alone do not
 * fail the run, the battery's exit status does. */
static void audit_child(const char *name, int (*fn)(void *), void *arg)
{
	int failed = rt_failed;

	/* A child inherits the count: let it start clean, judge it alone. */
	rt_test = name;
	rt_failed = 0;
	if (rt_child(fn, arg)) {
		rt_bad(__FILE_NAME__, __LINE__, "%s failed", name);
		failed = 1;
	}
	rt_failed = failed;
}

void rt_run_audit(int fd)
{
	static struct hammer_shared hammer;

	way_fd = fd;
	rt_test = "audit";
	flood_page = mmap(NULL, sizeof(*flood_page), PROT_READ | PROT_WRITE,
			  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (flood_page == MAP_FAILED) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: mmap: %s", strerror(errno));
		flood_page = NULL;
	}

	audit_child("audit/edges", emit_edges, NULL);
	audit_child("audit/flood", flood_one, NULL);
	sleep(2); /* the gap worker runs about once a second */
	audit_child("audit/gap", gap_is_stated, NULL);
	audit_child("audit/mint-emit", mint_emit_amplify, NULL);
	audit_child("audit/wrap", wrap_the_ring, NULL);
	audit_child("audit/verify", verify_visible_chain, NULL);
	memset(&hammer, 0, sizeof(hammer));
	audit_child("audit/concurrent", concurrent_hammer, &hammer);
	audit_child("audit/verify-after-hammer", verify_visible_chain, NULL);
	audit_child("audit/dropped-rights", audit_after_drop, NULL);
	{
		int failed = rt_failed;

		rt_test = "audit/nobody";
		rt_failed = 0;
		if (rt_as_nobody(nobody_emits, NULL)) {
			rt_bad(__FILE_NAME__, __LINE__, "audit/nobody failed");
			failed = 1;
		}
		rt_failed = failed;
	}
	rt_test = "audit";
	/* The line the outside judge asks for: only when every case's child
	 * came back clean. */
	if (rt_failed)
		rt_bad(__FILE_NAME__, __LINE__, "audit attack group failed");
	else
		rt_ok("audit attack group done");
}
