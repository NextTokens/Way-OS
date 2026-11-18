// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The limit per principal. An agent can be refused as fast as it can make
 * system calls; the chain takes a bounded number of records from it and
 * states the rest as a count, so nothing goes missing without a trace.
 */
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "audit_util.h"
#include "tests.h"

/* The rule as documented: this many at once, then this many each second. */
#define BURST		100
#define PER_SECOND	10

#define ATTEMPTS	20000

/*
 * Agents acting for one user share one pool of the same size, so each flood
 * acts for a user of its own: what agents of root did earlier in this run
 * must not use up its burst. The real uid is what an agent acts for; the
 * effective uid stays 0, so a refused signal is the Way module's refusal.
 */
#define FLOOD_USER	4401
#define WRITER_USER	4402

struct flood {
	struct way_principal principal;
	unsigned int refused;	/* attempts the kernel refused */
	unsigned int written;	/* attempts that put a record on the chain */
	double seconds;
};

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Wait until every count that is owed has been put on the chain. */
static void wait_for_gaps(void)
{
	struct way_audit_status st;
	int i;

	for (i = 0; i < 100; i++) {
		EXPECT_OK(wa_status(way_fd, &st));
		if (!st.dropped_unstated)
			return;
		usleep(50000);
	}
	test_fail(__FILE_NAME__, __LINE__, "%llu dropped events never stated",
		  (unsigned long long)st.dropped_unstated);
}

/* What the gap records after @after say about principal @id. */
static uint64_t gaps(const struct wa_view *view, uint64_t after, uint64_t id,
		     unsigned int *records)
{
	uint64_t dropped = 0;
	size_t i;

	*records = 0;
	for (i = 0; i < view->count; i++) {
		const struct way_audit_entry *e = &view->entries[i];
		const struct way_audit_gap *gap = (const void *)e->rec.payload;

		if (wa_seq(e) <= after || wa_kind(e) != WAY_AUDIT_GAP ||
		    le64toh(e->rec.subject.id) != id)
			continue;
		EXPECT_EQ(le16toh(e->rec.flags), WAY_AUDIT_F_NO_ACTOR);
		EXPECT_EQ(le32toh(gap->shared), 0);
		EXPECT(le64toh(gap->dropped) > 0);
		EXPECT(le64toh(gap->first_ns) <= le64toh(gap->last_ns));
		EXPECT(le64toh(gap->last_ns) <= le64toh(e->rec.time_ns));
		dropped += le64toh(gap->dropped);
		(*records)++;
	}
	return dropped;
}

static void agent_floods(void *arg)
{
	struct flood flood = { 0 };
	pid_t other = *(pid_t *)arg;
	double start;
	int i;

	EXPECT_OK(setresuid(FLOOD_USER, 0, 0));
	EXPECT_OK(way_mint_agent(~0ULL));
	EXPECT_OK(way_get(&flood.principal));
	start = now();
	for (i = 0; i < ATTEMPTS; i++)
		if (kill(other, 0) < 0 && errno == EPERM)
			flood.refused++;
	flood.seconds = now() - start;
	tell(&flood, sizeof(flood));
}

void t_flood_is_bounded_and_counted(void)
{
	struct way_audit_status st0, st1;
	unsigned int recorded, gap_records;
	uint64_t before = au_head(), dropped;
	pid_t other = idler_start();
	struct wa_report report;
	struct wa_view view;
	struct flood flood;

	EXPECT_OK(wa_status(way_fd, &st0));
	ask_child(agent_floods, &other, &flood, sizeof(flood));
	/* The limit never changes what is refused. */
	EXPECT_EQ(flood.refused, ATTEMPTS);

	wait_for_gaps();
	EXPECT(au_settle(&view, &report, 5000));
	EXPECT_OK(wa_status(way_fd, &st1));

	recorded = au_count(&view, before, WAY_AUDIT_REFUSE_SIGNAL,
			    flood.principal.id);
	dropped = gaps(&view, before, flood.principal.id, &gap_records);

	/* Bounded: the burst, and what the time the flood took allows. */
	EXPECT(recorded >= BURST);
	EXPECT(recorded <= BURST + PER_SECOND * (flood.seconds + 1));
	/* Nothing silently lost: records and counts add up to the attempts. */
	EXPECT_EQ(recorded + dropped, ATTEMPTS);
	/*
	 * A count is stated before each record that follows dropped events,
	 * and otherwise about once a second.
	 */
	EXPECT(gap_records >= 1);
	EXPECT(gap_records <= recorded - BURST + flood.seconds + 2);
	EXPECT_EQ(st1.dropped - st0.dropped, dropped);
	/* What the flood cost the chain in all. */
	EXPECT(view.st.head_seq - before <
	       2 * (BURST + PER_SECOND * (flood.seconds + 2)));

	/* The chain is as whole as before. */
	EXPECT(report.chain_ok && report.anchor_ok);
	EXPECT_EQ(au_verify("--wait", "3000"), mode == MODE_NOTPM ? 2 : 0);
	/* Another principal is not held back by the agent's flood. */
	EXPECT_OK(au_emit("after the flood", 15, NULL));

	wa_free(&view);
	idler_stop(other);
}

static void writer_floods(void *arg)
{
	struct flood flood = { 0 };
	double start;
	int i;

	/* This writer has a fresh principal and a user of its own; agents
	 * write with their Way right alone. */
	EXPECT_OK(setresuid(WRITER_USER, 0, 0));
	EXPECT_OK(way_mint_agent(WAY_RIGHT_AUDIT_WRITE));
	EXPECT_OK(way_get(&flood.principal));
	start = now();
	for (i = 0; i < 5 * BURST; i++) {
		if (au_emit("flood", 5, NULL) == 0) {
			/* Told no once, a writer is told no until time passes. */
			EXPECT(!flood.refused || now() - start > 0.05);
			flood.written++;
		} else {
			EXPECT_EQ(errno, EAGAIN);
			flood.refused++;
		}
	}
	flood.seconds = now() - start;
	tell(&flood, sizeof(flood));
}

void t_a_writer_over_its_limit_is_told(void)
{
	uint64_t before = au_head(), dropped;
	unsigned int recorded, gap_records, i;
	struct wa_report report;
	struct wa_view view;
	struct flood flood;

	ask_child(writer_floods, NULL, &flood, sizeof(flood));
	EXPECT(flood.written >= BURST);
	EXPECT(flood.written <= BURST + PER_SECOND * (flood.seconds + 1));
	EXPECT(flood.refused > 0);

	wait_for_gaps();
	EXPECT(au_settle(&view, &report, 5000));
	/* Its records are the ones it was told were written, no more. */
	recorded = 0;
	dropped = 0;
	gap_records = 0;
	for (i = 0; i < view.count; i++) {
		const struct way_audit_entry *e = &view.entries[i];
		const struct way_audit_gap *gap = (const void *)e->rec.payload;

		if (wa_seq(e) <= before ||
		    le64toh(e->rec.subject.id) != flood.principal.id)
			continue;
		if (wa_kind(e) == WAY_AUDIT_USER) {
			recorded++;
		} else if (wa_kind(e) == WAY_AUDIT_GAP) {
			gap_records++;
			dropped += le64toh(gap->dropped);
		}
	}
	EXPECT_EQ(recorded, flood.written);
	EXPECT_EQ(dropped, flood.refused);
	EXPECT(gap_records >= 1);
	wa_free(&view);
}

/*
 * One ordinary user with hundreds of agents, all of them refused again and
 * again once their pool is spent, must not touch another user's work: each
 * agent's refused event used to take an account of the table for its count,
 * so the herd took the accounts other users are looked for in, pushed them
 * onto the shared account and made their counts nameless (wave 13, the
 * red-team probe audit-cross). The victim here is a fresh user each second
 * for as long as the herd is kept up, so the run says how long the harm
 * lasts, and whether the herd's own allowance ends it.
 */
#define HERD		300
#define HERD_USER	4403
/* The baseline's user; each later sample is a user of its own after it. */
#define VICTIM_USER	4410
#define SAMPLES		10
#define VICTIM_EMITS	(BURST + 10)
/* How often each agent of the herd tries again. */
#define HERD_PACE_US	20000

struct herd {
	atomic_uint minted;
	atomic_uint broken;
	atomic_int go;
	atomic_int stop;
	atomic_uint admitted;
	atomic_uint refused;
};

struct sample {
	struct way_principal principal;
	unsigned int admitted;
	unsigned int refused;
	double at;		/* seconds since the herd started */
};

static void herd_agent(struct herd *h)
{
	double end = now() + 60;

	if (setresuid(HERD_USER, 0, 0) < 0)
		goto broken;
	while (way_mint_agent(WAY_RIGHT_AUDIT_WRITE) < 0) {
		if (errno != EAGAIN || now() > end)
			goto broken;
		usleep(110000);
	}
	atomic_fetch_add(&h->minted, 1);
	while (!atomic_load(&h->go))
		usleep(10000);
	while (!atomic_load(&h->stop)) {
		if (au_emit("herd", 4, NULL) == 0)
			atomic_fetch_add(&h->admitted, 1);
		else if (errno == EAGAIN)
			atomic_fetch_add(&h->refused, 1);
		else
			goto broken;
		usleep(HERD_PACE_US);
	}
	_exit(0);
broken:
	atomic_fetch_add(&h->broken, 1);
	_exit(1);
}

static void victim_works(void *arg)
{
	struct sample s = { .at = *(double *)arg };
	unsigned int uid = VICTIM_USER + (unsigned int)(s.at < 0 ? 0 : s.at + 1);
	int i;

	EXPECT_OK(setresuid(uid, 0, 0));
	EXPECT_OK(way_mint_agent(WAY_RIGHT_AUDIT_WRITE));
	EXPECT_OK(way_get(&s.principal));
	for (i = 0; i < VICTIM_EMITS; i++) {
		if (au_emit("victim", 6, NULL) == 0) {
			s.admitted++;
		} else {
			EXPECT_EQ(errno, EAGAIN);
			s.refused++;
		}
	}
	tell(&s, sizeof(s));
}

/* What the chain after @before says about @s: its records and named counts. */
static void victim_seen(const struct wa_view *view, uint64_t before,
			const struct sample *s, unsigned int *records,
			uint64_t *named)
{
	size_t i;

	*records = 0;
	*named = 0;
	for (i = 0; i < view->count; i++) {
		const struct way_audit_entry *e = &view->entries[i];
		const struct way_audit_gap *gap = (const void *)e->rec.payload;

		if (wa_seq(e) <= before ||
		    le64toh(e->rec.subject.id) != s->principal.id)
			continue;
		if (wa_kind(e) == WAY_AUDIT_USER)
			(*records)++;
		else if (wa_kind(e) == WAY_AUDIT_GAP && !le32toh(gap->shared))
			*named += le64toh(gap->dropped);
	}
}

void t_one_users_agents_leave_other_users_alone(void)
{
	unsigned int records, herd_records = 0, shared_gaps = 0, affected = 0;
	uint64_t before = au_head(), named, herd_dropped = 0, shared = 0;
	double baseline_at = -1, started, waited, flood_seconds, minting;
	double first_affected = -1, last_affected = -1;
	struct sample base, samples[SAMPLES];
	struct wa_report report;
	struct wa_view view;
	pid_t herd[HERD];
	struct herd *h;
	size_t i;
	int k;

	h = mmap(NULL, sizeof(*h), PROT_READ | PROT_WRITE,
		 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (h == MAP_FAILED) {
		test_fail(__FILE_NAME__, __LINE__, "mmap: %s", strerror(errno));
		return;
	}
	memset(h, 0, sizeof(*h));

	/* What the victim's work does with nobody else about. */
	ask_child(victim_works, &baseline_at, &base, sizeof(base));

	for (k = 0; k < HERD; k++) {
		herd[k] = fork();
		if (!herd[k])
			herd_agent(h);
		if (herd[k] < 0) {
			test_fail(__FILE_NAME__, __LINE__, "fork: %s",
				  strerror(errno));
			atomic_store(&h->stop, 1);
			atomic_store(&h->go, 1);
			while (--k >= 0)
				waitpid(herd[k], NULL, 0);
			return;
		}
	}
	waited = now();
	while (atomic_load(&h->minted) + atomic_load(&h->broken) < HERD &&
	       now() - waited < 70)
		usleep(100000);
	minting = now() - waited;
	EXPECT_EQ(atomic_load(&h->minted), HERD);

	atomic_store(&h->go, 1);
	started = now();
	for (k = 0; k < SAMPLES; k++) {
		double at = k + 0.5;

		while (now() - started < at)
			usleep(10000);
		at = now() - started;
		ask_child(victim_works, &at, &samples[k], sizeof(samples[k]));
	}
	atomic_store(&h->stop, 1);
	flood_seconds = now() - started;
	for (k = 0; k < HERD; k++) {
		int status;

		EXPECT(waitpid(herd[k], &status, 0) == herd[k] &&
		       WIFEXITED(status) && !WEXITSTATUS(status));
	}

	wait_for_gaps();
	EXPECT(au_settle(&view, &report, 5000));
	EXPECT(report.chain_ok);

	for (i = 0; i < view.count; i++) {
		const struct way_audit_entry *e = &view.entries[i];
		const struct way_audit_gap *gap = (const void *)e->rec.payload;
		bool herds = le32toh(e->rec.subject.acts_for) == HERD_USER &&
			     le32toh(e->rec.subject.flags) == WAY_PRINCIPAL_AGENT;

		if (wa_seq(e) <= before)
			continue;
		if (wa_kind(e) == WAY_AUDIT_GAP && le32toh(gap->shared)) {
			shared_gaps++;
			shared += le64toh(gap->dropped);
		} else if (herds && wa_kind(e) == WAY_AUDIT_USER) {
			herd_records++;
		} else if (herds && wa_kind(e) == WAY_AUDIT_GAP) {
			herd_dropped += le64toh(gap->dropped);
		}
	}

	victim_seen(&view, before, &base, &records, &named);
	printf("WAY-AUDIT-DATA herd baseline admitted=%u refused=%u records=%u named=%llu\n",
	       base.admitted, base.refused, records, (unsigned long long)named);
	EXPECT(base.admitted >= BURST);
	EXPECT_EQ(records, base.admitted);
	EXPECT_EQ(named, base.refused);
	for (k = 0; k < SAMPLES; k++) {
		const struct sample *s = &samples[k];
		bool harmed;

		victim_seen(&view, before, s, &records, &named);
		/* As without the herd: its burst, and every refusal named. */
		harmed = s->admitted < BURST || records != s->admitted ||
			 named != s->refused;
		printf("WAY-AUDIT-DATA herd sample at=%.2fs admitted=%u refused=%u records=%u named=%llu harmed=%d\n",
		       s->at, s->admitted, s->refused, records,
		       (unsigned long long)named, harmed);
		if (harmed) {
			affected++;
			if (first_affected < 0)
				first_affected = s->at;
			last_affected = s->at;
		}
	}
	printf("WAY-AUDIT-DATA herd agents=%u mint=%.1fs/70s flood=%.1fs admitted=%u refused=%u records=%u stated=%llu shared_gaps=%u shared_dropped=%llu harmed_samples=%u/%u first=%.2fs last=%.2fs\n",
	       atomic_load(&h->minted), minting, flood_seconds,
	       atomic_load(&h->admitted), atomic_load(&h->refused),
	       herd_records, (unsigned long long)herd_dropped, shared_gaps,
	       (unsigned long long)shared, affected, SAMPLES, first_affected,
	       last_affected);

	/* The victim's work went as it goes without the herd, every second. */
	EXPECT_EQ(affected, 0);
	/* Nothing of anyone's went to the shared account. */
	EXPECT_EQ(shared_gaps, 0);
	/* The herd paid for itself: its records within its pool's allowance,
	 * and every refusal of its agents stated in its own name. */
	EXPECT_EQ(herd_records, atomic_load(&h->admitted));
	EXPECT(herd_records <= BURST + PER_SECOND * (flood_seconds + 1));
	EXPECT_EQ(herd_dropped, atomic_load(&h->refused));
	EXPECT(atomic_load(&h->refused) > 0);

	wa_free(&view);
	munmap(h, sizeof(*h));
}
