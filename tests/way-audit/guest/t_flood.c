// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The limit per principal. An agent can be refused as fast as it can make
 * system calls; the chain takes a bounded number of records from it and
 * states the rest as a count, so nothing goes missing without a trace.
 */
#include <signal.h>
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
