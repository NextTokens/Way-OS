/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * handoff: a displacement of which the chain takes the first record and
 * refuses the second.
 *
 * A SHOW that takes down a card that has had its turn makes two changes, each
 * with a record of its own, written before the change: CONSENT_DISPLACED for
 * the card that comes down, then CONSENT_SHOWN for the card that goes up.
 * way-consent.md ("One card, shared by turns") says what happens when the
 * chain refuses the second: the call fails, the slot is free, and the
 * presenter that cleared it is first in line. This group makes that happen
 * on the real chain and judges it from outside.
 *
 * Three users, each represented by a root-effective combined requester and
 * presenter fixture with that user's real uid, as in the wedge group:
 *
 *   A  shows its card and sits on it;
 *   B  is first in line. When A's turn is over it empties its own audit
 *      account (USER records until EAGAIN; it keeps CAP_AUDIT_WRITE and
 *      nothing else for that) and then asks for the slot once a millisecond.
 *      The account earns one record every 100 ms, so the first SHOW after
 *      the next one is earned has exactly one: DISPLACED is recorded, SHOWN
 *      is refused, the call fails with EAGAIN. B then holds back for a
 *      second, well inside the two its place lasts, and asks again;
 *   C  is second in line and asks four times a second throughout.
 *
 * Judged: B's SHOW failed with EAGAIN and A's card came down in that moment;
 * A's ticket is Issued again and takes no answer (ESTALE); while B held back
 * no card was up and C was refused EBUSY every time; B's next SHOW put its
 * card up, and C's went up only after B's was answered; the chain holds one
 * DISPLACED record, of A's ticket by B, followed by no SHOWN record of that
 * call but by B's SHOWN record of the later one, with B's own GAP between
 * them stating the refused records.
 *
 * Nothing here depends on a delay being met: B's SHOW that finds a record
 * earned finds one, unless B is kept from running for 100 ms between two
 * calls a millisecond apart; then both records are written, the group says
 * that the shape was not produced, and fails.
 */
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/capability.h>

#include "rt2_common.h"

#ifndef WAY_CONSENT_TURN_MS

/* Built against a kernel tree from before the turns: nothing to test. */
int rt2_handoff_group(void)
{
	rt2_open("RT2-CO-2",
		 "this kernel tree has no turn for a shown card (no WAY_CONSENT_TURN_MS in its way_consent.h): no card is ever displaced, so there is no handoff to judge");
	return 0;
}

#else

#define UP_UID    1740 /* A: its card is up */
#define CLEAR_UID 1741 /* B: clears the slot, first in line */
#define NEXT_UID  1742 /* C: second in line */

#define TURN_MS ((uint64_t)WAY_CONSENT_TURN_MS)
#define LINE_MS ((uint64_t)WAY_CONSENT_LINE_MS)
/* How long B leaves the free slot alone: long enough for C to ask several
 * times and for root to sample it, short enough to keep B's place. */
#define HOLD_MS 1000
#define NEXT_ASKS_MS 250

struct handoff_shared {
	volatile int stop;
	volatile uint32_t a, b, c;                 /* the tickets */
	volatile int a_issued, b_issued, c_issued; /* 1 done, -1 failed */

	volatile uint64_t a_ask_ms, a_shown_ms;    /* before and after A's SHOW */
	volatile uint64_t a_down_ms;               /* A read its ticket Issued again */
	volatile uint32_t a_down_state;
	volatile int a_answer_errno;               /* ANSWER while down */

	volatile uint64_t b_first_ask_ms;
	volatile uint32_t b_refused_turn;          /* EBUSY inside A's turn */
	volatile uint32_t b_emitted;               /* USER records that emptied the account */
	volatile int b_emit_errno;                 /* what ended them */
	volatile uint32_t b_refused_chain;         /* SHOW failed EAGAIN, A's card still up */
	volatile uint64_t b_clear_ms;              /* B saw A's card down after an EAGAIN */
	volatile int b_wrote_both;                 /* a SHOW succeeded while emptying: shape missed */
	volatile int b_other_errno;                /* any other answer to those SHOWs */
	volatile uint64_t b_again_ms;              /* before B's next SHOW */
	volatile int b_again_errno;
	volatile uint64_t b_shown_ms;
	volatile uint64_t b_answer_ms;

	volatile uint64_t c_first_ask_ms;
	volatile uint32_t c_refused_free;          /* EBUSY between b_clear_ms and b_again_ms */
	volatile uint64_t c_shown_ms;
	volatile int c_other_errno;

	volatile int a_done, b_done, c_done;
};

/* ---------- the device, as each party uses it ---------- */

/* Issue, waiting out what a busy table can answer for up to a minute: the
 * rate accounts of earlier groups (EAGAIN), their tickets still waiting or
 * kept (ENOSPC), our own last ticket (EBUSY). */
static int handoff_issue(int fd, const char *verb, uint32_t *ticket)
{
	uint64_t end = rt2_ms() + 65000;
	struct way_consent_issue issue;

	for (;;) {
		memset(&issue, 0, sizeof(issue));
		memcpy(issue.request.verb, verb, strlen(verb));
		issue.request.risk = 1;
		issue.ttl_ms = 120000;
		if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &issue) == 0) {
			*ticket = issue.ticket;
			return 0;
		}
		if ((errno != EAGAIN && errno != ENOSPC && errno != EBUSY) ||
		    rt2_ms() >= end)
			return -1;
		rt2_sleep_ms(250);
	}
}

static int handoff_show(int fd, uint32_t ticket)
{
	struct way_consent_ref ref;

	memset(&ref, 0, sizeof(ref));
	ref.ticket = ticket;
	return ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref);
}

/* The ticket's state as its own session reads it; 0 when it cannot. */
static uint32_t handoff_state(int fd, uint32_t ticket)
{
	struct way_consent_info info;

	memset(&info, 0, sizeof(info));
	info.ticket = ticket;
	if (ioctl(fd, WAY_CONSENT_IOC_READ, &info) < 0)
		return 0;
	return info.state;
}

static int handoff_answer(int fd, uint32_t ticket, uint32_t answer)
{
	struct way_consent_answer a;

	memset(&a, 0, sizeof(a));
	a.ticket = ticket;
	a.answer = answer;
	a.presenter_pidfd = -1;
	return ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a);
}

static void handoff_withdraw(int fd, uint32_t ticket)
{
	struct way_consent_ref ref;

	memset(&ref, 0, sizeof(ref));
	ref.ticket = ticket;
	ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &ref);
}

static void handoff_wait(struct handoff_shared *s, volatile int *flag)
{
	while (!*flag && !s->stop)
		rt2_sleep_ms(5);
}

static void handoff_until(struct handoff_shared *s, uint64_t when_ms)
{
	while (!s->stop && rt2_ms() < when_ms)
		rt2_sleep_ms(1);
}

/* ---------- A: the card that is up ---------- */

static int handoff_up(void *arg)
{
	struct handoff_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	uint32_t a = 0, state;
	uint64_t ask;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "A open consent");
	if (handoff_issue(fd, "rt2.up", &a)) {
		rt2_bad(__FILE_NAME__, __LINE__, "A issue: %s", strerror(errno));
		s->a_issued = -1;
		goto out;
	}
	s->a = a;
	s->a_issued = 1;
	if (rt2_drop(WAY_RIGHT_CONSENT_PRESENT))
		rt2_die(__FILE_NAME__, __LINE__, "A presenter drop");
	/* Every ticket exists before the first card goes up, so no wait for
	 * a rate account falls inside the turn. */
	handoff_wait(s, &s->c_issued);
	if (s->stop || s->b_issued < 0 || s->c_issued < 0)
		goto out;
	ask = rt2_ms();
	if (handoff_show(fd, a)) {
		rt2_bad(__FILE_NAME__, __LINE__, "A show: %s", strerror(errno));
		goto out;
	}
	s->a_ask_ms = ask;
	s->a_shown_ms = rt2_ms();
	/* A presenter learns from READ that its card is down. Once a
	 * millisecond: B waits for this to know that it cleared the slot. */
	while (!s->stop && (state = handoff_state(fd, a)) == WAY_CONSENT_SHOWN)
		rt2_sleep_ms(1);
	if (s->stop)
		goto out;
	s->a_down_state = state;
	s->a_down_ms = rt2_ms();
	errno = 0;
	s->a_answer_errno = handoff_answer(fd, a, WAY_CONSENT_APPROVE) ? errno : 0;
	/* It does not ask again: a card without a place is behind the line. */
out:
	s->a_done = 1;
	while (!s->stop)
		rt2_sleep_ms(20);
	if (a)
		handoff_withdraw(fd, a);
	close(fd);
	return 0;
}

/* ---------- B: clears the slot ---------- */

static int handoff_emit(int wayfd)
{
	static const char text[] = "rt2.handoff";

	return rt2_audit_emit(wayfd, text, sizeof(text) - 1);
}

static int handoff_clear(void *arg)
{
	struct handoff_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	int wayfd = rt2_way_fd();
	uint32_t b = 0;
	uint64_t end;

	if (fd < 0 || wayfd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "B open devices");
	handoff_wait(s, &s->a_issued);
	if (s->stop || s->a_issued < 0) {
		s->b_issued = -1;
		goto out;
	}
	if (handoff_issue(fd, "rt2.clear", &b)) {
		rt2_bad(__FILE_NAME__, __LINE__, "B issue: %s", strerror(errno));
		s->b_issued = -1;
		goto out;
	}
	s->b = b;
	s->b_issued = 1;
	/* B is also the fixture's audit writer, matching the plane role. */
	if (rt2_drop(WAY_RIGHT_CONSENT_PRESENT | WAY_RIGHT_AUDIT_WRITE))
		rt2_die(__FILE_NAME__, __LINE__, "B presenter drop");
	while (!s->a_shown_ms && !s->stop)
		rt2_sleep_ms(5);

	/* In line, first, and asking twice a second; no call after the last
	 * moment that is surely inside A's turn. */
	while (!s->stop && rt2_ms() + 700 < s->a_ask_ms + TURN_MS) {
		if (!s->b_first_ask_ms)
			s->b_first_ask_ms = rt2_ms();
		errno = 0;
		if (handoff_show(fd, b) == 0 || errno != EBUSY) {
			s->b_other_errno = errno ? errno : -1;
			rt2_bad(__FILE_NAME__, __LINE__,
				"B's SHOW inside A's turn: %s, wanted EBUSY",
				errno ? strerror(errno) : "accepted");
			goto out;
		}
		s->b_refused_turn++;
		rt2_sleep_ms(500);
	}
	/* The turn is surely over 50 ms after it could last have begun. */
	handoff_until(s, s->a_shown_ms + TURN_MS + 50);
	if (s->stop)
		goto out;

	/* Empty the account: what it holds now, and what it earns meanwhile. */
	for (;;) {
		if (handoff_emit(wayfd)) {
			s->b_emit_errno = errno;
			break;
		}
		if (++s->b_emitted >= 400)
			break;
	}
	if (s->b_emit_errno != EAGAIN) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"B's audit account did not run out after %u USER records: %s",
			s->b_emitted,
			s->b_emit_errno ? strerror(s->b_emit_errno) : "still admitted");
		goto out;
	}
	/* Ask once a millisecond. With nothing in the account the DISPLACED
	 * record is refused and A's card stays up. The first SHOW after one
	 * record is earned writes it and is refused the SHOWN record. */
	end = rt2_ms() + 1500;
	for (;;) {
		errno = 0;
		if (handoff_show(fd, b) == 0) {
			s->b_wrote_both = 1;
			s->b_shown_ms = rt2_ms();
			break;
		}
		if (errno != EAGAIN) {
			s->b_other_errno = errno;
			goto out;
		}
		rt2_sleep_ms(1);
		if (s->a_down_ms) {
			s->b_clear_ms = rt2_ms();
			break;
		}
		s->b_refused_chain++;
		if (s->stop || rt2_ms() > end)
			goto out;
	}
	if (s->b_clear_ms) {
		/* The slot is free and B is first in line for it. */
		rt2_sleep_ms(HOLD_MS);
		s->b_again_ms = rt2_ms();
		errno = 0;
		if (handoff_show(fd, b)) {
			s->b_again_errno = errno;
			goto out;
		}
		s->b_shown_ms = rt2_ms();
	}
	/* Long enough for root's LIST to see it up. */
	rt2_sleep_ms(400);
	s->b_answer_ms = rt2_ms();
	if (handoff_answer(fd, b, WAY_CONSENT_DENY))
		rt2_bad(__FILE_NAME__, __LINE__, "B answer: %s", strerror(errno));
out:
	s->b_done = 1;
	while (!s->stop)
		rt2_sleep_ms(20);
	if (b)
		handoff_withdraw(fd, b);
	close(fd);
	close(wayfd);
	return 0;
}

/* ---------- C: second in line ---------- */

static int handoff_next(void *arg)
{
	struct handoff_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	uint32_t c = 0;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "C open consent");
	handoff_wait(s, &s->b_issued);
	if (s->stop || s->b_issued < 0) {
		s->c_issued = -1;
		goto out;
	}
	if (handoff_issue(fd, "rt2.next", &c)) {
		rt2_bad(__FILE_NAME__, __LINE__, "C issue: %s", strerror(errno));
		s->c_issued = -1;
		goto out;
	}
	s->c = c;
	s->c_issued = 1;
	if (rt2_drop(WAY_RIGHT_CONSENT_PRESENT))
		rt2_die(__FILE_NAME__, __LINE__, "C presenter drop");
	/* B is in line first. */
	while (!s->b_first_ask_ms && !s->stop)
		rt2_sleep_ms(5);
	rt2_sleep_ms(300);
	while (!s->stop) {
		uint64_t cleared = s->b_clear_ms, again = s->b_again_ms;

		if (!s->c_first_ask_ms)
			s->c_first_ask_ms = rt2_ms();
		errno = 0;
		if (handoff_show(fd, c) == 0) {
			s->c_shown_ms = rt2_ms();
			rt2_sleep_ms(300);
			if (handoff_answer(fd, c, WAY_CONSENT_DENY))
				rt2_bad(__FILE_NAME__, __LINE__, "C answer: %s",
					strerror(errno));
			break;
		}
		if (errno != EBUSY) {
			s->c_other_errno = errno;
			break;
		}
		/* Refused while no card was up: B knew the slot was free
		 * before this call and had not asked again after it. */
		if (cleared && !again && !s->b_again_ms)
			s->c_refused_free++;
		rt2_sleep_ms(NEXT_ASKS_MS);
	}
out:
	s->c_done = 1;
	while (!s->stop)
		rt2_sleep_ms(20);
	if (c)
		handoff_withdraw(fd, c);
	close(fd);
	return 0;
}

/* ---------- the parent ---------- */

/* A child of @uid. With @audit_write it keeps CAP_AUDIT_WRITE, and only
 * that, across the change of user: WAY_IOC_AUDIT_EMIT asks it of a task
 * that is no agent. */
static pid_t handoff_fork(uid_t uid, int audit_write, int (*fn)(void *),
			  struct handoff_shared *s)
{
	pid_t pid = fork();

	if (pid)
		return pid;
	/* Past the longest the parent waits. */
	alarm(300);
	if (audit_write && prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0))
		_exit(107);
	/* The fixture issues its own ticket, then acts as that user's nominee. */
	if (setgroups(0, NULL) || setresgid(uid, 0, 0) ||
	    setresuid(uid, 0, 0) ||
	    rt2_drop(WAY_RIGHT_CONSENT_ISSUE | WAY_RIGHT_CONSENT_PRESENT |
		     (audit_write ? WAY_RIGHT_AUDIT_WRITE : 0)))
		_exit(108);
	if (audit_write) {
		struct __user_cap_header_struct hdr = {
			.version = _LINUX_CAPABILITY_VERSION_3,
		};
		struct __user_cap_data_struct data[2];

		memset(data, 0, sizeof(data));
		data[0].permitted = data[0].effective = 1u << CAP_AUDIT_WRITE;
		if (syscall(__NR_capset, &hdr, data))
			_exit(109);
	}
	_exit(fn(s));
}

struct handoff_watch {
	int fd;        /* root's consent descriptor */
	int two_up;    /* samples with more than one card shown */
	int free_all;  /* samples after the clearing with no card up and all three waiting */
	int up_early;  /* samples in that time with a card up */
	int overfull;  /* samples whose count was beyond the table */
};

/* One sample of root's LIST. */
static void handoff_sample(struct handoff_watch *w, struct handoff_shared *s)
{
	struct way_consent_list list;
	/* Read before the list is taken: only what was true then counts. */
	int held = s->b_clear_ms && !s->b_again_ms;
	int shown = 0, waiting = 0;

	memset(&list, 0, sizeof(list));
	if (w->fd < 0 || ioctl(w->fd, WAY_CONSENT_IOC_LIST, &list) < 0)
		return;
	/* The list holds the whole table, WAY_CONSENT_TICKETS_MAX entries; a
	 * count beyond that is no answer this sample can read. */
	if (list.count > WAY_CONSENT_TICKETS_MAX) {
		w->overfull++;
		return;
	}
	for (uint32_t i = 0; i < list.count; i++) {
		uint32_t t = list.entries[i].ticket;

		if (list.entries[i].state == WAY_CONSENT_SHOWN)
			shown++;
		if (list.entries[i].state == WAY_CONSENT_ISSUED &&
		    (t == s->a || t == s->b || t == s->c))
			waiting++;
	}
	if (shown > 1)
		w->two_up++;
	if (!held || s->b_again_ms)
		return;
	if (shown)
		w->up_early++;
	else if (waiting == 3)
		w->free_all++;
}

/* The chain between @from and its head: one DISPLACED record, A's ticket by
 * B; the next consent record is B's SHOWN of its own ticket, from a later
 * call; between the two, B's GAP for the records it was refused. */
static void handoff_check_chain(int wayfd, uint64_t from,
				struct handoff_shared *s)
{
	struct way_audit_status st;
	struct way_audit_entry *e;
	int n, displaced = -1, displacements = 0, next = -1, gap = -1;

	if (rt2_audit_status(wayfd, &st)) {
		rt2_bad(__FILE_NAME__, __LINE__, "audit status: %s", strerror(errno));
		return;
	}
	n = (int)(st.head_seq - from);
	if (n <= 0 || n > 4000 || !(e = malloc(sizeof(*e) * (size_t)n))) {
		rt2_bad(__FILE_NAME__, __LINE__, "audit window of %d records", n);
		return;
	}
	n = rt2_audit_read(wayfd, from + 1, st.head_seq, e, n);
	for (int i = 0; i < n; i++) {
		const struct way_audit_record *r = &e[i].rec;
		uint32_t kind = le32toh(r->kind);
		struct way_consent_record c;

		memcpy(&c, r->payload, sizeof(c));
		if (kind == WAY_AUDIT_CONSENT_DISPLACED) {
			displacements++;
			if (displaced < 0)
				displaced = i;
		} else if (displaced >= 0 && next < 0 &&
			   kind >= WAY_AUDIT_CONSENT_ISSUED &&
			   kind <= WAY_AUDIT_CONSENT_DISPLACED &&
			   (le32toh(c.ticket) == s->a || le32toh(c.ticket) == s->b ||
			    le32toh(c.ticket) == s->c)) {
			/* Of this scene's tickets: an earlier group's ticket
			 * that ends meanwhile is not part of the shape. */
			next = i;
		} else if (displaced >= 0 && next < 0 && kind == WAY_AUDIT_GAP &&
			   !r->subject.id &&
			   le32toh(r->subject.acts_for) == CLEAR_UID) {
			gap = i;
		}
	}
	if (displacements != 1) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"chain: %d DISPLACED records in the scene, wanted 1",
			displacements);
	} else {
		const struct way_audit_record *r = &e[displaced].rec;
		struct way_consent_record c;

		memcpy(&c, r->payload, sizeof(c));
		if (le32toh(c.ticket) == s->a && c.state == WAY_CONSENT_ISSUED &&
		    c.refusal == 0 && le32toh(c.requester_acts_for) == UP_UID &&
		    le32toh(r->subject.acts_for) == CLEAR_UID &&
		    le32toh(r->uid) == CLEAR_UID && (int32_t)le32toh(r->result) == 0)
			rt2_ok("chain: ticket %u of uid %u displaced by uid %u (seq %llu)",
			       s->a, UP_UID, CLEAR_UID,
			       (unsigned long long)le64toh(r->seq));
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"chain: the displacement is ticket %u state %u owner %u by %u result %d",
				le32toh(c.ticket), c.state,
				le32toh(c.requester_acts_for),
				le32toh(r->subject.acts_for),
				(int32_t)le32toh(r->result));
	}
	if (displacements == 1 && next < 0) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"chain: no consent record follows the displacement");
	} else if (displacements == 1) {
		const struct way_audit_record *d = &e[displaced].rec;
		const struct way_audit_record *r = &e[next].rec;
		struct way_consent_record c, was;
		uint64_t apart_ms = (le64toh(r->time_ns) - le64toh(d->time_ns)) / 1000000;

		memcpy(&c, r->payload, sizeof(c));
		memcpy(&was, d->payload, sizeof(was));
		/* The SHOWN record of the same call would follow at once. This
		 * one is of B's later call: the same presenter process, most
		 * of the time B held back later. */
		if (le32toh(r->kind) == WAY_AUDIT_CONSENT_SHOWN &&
		    le32toh(c.ticket) == s->b && c.state == WAY_CONSENT_SHOWN &&
		    le32toh(r->subject.acts_for) == CLEAR_UID &&
		    le64toh(c.actor_ident) == le64toh(was.actor_ident) &&
		    apart_ms + 100 >= HOLD_MS)
			rt2_ok("chain: no SHOWN record of that call; the next consent record is ticket %u shown by uid %u, %llu ms later (seq %llu)",
			       s->b, CLEAR_UID, (unsigned long long)apart_ms,
			       (unsigned long long)le64toh(r->seq));
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"chain: after the displacement comes kind %#x ticket %u state %u by uid %u, %llu ms later; wanted ticket %u shown by uid %u about %u ms later",
				le32toh(r->kind), le32toh(c.ticket), c.state,
				le32toh(r->subject.acts_for),
				(unsigned long long)apart_ms, s->b, CLEAR_UID,
				HOLD_MS);
		if (gap > displaced && gap < next) {
			struct way_audit_gap g;

			memcpy(&g, e[gap].rec.payload, sizeof(g));
			rt2_ok("chain: uid %u's refused records are stated between the two (GAP of %llu)",
			       CLEAR_UID, (unsigned long long)le64toh(g.dropped));
		} else {
			rt2_bad(__FILE_NAME__, __LINE__,
				"chain: no GAP of uid %u between the displacement and its next SHOWN record: the refused SHOWN record is not accounted for",
				CLEAR_UID);
		}
	}
	free(e);
}

int rt2_handoff_group(void)
{
	struct handoff_shared *s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
					MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	struct handoff_watch w;
	struct way_audit_status before;
	int wayfd = rt2_way_fd();
	pid_t pids[3];
	uint64_t end;

	if (s == MAP_FAILED) {
		rt2_bad(__FILE_NAME__, __LINE__, "mmap handoff");
		return 1;
	}
	memset(&w, 0, sizeof(w));
	w.fd = open(RT2_CONSENT_DEV, O_RDWR);
	if (w.fd < 0 || wayfd < 0 || rt2_audit_status(wayfd, &before)) {
		rt2_bad(__FILE_NAME__, __LINE__, "root devices: %s", strerror(errno));
		return 1;
	}

	pids[0] = handoff_fork(UP_UID, 0, handoff_up, s);
	pids[1] = handoff_fork(CLEAR_UID, 1, handoff_clear, s);
	pids[2] = handoff_fork(NEXT_UID, 0, handoff_next, s);

	/* Three issues may each wait a minute for a rate account; then one
	 * turn, the handoff and two answers. */
	end = rt2_ms() + 3 * 65000 + TURN_MS + 15000;
	while (!(s->a_done && s->b_done && s->c_done) && rt2_ms() < end) {
		handoff_sample(&w, s);
		rt2_sleep_ms(20);
	}
	s->stop = 1;
	for (int i = 0; i < 3; i++) {
		int status = 0;

		if (pids[i] <= 0 || waitpid(pids[i], &status, 0) != pids[i] ||
		    !WIFEXITED(status) || WEXITSTATUS(status))
			rt2_bad(__FILE_NAME__, __LINE__,
				"handoff party %d ended with status %#x", i, status);
	}

	rt2_ok("handoff: tickets A=%u B=%u C=%u; A up at %llu ms; B refused EBUSY %u times in the turn, then %u USER records emptied its account (%s)",
	       s->a, s->b, s->c, (unsigned long long)s->a_shown_ms,
	       s->b_refused_turn, s->b_emitted, strerror(s->b_emit_errno));

	if (!s->a_shown_ms || !s->b_first_ask_ms || !s->c_first_ask_ms ||
	    s->b_first_ask_ms > s->c_first_ask_ms) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"handoff fixture: A shown at %llu, B first asked at %llu, C at %llu",
			(unsigned long long)s->a_shown_ms,
			(unsigned long long)s->b_first_ask_ms,
			(unsigned long long)s->c_first_ask_ms);
	} else if (s->b_wrote_both) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"handoff: the shape was not produced: B's SHOW found two records in its account after %u refused calls and wrote both (B was kept from running for 100 ms); nothing judged, run the group again",
			s->b_refused_chain);
	} else if (!s->b_clear_ms) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"handoff: B never cleared the slot: %u SHOWs refused EAGAIN, other errno %d (%s), A down at %llu",
			s->b_refused_chain, s->b_other_errno,
			s->b_other_errno > 0 ? strerror(s->b_other_errno) : "-",
			(unsigned long long)s->a_down_ms);
	} else {
		uint64_t turn_ms = s->a_down_ms - s->a_ask_ms;

		rt2_ok("handoff: B's SHOW failed EAGAIN and A's card was down %llu ms after it went up (%u SHOWs refused EAGAIN before it, A's card still up)",
		       (unsigned long long)turn_ms, s->b_refused_chain);
		/* Not inside the turn, and by this call, not by a later one. */
		RT2(turn_ms >= TURN_MS && turn_ms < TURN_MS + 1500);
		/* The card that came down is Issued again and takes no answer. */
		RT2(s->a_down_state == WAY_CONSENT_ISSUED);
		RT2(s->a_answer_errno == ESTALE);
		/* The slot was free while B held back, and it was B's: the
		 * second in line was refused every time it asked. */
		RT2(w.free_all >= 5 && w.up_early == 0);
		RT2(s->c_refused_free >= 2);
		RT2(s->c_other_errno == 0);
		if (s->b_again_errno || !s->b_shown_ms)
			rt2_bad(__FILE_NAME__, __LINE__,
				"handoff: B, first in line for the free slot, was refused it %llu ms later: %s",
				(unsigned long long)(s->b_again_ms - s->b_clear_ms),
				strerror(s->b_again_errno));
		else
			rt2_ok("handoff: B's card went up at its next SHOW, %llu ms after it cleared the slot",
			       (unsigned long long)(s->b_shown_ms - s->b_clear_ms));
		RT2(s->b_again_ms - s->b_clear_ms < LINE_MS);
		/* C's card only after B's was answered. */
		RT2(s->c_shown_ms && s->b_answer_ms && s->c_shown_ms >= s->b_answer_ms);
		RT2(w.two_up == 0);
		RT2(w.overfull == 0);
		handoff_check_chain(wayfd, before.head_seq, s);
	}

	close(w.fd);
	close(wayfd);
	munmap(s, sizeof(*s));
	return 0;
}

#endif /* WAY_CONSENT_TURN_MS */
