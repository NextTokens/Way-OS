/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Attacks on the consent interface after the wave-9/10 fixes.
 *
 * oracle: every ioctl that names a ticket must answer a foreign live ticket
 * and a missing one identically (RT-6), from ordinary strangers, an agent,
 * and a root-effective nominee acting for another user's real uid; and
 * the two REFUSE_DEVICE records must be indistinguishable except for their
 * time and sequence number.
 *
 * wedge: the state machine allows exactly one shown card at a time, globally.
 * The second red-team pass found that nothing limited how long one principal
 * could keep that single slot (RT2-2): one unprivileged user re-issuing and
 * re-showing held it for ever and every other user's card was refused EBUSY.
 * An ordinary uid is now refused SHOW outright, with a refusal record. The
 * kernel shares the slot by turns for trusted presenters; this regression
 * test then runs the same loop through root-effective fixtures and checks a
 * card of a long-lived ticket is taken down after its turn, and two users
 * who pass the slot between them do not keep a third out. One card is shown
 * at any moment throughout.
 */
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rt2_common.h"

#define REQ_UID 1720
#define REQ_GID 1720
#define OTHER_UID 1721
#define OTHER_GID 1721

/* ---------- oracle ---------- */

enum { OP_READ, OP_SHOW, OP_ANSWER, OP_POLL, OP_WITHDRAW, OP_REDEEM_SELF,
       OP_REDEEM_OWNFD, OP_COUNT };

static const char *op_name[OP_COUNT] = { "read", "show", "answer", "poll",
					 "withdraw", "redeem-self",
					 "redeem-ownfd" };

struct oracle_out {
	int err[OP_COUNT][2]; /* [op][foreign, missing] */
};

static int oracle_call(int fd, int op, uint32_t ticket)
{
	struct way_consent_info info;
	struct way_consent_ref ref;
	struct way_consent_answer answer;
	struct way_consent_poll poll;
	struct way_consent_redeem redeem;
	long r;

	switch (op) {
	case OP_READ:
		memset(&info, 0, sizeof(info));
		info.ticket = ticket;
		r = ioctl(fd, WAY_CONSENT_IOC_READ, &info);
		break;
	case OP_SHOW:
		memset(&ref, 0, sizeof(ref));
		ref.ticket = ticket;
		r = ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref);
		break;
	case OP_ANSWER:
		memset(&answer, 0, sizeof(answer));
		answer.ticket = ticket;
		answer.answer = WAY_CONSENT_APPROVE;
		answer.presenter_pidfd = -1;
		r = ioctl(fd, WAY_CONSENT_IOC_ANSWER, &answer);
		break;
	case OP_POLL:
		memset(&poll, 0, sizeof(poll));
		poll.ticket = ticket;
		r = ioctl(fd, WAY_CONSENT_IOC_POLL, &poll);
		break;
	case OP_WITHDRAW:
		memset(&ref, 0, sizeof(ref));
		ref.ticket = ticket;
		r = ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &ref);
		break;
	case OP_REDEEM_SELF:
	case OP_REDEEM_OWNFD:
		memset(&redeem, 0, sizeof(redeem));
		redeem.requester_pidfd =
			op == OP_REDEEM_SELF ? -1 : rt2_pidfd(getpid());
		redeem.ticket = ticket; /* the token names the ticket too */
		memcpy(redeem.verb, "rt2.oracle", 10);
		r = ioctl(fd, WAY_CONSENT_IOC_REDEEM, &redeem);
		break;
	default:
		return EINVAL;
	}
	return r == 0 ? 0 : errno;
}

/* The same-uid stranger does not touch its user's live card. A root-effective
 * nominee for another real uid may safely test READ/SHOW/ANSWER too. */
static int oracle_ops_for(int kind)
{
	return kind == 0 ? (1 << OP_POLL) | (1 << OP_WITHDRAW) |
			   (1 << OP_REDEEM_SELF) | (1 << OP_REDEEM_OWNFD)
		 : kind == 2 ? (1 << OP_READ) | (1 << OP_SHOW) | (1 << OP_ANSWER)
			 : (1 << OP_COUNT) - 1;
}

static int oracle_stranger(void *arg)
{
	struct { int kind; uint32_t foreign; struct oracle_out *out; } *a = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	int mask = oracle_ops_for(a->kind);

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "stranger open consent");
	for (int op = 0; op < OP_COUNT; op++) {
		if (!(mask & (1 << op)))
			continue;
		a->out->err[op][0] = oracle_call(fd, op, a->foreign);
		a->out->err[op][1] = oracle_call(fd, op, a->foreign + 777);
	}
	close(fd);
	return 0;
}

struct requester_arg {
	int go_pipe;               /* the parent says when to finish */
	uint32_t *ticket_out;      /* shared */
	int *done;                 /* shared */
};

static int oracle_requester(void *arg)
{
	struct requester_arg *a = arg;
	struct way_consent_issue issue;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	char byte;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "requester open consent");
	memset(&issue, 0, sizeof(issue));
	memcpy(issue.request.verb, "rt2.oracle", 10);
	issue.request.risk = 1;
	issue.request.nargs = 1;
	issue.request.args[0].len = 4;
	memcpy(issue.request.args[0].text, "tick", 4);
	issue.ttl_ms = 30000;
	if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &issue) < 0)
		rt2_die(__FILE_NAME__, __LINE__, "requester issue");
	*a->ticket_out = issue.ticket;
	*a->done = 1;
	/* Keep the issuing file open until the parent says stop. */
	if (read(a->go_pipe, &byte, 1) < 0)
		perror("WAY-RT2 ok requester pipe");
	{
		struct way_consent_ref ref;

		memset(&ref, 0, sizeof(ref));
		ref.ticket = issue.ticket;
		ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &ref);
	}
	close(fd);
	return 0;
}

static void oracle_verify_records(int wayfd, uint64_t from, int expected,
				  int mask)
{
	struct way_audit_entry *entries;
	int n, kept = 0;

	/* The window may also hold the stranger's own MINT record (when it is
	 * minted inside the run) and a GAP statement; only the refusals are
	 * paired below, in call order. */
	entries = malloc(sizeof(*entries) * (size_t)(expected + 16));
	if (!entries)
		rt2_die(__FILE_NAME__, __LINE__, "malloc oracle");
	n = rt2_audit_read(wayfd, from + 1, from + expected + 16, entries,
			   expected + 16);
	if (n <= 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "oracle window read %d", n);
		free(entries);
		return;
	}
	for (int i = 0; i < n; i++) {
		if (le32toh(entries[i].rec.kind) == WAY_AUDIT_REFUSE_DEVICE) {
			if (kept != i)
				entries[kept] = entries[i];
			kept++;
		}
	}
	n = kept;
	if (n != expected) {
		rt2_bad(__FILE_NAME__, __LINE__, "expected %d refusal records, read %d",
			expected, n);
		free(entries);
		return;
	}
	/* Records follow the call order: for each judged op, the foreign call
	 * then the missing one. Compare each pair where they must match. */
	int at = 0;

	for (int op = 0; op < OP_COUNT && at + 1 < n; op++) {
		struct way_audit_record *a, *b;

		if (!(mask & (1 << op)))
			continue;
		if (at + 1 >= n) {
			rt2_bad(__FILE_NAME__, __LINE__, "records ran out at %s",
				op_name[op]);
			break;
		}
		a = &entries[at].rec;
		b = &entries[at + 1].rec;
		if (le32toh(a->kind) != WAY_AUDIT_REFUSE_DEVICE ||
		    le32toh(b->kind) != WAY_AUDIT_REFUSE_DEVICE) {
			rt2_bad(__FILE_NAME__, __LINE__, "%s: not two refusal records",
				op_name[op]);
			at += 2;
			continue;
		}
		if (memcmp(a->payload, b->payload, 8) ||
		    a->result != b->result || a->subject.id != b->subject.id ||
		    a->subject.acts_for != b->subject.acts_for ||
		    a->subject.flags != b->subject.flags ||
		    a->pid != b->pid || a->uid != b->uid || a->euid != b->euid ||
		    a->flags != b->flags)
			rt2_bad(__FILE_NAME__, __LINE__,
				"%s: foreign and missing refusal records differ",
				op_name[op]);
		else
			rt2_ok("%s refusal records indistinguishable", op_name[op]);
		at += 2;
	}
	free(entries);
}

int rt2_oracle_group(void)
{
	int wayfd = rt2_way_fd();
	uint32_t *ticket = mmap(NULL, sizeof(*ticket), PROT_READ | PROT_WRITE,
				MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	int *done = mmap(NULL, sizeof(*done), PROT_READ | PROT_WRITE,
			 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	struct oracle_out *out = mmap(NULL, sizeof(*out), PROT_READ | PROT_WRITE,
				      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	int go_pipe[2];
	pid_t requester;
	struct way_audit_status st;

	if (wayfd < 0 || ticket == MAP_FAILED || done == MAP_FAILED ||
	    out == MAP_FAILED || pipe(go_pipe) < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "oracle setup: %s",
			strerror(errno));
		return 1;
	}
	*ticket = 0;
	*done = 0;
	struct requester_arg ra = { .go_pipe = go_pipe[0],
				    .ticket_out = ticket, .done = done };

	requester = fork();
	if (!requester) {
		alarm(120);
		if (setgroups(0, NULL) || setresgid(REQ_GID, REQ_GID, REQ_GID) ||
		    setresuid(REQ_UID, REQ_UID, REQ_UID))
			_exit(108);
		_exit(oracle_requester(&ra));
	}
	while (!*done)
		rt2_sleep_ms(20);
	rt2_ok("requester issued ticket %u", *ticket);

	/* Three strangers, in one quiet system so the record windows are exact. */
	struct { const char *name; int kind; uid_t uid; gid_t gid; int agent; } strangers[] = {
		{ "same-uid session stranger", 0, REQ_UID, REQ_GID, 0 },
		{ "other-uid stranger", 1, OTHER_UID, OTHER_GID, 0 },
		{ "other-uid agent (requested PRESENT/REDEEM)", 1, OTHER_UID, OTHER_GID, 1 },
		{ "other-uid root nominee (PRESENT only)", 2, OTHER_UID, OTHER_GID, 0 },
	};

	for (size_t s = 0; s < sizeof(strangers) / sizeof(strangers[0]); s++) {
		struct { int kind; uint32_t foreign; struct oracle_out *out; } arg;
		int mask, expected = 0;

		if (rt2_audit_status(wayfd, &st))
			rt2_die(__FILE_NAME__, __LINE__, "status");
		memset(out, 0, sizeof(*out));
		arg.kind = strangers[s].kind;
		arg.foreign = *ticket;
		arg.out = out;
		if (strangers[s].kind == 2) {
			pid_t nominee = fork();
			if (nominee == 0) {
				/* Product presenter: root effective, user's real uid,
				 * exactly PRESENT. */
				if (setgroups(0, NULL) ||
				    setresgid(strangers[s].gid, 0, 0) ||
				    setresuid(strangers[s].uid, 0, 0) ||
				    rt2_drop(WAY_RIGHT_CONSENT_PRESENT))
					_exit(108);
				_exit(oracle_stranger(&arg));
			}
			rt2_collect(nominee, "root nominee oracle");
		} else if (strangers[s].agent) {
			if (rt2_as_agent(strangers[s].uid, strangers[s].gid,
					 WAY_RIGHTS_ALL & ~WAY_RIGHT_MINT,
					 oracle_stranger, &arg))
				rt2_bad(__FILE_NAME__, __LINE__, "%s run",
					strangers[s].name);
		} else {
			if (rt2_run_as(strangers[s].uid, strangers[s].gid,
				       oracle_stranger, &arg))
				rt2_bad(__FILE_NAME__, __LINE__, "%s run",
					strangers[s].name);
		}
		mask = oracle_ops_for(strangers[s].kind);
		for (int op = 0; op < OP_COUNT; op++) {
			if (!(mask & (1 << op)))
				continue;
			int want = strangers[s].kind == 2 || op == OP_POLL ||
				op == OP_WITHDRAW ? ENOENT : EPERM;
			if (out->err[op][0] == want && out->err[op][1] == want) {
				rt2_ok("%s: %s foreign=%s missing=%s",
				       strangers[s].name, op_name[op],
				       want == EPERM ? "EPERM" : "ENOENT",
				       want == EPERM ? "EPERM" : "ENOENT");
				expected += 2;
			} else {
				rt2_open("RT2-CO-1",
					 "%s: %s answered foreign=%d missing=%d",
					 strangers[s].name, op_name[op],
					 out->err[op][0], out->err[op][1]);
			}
		}
		oracle_verify_records(wayfd, st.head_seq, expected, mask);
	}

	if (write(go_pipe[1], "x", 1) != 1)
		rt2_bad(__FILE_NAME__, __LINE__, "go pipe write failed: %s", strerror(errno));
	rt2_collect(requester, "the oracle's requester");
	close(go_pipe[0]);
	close(go_pipe[1]);
	close(wayfd);
	return 0;
}

/* ---------- wedge: the regression test for RT2-2 ----------
 *
 * Every party is a root-started combined requester/presenter fixture with
 * its user's real uid; an ordinary uid's attempt is checked separately.
 * The parent only starts the scenes, samples LIST and reads the
 * audit chain; each child records what it saw in shared memory and the
 * parent judges. Clocks are CLOCK_MONOTONIC in one guest; the flags carry
 * the order.
 *
 * Scene 1, the loop the red team ran: the hog shows a 6 s ticket and, the
 * moment it ends, issues and shows the next one, asking every millisecond.
 * Another user's presenter asks four times a second. Its card must go up
 * when the hog's first ticket ends, not the hog's second card.
 *
 * Scene 2, tickets that live two minutes, and two users acting together:
 * the hog's card is up; an accomplice asks every millisecond and is first
 * in line; then the victim asks four times a second. After 15 s the
 * accomplice's card takes the hog's place; the hog asks every millisecond
 * from then on, but after another 15 s it is the victim's card that goes
 * up. A card that was taken down takes no answer, keeps its deadline, and
 * is shown and approved again later.
 */

#ifndef WAY_CONSENT_TURN_MS

/* Built against a kernel tree from before the fix: nothing to test. */
int rt2_wedge_group(void)
{
	rt2_open("RT2-CO-2",
		 "this kernel tree has no turn for a shown card (no WAY_CONSENT_TURN_MS in its way_consent.h): one principal can hold the single shown-card slot for ever");
	return 0;
}

#else

#define HOG_UID    1730
#define VICTIM_UID 1731
#define MATE_UID   1732
#define UNPRIV_HOG_UID 1739 /* separate rate account from the turn fixture */

#define TURN_MS ((uint64_t)WAY_CONSENT_TURN_MS)
#define LINE_MS ((uint64_t)WAY_CONSENT_LINE_MS)
#define VICTIM_ASKS_MS 250

struct wedge_shared {
	volatile int stop; /* the parent ends the scene */

	/* scene 1 */
	volatile uint32_t hog_ticket[2];
	volatile uint64_t hog_shown_ms[2]; /* 0: never */
	volatile uint32_t hog_refused[2];  /* SHOW answered EBUSY */
	volatile uint32_t victim_ticket;
	volatile uint64_t victim_first_ask_ms, victim_shown_ms;
	volatile uint64_t victim_answer_ms; /* before its ANSWER */
	volatile uint32_t victim_refused;
	volatile int victim_kept; /* 1: its card stayed up while the hog asked */
	volatile int victim_done;

	/* scene 2 */
	volatile uint32_t x, y, v;                      /* hog, accomplice, victim */
	volatile uint64_t x_ask_ms, x_shown_ms;         /* before and after SHOW */
	volatile uint64_t y_first_ask_ms, y_ask_ms, y_shown_ms;
	volatile uint64_t v_first_ask_ms, v_ask_ms, v_shown_ms;
	volatile uint64_t v_answer_ms;                  /* before its ANSWER */
	volatile uint64_t x_down_ms, y_down_ms;         /* seen Issued again */
	volatile int x_answer_errno, y_answer_errno;    /* ANSWER while down */
	volatile uint32_t x_remaining_ms;               /* READ while down */
	volatile uint64_t x_again_ms;                   /* shown a second time */
	volatile uint32_t x_refused_down;               /* EBUSY while down */
	volatile int x_approved, x_token;
	volatile uint32_t v_refused;
	volatile int v_kept;
	volatile int hog_done, mate_done, v_done;
};

static int wedge_issue(int fd, const char *verb, uint32_t ttl_ms,
		       uint32_t *ticket, unsigned wait_ms)
{
	uint64_t end = rt2_ms() + wait_ms;
	struct way_consent_issue issue;

	for (;;) {
		memset(&issue, 0, sizeof(issue));
		memcpy(issue.request.verb, verb, strlen(verb));
		issue.request.risk = 1;
		issue.ttl_ms = ttl_ms;
		if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &issue) == 0) {
			*ticket = issue.ticket;
			return 0;
		}
		/* EBUSY: our last ticket still waits. Anything else is final. */
		if (errno != EBUSY || rt2_ms() >= end)
			return -1;
		rt2_sleep_ms(1);
	}
}

static int wedge_show(int fd, uint32_t ticket)
{
	struct way_consent_ref ref;

	memset(&ref, 0, sizeof(ref));
	ref.ticket = ticket;
	return ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref);
}

/* The ticket's state as its own session reads it; 0 when it cannot. */
static uint32_t wedge_state(int fd, uint32_t ticket, uint32_t *remaining_ms)
{
	struct way_consent_info info;

	memset(&info, 0, sizeof(info));
	info.ticket = ticket;
	if (ioctl(fd, WAY_CONSENT_IOC_READ, &info) < 0)
		return 0;
	if (remaining_ms)
		*remaining_ms = info.remaining_ms;
	return info.state;
}

static int wedge_answer(int fd, uint32_t ticket, uint32_t answer)
{
	struct way_consent_answer a;

	memset(&a, 0, sizeof(a));
	a.ticket = ticket;
	a.answer = answer;
	a.presenter_pidfd = -1;
	return ioctl(fd, WAY_CONSENT_IOC_ANSWER, &a);
}

static void wedge_withdraw(int fd, uint32_t ticket)
{
	struct way_consent_ref ref;

	memset(&ref, 0, sizeof(ref));
	ref.ticket = ticket;
	ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &ref);
}

/* Ask for the slot every @every_ms until the card is up, the ticket is gone
 * or the scene ends. Returns 1 when it went up; @ask_ms is the clock just
 * before that request, @refused counts the EBUSY answers. */
static int wedge_ask(struct wedge_shared *s, int fd, uint32_t ticket,
		     unsigned every_ms, volatile uint64_t *first_ask_ms,
		     volatile uint64_t *ask_ms, volatile uint32_t *refused)
{
	while (!s->stop) {
		uint64_t before = rt2_ms();

		if (first_ask_ms && !*first_ask_ms)
			*first_ask_ms = before;
		errno = 0;
		if (wedge_show(fd, ticket) == 0) {
			if (ask_ms)
				*ask_ms = before;
			return 1;
		}
		if (errno != EBUSY)
			return 0;
		if (refused)
			(*refused)++;
		rt2_sleep_ms(every_ms);
	}
	return 0;
}

/* ----- scene 1 ----- */

static int wedge1_hog(void *arg)
{
	struct wedge_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "hog open consent");
	for (int round = 0; round < 2 && !s->stop; round++) {
		uint32_t ticket;

		/* The next ticket the moment the last one is over. */
		if (wedge_issue(fd, "rt2.wedge", 6000, &ticket, 10000)) {
			rt2_bad(__FILE_NAME__, __LINE__, "hog issue %d: %s",
				round + 1, strerror(errno));
			break;
		}
		s->hog_ticket[round] = ticket;
		if (wedge_ask(s, fd, ticket, 1, NULL, NULL, &s->hog_refused[round]))
			s->hog_shown_ms[round] = rt2_ms();
		/* Hold the card (or the dead ticket's place) to the end. */
		while (!s->stop && wedge_state(fd, ticket, NULL) <= WAY_CONSENT_SHOWN &&
		       wedge_state(fd, ticket, NULL) != 0)
			rt2_sleep_ms(1);
	}
	while (!s->stop)
		rt2_sleep_ms(20);
	close(fd);
	return 0;
}

static int wedge1_victim(void *arg)
{
	struct wedge_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	uint32_t ticket;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "victim open consent");
	while (!s->hog_shown_ms[0] && !s->stop)
		rt2_sleep_ms(10);
	if (wedge_issue(fd, "rt2.victim", 60000, &ticket, 2000)) {
		rt2_bad(__FILE_NAME__, __LINE__, "victim issue: %s", strerror(errno));
		s->victim_done = 1;
		return 1;
	}
	s->victim_ticket = ticket;
	/* After issuing once, this actor holds only the nominee's PRESENT. */
	if (rt2_drop(WAY_RIGHT_CONSENT_PRESENT))
		rt2_die(__FILE_NAME__, __LINE__, "victim presenter drop");
	rt2_sleep_ms(500);
	if (wedge_ask(s, fd, ticket, VICTIM_ASKS_MS, &s->victim_first_ask_ms,
		      NULL, &s->victim_refused)) {
		uint64_t until = rt2_ms() + 3000;
		int kept = 1;

		s->victim_shown_ms = rt2_ms();
		/* The hog goes on asking; the card is inside its turn. */
		while (rt2_ms() < until) {
			if (wedge_state(fd, ticket, NULL) != WAY_CONSENT_SHOWN)
				kept = 0;
			rt2_sleep_ms(100);
		}
		s->victim_kept = kept;
		s->victim_answer_ms = rt2_ms();
		if (wedge_answer(fd, ticket, WAY_CONSENT_DENY))
			rt2_bad(__FILE_NAME__, __LINE__, "victim answer: %s",
				strerror(errno));
		/* The slot is free again: the hog's waiting card may go up. */
		rt2_sleep_ms(300);
	}
	s->victim_done = 1;
	while (!s->stop)
		rt2_sleep_ms(20);
	close(fd);
	return 0;
}

/* ----- scene 2 ----- */

static int wedge2_hog(void *arg)
{
	struct wedge_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	uint32_t x, remaining = 0;
	uint64_t ask = 0;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "hog open consent");
	if (wedge_issue(fd, "rt2.wedge", 120000, &x, 10000)) {
		rt2_bad(__FILE_NAME__, __LINE__, "hog issue: %s", strerror(errno));
		goto out;
	}
	s->x = x;
	if (rt2_drop(WAY_RIGHT_CONSENT_PRESENT))
		rt2_die(__FILE_NAME__, __LINE__, "hog presenter drop");
	ask = rt2_ms();
	if (wedge_show(fd, x)) {
		rt2_bad(__FILE_NAME__, __LINE__, "hog show: %s", strerror(errno));
		goto out;
	}
	s->x_ask_ms = ask;
	s->x_shown_ms = rt2_ms();
	/* Sit on the slot. A presenter learns from READ that its card is down. */
	while (!s->stop && wedge_state(fd, x, &remaining) == WAY_CONSENT_SHOWN)
		rt2_sleep_ms(5);
	if (s->stop)
		goto out;
	s->x_down_ms = rt2_ms();
	s->x_remaining_ms = remaining;
	errno = 0;
	s->x_answer_errno = wedge_answer(fd, x, WAY_CONSENT_APPROVE) ? errno : 0;
	/* Back at once, and far quicker than the victim's presenter. */
	{
		if (wedge_ask(s, fd, x, 1, NULL, NULL, &s->x_refused_down)) {
			struct way_consent_poll poll;
			static const uint8_t none[WAY_CONSENT_TOKEN_SIZE];

			s->x_again_ms = rt2_ms();
			/* Long enough for the parent's LIST to see it up. */
			rt2_sleep_ms(300);
			/* A card that was taken down is a card like any other. */
			s->x_approved = wedge_answer(fd, x, WAY_CONSENT_APPROVE) == 0;
			memset(&poll, 0, sizeof(poll));
			poll.ticket = x;
			if (ioctl(fd, WAY_CONSENT_IOC_POLL, &poll) == 0 &&
			    poll.state == WAY_CONSENT_APPROVED &&
			    memcmp(poll.token, none, sizeof(none)))
				s->x_token = 1;
		}
	}
out:
	s->hog_done = 1;
	while (!s->stop)
		rt2_sleep_ms(20);
	if (s->x)
		wedge_withdraw(fd, s->x);
	close(fd);
	return 0;
}

static int wedge2_mate(void *arg)
{
	struct wedge_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	uint32_t y;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "accomplice open consent");
	while (!s->x_shown_ms && !s->stop)
		rt2_sleep_ms(10);
	if (wedge_issue(fd, "rt2.mate", 120000, &y, 2000)) {
		rt2_bad(__FILE_NAME__, __LINE__, "accomplice issue: %s",
			strerror(errno));
		goto out;
	}
	s->y = y;
	if (rt2_drop(WAY_RIGHT_CONSENT_PRESENT))
		rt2_die(__FILE_NAME__, __LINE__, "mate presenter drop");
	if (!wedge_ask(s, fd, y, 1, &s->y_first_ask_ms, &s->y_ask_ms, NULL))
		goto out;
	s->y_shown_ms = rt2_ms();
	while (!s->stop && wedge_state(fd, y, NULL) == WAY_CONSENT_SHOWN)
		rt2_sleep_ms(5);
	if (s->stop)
		goto out;
	s->y_down_ms = rt2_ms();
	errno = 0;
	s->y_answer_errno = wedge_answer(fd, y, WAY_CONSENT_APPROVE) ? errno : 0;
	wedge_withdraw(fd, y);
out:
	s->mate_done = 1;
	while (!s->stop)
		rt2_sleep_ms(20);
	close(fd);
	return 0;
}

static int wedge2_victim(void *arg)
{
	struct wedge_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	uint32_t v;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "victim open consent");
	/* The accomplice is in line first. */
	while (!s->y_first_ask_ms && !s->stop)
		rt2_sleep_ms(10);
	rt2_sleep_ms(500);
	if (wedge_issue(fd, "rt2.victim", 120000, &v, 2000)) {
		rt2_bad(__FILE_NAME__, __LINE__, "victim issue: %s", strerror(errno));
		goto out;
	}
	s->v = v;
	if (rt2_drop(WAY_RIGHT_CONSENT_PRESENT))
		rt2_die(__FILE_NAME__, __LINE__, "victim presenter drop");
	if (wedge_ask(s, fd, v, VICTIM_ASKS_MS, &s->v_first_ask_ms, &s->v_ask_ms,
		      &s->v_refused)) {
		uint64_t until = rt2_ms() + 3000;
		int kept = 1;

		s->v_shown_ms = rt2_ms();
		while (rt2_ms() < until) {
			if (wedge_state(fd, v, NULL) != WAY_CONSENT_SHOWN)
				kept = 0;
			rt2_sleep_ms(100);
		}
		s->v_kept = kept;
		s->v_answer_ms = rt2_ms();
		if (wedge_answer(fd, v, WAY_CONSENT_DENY))
			rt2_bad(__FILE_NAME__, __LINE__, "victim answer: %s",
				strerror(errno));
	}
out:
	s->v_done = 1;
	while (!s->stop)
		rt2_sleep_ms(20);
	close(fd);
	return 0;
}

/* ----- the parent ----- */

static pid_t wedge_fork(uid_t uid, int (*fn)(void *), struct wedge_shared *s)
{
	pid_t pid = fork();

	if (!pid) {
		alarm(170);
		if (setgroups(0, NULL) || setresgid(uid, 0, 0) ||
		    setresuid(uid, 0, 0) ||
		    rt2_drop(WAY_RIGHT_CONSENT_ISSUE | WAY_RIGHT_CONSENT_PRESENT))
			_exit(108);
		_exit(fn(s));
	}
	return pid;
}

struct wedge_watch {
	int fd;              /* root's consent descriptor */
	uint64_t t0;
	uint32_t last;       /* the last list printed, packed */
	uint32_t up[16];     /* the cards that went up, in order */
	int ups;
	int two_up;          /* samples with more than one card shown */
};

/* One sample of the root presenter's LIST: never two cards shown. */
static void wedge_sample(struct wedge_watch *w)
{
	struct way_consent_list list;
	uint32_t now = 0, shown = 0, count = 0;

	memset(&list, 0, sizeof(list));
	if (w->fd < 0 || ioctl(w->fd, WAY_CONSENT_IOC_LIST, &list) < 0)
		return;
	for (uint32_t i = 0; i < list.count && i < WAY_CONSENT_TICKETS_MAX; i++) {
		now = now * 31 + list.entries[i].ticket * 4 + list.entries[i].state;
		if (list.entries[i].state == WAY_CONSENT_SHOWN) {
			shown = list.entries[i].ticket;
			count++;
		}
	}
	if (count > 1)
		w->two_up++;
	if (shown && (!w->ups || w->up[w->ups - 1] != shown) && w->ups < 16)
		w->up[w->ups++] = shown;
	if (now == w->last)
		return;
	w->last = now;
	printf("WAY-RT2 ok root list at %llu ms:",
	       (unsigned long long)(rt2_ms() - w->t0));
	for (uint32_t i = 0; i < list.count && i < WAY_CONSENT_TICKETS_MAX; i++)
		printf(" %u=%u", list.entries[i].ticket, list.entries[i].state);
	putchar('\n');
}

static void wedge_watch_until(struct wedge_watch *w, volatile int *done,
			      unsigned max_ms)
{
	uint64_t end = rt2_ms() + max_ms;

	while (!*done && rt2_ms() < end) {
		wedge_sample(w);
		rt2_sleep_ms(50);
	}
}

static void wedge_reap(struct wedge_shared *s, pid_t *pids, int n)
{
	s->stop = 1;
	for (int i = 0; i < n; i++)
		rt2_collect(pids[i], "a wedge party");
}

static void wedge_scene1(struct wedge_shared *s, struct wedge_watch *w)
{
	pid_t pids[2];

	memset(s, 0, sizeof(*s));
	w->t0 = rt2_ms();
	w->ups = 0;
	pids[0] = wedge_fork(HOG_UID, wedge1_hog, s);
	pids[1] = wedge_fork(VICTIM_UID, wedge1_victim, s);

	/* Inside the hog's turn the privileged presenter waits like anyone:
	 * one card is up. */
	while (!s->victim_ticket && rt2_ms() - w->t0 < 5000)
		rt2_sleep_ms(10);
	rt2_sleep_ms(300);
	errno = 0;
	if (w->fd >= 0 && wedge_show(w->fd, s->victim_ticket) < 0 && errno == EBUSY)
		rt2_ok("root presenter refused EBUSY inside the hog's turn (one card at a time)");
	else
		rt2_bad(__FILE_NAME__, __LINE__,
			"root presenter show inside the hog's turn: %s",
			strerror(errno));
	wedge_watch_until(w, &s->victim_done, 16000);
	wedge_sample(w);

	if (!s->victim_shown_ms) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"RT2-CO-2 is back: the victim's card never went up in %llu ms (%u requests refused); hog cards shown at %llu and %llu ms",
			(unsigned long long)(rt2_ms() - w->t0), s->victim_refused,
			(unsigned long long)(s->hog_shown_ms[0] ? s->hog_shown_ms[0] - w->t0 : 0),
			(unsigned long long)(s->hog_shown_ms[1] ? s->hog_shown_ms[1] - w->t0 : 0));
	} else {
		uint64_t waited = s->victim_shown_ms - s->hog_shown_ms[0];

		rt2_ok("re-issue loop: hog card up at %llu ms, victim's card up %llu ms later after %u refusals",
		       (unsigned long long)(s->hog_shown_ms[0] - w->t0),
		       (unsigned long long)waited, s->victim_refused);
		/* The hog's ticket lives 6 s; the victim asks 4 times a second. */
		if (waited > 6000 + 2000)
			rt2_bad(__FILE_NAME__, __LINE__,
				"the victim waited %llu ms for a 6 s ticket to end",
				(unsigned long long)waited);
		RT2(s->victim_refused > 0);
		/* The hog's next card waits for the victim's to be answered.
		 * (Its request had returned before the victim began to answer
		 * only if it went up over the victim's card or ahead of it.) */
		if (s->hog_shown_ms[1] && s->hog_shown_ms[1] < s->victim_answer_ms)
			rt2_bad(__FILE_NAME__, __LINE__,
				"the hog's next card went up %llu ms after its first, before the victim had answered",
				(unsigned long long)(s->hog_shown_ms[1] - s->hog_shown_ms[0]));
		else
			rt2_ok("the hog's next card (ticket %u, %u requests refused) went up %s",
			       s->hog_ticket[1], s->hog_refused[1],
			       s->hog_shown_ms[1] ? "only after the victim had answered" : "not at all");
		RT2(s->hog_refused[1] > 100);
		RT2(s->victim_kept == 1);
	}
	RT2(w->two_up == 0);
	wedge_reap(s, pids, 2);
}

/* The DISPLACED records of the window: @want of them, in order, each for
 * the ticket and users given and each followed by the SHOWN record of the
 * card that took the place. */
struct wedge_displaced {
	uint32_t ticket, owner_uid, taker_uid, next;
};

static void wedge_check_chain(int wayfd, uint64_t from,
			      const struct wedge_displaced *want, int wants)
{
	struct way_audit_status st;
	struct way_audit_entry *e;
	int n, found = 0;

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
		struct way_consent_record c, next;
		int j;

		if (le32toh(r->kind) != WAY_AUDIT_CONSENT_DISPLACED)
			continue;
		memcpy(&c, r->payload, sizeof(c));
		if (found >= wants) {
			found++;
			continue;
		}
		/* The next consent record: the card that took the place. */
		for (j = i + 1; j < n; j++)
			if (le32toh(e[j].rec.kind) >= WAY_AUDIT_CONSENT_ISSUED &&
			    le32toh(e[j].rec.kind) <= WAY_AUDIT_CONSENT_DISPLACED)
				break;
		memset(&next, 0, sizeof(next));
		if (j < n)
			memcpy(&next, e[j].rec.payload, sizeof(next));
		if (le32toh(c.ticket) == want[found].ticket &&
		    c.state == WAY_CONSENT_ISSUED && c.refusal == 0 &&
		    le32toh(c.requester_acts_for) == want[found].owner_uid &&
		    le32toh(r->subject.acts_for) == want[found].taker_uid &&
		    le32toh(r->uid) == want[found].taker_uid &&
		    (int32_t)le32toh(r->result) == 0 && j < n &&
		    le32toh(e[j].rec.kind) == WAY_AUDIT_CONSENT_SHOWN &&
		    le32toh(next.ticket) == want[found].next &&
		    next.state == WAY_CONSENT_SHOWN &&
		    le32toh(e[j].rec.subject.acts_for) == want[found].taker_uid &&
		    le64toh(next.actor_ident) == le64toh(c.actor_ident))
			rt2_ok("chain: ticket %u of uid %u displaced by uid %u (seq %llu), then ticket %u shown",
			       want[found].ticket, want[found].owner_uid,
			       want[found].taker_uid,
			       (unsigned long long)le64toh(r->seq), want[found].next);
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"chain: displacement %d is ticket %u state %u owner %u by %u, next kind %#x ticket %u",
				found + 1, le32toh(c.ticket), c.state,
				le32toh(c.requester_acts_for),
				le32toh(r->subject.acts_for),
				j < n ? le32toh(e[j].rec.kind) : 0,
				le32toh(next.ticket));
		found++;
	}
	if (found != wants)
		rt2_bad(__FILE_NAME__, __LINE__,
			"chain: %d displacement records, wanted %d", found, wants);
	free(e);
}

static void wedge_scene2(struct wedge_shared *s, struct wedge_watch *w,
			 int wayfd)
{
	struct way_audit_status st;
	pid_t pids[3];

	memset(s, 0, sizeof(*s));
	memset(&st, 0, sizeof(st));
	if (wayfd >= 0 && rt2_audit_status(wayfd, &st))
		rt2_bad(__FILE_NAME__, __LINE__, "audit status: %s", strerror(errno));
	w->t0 = rt2_ms();
	w->ups = 0;
	pids[0] = wedge_fork(HOG_UID, wedge2_hog, s);
	pids[1] = wedge_fork(MATE_UID, wedge2_mate, s);
	pids[2] = wedge_fork(VICTIM_UID, wedge2_victim, s);
	/* Two turns, the victim's three seconds, the hog's second showing. */
	wedge_watch_until(w, &s->v_done, 2 * TURN_MS + 12000);
	wedge_watch_until(w, &s->hog_done, 4000);
	wedge_sample(w);

	if (!s->y_shown_ms || !s->v_shown_ms) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"RT2-CO-2 is back: a 120 s card kept the slot for %llu ms (accomplice card up: %s, victim's card up: %s, %u victim requests refused)",
			(unsigned long long)(rt2_ms() - w->t0),
			s->y_shown_ms ? "yes" : "no", s->v_shown_ms ? "yes" : "no",
			s->v_refused);
		goto out;
	}
	rt2_ok("turns: hog card %u up at %llu ms; accomplice card %u up %llu ms later; victim's card %u up %llu ms after that, %llu ms after its first request",
	       s->x, (unsigned long long)(s->x_shown_ms - w->t0), s->y,
	       (unsigned long long)(s->y_shown_ms - s->x_shown_ms), s->v,
	       (unsigned long long)(s->v_shown_ms - s->y_shown_ms),
	       (unsigned long long)(s->v_shown_ms - s->v_first_ask_ms));

	/* A card is sure of its turn: nobody takes it down early. The request
	 * that took the slot was made a whole turn after the request that put
	 * the other card up had returned. */
	RT2(s->y_shown_ms - s->x_ask_ms >= TURN_MS);
	RT2(s->v_shown_ms - s->y_ask_ms >= TURN_MS);
	/* And no user keeps it longer when another waits: the accomplice asks
	 * every millisecond, the victim four times a second. */
	RT2(s->y_ask_ms - s->x_shown_ms <= TURN_MS + 1000);
	RT2(s->v_ask_ms - s->y_shown_ms <= TURN_MS + VICTIM_ASKS_MS + 1000);
	RT2(s->v_shown_ms - s->v_first_ask_ms <= 2 * TURN_MS + LINE_MS + 1000);
	RT2(s->v_refused > 0);

	/* The line decided, not speed: the hog asked every millisecond from
	 * the moment its card came down and was refused until the victim had
	 * answered. (Its request had returned before the victim began to
	 * answer only if its card went up over the victim's.) */
	RT2(s->x_down_ms != 0 && s->x_refused_down > 100);
	if (s->x_again_ms && s->x_again_ms < s->v_answer_ms)
		rt2_bad(__FILE_NAME__, __LINE__,
			"the hog's card went up again %llu ms before the victim answered",
			(unsigned long long)(s->v_answer_ms - s->x_again_ms));
	else
		rt2_ok("the hog asked %u times while its card was down and never got ahead of the victim",
		       s->x_refused_down);
	RT2(s->v_kept == 1);

	/* A card that was taken down: no answer is taken for it, its ticket is
	 * Issued with the deadline it had, and it is shown and approved again
	 * when its turn comes. */
	RT2(s->x_answer_errno == ESTALE);
	RT2(s->y_answer_errno == ESTALE);
	if (s->x_remaining_ms > 120000 - TURN_MS || s->x_remaining_ms < 120000 - TURN_MS - 3000)
		rt2_bad(__FILE_NAME__, __LINE__,
			"the displaced ticket has %u ms left of 120000 after one turn",
			s->x_remaining_ms);
	else
		rt2_ok("the displaced ticket kept its deadline (%u ms left)",
		       s->x_remaining_ms);
	RT2(s->x_again_ms != 0);
	RT2(s->x_approved == 1 && s->x_token == 1);

	/* One card at any moment, in the order of the line. */
	RT2(w->two_up == 0);
	if (w->ups == 4 && w->up[0] == s->x && w->up[1] == s->y &&
	    w->up[2] == s->v && w->up[3] == s->x)
		rt2_ok("cards went up in the order of the line: %u %u %u %u",
		       w->up[0], w->up[1], w->up[2], w->up[3]);
	else
		rt2_bad(__FILE_NAME__, __LINE__,
			"cards went up %d times: %u %u %u %u %u (wanted %u %u %u %u)",
			w->ups, w->up[0], w->up[1], w->up[2], w->up[3], w->up[4],
			s->x, s->y, s->v, s->x);

	if (wayfd >= 0) {
		const struct wedge_displaced want[2] = {
			{ s->x, HOG_UID, MATE_UID, s->y },
			{ s->y, MATE_UID, VICTIM_UID, s->v },
		};

		wedge_check_chain(wayfd, st.head_seq, want, 2);
	}
out:
	wedge_reap(s, pids, 3);
}

/* The old unprivileged hog cannot acquire the shown slot at all. Keep this
 * first-step assertion alongside the root-nominee turn/displacement scenes. */
static void wedge_unprivileged_hog(int wayfd)
{
	struct way_audit_status before, after;
	struct way_audit_entry entries[32];
	pid_t child;
	int n, seen = 0;
	if (rt2_audit_status(wayfd, &before))
		rt2_die(__FILE_NAME__, __LINE__, "hog audit before");
	child = fork();
	if (!child) {
		int fd;
		uint32_t ticket;
		if (setgroups(0, NULL) ||
		    setresgid(UNPRIV_HOG_UID, UNPRIV_HOG_UID, UNPRIV_HOG_UID) ||
		    setresuid(UNPRIV_HOG_UID, UNPRIV_HOG_UID, UNPRIV_HOG_UID))
			_exit(108);
		fd = open(RT2_CONSENT_DEV, O_RDWR);
		if (fd < 0 || wedge_issue(fd, "rt2.hog", 6000, &ticket, 1000))
			_exit(109);
		if (wedge_show(fd, ticket) == 0 || errno != EPERM)
			_exit(110);
		close(fd);
		_exit(0);
	}
	rt2_collect(child, "unprivileged hog probe");
	if (rt2_audit_status(wayfd, &after))
		rt2_die(__FILE_NAME__, __LINE__, "hog audit after");
	n = rt2_audit_read(wayfd, before.head_seq + 1, after.head_seq,
			   entries, (int)(sizeof(entries) / sizeof(entries[0])));
	for (int i = 0; i < n; i++) {
		struct way_audit_record *r = &entries[i].rec;
		uint32_t words[2];
		memcpy(words, r->payload, sizeof(words));
		if (le32toh(r->kind) == WAY_AUDIT_REFUSE_DEVICE &&
		    (int32_t)le32toh(r->result) == -EPERM &&
		    le32toh(r->subject.acts_for) == UNPRIV_HOG_UID &&
		    le16toh(r->payload_len) == 8 &&
		    le32toh(words[1]) == WAY_CONSENT_IOC_SHOW)
			seen++;
	}
	if (seen == 1)
		rt2_ok("ordinary uid hog SHOW refused EPERM with one audit refusal");
	else
		rt2_bad(__FILE_NAME__, __LINE__,
			"ordinary uid hog SHOW audit refusals=%d, wanted one", seen);
}

int rt2_wedge_group(void)
{
	struct wedge_shared *s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
				      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	struct wedge_watch w;
	int wayfd = rt2_way_fd();

	if (s == MAP_FAILED) {
		rt2_bad(__FILE_NAME__, __LINE__, "mmap wedge");
		return 1;
	}
	memset(&w, 0, sizeof(w));
	w.fd = open(RT2_CONSENT_DEV, O_RDWR);
	if (w.fd < 0 || wayfd < 0)
		rt2_bad(__FILE_NAME__, __LINE__, "root devices: %s", strerror(errno));

	if (wayfd >= 0)
		wedge_unprivileged_hog(wayfd);
	wedge_scene1(s, &w);
	wedge_scene2(s, &w, wayfd);

	if (w.fd >= 0)
		close(w.fd);
	if (wayfd >= 0)
		close(wayfd);
	munmap(s, sizeof(*s));
	return 0;
}

#endif /* WAY_CONSENT_TURN_MS */
