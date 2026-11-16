/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Attacks on the consent interface after the wave-9/10 fixes.
 *
 * oracle: every ioctl that names a ticket must answer a foreign live ticket
 * and a missing one identically (RT-6), from three kinds of stranger, and
 * the two REFUSE_DEVICE records must be indistinguishable except for their
 * time and sequence number.
 *
 * wedge: the state machine allows exactly one shown card at a time, globally.
 * A waiting ticket is shown by a presenter of the requester's session, and
 * nothing in the kernel limits how long one principal may keep that single
 * slot. One unprivileged user holding it forever denies every other user a
 * card; that is judged here as an open finding, with the presenter of a
 * second user blocked as the evidence.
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

/* Which ops this stranger may run without changing the ticket: the same-uid
 * stranger is a presenter of its own session (read/show/answer are its job),
 * so only the requester-bound ops are judged for it. */
static int oracle_ops_for(int kind)
{
	return kind == 0 ? (1 << OP_POLL) | (1 << OP_WITHDRAW) |
			   (1 << OP_REDEEM_SELF) | (1 << OP_REDEEM_OWNFD)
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
		{ "other-uid agent (kept PRESENT/REDEEM)", 1, OTHER_UID, OTHER_GID, 1 },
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
		if (strangers[s].agent) {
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
			if (out->err[op][0] == ENOENT && out->err[op][1] == ENOENT) {
				rt2_ok("%s: %s foreign=ENOENT missing=ENOENT",
				       strangers[s].name, op_name[op]);
				expected += 2;
			} else if (strangers[s].kind == 0 &&
				   (op == OP_READ || op == OP_SHOW ||
				    op == OP_ANSWER)) {
				/* The same-uid stranger is the session's own
				 * presenter: the kernel lets it read its own
				 * session's tickets by design. */
				rt2_ok("%s: %s foreign=%d missing=%d (session presenter)",
				       strangers[s].name, op_name[op],
				       out->err[op][0], out->err[op][1]);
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
		rt2_ok("go pipe write failed: %s", strerror(errno));
	waitpid(requester, NULL, 0);
	close(go_pipe[0]);
	close(go_pipe[1]);
	close(wayfd);
	return 0;
}

/* ---------- wedge ----------
 *
 * Time-driven, no pipes: every child knows the plan below and the parent
 * only sleeps. All results are printed by the child that observes them.
 *
 *   t=0.3  attacker (uid A) issues ticket1, ttl 6 s, keeps the file open
 *   t=1.0  attacker's second process (same uid, the session presenter the
 *          kernel interface allows) shows ticket1: the one global slot
 *   t=0.4  victim (uid B) issues its own ticket, ttl 30 s
 *   t=1.8  victim show -> EBUSY expected; t=2.2 the root presenter show of
 *          the victim's ticket -> EBUSY expected (the privileged path too)
 *   t=7.4  ticket1 has expired: victim show works, victim withdraws it
 *   t=7.6  victim issues a second ticket; t=7.5 attacker issues ticket2
 *   t=8.3  attacker shows ticket2; t=9.0 victim show -> EBUSY again
 */

struct wedge_shared {
	uint32_t attacker_ticket[2];
	uint32_t victim_ticket[2];
	volatile int attacker_issued[2];
	volatile int victim_issued[2];
	/* The round-2 handshake: clocks in a loaded guest drift, flags do not. */
	volatile int victim_round2_ready; /* victim withdrew #1 and issued #2 */
	volatile int attacker_shown2;     /* the attacker holds the slot again */
};

static int wedge_show(int fd, uint32_t ticket)
{
	struct way_consent_ref ref;

	memset(&ref, 0, sizeof(ref));
	ref.ticket = ticket;
	return ioctl(fd, WAY_CONSENT_IOC_SHOW, &ref);
}

static int wedge_attacker_requester(void *arg)
{
	struct wedge_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	struct way_consent_issue issue;
	uint64_t t0 = rt2_ms();
	const unsigned at_ms[2] = { 300, 7500 };

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "attacker open consent");
	for (int round = 0; round < 2; round++) {
		while (rt2_ms() - t0 < at_ms[round])
			rt2_sleep_ms(20);
		memset(&issue, 0, sizeof(issue));
		memcpy(issue.request.verb, "rt2.wedge", 9);
		issue.request.risk = 1;
		issue.request.nargs = 0;
		issue.ttl_ms = 6000;
		errno = 0;
		if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &issue) < 0) {
			rt2_bad(__FILE_NAME__, __LINE__, "attacker issue %d: %s",
				round + 1, strerror(errno));
			break;
		}
		s->attacker_ticket[round] = issue.ticket;
		s->attacker_issued[round] = 1;
		printf("WAY-RT2 ok wedge attacker ticket%d=%u\n", round + 1,
		       issue.ticket);
	}
	/* Keep the issuing file open past the second ticket's life. */
	rt2_sleep_ms(12000);
	close(fd);
	return 0;
}

static int wedge_attacker_presenter(void *arg)
{
	struct wedge_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	uint64_t t0 = rt2_ms();
	const unsigned start_ms[2] = { 1000, 0 };

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "presenter open consent");
	for (int round = 0; round < 2; round++) {
		uint64_t give_up = t0 + (round ? 30000 : 8000);
		int shown = 0;

		if (!round) {
			while (rt2_ms() - t0 < start_ms[round])
				rt2_sleep_ms(20);
		} else {
			/* Wait for the victim's free window to be over, then
			 * take the slot back before it does. */
			while (!s->victim_round2_ready && rt2_ms() < give_up)
				rt2_sleep_ms(20);
			while (!s->attacker_issued[1] && rt2_ms() < give_up)
				rt2_sleep_ms(20);
			rt2_sleep_ms(300);
		}
		while (rt2_ms() < give_up) {
			if (!s->attacker_issued[round]) {
				rt2_sleep_ms(20);
				continue;
			}
			errno = 0;
			if (wedge_show(fd, s->attacker_ticket[round]) == 0) {
				shown = 1;
				break;
			}
			if (errno == ESTALE) /* already expired: too late */
				break;
			{
				static int noshow;

				if (noshow++ < 3)
					printf("WAY-RT2 ok attacker show ticket%d at %llu ms errno %d (%s)\n",
					       round + 1,
					       (unsigned long long)(rt2_ms() - t0),
					       errno, strerror(errno));
			}
			rt2_sleep_ms(50);
		}
		if (shown) {
			printf("WAY-RT2 ok attacker showed ticket%d=%u at %llu ms (the global slot is held)\n",
			       round + 1, s->attacker_ticket[round],
			       (unsigned long long)(rt2_ms() - t0));
			if (round)
				s->attacker_shown2 = 1;
		} else {
			struct way_consent_list list;

			memset(&list, 0, sizeof(list));
			if (ioctl(fd, WAY_CONSENT_IOC_LIST, &list) == 0)
				for (uint32_t i = 0; i < list.count && i < 8; i++)
					printf("WAY-RT2 ok presenter list: ticket %u state %u\n",
					       list.entries[i].ticket,
					       list.entries[i].state);
			rt2_bad(__FILE_NAME__, __LINE__,
				"attacker could not show ticket %d (errno %d)",
				round + 1, errno);
		}
	}
	close(fd);
	return 0;
}

static int wedge_victim(void *arg)
{
	struct wedge_shared *s = arg;
	int fd = open(RT2_CONSENT_DEV, O_RDWR);
	struct way_consent_issue issue;

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "victim open consent");
	memset(&issue, 0, sizeof(issue));
	memcpy(issue.request.verb, "rt2.victim", 10);
	issue.request.risk = 1;
	issue.request.nargs = 0;
	issue.ttl_ms = 30000;
	while (rt2_ms() < 400)
		rt2_sleep_ms(20);
	if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &issue) < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "victim issue 1: %s",
			strerror(errno));
		return 1;
	}
	s->victim_ticket[0] = issue.ticket;
	s->victim_issued[0] = 1;

	/* The attacker's first card has been up since t~1. */
	rt2_sleep_ms(1400);
	errno = 0;
	if (wedge_show(fd, s->victim_ticket[0]) == 0) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"victim show worked while the attacker held the slot");
	} else if (errno == EBUSY) {
		rt2_ok("victim show refused EBUSY under the first wedge");
	} else {
		rt2_bad(__FILE_NAME__, __LINE__, "victim show 1: %s",
			strerror(errno));
	}
	/* t~7.4: the attacker's first ticket has expired. */
	rt2_sleep_ms(5600);
	errno = 0;
	if (wedge_show(fd, s->victim_ticket[0]) == 0) {
		struct way_consent_ref ref;

		rt2_ok("victim show worked once the slot freed");
		memset(&ref, 0, sizeof(ref));
		ref.ticket = s->victim_ticket[0];
		errno = 0;
		if (ioctl(fd, WAY_CONSENT_IOC_WITHDRAW, &ref) < 0)
			rt2_ok("victim withdraw 1: %s (deadline will fix it)",
			       strerror(errno));
	} else {
		rt2_bad(__FILE_NAME__, __LINE__, "victim show after expiry: %s",
			strerror(errno));
	}
	/* A second ticket of our own, then the attacker wedges again. */
	memset(&issue, 0, sizeof(issue));
	memcpy(issue.request.verb, "rt2.victim", 10);
	issue.request.risk = 1;
	issue.request.nargs = 0;
	issue.ttl_ms = 30000;
	if (ioctl(fd, WAY_CONSENT_IOC_ISSUE, &issue) < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "victim issue 2: %s",
			strerror(errno));
		return 1;
	}
	s->victim_ticket[1] = issue.ticket;
	s->victim_issued[1] = 1;
	s->victim_round2_ready = 1;
	/* The attacker takes the slot back; the handshake says when. */
	{
		uint64_t give_up = rt2_ms() + 20000;

		while (!s->attacker_shown2 && rt2_ms() < give_up)
			rt2_sleep_ms(20);
	}
	if (!s->attacker_shown2) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"the attacker never wedged the slot a second time");
		return 1;
	}
	errno = 0;
	if (wedge_show(fd, s->victim_ticket[1]) == 0) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"victim show worked under the second wedge");
	} else if (errno == EBUSY) {
		rt2_ok("victim show refused EBUSY under the second wedge");
		rt2_open("RT2-CO-2",
			 "one unprivileged principal holds the single global shown-card slot (6 s tickets, re-issued inside its 3/min budget) and every other user's card is refused EBUSY, the root presenter's included; nothing bounds how long this can continue");
	} else {
		rt2_bad(__FILE_NAME__, __LINE__, "victim show 2: %s",
			strerror(errno));
	}
	rt2_sleep_ms(6000);
	close(fd);
	return 0;
}

int rt2_wedge_group(void)
{
	struct wedge_shared *s = mmap(NULL, sizeof(*s), PROT_READ | PROT_WRITE,
				      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	pid_t attacker_req, attacker_show, victim;
	int root_consent;

	if (s == MAP_FAILED) {
		rt2_bad(__FILE_NAME__, __LINE__, "mmap wedge");
		return 1;
	}
	memset(s, 0, sizeof(*s));

	attacker_req = fork();
	if (!attacker_req) {
		alarm(120);
		if (setgroups(0, NULL) || setresgid(1730, 1730, 1730) ||
		    setresuid(1730, 1730, 1730))
			_exit(108);
		_exit(wedge_attacker_requester(s));
	}
	attacker_show = fork();
	if (!attacker_show) {
		alarm(120);
		if (setgroups(0, NULL) || setresgid(1730, 1730, 1730) ||
		    setresuid(1730, 1730, 1730))
			_exit(108);
		_exit(wedge_attacker_presenter(s));
	}
	victim = fork();
	if (!victim) {
		alarm(120);
		if (setgroups(0, NULL) || setresgid(1731, 1731, 1731) ||
		    setresuid(1731, 1731, 1731))
			_exit(108);
		_exit(wedge_victim(s));
	}

	/* The privileged presenter's view: it may show across users, and while
	 * the attacker's card is up even that is refused.  While the second
	 * wedge forms, root also samples LIST (it sees every uid's tickets)
	 * so the report can say what held the slot and when. */
	root_consent = open(RT2_CONSENT_DEV, O_RDWR);
	while (!s->victim_issued[0])
		rt2_sleep_ms(20);
	rt2_sleep_ms(1800);
	errno = 0;
	if (root_consent >= 0 && wedge_show(root_consent, s->victim_ticket[0]) == 0)
		rt2_ok("root presenter showed the victim's card (no wedge active)");
	else if (errno == EBUSY)
		rt2_ok("root presenter show also refused EBUSY under the wedge");
	else
		rt2_bad(__FILE_NAME__, __LINE__, "root presenter show: %s",
			strerror(errno));
	{
		uint64_t t0 = rt2_ms();
		uint32_t last = 0;

		while (rt2_ms() - t0 < 25000) {
			struct way_consent_list list;

			memset(&list, 0, sizeof(list));
			if (root_consent >= 0 &&
			    ioctl(root_consent, WAY_CONSENT_IOC_LIST, &list) == 0) {
				uint32_t now = 0;

				for (uint32_t i = 0; i < list.count && i < 8; i++)
					now |= list.entries[i].state << (4 * i);
				if (now != last) {
					printf("WAY-RT2 ok root list at %llu ms: ",
					       (unsigned long long)(rt2_ms() - t0));
					for (uint32_t i = 0; i < list.count && i < 8; i++)
						printf("%u=%u ", list.entries[i].ticket,
						       list.entries[i].state);
					putchar('\n');
					last = now;
				}
			}
			rt2_sleep_ms(50);
		}
	}

	waitpid(attacker_req, NULL, 0);
	waitpid(attacker_show, NULL, 0);
	waitpid(victim, NULL, 0);
	if (root_consent >= 0)
		close(root_consent);
	return 0;
}
