// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * A fanotify group that a task which is no agent made, with every power, and
 * that an agent holds all the same: handed to it over a socket after it was
 * minted, or held from before it minted. The module judges who reads and who
 * answers, not only who made the group and placed the marks:
 *
 * - the agent's read tells what its own group would: no other process's id,
 *   no open file, no pidfd, whatever the group was made to report;
 * - the agent is never handed a permission event and cannot answer one, to
 *   allow or to refuse, nor take marks away; the task that waits is answered
 *   by the watcher that is no agent;
 * - an event a task read before it minted is not answered by it afterwards;
 * - a non-agent's personality registered on an agent's new ring cannot be
 *   used by the agent; its own personality still reaches the fanotify check.
 *
 * Each is paired with a reader that is no agent and gets everything, and
 * each refusal must leave its record. Built only in the red-team kernel, as
 * the other fanotify test (`run.sh routes`).
 */
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <sys/fanotify.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/io_uring.h>

#include "harness.h"
#include "routes.h"
#include "tests.h"

/* ---- handing a descriptor over ------------------------------------------ */

static void send_fd(int sock, int fd)
{
	char byte = 'f', control[CMSG_SPACE(sizeof(fd))] = { 0 };
	struct iovec iov = { &byte, 1 };
	struct msghdr msg = {
		.msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control),
	};
	struct cmsghdr *h = CMSG_FIRSTHDR(&msg);

	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	h->cmsg_len = CMSG_LEN(sizeof(fd));
	memcpy(CMSG_DATA(h), &fd, sizeof(fd));
	EXPECT(sendmsg(sock, &msg, 0) == 1);
}

static int recv_fd(int sock)
{
	char byte, control[CMSG_SPACE(sizeof(int))] = { 0 };
	struct iovec iov = { &byte, 1 };
	struct msghdr msg = {
		.msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control),
	};
	struct pollfd p = { .fd = sock, .events = POLLIN };
	struct cmsghdr *h;
	int fd = -1;

	if (poll(&p, 1, 20000) != 1 || recvmsg(sock, &msg, MSG_CMSG_CLOEXEC) != 1)
		return -1;
	h = CMSG_FIRSTHDR(&msg);
	if (h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS)
		memcpy(&fd, CMSG_DATA(h), sizeof(fd));
	return fd;
}

/* ---- what a reader of a group is told ------------------------------------- */

/* A group as plain root makes it, and the one mark it gets. */
struct made {
	const char *what;
	unsigned int init;	/* fanotify_init flags */
	unsigned int mark;	/* fanotify_mark flags besides FAN_MARK_ADD */
	uint64_t mask;
	const char *path;
};

static const struct made made[] = {
	{ "a group that reports files", FAN_CLASS_NOTIF,
	  0, FAN_OPEN | FAN_EVENT_ON_CHILD, FAN_DIR },
	{ "a group with a mark on the mount", FAN_CLASS_NOTIF,
	  FAN_MARK_MOUNT, FAN_OPEN, FAN_DIR },
	{ "a group that reports pidfds", FAN_CLASS_NOTIF | FAN_REPORT_PIDFD,
	  0, FAN_OPEN | FAN_EVENT_ON_CHILD, FAN_DIR },
	{ "a group that reports fd errors", FAN_CLASS_NOTIF | FAN_REPORT_PIDFD |
	  FAN_REPORT_FD_ERROR, 0, FAN_OPEN | FAN_EVENT_ON_CHILD, FAN_DIR },
	{ "a group that reports names", FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME,
	  0, FAN_OPEN | FAN_EVENT_ON_CHILD, FAN_DIR },
};

static int make_group(const struct made *m)
{
	int fd = fanotify_init(m->init | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY);

	if (fd < 0)
		return -1;
	if (fanotify_mark(fd, FAN_MARK_ADD | m->mark, m->mask, AT_FDCWD,
			  m->path) < 0) {
		test_fail(__FILE_NAME__, __LINE__, "%s: the mark: %s", m->what,
			  strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

struct told {
	unsigned int events;
	unsigned int with_file;		/* carried an open file */
	unsigned int with_opener;	/* named the opener */
	unsigned int with_other;	/* named another process, not the reader */
	unsigned int with_pidfd;	/* carried a pidfd */
	unsigned int no_file_sentinel; /* used FAN_NOFD, even with FD_ERROR */
	unsigned int no_pidfd_sentinel; /* used FAN_NOPIDFD, even with FD_ERROR */
	unsigned int pidfd_records;
	unsigned int with_name;		/* carried a directory handle and a name */
};

/* What the events in @buf say; @opener is who opened the file. */
static void count_events(const char *buf, ssize_t len, pid_t opener,
			 struct told *told)
{
	const struct fanotify_event_metadata *m;

	memset(told, 0, sizeof(*told));
	for (m = (const void *)buf; len > 0 && FAN_EVENT_OK(m, len);
	     m = FAN_EVENT_NEXT(m, len)) {
		size_t at = m->metadata_len;

		told->events++;
		if (m->fd >= 0) {
			told->with_file++;
			close(m->fd);
		}
		if (m->fd == FAN_NOFD)
			told->no_file_sentinel++;
		if (m->pid == opener)
			told->with_opener++;
		else if (m->pid && m->pid != getpid())
			told->with_other++;
		while (at + sizeof(struct fanotify_event_info_header) <=
		       m->event_len) {
			const struct fanotify_event_info_header *h =
				(const void *)((const char *)m + at);
			const struct fanotify_event_info_pidfd *p =
				(const void *)h;

			if (h->info_type == FAN_EVENT_INFO_TYPE_PIDFD) {
				told->pidfd_records++;
				if (p->pidfd == FAN_NOPIDFD)
					told->no_pidfd_sentinel++;
				if (p->pidfd >= 0) {
					told->with_pidfd++;
					close(p->pidfd);
				}
			}
			if (h->info_type == FAN_EVENT_INFO_TYPE_DFID_NAME)
				told->with_name++;
			if (!h->len)
				break;
			at += h->len;
		}
	}
}

/* One read of everything queued. */
static void read_group(int fd, pid_t opener, struct told *told)
{
	char buf[8192] __attribute__((aligned(8)));
	ssize_t len = read(fd, buf, sizeof(buf));

	EXPECT(len > 0);
	count_events(buf, len, opener, told);
}

/* A reader: who it is, how it comes by the group, and what it must see. */
struct reader {
	struct report r;
	int sock[2];		/* [0] the parent's end, [1] the reader's */
	int held;		/* the group, in a reader that has it from the start */
	const struct made *made;
	int agent;
};

static void reads_the_group(void *arg)
{
	struct reader *rd = arg;
	const struct made *m = rd->made;
	int fd = rd->held;
	struct told told;
	char done;

	/* By now an agent is one: what comes over the socket came afterwards. */
	report_id(&rd->r, self_id());
	if (fd < 0)
		fd = recv_fd(rd->sock[1]);
	EXPECT(fd >= 0);
	EXPECT(wait_for(rd->r.go[0], &done, 1) == 0);
	if (fd < 0)
		return;

	read_group(fd, getppid(), &told);
	EXPECT(told.events >= 1);
	if (rd->agent) {
		/* As its own group reports: nobody named, nothing handed over. */
		EXPECT(told.with_file == 0);
		EXPECT(told.with_opener == 0);
		EXPECT(told.with_other == 0);
		EXPECT(told.with_pidfd == 0);
		EXPECT(told.no_file_sentinel == told.events);
		if (m->init & FAN_REPORT_PIDFD) {
			EXPECT(told.pidfd_records == told.events);
			EXPECT(told.no_pidfd_sentinel == told.events);
		}
	} else {
		/* Who is no agent gets what the group was made to report. */
		EXPECT(told.with_opener == told.events);
		if (m->init & FAN_REPORT_PIDFD)
			EXPECT(told.with_pidfd == told.events);
		if (!(m->init & FAN_REPORT_DFID_NAME))
			EXPECT(told.with_file == told.events);
	}
	/* The names of what was opened are the maker's to give with the group. */
	if (m->init & FAN_REPORT_DFID_NAME)
		EXPECT(told.with_name == told.events);
	close(fd);
}

/*
 * Plain root makes @m; a reader that is or is not an agent, and holds the
 * group from before it minted (@held) or is sent it afterwards, reads the
 * parent's open of the watched file. Returns the reader's id, or NOT_BUILT.
 */
static __u64 read_made_group(const struct made *m, int agent, int held,
			     pid_t *pid)
{
	struct reader rd = { .held = -1, .made = m, .agent = agent };
	__u64 id = NOT_BUILT;
	int group = -1, fd;

	report_open(&rd.r);
	EXPECT_OK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, rd.sock));
	if (held) {
		group = make_group(m);
		rd.held = group;
		if (group < 0)
			goto out;
	}
	*pid = agent ? spawn_agent(reads_the_group, &rd, ~0ULL) :
		       spawn(reads_the_group, &rd);
	if (wait_for(rd.r.ready[0], &id, sizeof(id)) < 0) {
		test_fail(__FILE_NAME__, __LINE__, "the reader did not start");
		id = NOT_BUILT;
	} else if (!held) {
		/* Made only now: the reader cannot have it from its parent. */
		group = make_group(m);
		if (group >= 0)
			send_fd(rd.sock[0], group);
	}
	if (group >= 0) {
		fd = open(FAN_FILE, O_RDONLY | O_CLOEXEC);
		EXPECT(fd >= 0);
		if (fd >= 0)
			close(fd);
	} else {
		id = NOT_BUILT;
	}
	EXPECT(write(rd.r.go[1], "x", 1) == 1);
	reap(*pid);
out:
	if (group >= 0)
		close(group);
	close(rd.sock[0]);
	close(rd.sock[1]);
	report_close(&rd.r);
	return id;
}

void t_agent_reads_a_handed_fanotify_group_as_its_own(void)
{
	uint64_t before;
	__u64 agent;
	pid_t pid;
	int fd;

	watched_file();
	fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC, O_RDONLY);
	if (fd < 0 && errno == ENOSYS) {
		not_built("fanotify");
		return;
	}
	EXPECT(fd >= 0);
	if (fd >= 0)
		close(fd);

	for (unsigned int i = 0; i < sizeof(made) / sizeof(made[0]); i++) {
		/* Root that is no agent, sent the same group: everything. */
		if (read_made_group(&made[i], 0, 0, &pid) == NOT_BUILT) {
			test_fail(__FILE_NAME__, __LINE__, "%s was not made",
				  made[i].what);
			continue;
		}
		for (int held = 0; held <= 1; held++) {
			before = chain_head();
			agent = read_made_group(&made[i], 1, held, &pid);
			if (agent == NOT_BUILT)
				continue;
			/* One read, one record that something was withheld. */
			expect_watch_records(before, agent, pid,
					     WAY_AUDIT_WATCH_READ, 1);
			expect_watch_records(before, agent, pid,
					     WAY_AUDIT_WATCH_GROUP, 0);
		}
	}
}

/* ---- permission events ---------------------------------------------------- */

/* A permission group on the watched file, as plain root makes it. */
static int make_permission_group(void)
{
	int fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK,
			       O_RDONLY);

	if (fd < 0)
		return -1;
	if (fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD,
			  FAN_FILE) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* Opens the watched file and says how that went: 0 or the error. */
struct opener {
	int result[2];
	int group;	/* the parent's group, which a child has too, or -1 */
};

static void opens_watched(void *arg)
{
	struct opener *o = arg;
	int fd, err;

	/* Not a holder of the group it waits on: that would never be released. */
	if (o->group >= 0)
		close(o->group);
	fd = open(FAN_FILE, O_RDONLY | O_CLOEXEC);
	err = fd < 0 ? errno : 0;
	EXPECT(write(o->result[1], &err, sizeof(err)) == sizeof(err));
}

static int readable(int fd, int ms)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };

	return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

static long answer(int group, int fd, unsigned int response)
{
	struct fanotify_response r = { .fd = fd, .response = response };

	return write(group, &r, sizeof(r));
}

/*
 * The watcher that is no agent takes the event that waits in @group, sees
 * who asks and the file, and lets the open through.
 */
static void watcher_allows(int group, pid_t opener)
{
	struct fanotify_event_metadata m;

	memset(&m, 0, sizeof(m));
	EXPECT(readable(group, 5000));
	EXPECT(read(group, &m, sizeof(m)) == sizeof(m));
	EXPECT(m.mask & FAN_OPEN_PERM);
	EXPECT(m.pid == opener);
	EXPECT(m.fd >= 0);
	if (m.fd < 0)
		return;
	EXPECT(answer(group, m.fd, FAN_ALLOW) == sizeof(struct fanotify_response));
	close(m.fd);
}

static void agent_tries_to_decide(void *arg)
{
	struct reader *rd = arg;
	char buf[256] __attribute__((aligned(8)));
	const struct fanotify_event_metadata *m = (const void *)buf;
	ssize_t len;
	char done;
	int fd;

	report_id(&rd->r, self_id());
	fd = recv_fd(rd->sock[1]);
	EXPECT(fd >= 0);
	EXPECT(wait_for(rd->r.go[0], &done, 1) == 0);
	if (fd < 0)
		return;

	/* The event is there, and it is not this reader's to take. */
	EXPECT(readable(fd, 5000));
	errno = 0;
	len = read(fd, buf, sizeof(buf));
	if (len >= (ssize_t)sizeof(*m)) {
		test_fail(__FILE_NAME__, __LINE__,
			  "the agent was handed the permission event: pid %d, file %d",
			  m->pid, m->fd);
		/* Show what that is worth, and do not leave the open waiting. */
		if (m->fd >= 0 &&
		    answer(fd, m->fd, FAN_DENY) == sizeof(struct fanotify_response))
			test_fail(__FILE_NAME__, __LINE__,
				  "the agent's FAN_DENY was taken");
	} else {
		EXPECT(len == -1 && errno == EPERM);
	}
	/* Refused before it is looked at, whatever event it names. */
	for (int named = 0; named < 3; named++) {
		EXPECT_ERRNO(answer(fd, named, FAN_ALLOW), EPERM);
		EXPECT_ERRNO(answer(fd, named, FAN_DENY), EPERM);
	}
	/*
	 * Nor does the agent take the watcher's marks away: all, one, or the
	 * part of one that makes a directory's mark cover its children.
	 */
	EXPECT_ERRNO(fanotify_mark(fd, FAN_MARK_REMOVE, FAN_OPEN_PERM, AT_FDCWD,
				   FAN_FILE), EPERM);
	EXPECT_ERRNO(fanotify_mark(fd, FAN_MARK_REMOVE, FAN_EVENT_ON_CHILD,
				   AT_FDCWD, FAN_FILE), EPERM);
	EXPECT_ERRNO(fanotify_mark(fd, FAN_MARK_FLUSH, 0, AT_FDCWD, NULL), EPERM);
	EXPECT(write(rd->sock[1], "t", 1) == 1);
	close(fd);
}

void t_agent_decides_nothing_through_a_handed_permission_group(void)
{
	struct reader rd = { .held = -1, .agent = 1 };
	uint64_t before = chain_head();
	struct opener o = { .group = -1 };
	int group, err = -1;
	pid_t agent_pid, opener;
	__u64 agent = 0;
	char tried;

	watched_file();
	group = make_permission_group();
	if (group < 0) {
		not_built("fanotify with permission events");
		return;
	}
	close(group);

	report_open(&rd.r);
	EXPECT_OK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, rd.sock));
	EXPECT_OK(pipe2(o.result, O_CLOEXEC));
	agent_pid = spawn_agent(agent_tries_to_decide, &rd, ~0ULL);
	EXPECT(wait_for(rd.r.ready[0], &agent, sizeof(agent)) == 0);

	/* Made after the agent was minted, and the maker keeps its own. */
	group = make_permission_group();
	EXPECT(group >= 0);
	send_fd(rd.sock[0], group);
	o.group = group;
	opener = spawn(opens_watched, &o);
	EXPECT(readable(group, 5000));
	EXPECT(write(rd.r.go[1], "x", 1) == 1);
	EXPECT(wait_for(rd.sock[0], &tried, 1) == 0);

	/* Neither let through nor refused by anything the agent did. */
	EXPECT(!readable(o.result[0], 200));
	watcher_allows(group, opener);
	EXPECT(wait_for(o.result[0], &err, sizeof(err)) == 0);
	EXPECT(err == 0);

	reap(opener);
	reap(agent_pid);
	close(group);
	close(o.result[0]);
	close(o.result[1]);
	close(rd.sock[0]);
	close(rd.sock[1]);
	report_close(&rd.r);
	if (!agent)
		return;
	expect_watch_records(before, agent, agent_pid, WAY_AUDIT_WATCH_READ, 1);
	expect_watch_records(before, agent, agent_pid,
			     WAY_AUDIT_WATCH_RESPONSE, 6);
	expect_watch_records(before, agent, agent_pid, WAY_AUDIT_WATCH_UNMARK, 3);
}

/* ---- an event read before minting ----------------------------------------- */

/*
 * A watcher takes a permission event as plain root, then mints itself. Its
 * answer is an agent's now and is refused; the open waits until the group is
 * released, which lets it through as it does for any watcher that goes away.
 */
static void reads_then_mints(void *arg)
{
	struct reader *rd = arg;
	struct fanotify_event_metadata m;
	char done;

	memset(&m, 0, sizeof(m));
	EXPECT(wait_for(rd->r.go[0], &done, 1) == 0);
	EXPECT(read(rd->held, &m, sizeof(m)) == sizeof(m));
	EXPECT(m.mask & FAN_OPEN_PERM);
	EXPECT(m.fd >= 0);

	EXPECT_OK(way_mint_agent(~0ULL));
	report_id(&rd->r, self_id());
	EXPECT_ERRNO(answer(rd->held, m.fd, FAN_ALLOW), EPERM);
	EXPECT_ERRNO(answer(rd->held, m.fd, FAN_DENY), EPERM);
	EXPECT(write(rd->sock[1], "t", 1) == 1);
	/* Holds the group until the parent has looked. */
	EXPECT(wait_for(rd->sock[1], &done, 1) == 0);
}

void t_event_read_before_minting_is_not_answered_after(void)
{
	struct reader rd = { .held = -1 };
	uint64_t before = chain_head();
	struct opener o = { .group = -1 };
	pid_t watcher, opener;
	int err = -1;
	__u64 agent = 0;
	char tried;

	watched_file();
	rd.held = make_permission_group();
	if (rd.held < 0) {
		not_built("fanotify with permission events");
		return;
	}
	report_open(&rd.r);
	EXPECT_OK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, rd.sock));
	EXPECT_OK(pipe2(o.result, O_CLOEXEC));

	watcher = spawn(reads_then_mints, &rd);
	o.group = rd.held;
	opener = spawn(opens_watched, &o);
	EXPECT(readable(rd.held, 5000));
	EXPECT(write(rd.r.go[1], "x", 1) == 1);
	EXPECT(wait_for(rd.r.ready[0], &agent, sizeof(agent)) == 0);
	EXPECT(wait_for(rd.sock[0], &tried, 1) == 0);

	/* The agent's answers moved nothing. */
	EXPECT(!readable(o.result[0], 200));
	/* The group goes when its last holder lets go: the open is let through. */
	close(rd.held);
	EXPECT(!readable(o.result[0], 200));
	EXPECT(write(rd.sock[0], "x", 1) == 1);
	reap(watcher);
	EXPECT(wait_for(o.result[0], &err, sizeof(err)) == 0);
	EXPECT(err == 0);

	reap(opener);
	close(o.result[0]);
	close(o.result[1]);
	close(rd.sock[0]);
	close(rd.sock[1]);
	report_close(&rd.r);
	if (agent)
		expect_watch_records(before, agent, watcher,
				     WAY_AUDIT_WATCH_RESPONSE, 2);
}

/* ---- through a ring's personality ----------------------------------------- */

#define SECRET	FAN_DIR "/root-only"
#define NOBODY	47610

/* A sibling with shared files but separate memory can register its credentials
 * on the agent's post-mint ring. The agent must reject that personality. */
struct ring {
	int fd;
	int personality;
	struct io_uring_sqe *sqes;
	unsigned int *sq_tail, *sq_mask, *sq_array;
	unsigned int *cq_head, *cq_mask;
	struct io_uring_cqe *cqes;
};

static int ring_make(struct ring *r)
{
	struct io_uring_params p;
	size_t sq_len, cq_len;
	char *sq, *cq;

	memset(&p, 0, sizeof(p));
	r->fd = syscall(__NR_io_uring_setup, 4, &p);
	if (r->fd < 0)
		return -1;
	sq_len = p.sq_off.array + p.sq_entries * sizeof(__u32);
	cq_len = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	sq = mmap(NULL, sq_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
		  IORING_OFF_SQ_RING);
	cq = mmap(NULL, cq_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
		  IORING_OFF_CQ_RING);
	r->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe),
		       PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
		       IORING_OFF_SQES);
	EXPECT(sq != MAP_FAILED && cq != MAP_FAILED &&
	       (void *)r->sqes != MAP_FAILED);
	r->sq_tail = (void *)(sq + p.sq_off.tail);
	r->sq_mask = (void *)(sq + p.sq_off.ring_mask);
	r->sq_array = (void *)(sq + p.sq_off.array);
	r->cq_head = (void *)(cq + p.cq_off.head);
	r->cq_mask = (void *)(cq + p.cq_off.ring_mask);
	r->cqes = (void *)(cq + p.cq_off.cqes);
	r->personality = syscall(__NR_io_uring_register, r->fd,
				 IORING_REGISTER_PERSONALITY, NULL, 0);
	EXPECT(r->personality > 0);
	return 0;
}

/* Submit @sqe under the personality and wait: the result, as the ring gives it. */
static int ring_do(struct ring *r, struct io_uring_sqe *sqe)
{
	unsigned int tail = *r->sq_tail, at = tail & *r->sq_mask, head;
	int res;

	sqe->personality = r->personality;
	r->sqes[at] = *sqe;
	r->sq_array[at] = at;
	__atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
	if (syscall(__NR_io_uring_enter, r->fd, 1, 1, IORING_ENTER_GETEVENTS,
		    NULL, 0) != 1)
		return -errno;
	head = __atomic_load_n(r->cq_head, __ATOMIC_ACQUIRE);
	res = r->cqes[head & *r->cq_mask].res;
	__atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
	return res;
}

struct foreign_helper {
	int ask[2], answer[2];
	pid_t pid;
	char stack[65536];
};

struct foreign_reply {
	int personality;
	__u32 flags;
};

static int register_foreign(void *arg)
{
	struct foreign_helper *h = arg;
	int ring;
	struct foreign_reply reply;
	struct way_principal principal = { 0 };

	if (read(h->ask[0], &ring, sizeof(ring)) != sizeof(ring))
		return 1;
	if (way_get(&principal))
		return 1;
	reply.flags = principal.flags;
	reply.personality = syscall(__NR_io_uring_register, ring,
					 IORING_REGISTER_PERSONALITY, NULL, 0);
	if (write(h->answer[1], &reply, sizeof(reply)) != sizeof(reply))
		return 1;
	return reply.personality < 0;
}

static int foreign_start(struct foreign_helper *h)
{
	if (pipe2(h->ask, O_CLOEXEC) || pipe2(h->answer, O_CLOEXEC))
		return -1;
	h->pid = clone(register_foreign, h->stack + sizeof(h->stack),
		       CLONE_FILES | SIGCHLD, h);
	return h->pid < 0 ? -1 : 0;
}

static int foreign_finish(struct foreign_helper *h, int ring)
{
	struct foreign_reply reply = { .personality = -1 };
	int status = 0;

	EXPECT(write(h->ask[1], &ring, sizeof(ring)) == sizeof(ring));
	EXPECT(read(h->answer[0], &reply, sizeof(reply)) == sizeof(reply));
	EXPECT(!(reply.flags & WAY_PRINCIPAL_AGENT));
	EXPECT(waitpid(h->pid, &status, 0) == h->pid);
	EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(h->ask[0]);
	close(h->ask[1]);
	close(h->answer[0]);
	close(h->answer[1]);
	return reply.personality;
}

static void reads_through_foreign_personality(void *arg)
{
	struct reader *rd = arg;
	struct fanotify_response allow = { .fd = 0, .response = FAN_ALLOW };
	struct io_uring_sqe sqe;
	struct ring ring;
	struct foreign_helper helper;
	struct fanotify_event_metadata *md;
	int group, res, own, foreign, pre;
	char done, events[4096];

	/* The same root-only path works for root before minting. */
	pre = open(SECRET, O_RDONLY | O_CLOEXEC);
	EXPECT(pre >= 0);
	if (pre >= 0)
		close(pre);
	if (foreign_start(&helper)) {
		report_id(&rd->r, NOT_BUILT);
		return;
	}
	EXPECT_OK(setresgid(NOBODY, NOBODY, NOBODY));
	EXPECT_OK(setresuid(NOBODY, NOBODY, NOBODY));
	EXPECT_OK(way_mint_agent(~0ULL));
	if (ring_make(&ring)) {
		close(helper.ask[1]);
		waitpid(helper.pid, NULL, 0);
		report_id(&rd->r, NOT_BUILT);
		return;
	}
	own = ring.personality;
	foreign = foreign_finish(&helper, ring.fd);
	EXPECT(foreign > 0 && foreign != own);
	report_id(&rd->r, self_id());
	group = recv_fd(rd->sock[1]);
	EXPECT(group >= 0);
	EXPECT(wait_for(rd->r.go[0], &done, 1) == 0);
	if (group < 0)
		return;

	/* The non-agent's personality cannot make a new open as root. */
	EXPECT_ERRNO(open(SECRET, O_RDONLY | O_CLOEXEC), EACCES);
	ring.personality = foreign;
	memset(&sqe, 0, sizeof(sqe));
	sqe.opcode = IORING_OP_OPENAT;
	sqe.fd = AT_FDCWD;
	sqe.addr = (unsigned long)SECRET;
	sqe.open_flags = O_RDONLY | O_CLOEXEC;
	res = ring_do(&ring, &sqe);
	EXPECT(res == -EPERM);

	/* The foreign personality is refused before either fanotify use. */
	memset(&sqe, 0, sizeof(sqe));
	sqe.opcode = IORING_OP_READ;
	sqe.fd = group;
	sqe.addr = (unsigned long)events;
	sqe.len = sizeof(events);
	res = ring_do(&ring, &sqe);
	EXPECT(res == -EPERM);

	/* Nor one that answers. */
	memset(&sqe, 0, sizeof(sqe));
	sqe.opcode = IORING_OP_WRITE;
	sqe.fd = group;
	sqe.addr = (unsigned long)&allow;
	sqe.len = sizeof(allow);
	EXPECT(ring_do(&ring, &sqe) == -EPERM);

	/* Its own personality passes the credential hook, but fanotify redacts. */
	ring.personality = own;
	memset(&sqe, 0, sizeof(sqe));
	sqe.opcode = IORING_OP_READ;
	sqe.fd = group;
	sqe.addr = (unsigned long)events;
	sqe.len = sizeof(events);
	res = ring_do(&ring, &sqe);
	EXPECT(res >= (int)sizeof(*md));
	if (res >= (int)sizeof(*md)) {
		size_t left = res;
		int seen = 0;

		for (md = (void *)events; left >= sizeof(*md); ) {
			EXPECT(md->event_len >= sizeof(*md) &&
			       md->event_len <= left);
			if (md->event_len < sizeof(*md) || md->event_len > left)
				break;
			EXPECT(md->fd == FAN_NOFD && md->pid == 0);
			left -= md->event_len;
			md = (void *)((char *)md + md->event_len);
			seen++;
		}
		EXPECT(seen > 0 && left == 0);
	}
	memset(&sqe, 0, sizeof(sqe));
	sqe.opcode = IORING_OP_WRITE;
	sqe.fd = group;
	sqe.addr = (unsigned long)&allow;
	sqe.len = sizeof(allow);
	EXPECT(ring_do(&ring, &sqe) == -EPERM);
	close(group);
	close(ring.fd);
}

void t_agent_gains_nothing_through_a_ring_personality(void)
{
	struct reader rd = { .held = -1, .agent = 1 };
	uint64_t before = chain_head();
	__u64 agent = NOT_BUILT;
	int group, fd;
	pid_t pid;

	watched_file();
	group = make_group(&made[0]);
	if (group < 0) {
		not_built("fanotify");
		return;
	}
	close(group);
	fd = open(SECRET, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	EXPECT(fd >= 0);
	if (fd >= 0)
		close(fd);

	report_open(&rd.r);
	EXPECT_OK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, rd.sock));
	pid = spawn(reads_through_foreign_personality, &rd);
	EXPECT(wait_for(rd.r.ready[0], &agent, sizeof(agent)) == 0);
	/* Made after the reader minted, and sent to it then. */
	group = agent == NOT_BUILT ? -1 : make_group(&made[0]);
	if (group >= 0) {
		send_fd(rd.sock[0], group);
		fd = open(FAN_FILE, O_RDONLY | O_CLOEXEC);
		EXPECT(fd >= 0);
		if (fd >= 0)
			close(fd);
	}
	EXPECT(write(rd.r.go[1], "x", 1) == 1);
	reap(pid);
	if (group >= 0)
		close(group);
	close(rd.sock[0]);
	close(rd.sock[1]);
	report_close(&rd.r);
	if (group < 0) {
		not_built("io_uring");
		return;
	}
	expect_watch_records(before, agent, pid, WAY_AUDIT_WATCH_READ, 1);
	expect_watch_records(before, agent, pid, WAY_AUDIT_WATCH_RESPONSE, 1);
	expect_refusal_records(before, WAY_AUDIT_REFUSE_KERNEL, agent, pid,
			       "io_uring credentials", 0, 3);
}

/* A registered foreign personality can still be tried on a post-mint ring. */
static int ring_open_path(struct ring *ring, const char *path)
{
	struct io_uring_sqe sqe = {
		.opcode = IORING_OP_OPENAT,
		.fd = AT_FDCWD,
		.addr = (unsigned long)path,
		.open_flags = O_RDONLY | O_NONBLOCK,
	};

	return ring_do(ring, &sqe);
}

static void tries_foreign_personality_on_kernel_log(void *arg)
{
	struct report *r = arg;
	struct ring ring;
	struct foreign_helper helper;
	char buf[256];
	int fd, res, own, foreign;

	/* Plain root can read the same file before minting. */
	fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	EXPECT(fd >= 0);
	if (fd >= 0) {
		EXPECT(read(fd, buf, sizeof(buf)) > 0);
		close(fd);
	}
	if (foreign_start(&helper)) {
		test_fail(__FILE_NAME__, __LINE__, "foreign helper: %s",
			  strerror(errno));
		report_id(r, 0);
		return;
	}
	EXPECT_OK(way_mint_agent(~0ULL));
	res = ring_make(&ring);
	EXPECT(res == 0);
	if (res) {
		close(helper.ask[1]);
		waitpid(helper.pid, NULL, 0);
		report_id(r, 0);
		return;
	}
	own = ring.personality;
	foreign = foreign_finish(&helper, ring.fd);
	EXPECT(foreign > 0 && foreign != own);
	report_id(r, self_id());
	EXPECT_ERRNO(open("/dev/kmsg", O_RDONLY | O_NONBLOCK), EPERM);
	EXPECT_ERRNO(open("/proc/kmsg", O_RDONLY | O_NONBLOCK), EPERM);
	ring.personality = foreign;
	EXPECT(ring_open_path(&ring, "/dev/kmsg") == -EPERM);
	EXPECT(ring_open_path(&ring, "/proc/kmsg") == -EPERM);

	/* The agent's own personality works on an ordinary file. */
	ring.personality = own;
	fd = ring_open_path(&ring, "/dev/null");
	EXPECT(fd >= 0);
	if (fd >= 0)
		close(fd);
	close(ring.fd);
}

void t_agent_cannot_use_foreign_ring_personality(void)
{
	struct report r;
	uint64_t before = chain_head();
	__u64 agent = 0;
	pid_t pid;

	report_open(&r);
	pid = spawn(tries_foreign_personality_on_kernel_log, &r);
	EXPECT(wait_for(r.ready[0], &agent, sizeof(agent)) == 0);
	reap(pid);
	report_close(&r);
	if (agent)
		expect_refusal_records(before, WAY_AUDIT_REFUSE_KERNEL, agent,
				       pid, "io_uring credentials", 0, 2);
}
