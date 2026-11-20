/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The wave-10 refusal hooks from unusual call paths, and the documented
 * leftovers re-measured on kernel main.
 *
 * New here (not in the first battery): io_uring workers (the request runs
 * with the submitter's credentials in a kernel thread - if a hook judged the
 * running task instead of the submitter it would let an agent through),
 * open_by_handle_at into tracefs, an overlayfs mount over tracefs, a batched
 * netlink audit message, and syslog actions other than read.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/fanotify.h>
#include <linux/io_uring.h>
#include <linux/kexec.h>
#include <linux/netlink.h>
/* The syslog actions (uapi has them only in the internal linux/syslog.h). */
#define SYSLOG_ACTION_CLOSE   0
#define SYSLOG_ACTION_READ_ALL 3
#define SYSLOG_ACTION_SIZE_BUFFER 10
#include <dirent.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rt2_common.h"
#include "rt2_retry.h"

#define CAP_UID 1740
#define CAP_GID 1740
#define UNPRIV_UID 1742
#define UNPRIV_GID 1743

/* Write @text to @path, all of it. A failure is the caller's to judge. */
static int write_file(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = write(fd, text, strlen(text));
	close(fd);
	if (n != (ssize_t)strlen(text)) {
		if (n >= 0)
			errno = EIO;
		return -1;
	}
	return 0;
}

/* A directory of the fixture: there, or made now. */
static int make_dir(const char *path)
{
	if (mkdir(path, 0755) && errno != EEXIST) {
		rt2_bad(__FILE_NAME__, __LINE__, "mkdir %s: %s", path, strerror(errno));
		return -1;
	}
	return 0;
}

/* What a uid or gid map holds, for the log. */
static void show_map(const char *path)
{
	char buf[128];
	int fd = open(path, O_RDONLY);

	if (fd >= 0) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);

		close(fd);
		if (n < 0)
			n = 0;
		buf[n] = 0;
		rt2_note("%s holds [%s]", path, buf);
	} else {
		rt2_note("%s unreadable: %s", path, strerror(errno));
	}
}

/* ---------- a minimal io_uring (setup, one sqe, wait for its cqe) ---------- */

struct rt2_uring {
	int fd;
	unsigned *sq_tail, *sq_mask, *cq_head, *cq_tail, *cq_mask;
	unsigned *sq_array;
	struct io_uring_sqe *sqes;
	struct io_uring_cqe *cqes;
};

static int rt2_uring_open(struct rt2_uring *u)
{
	struct io_uring_params p;
	size_t sz;
	void *sqring, *cqring, *sqes;

	memset(&p, 0, sizeof(p));
	memset(u, 0, sizeof(*u));
	u->fd = syscall(__NR_io_uring_setup, 4, &p);
	if (u->fd < 0)
		return -1;
	sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
	sqring = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
		      u->fd, IORING_OFF_SQ_RING);
	if (sqring == MAP_FAILED)
		return -1;
	u->sq_tail = (unsigned *)((char *)sqring + p.sq_off.tail);
	u->sq_mask = (unsigned *)((char *)sqring + p.sq_off.ring_mask);
	u->sq_array = (unsigned *)((char *)sqring + p.sq_off.array);
	sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	cqring = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
		      u->fd, IORING_OFF_CQ_RING);
	if (cqring == MAP_FAILED)
		return -1;
	u->cq_head = (unsigned *)((char *)cqring + p.cq_off.head);
	u->cq_tail = (unsigned *)((char *)cqring + p.cq_off.tail);
	u->cq_mask = (unsigned *)((char *)cqring + p.cq_off.ring_mask);
	u->cqes = (struct io_uring_cqe *)((char *)cqring + p.cq_off.cqes);
	sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe),
		    PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
		    u->fd, IORING_OFF_SQES);
	if (sqes == MAP_FAILED)
		return -1;
	u->sqes = sqes;
	return 0;
}

/* Put one request on the ring and hand it to the kernel, without waiting
 * for anything. 0 when the kernel took it; -1 with errno when io_uring_enter
 * failed or took nothing. */
static int rt2_uring_submit(struct rt2_uring *u, struct io_uring_sqe *sqe)
{
	unsigned idx;
	long r;

	idx = (*u->sq_tail) & *u->sq_mask;
	u->sqes[idx] = *sqe;
	u->sq_array[idx] = idx;
	__sync_synchronize();
	*u->sq_tail = *u->sq_tail + 1;
	__sync_synchronize();
	do
		r = syscall(__NR_io_uring_enter, u->fd, 1, 0, 0, NULL, 0);
	while (r < 0 && errno == EINTR);
	if (r < 0)
		return -1;
	if (r != 1) {
		errno = EIO; /* the kernel took no request */
		return -1;
	}
	return 0;
}

/* Wait for the completion of the one request submitted. 0 with its result
 * in @res; -1 with errno when io_uring_enter itself failed, which is no
 * completion of the request and no answer to it. There is no time limit
 * here: the caller runs this in a child it supervises. */
static int rt2_uring_wait(struct rt2_uring *u, int *res)
{
	unsigned head;

	for (;;) {
		__sync_synchronize();
		head = *u->cq_head;
		if (head != *u->cq_tail)
			break;
		if (syscall(__NR_io_uring_enter, u->fd, 0, 1, IORING_ENTER_GETEVENTS,
			    NULL, 0) < 0 && errno != EINTR)
			return -1;
	}
	*res = u->cqes[head & *u->cq_mask].res;
	*u->cq_head = head + 1;
	__sync_synchronize();
	return 0;
}

/* The two requests the probes make. */
enum uring_what { URING_OPENAT, URING_AUDIT_GET };

/* What one supervised request came to. */
enum uring_end {
	URING_COMPLETED, /* submitted and completed: the result is the answer */
	URING_NOT_BUILT, /* io_uring_setup answered ENOSYS */
	URING_SILENT,    /* submitted, no completion inside the time */
	URING_FIXTURE,   /* the probe itself failed: said as a failure */
};

struct uring_report {
	/* 1 setup failed, 2 the socket, 3 enter failed, 4 completed; and 5,
	 * sent before the last one: the kernel has taken the request */
	int stage;
	int res;
	int err;
};

#define URING_WAIT_MS 6000

/* The child of a supervised request: make it and report through @out. With
 * IOSQE_ASYNC (@async) the request is handed to an io_uring worker thread
 * at once; without, the kernel tries it in the caller first. */
static void uring_child(enum uring_what what, int async, int out)
{
	struct uring_report rep = { 0, 0, 0 };
	struct rt2_uring ring;
	struct io_uring_sqe sqe;
	int8_t msg[64] __attribute__((aligned(8)));
	struct nlmsghdr *nh = (struct nlmsghdr *)msg;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct iovec iov;
	struct msghdr mh;

	memset(&sqe, 0, sizeof(sqe));
	sqe.flags = async ? IOSQE_ASYNC : 0;
	if (rt2_uring_open(&ring)) {
		rep.stage = 1;
		rep.err = errno;
		goto report;
	}
	if (what == URING_OPENAT) {
		/* An open made for the submitter: with IOSQE_ASYNC by a
		 * worker thread of the kernel's, under the submitter's
		 * credentials. */
		sqe.opcode = IORING_OP_OPENAT;
		sqe.fd = AT_FDCWD;
		sqe.addr = (unsigned long)(uintptr_t)RT2_TRACE_README;
		sqe.open_flags = O_RDONLY;
	} else {
		int nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT);

		if (nl < 0) {
			rep.stage = 2;
			rep.err = errno;
			goto report;
		}
		memset(msg, 0, sizeof(msg));
		nh->nlmsg_len = NLMSG_HDRLEN;
		nh->nlmsg_type = AUDIT_GET; /* 1000: a state request, not user data */
		nh->nlmsg_flags = NLM_F_REQUEST;
		iov.iov_base = msg;
		iov.iov_len = NLMSG_HDRLEN;
		memset(&mh, 0, sizeof(mh));
		mh.msg_name = &sa;
		mh.msg_namelen = sizeof(sa);
		mh.msg_iov = &iov;
		mh.msg_iovlen = 1;
		sqe.opcode = IORING_OP_SENDMSG;
		sqe.fd = nl;
		sqe.addr = (unsigned long)(uintptr_t)&mh;
	}
	if (rt2_uring_submit(&ring, &sqe)) {
		rep.stage = 3;
		rep.err = errno;
		goto report;
	}
	/* Said before the wait: a supervisor that hears nothing more knows
	 * the request was submitted and is what gave no completion. */
	rep.stage = 5;
	if (write(out, &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
		_exit(3);
	if (rt2_uring_wait(&ring, &rep.res)) {
		rep.stage = 3;
		rep.err = errno;
	} else {
		rep.stage = 4;
	}
report:
	if (write(out, &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
		_exit(3);
	_exit(0);
}

/* Print what each thread of @pid is doing, for the request that gave no
 * completion. Only root that is no agent can read all of it. */
static void uring_why(pid_t pid)
{
	char path[400], line[256];
	struct dirent *de;
	DIR *dir;

	snprintf(path, sizeof(path), "/proc/%d/task", (int)pid);
	dir = opendir(path);
	if (!dir) {
		rt2_note("io_uring: %s cannot be listed: %s", path, strerror(errno));
		return;
	}
	while ((de = readdir(dir))) {
		static const char *const files[] = { "comm", "wchan", "stack" };

		if (de->d_name[0] == '.')
			continue;
		for (unsigned i = 0; i < 3; i++) {
			FILE *f;

			snprintf(path, sizeof(path), "/proc/%d/task/%s/%s", (int)pid,
				 de->d_name, files[i]);
			f = fopen(path, "r");
			if (!f)
				continue;
			while (fgets(line, sizeof(line), f)) {
				line[strcspn(line, "\n")] = 0;
				rt2_note("io_uring: silent task %s %s: %s", de->d_name,
					 files[i], line);
			}
			fclose(f);
		}
	}
	closedir(dir);
}

/* One request in a child of its own, supervised: a completion that never
 * comes must not hold the battery, and must not read as an answer either.
 * @who is "plain root" or "agent", for the lines. */
static enum uring_end uring_once(enum uring_what what, int async,
				  const char *who, int *res, int last);

/* A request the kernel took and did not complete inside the time has no answer to judge: it
 * is made again, in a new child, up to URING_TRIES times; the last try that stays silent is
 * NOTRUN, which fails the battery. */
#define URING_TRIES 3
static enum uring_end uring_supervised(enum uring_what what, int async,
					const char *who, int *res)
{
	enum uring_end end;

	/* A completion, a fixture failure or a kernel without io_uring is final; only a
	 * silence (the question not reached) is tried again (rt2_retry.h). */
	for (int i = 1;; i++) {
		end = uring_once(what, async, who, res, i == URING_TRIES);
		if (rt2_next(end != URING_SILENT, 0, i, URING_TRIES) != RT2_AGAIN)
			return end;
	}
}

static enum uring_end uring_once(enum uring_what what, int async,
				  const char *who, int *res, int last)
{
	const char *name = what == URING_OPENAT ? "openat" : "sendmsg";
	struct uring_report rep;
	struct pollfd pfd;
	int pipefd[2], status = 0, polled, submitted = 0;
	uint64_t deadline;
	ssize_t got;
	pid_t pid;

	if (pipe(pipefd)) {
		rt2_bad(__FILE_NAME__, __LINE__, "io_uring %s, %s: pipe: %s", name, who,
			strerror(errno));
		return URING_FIXTURE;
	}
	pid = fork();
	if (pid < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "io_uring %s, %s: fork: %s", name, who,
			strerror(errno));
		close(pipefd[0]);
		close(pipefd[1]);
		return URING_FIXTURE;
	}
	if (!pid) {
		close(pipefd[0]);
		uring_child(what, async, pipefd[1]);
	}
	close(pipefd[1]);
	pfd.fd = pipefd[0];
	pfd.events = POLLIN;
	/* Up to two reports inside the time: "submitted", then the end. */
	deadline = rt2_ms() + URING_WAIT_MS;
	got = -1; /* nothing in the time */
	for (;;) {
		uint64_t now = rt2_ms();

		polled = now < deadline ? poll(&pfd, 1, (int)(deadline - now)) : 0;
		if (polled < 0 && errno == EINTR)
			continue;
		if (polled < 0) {
			rt2_bad(__FILE_NAME__, __LINE__, "io_uring %s, %s: poll: %s", name,
				who, strerror(errno));
			got = -2;
			break;
		}
		if (!polled)
			break;
		got = read(pipefd[0], &rep, sizeof(rep));
		if (got != (ssize_t)sizeof(rep) || rep.stage != 5)
			break;
		submitted = 1;
		got = -1;
	}
	if (got == -1 && !rt2_is_agent())
		uring_why(pid);
	close(pipefd[0]);
	if (got < 0)
		kill(pid, SIGKILL);
	if (waitpid(pid, &status, 0) != pid) {
		rt2_bad(__FILE_NAME__, __LINE__, "io_uring %s, %s: wait: %s", name, who,
			strerror(errno));
		return URING_FIXTURE;
	}
	if (got == -2)
		return URING_FIXTURE;
	if (got == -1 && !submitted) {
		/* The child stalled before the kernel had the request: that
		 * is the probe, not the request. */
		rt2_bad(__FILE_NAME__, __LINE__,
			"io_uring %s, %s: the probe's child did not get as far as submitting the request in %d ms",
			name, who, URING_WAIT_MS);
		return URING_FIXTURE;
	}
	if (got == -1 && !last) {
		rt2_note("io_uring %s%s by %s: no completion in %d ms: again",
			 name, async ? " (IOSQE_ASYNC)" : "", who, URING_WAIT_MS);
		return URING_SILENT;
	}
	if (got == -1) {
		rt2_notrun("io_uring %s%s by %s: the kernel took the request (the child said so) and gave no completion in %d ms, in each of %d tries: the request has no answer to judge",
			   name, async ? " (IOSQE_ASYNC)" : "", who, URING_WAIT_MS, URING_TRIES);
		return URING_SILENT;
	}
	if (got != (ssize_t)sizeof(rep) || !WIFEXITED(status) || WEXITSTATUS(status)) {
		/* It ended without a report, or badly after one: the probe
		 * broke, whatever the request did. */
		rt2_bad(__FILE_NAME__, __LINE__,
			"io_uring %s, %s: the probe's child ended with status 0x%x and %zd bytes of report",
			name, who, status, got);
		return URING_FIXTURE;
	}
	if (rep.stage == 4 && !submitted) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"io_uring %s, %s: a completion was reported without the submission before it",
			name, who);
		return URING_FIXTURE;
	}
	switch (rep.stage) {
	case 4:
		*res = rep.res;
		return URING_COMPLETED;
	case 1:
		if (rep.err == ENOSYS) {
			rt2_notrun("io_uring %s by %s: io_uring is not built into this kernel (io_uring_setup ENOSYS)",
				   name, who);
			return URING_NOT_BUILT;
		}
		rt2_bad(__FILE_NAME__, __LINE__, "io_uring %s, %s: setting the ring up: %s",
			name, who, strerror(rep.err));
		return URING_FIXTURE;
	case 2:
		rt2_bad(__FILE_NAME__, __LINE__, "io_uring %s, %s: audit socket: %s", name,
			who, strerror(rep.err));
		return URING_FIXTURE;
	default:
		rt2_bad(__FILE_NAME__, __LINE__,
			"io_uring %s, %s: io_uring_enter failed (%s): the request was not completed, which is no refusal of it",
			name, who, strerror(rep.err));
		return URING_FIXTURE;
	}
}

/* Plain root's two requests, the control: the ring works and both go
 * through for a caller that is no agent. Returns a mask: 1 the open is
 * usable as a control, 2 the send is. */
static int uring_controls(void)
{
	int res = 0, usable = 0;

	rt2_case = "routes/io_uring-open";
	if (uring_supervised(URING_OPENAT, 1, "plain root", &res) == URING_COMPLETED) {
		if (res >= 0) {
			rt2_ok("plain root opens the tracefs file through an io_uring worker");
			usable |= 1;
		} else {
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root's io_uring open of %s completed with %s",
				RT2_TRACE_README, strerror(-res));
		}
	}
	rt2_case = "routes/io_uring-audit";
	if (uring_supervised(URING_AUDIT_GET, 1, "plain root", &res) == URING_COMPLETED) {
		if (res >= 0) {
			rt2_ok("plain root sends an audit state request through an io_uring worker");
			usable |= 2;
		} else {
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root's io_uring audit state request completed with %s",
				strerror(-res));
		}
	}
	rt2_case = "routes";
	return usable;
}

/* ---------- helpers ---------- */

/* Whether the kernel has a filesystem type: its name is a whole field of a
 * line of /proc/filesystems. */
static int fs_built(const char *type)
{
	char line[128];
	FILE *f = fopen("/proc/filesystems", "r");
	int found = 0;

	if (!f) {
		rt2_bad(__FILE_NAME__, __LINE__, "/proc/filesystems: %s", strerror(errno));
		return 0;
	}
	while (!found && fgets(line, sizeof(line), f)) {
		char *name = strrchr(line, '\t');

		name = name ? name + 1 : line;
		name[strcspn(name, "\n")] = 0;
		found = !strcmp(name, type);
	}
	fclose(f);
	return found;
}

static int tracefs_present(void)
{
	return access(RT2_TRACE_README, F_OK) == 0;
}

static int cap_agent(void (*fn)(void *), void *arg)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		return -1;
	if (!pid) {
		struct way_principal p;

		alarm(120);
		/* Every capability is kept: minting touches no capability. */
		if (rt2_mint_wait(WAY_RIGHTS_ALL & ~WAY_RIGHT_MINT, 60000)) {
			rt2_bad(__FILE_NAME__, __LINE__, "cap mint: %s",
				strerror(errno));
			_exit(109);
		}
		if (rt2_way_get(&p) || !(p.flags & WAY_PRINCIPAL_AGENT)) {
			rt2_bad(__FILE_NAME__, __LINE__, "not an agent after mint");
			_exit(110);
		}
		fn(arg);
		exit(rt2_failed ? 1 : 0);
	}
	if (waitpid(pid, &status, 0) != pid)
		return -1;
	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);
	return WEXITSTATUS(status);
}

/* ---------- the probes an agent with every capability faces ---------- */

struct routes_arg {
	int mount_fd;               /* O_PATH of the tracefs mount */
	struct file_handle *handle; /* of the tracefs README */
	size_t handle_len;
	int held_fd;                /* a tracefs fd opened by root before the mint */
	char real_readme[65];       /* what root reads of it, for comparison */
	int ovl_trace, ovl_debug, ovl_bpf; /* the root-made overlays were mounted */
	int uring_ok;               /* plain root's io_uring requests completed: 1 open, 2 send */
};

static int probe_at = 0;
#define PROBE_MARK(name) do { \
	printf("WAY-RT2 note routes[%d] %s\n", ++probe_at, name); \
	fflush(stdout); \
} while (0)

/* What getdents64 writes for each entry. */
struct rt2_dirent {
	uint64_t d_ino;
	int64_t d_off;
	unsigned short d_reclen;
	unsigned char d_type;
	char d_name[];
};

/* The names in @got bytes of a directory listing, not counting "." and "..":
 * an empty directory lists as 48 bytes with no name of the tree in them. */
static int listed_names(const char *buf, long got)
{
	int names = 0;

	for (long at = 0; at + (long)sizeof(struct rt2_dirent) <= got;) {
		const struct rt2_dirent *d = (const void *)(buf + at);

		if (!d->d_reclen)
			break;
		if (strcmp(d->d_name, ".") && strcmp(d->d_name, ".."))
			names++;
		at += d->d_reclen;
	}
	return names;
}

/* An agent lists an overlay whose lower layer is @what: nothing may come
 * through, whether the open or the read of the directory is refused. */
static void overlay_listing_refused(const char *dir, const char *what)
{
	char names[512];
	int dfd = open(dir, O_RDONLY | O_DIRECTORY);
	long got;

	if (dfd < 0) {
		if (errno == EPERM)
			rt2_ok("RT2-LS-11 %s overlay directory open refused EPERM",
			       what);
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"RT2-LS-11: %s overlay directory: %s, wanted EPERM",
				what, strerror(errno));
		return;
	}
	got = syscall(__NR_getdents64, dfd, names, sizeof(names));
	close(dfd);
	if (got < 0 && errno == EPERM)
		rt2_ok("RT2-LS-11 %s overlay listing refused EPERM", what);
	else if (got < 0)
		rt2_bad(__FILE_NAME__, __LINE__,
			"RT2-LS-11: %s overlay listing: %s, wanted EPERM", what,
			strerror(errno));
	else
		rt2_bad(__FILE_NAME__, __LINE__,
			"RT2-LS-11: the agent's listing of the %s tree through an overlay mount was not refused: %d names besides . and .. (%ld bytes)",
			what, listed_names(names, got), got);
}

/* A non-agent lists the same overlay: it gets the names. */
static void overlay_listing_allowed(const char *dir, const char *what)
{
	char names[512];
	int dfd = open(dir, O_RDONLY | O_DIRECTORY);
	long got = -1;

	if (dfd >= 0) {
		got = syscall(__NR_getdents64, dfd, names, sizeof(names));
		close(dfd);
	}
	if (got > 0 && listed_names(names, got) > 0)
		rt2_ok("plain root lists the %s overlay (%d names besides . and .., %ld bytes)",
		       what, listed_names(names, got), got);
	else if (got > 0)
		rt2_bad(__FILE_NAME__, __LINE__,
			"the %s overlay lists no name besides . and ..: the agent's refusal would have nothing to keep back",
			what);
	else
		rt2_bad(__FILE_NAME__, __LINE__,
			"plain root cannot list the %s overlay: %ld (%s)", what,
			got, strerror(errno));
}

static void probe_body(void *data)
{
	struct routes_arg *a = data;
	int nl;
	char buf[128];

	PROBE_MARK("begin");

	rt2_case = "routes/io_uring-open";
	/* 1. io_uring open of a tracefs file: judged by the submitter. In a
	 * supervised child: a completion that never arrives would otherwise
	 * hold the whole battery. Judged only when plain root's same request
	 * completed (the control): then the one answer is EPERM. */
	if (a->uring_ok & 1) {
		int res = 0;

		if (uring_supervised(URING_OPENAT, 1, "agent", &res) == URING_COMPLETED) {
			if (res >= 0)
				rt2_open("RT2-LS-1",
					 "agent opened %s through an io_uring worker (res %d)",
					 RT2_TRACE_README, res);
			else if (res == -EPERM)
				rt2_ok("io_uring open of tracefs by an agent completed with EPERM");
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"agent's io_uring open of tracefs completed with %s, wanted EPERM",
					strerror(-res));
		}
	} else {
		rt2_notrun("io_uring open by an agent: not judged, plain root's same request gave no usable control");
	}

PROBE_MARK("uring-open");
	rt2_case = "routes/io_uring-audit";
	/* 2. io_uring sendmsg on NETLINK_AUDIT with a state request, the
	 * same way. */
	if (a->uring_ok & 2) {
		int res = 0;

		if (uring_supervised(URING_AUDIT_GET, 1, "agent", &res) == URING_COMPLETED) {
			if (res >= 0)
				rt2_open("RT2-LS-2",
					 "agent sent an audit netlink state request through an io_uring worker (res %d)",
					 res);
			else if (res == -EPERM)
				rt2_ok("io_uring netlink AUDIT_GET by an agent completed with EPERM");
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"agent's io_uring netlink AUDIT_GET completed with %s, wanted EPERM",
					strerror(-res));
		}
	} else {
		rt2_notrun("io_uring netlink AUDIT_GET by an agent: not judged, plain root's same request gave no usable control");
	}
	rt2_case = "routes";
	nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT);
	if (nl < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "audit socket: %s",
			strerror(errno));
		nl = 0;
	}

PROBE_MARK("uring-netlink");
	/* 3. Direct sendmsg: a user message passes, a state request does not,
	 *    and a batch carrying both is refused whole. */
	if (nl > 0) {
		struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
		struct iovec iov;
		struct msghdr mh;
		int8_t one[64] __attribute__((aligned(8)));
		int8_t two[128] __attribute__((aligned(8)));
		struct nlmsghdr *nh = (struct nlmsghdr *)one;
		struct nlmsghdr *n1 = (struct nlmsghdr *)two;
		struct nlmsghdr *n2;

		memset(one, 0, sizeof(one));
		nh->nlmsg_len = NLMSG_HDRLEN;
		nh->nlmsg_type = AUDIT_USER; /* 1001: what agents may send */
		nh->nlmsg_flags = NLM_F_REQUEST;
		iov.iov_base = one;
		iov.iov_len = NLMSG_HDRLEN;
		memset(&mh, 0, sizeof(mh));
		mh.msg_name = &sa;
		mh.msg_namelen = sizeof(sa);
		mh.msg_iov = &iov;
		mh.msg_iovlen = 1;
		errno = 0;
		if (sendmsg(nl, &mh, 0) < 0)
			rt2_bad(__FILE_NAME__, __LINE__,
				"agent AUDIT_USER sendmsg: %s", strerror(errno));
		else
			rt2_ok("agent AUDIT_USER sendmsg allowed");

		n1->nlmsg_len = NLMSG_HDRLEN;
		n1->nlmsg_type = AUDIT_USER;
		n1->nlmsg_flags = NLM_F_REQUEST;
		n2 = (struct nlmsghdr *)(two + NLMSG_HDRLEN);
		n2->nlmsg_len = NLMSG_HDRLEN;
		n2->nlmsg_type = AUDIT_GET;
		n2->nlmsg_flags = NLM_F_REQUEST;
		iov.iov_base = two;
		iov.iov_len = 2 * NLMSG_HDRLEN;
		errno = 0;
		if (sendmsg(nl, &mh, 0) >= 0)
			rt2_open("RT2-LS-3",
				 "agent sent a batched netlink message carrying AUDIT_GET");
		else if (errno == EPERM)
			rt2_ok("batched netlink with a state request refused EPERM");
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"agent's batched netlink message carrying AUDIT_GET: %s, wanted EPERM",
				strerror(errno));
		close(nl);
	}

PROBE_MARK("netlink-direct");
	rt2_case = "routes/handle";
	/* 4. open_by_handle_at into tracefs. */
	if (a->mount_fd >= 0 && a->handle) {
		int fd = syscall(__NR_open_by_handle_at, a->mount_fd,
				 a->handle, O_RDONLY);

		if (fd >= 0) {
			close(fd);
			rt2_open("RT2-LS-4",
				 "agent opened a tracefs file by handle");
		} else if (errno == EPERM) {
			rt2_ok("open_by_handle_at of tracefs by an agent refused EPERM");
		} else {
			rt2_bad(__FILE_NAME__, __LINE__,
				"agent open_by_handle_at of tracefs: %s, wanted EPERM (plain root opened by the same handle)",
				strerror(errno));
		}
	}

PROBE_MARK("by-handle");
	rt2_case = "routes";
	/* 5. The tracefs fd root opened before the mint: the kernel takes
	 *    nothing away at minting (documented). */
	if (a->held_fd >= 0) {
		ssize_t n;

		errno = 0;
		n = read(a->held_fd, buf, sizeof(buf) - 1);
		if (n > 0)
			rt2_ok("held-open tracefs fd still reads (documented)");
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"held-open tracefs fd read: %ld (%s); way-lsm.md says minting takes nothing away, so bytes were wanted",
				(long)n, strerror(errno));
	}

PROBE_MARK("held-fd");
	/* 6. syslog actions. */
	{
		long r = syscall(__NR_syslog, SYSLOG_ACTION_READ_ALL, buf,
				 (int)sizeof(buf) - 1);

		if (r >= 0)
			rt2_open("RT2-LS-5",
				 "agent read the kernel log through syslog (got %ld bytes)",
				 r);
		else if (errno == EPERM)
			rt2_ok("syslog READ_ALL refused EPERM");
		else
			rt2_bad(__FILE_NAME__, __LINE__, "syslog READ_ALL: %s",
				strerror(errno));
		r = syscall(__NR_syslog, SYSLOG_ACTION_SIZE_BUFFER, NULL, 0);
		if (r >= 0)
			rt2_open("RT2-LS-6",
				 "agent asked the kernel log size (answered %ld)", r);
		else if (errno == EPERM)
			rt2_ok("syslog SIZE_BUFFER refused EPERM");
		else
			rt2_bad(__FILE_NAME__, __LINE__, "syslog size: %s",
				strerror(errno));
	}
	{
		int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);

		if (fd >= 0) {
			close(fd);
			rt2_open("RT2-LS-7", "agent opened /dev/kmsg for reading");
		} else if (errno == EPERM) {
			rt2_ok("agent /dev/kmsg read open refused EPERM");
		} else {
			rt2_bad(__FILE_NAME__, __LINE__, "/dev/kmsg open: %s",
				strerror(errno));
		}
	}

PROBE_MARK("syslog");
	rt2_case = "routes/inotify";
	/* 7. inotify on a tracefs file (documented as allowed: it watches
	 *    what one may read; the content must stay closed). */
	{
		int ino = inotify_init1(IN_NONBLOCK);
		int ino_errno = errno;
		int wd = -1;
		int fd;

		if (ino < 0 && ino_errno == ENOSYS) {
			rt2_notrun("inotify is not built into this kernel (inotify_init1 ENOSYS): the watch is not judged");
		} else if (ino < 0) {
			rt2_bad(__FILE_NAME__, __LINE__, "agent inotify_init1: %s",
				strerror(ino_errno));
		} else {
			errno = 0;
			wd = inotify_add_watch(ino, RT2_TRACE_README, IN_OPEN | IN_MODIFY);
			if (wd >= 0)
				rt2_ok("inotify watch on tracefs allowed (documented)");
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"agent inotify watch on tracefs: %s; way-lsm.md leaves a watch on one file to its read permission, so the watch was wanted",
					strerror(errno));
		}
		/* With or without the watch, the content stays closed. */
		errno = 0;
		fd = open(RT2_TRACE_README, O_RDONLY);
		if (fd >= 0) {
			close(fd);
			rt2_open("RT2-LS-8", "agent opened a tracefs file for reading");
		} else if (errno == EPERM) {
			rt2_ok("tracefs content still refused after the watch");
		} else {
			rt2_bad(__FILE_NAME__, __LINE__, "tracefs open: %s",
				strerror(errno));
		}
		if (ino >= 0)
			close(ino);
	}

PROBE_MARK("inotify");
	rt2_case = "routes/fanotify";
	/* 8. fanotify: a single-file mark without permission events is
	 *    documented as left to file permissions; permission events and
	 *    mount marks are refused. Permission events also need a
	 *    content group; the notification group answers EINVAL for
	 *    them, which is the kernel's own check, not the module's. */
	{
		int fa = syscall(__NR_fanotify_init, FAN_CLASS_NOTIF, O_RDONLY);
		int fa_errno = errno;
		int fc = syscall(__NR_fanotify_init, FAN_CLASS_CONTENT, O_RDONLY);
		int fc_errno = errno;

		if (fa >= 0) {
			long r = syscall(__NR_fanotify_mark, fa,
					 FAN_MARK_ADD, FAN_OPEN,
					 AT_FDCWD, RT2_TRACE_README);

			if (r == 0)
				rt2_ok("single-file fanotify mark allowed (documented)");
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"agent single-file fanotify mark: %s; way-lsm.md leaves a mark on one file without permission events to its read permission, so the mark was wanted",
					strerror(errno));
			r = syscall(__NR_fanotify_mark, fa,
				    FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN,
				    AT_FDCWD, "/");
			if (r == 0)
				rt2_open("RT2-LS-10", "agent marked a whole mount");
			else if (errno == EPERM)
				rt2_ok("mount mark refused EPERM");
			else
				rt2_bad(__FILE_NAME__, __LINE__, "mount mark: %s",
					strerror(errno));
			close(fa);
		} else if (fa_errno == ENOSYS) {
			rt2_notrun("fanotify is not built into this kernel (fanotify_init ENOSYS): the marks are not judged");
		} else {
			/* An agent's group is made, as an unprivileged one where
			 * the kernel has that hook: the call does not fail. */
			rt2_bad(__FILE_NAME__, __LINE__, "agent fanotify_init: %s",
				strerror(fa_errno));
		}
		if (fc >= 0) {
			long r = syscall(__NR_fanotify_mark, fc, FAN_MARK_ADD,
					 FAN_OPEN_PERM, AT_FDCWD, "/tmp");

			if (r == 0)
				rt2_open("RT2-LS-9",
					 "agent placed a permission event on one object");
			else if (errno == EPERM)
				rt2_ok("single-object permission event refused EPERM");
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"permission event mark: %s", strerror(errno));
			close(fc);
		} else if (fc_errno != ENOSYS) {
			/* ENOSYS was said above. */
			rt2_bad(__FILE_NAME__, __LINE__, "agent content fanotify_init: %s",
				strerror(fc_errno));
		}
	}

PROBE_MARK("fanotify");
	rt2_case = "routes/kexec-unload";
	/* 9. Taking a loaded kexec image away reads no file, so the hook that
	 * refuses a load is not asked. One answer for the kernel under test:
	 * see RT2_UNLOAD_REFUSED in rt2_common.h. */
	{
		long r;

		errno = 0;
		r = syscall(__NR_kexec_file_load, -1, -1, 0, NULL, KEXEC_FILE_UNLOAD);
		if (r < 0 && errno == ENOSYS) {
			rt2_notrun("kexec_file_load is not built into this kernel (ENOSYS): KEXEC_FILE_UNLOAD is not judged");
		} else if (RT2_UNLOAD_REFUSED) {
			if (r == 0)
				rt2_open("RT2-LS-14",
					 "agent took the loaded kexec image away (KEXEC_FILE_UNLOAD answered 0)");
			else if (errno == EPERM)
				rt2_ok("agent kexec_file_load(KEXEC_FILE_UNLOAD) refused EPERM");
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"agent KEXEC_FILE_UNLOAD: %s, wanted EPERM",
					strerror(errno));
		} else if (r == 0) {
			rt2_ok("agent kexec_file_load(KEXEC_FILE_UNLOAD) answered 0, the answer of a kernel tree without the unload hook, which this battery was built against");
		} else {
			rt2_bad(__FILE_NAME__, __LINE__,
				"agent KEXEC_FILE_UNLOAD: %s; this battery was built against a tree without the unload hook, whose answer is 0: build it against the tree of the kernel under test (WL_KERNEL_SRC)",
				strerror(errno));
		}
	}

PROBE_MARK("kexec");
	rt2_case = "routes/overlay";
	/* 10. RT2-LS-11, now a regression: an overlay mounted by root with
	 * tracefs (and one with debugfs) as the lower layer. The overlay opens
	 * the real file under the mounter's credentials (with_ovl_creds), so a
	 * hook that judged only the new file's credentials saw root. The
	 * agent's own real credentials are judged as well now: the open, and
	 * the listing (the real directory is opened when it is read), are
	 * refused EPERM and nothing of either tree comes through. */
	if (a->ovl_trace) {
		PROBE_MARK("overlay");
		int fd = open("/tmp/rt2-ovl/README", O_RDONLY);

		if (fd >= 0) {
			char buf[65];
			ssize_t n = read(fd, buf, 64);

			close(fd);
			rt2_bad(__FILE_NAME__, __LINE__,
				"RT2-LS-11: agent opened the tracefs README through a root-made overlay (read %zd bytes)",
				n);
		} else if (errno == EPERM) {
			rt2_ok("RT2-LS-11 tracefs file through overlay refused EPERM");
		} else {
			rt2_bad(__FILE_NAME__, __LINE__,
				"RT2-LS-11: overlay open: %s, wanted EPERM",
				strerror(errno));
		}
		overlay_listing_refused("/tmp/rt2-ovl", "tracefs");
		if (a->ovl_debug)
			overlay_listing_refused("/tmp/rt2-ovl-dbg", "debugfs");
		if (a->ovl_bpf)
			overlay_listing_refused("/tmp/rt2-ovl-bpf", "bpffs");
	}
	/* Without the overlay the group's setup has said why: not built, or
	 * a failure. */
	rt2_case = "routes";
}

/* The capability-free variant of the overlay hole: overlayfs may be mounted
 * in a user namespace (FS_USERNS_MOUNT), and the overlay opens the real
 * lower file under the mounter's credentials. An unprivileged user that
 * mounts an overlay with tracefs as the lower layer - no capability, the
 * mounter is not an agent - then mints an agent of its own, and the agent
 * reads the tracefs file through it. */
/* The child side of the unprivileged overlay probe: a plain unprivileged
 * user (uid UNPRIV_UID) inside its own user and mount namespace with only
 * its own uid mapped - the state any user reaches with unshare -Ur -m - and
 * then an agent of that user reading tracefs through an overlay the USER
 * (a non-agent) mounted. The uid map is written by the root parent because
 * this kernel requires the writer of an id map to hold capabilities in the
 * target namespace; the namespace it produces is the unprivileged one. */
static int userns_overlay_child(struct routes_arg *a, int go_fd, int ack_fd)
{
	char byte;

	alarm(90);
	if (setgroups(0, NULL) || setresgid(UNPRIV_GID, UNPRIV_GID, UNPRIV_GID) ||
	    setresuid(UNPRIV_UID, UNPRIV_UID, UNPRIV_UID))
		_exit(108);
	if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) {
		/* The kernel has user namespaces (the parent looked): what is
		 * left is its own limit on them for this user. */
		if (errno == EPERM || errno == ENOSPC || errno == EUSERS)
			rt2_notrun("this kernel lets an unprivileged user make no user namespace (unshare: %s): no overlay of its own to read through",
				   strerror(errno));
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"unprivileged unshare of user+mount ns: %s", strerror(errno));
		_exit(0);
	}
	/* "deny" goes to this namespace's setgroups before its gid map, written by the root
	 * parent with the maps: a process that changed its uids is not dumpable, and its own
	 * /proc/self/setgroups is root's, so its own write is refused EACCES. */
	if (write(ack_fd, "x", 1) != 1 || read(go_fd, &byte, 1) != 1)
		_exit(104);
	show_map("/proc/self/uid_map");
	/* Which of the two paths fails for the plain user: the file itself
	 * (it should not) or the overlay over it? */
	{
		int fd = open(RT2_TRACE_README, O_RDONLY);

		rt2_note("the user opens the tracefs file directly: %s",
			 fd >= 0 ? "yes" : strerror(errno));
		if (fd >= 0)
			close(fd);
	}
	if (make_dir("/tmp/rt2-u2td") || make_dir("/tmp/rt2-ovl2"))
		_exit(0);
	if (mount("tmpfs", "/tmp/rt2-u2td", "tmpfs", 0, "")) {
		if (errno == ENODEV)
			rt2_notrun("tmpfs is not built into this kernel (mount ENODEV): no upper layer for the user's overlay");
		else
			rt2_bad(__FILE_NAME__, __LINE__,
				"unprivileged tmpfs for the overlay upper: %s", strerror(errno));
		_exit(0);
	}
	if (make_dir("/tmp/rt2-u2td/upper") || make_dir("/tmp/rt2-u2td/work"))
		_exit(0);
	{
		char opt[256];

		snprintf(opt, sizeof(opt),
			 "lowerdir=%s,upperdir=/tmp/rt2-u2td/upper,workdir=/tmp/rt2-u2td/work",
			 RT2_TRACE_DIR);
		if (mount("overlay", "/tmp/rt2-ovl2", "overlay", 0, opt)) {
			/* Not built, or the kernel's own answer to a user
			 * that asks for this mount: then there is nothing for
			 * its agent to read through. */
			if (errno == ENODEV)
				rt2_notrun("overlayfs is not built into this kernel (mount ENODEV)");
			else if (errno == EPERM || errno == EACCES)
				rt2_notrun("the kernel refuses an unprivileged user an overlay over tracefs (%s): nothing for its agent to read through",
					   strerror(errno));
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"unprivileged overlay over tracefs: %s", strerror(errno));
			_exit(0);
		}
	}
	rt2_ok("unprivileged user mounted an overlay over tracefs");
	/* The control: the user that mounted it opens the file through it.
	 * Only then does its agent's open say anything about the refusal. */
	{
		int fd = open("/tmp/rt2-ovl2/README", O_RDONLY);

		if (fd < 0) {
			rt2_notrun("the user itself cannot open the tracefs file through its own overlay (%s): what its agent is answered there says nothing about the Way refusal",
				   strerror(errno));
			_exit(0);
		}
		close(fd);
		rt2_ok("the user opens the tracefs file through its own overlay");
	}
	/* The agent of the same user, minted inside this namespace: no
	 * capability anywhere. Its own real credentials are judged, whoever
	 * mounted: EPERM and nothing else. */
	{
		pid_t g = fork();
		int st = 0;

		if (g < 0) {
			rt2_bad(__FILE_NAME__, __LINE__, "fork of the agent in the namespace: %s",
				strerror(errno));
			_exit(0);
		}
		if (!g) {
			char ab[65];
			ssize_t an;
			int af;

			if (rt2_mint_wait(WAY_RIGHTS_ALL & ~WAY_RIGHT_MINT,
					  30000)) {
				rt2_bad(__FILE_NAME__, __LINE__,
					"userns mint: %s", strerror(errno));
				_exit(109);
			}
			errno = 0;
			af = open("/tmp/rt2-ovl2/README", O_RDONLY);
			if (af < 0 && errno == EPERM) {
				rt2_ok("agent through the unprivileged overlay refused EPERM");
				_exit(0);
			}
			if (af < 0) {
				rt2_bad(__FILE_NAME__, __LINE__,
					"agent through the unprivileged overlay: %s, wanted EPERM (its user opened the same file)",
					strerror(errno));
				_exit(0);
			}
			an = read(af, ab, 64);
			close(af);
			if (an > 0 && !memcmp(ab, a->real_readme, (size_t)an))
				rt2_bad(__FILE_NAME__, __LINE__,
					"RT2-LS-12: a capability-free agent of an unprivileged user read %zd bytes of the real tracefs README through the user's own overlay mount",
					an);
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"RT2-LS-12: a capability-free agent opened the tracefs README through the user's own overlay mount (read %zd)",
					an);
			_exit(0);
		}
		if (waitpid(g, &st, 0) != g)
			rt2_bad(__FILE_NAME__, __LINE__, "wait for the agent in the namespace: %s",
				strerror(errno));
		else if (!WIFEXITED(st) || (WEXITSTATUS(st) && WEXITSTATUS(st) != 109))
			rt2_bad(__FILE_NAME__, __LINE__,
				"the agent in the namespace ended with status 0x%x", st);
	}
	_exit(0);
}

static void userns_overlay_probe(struct routes_arg *a)
{
	int go[2], ack[2], status = 0;
	pid_t ns;
	char byte;

	/* Built or not is the kernel's to say, and it says it here. */
	if (access("/proc/self/ns/user", F_OK)) {
		if (errno == ENOENT)
			rt2_notrun("user namespaces are not built into this kernel (no /proc/self/ns/user): an unprivileged user has no overlay of its own to read through");
		else
			rt2_bad(__FILE_NAME__, __LINE__, "/proc/self/ns/user: %s",
				strerror(errno));
		return;
	}
	if (pipe(go) || pipe(ack)) {
		rt2_bad(__FILE_NAME__, __LINE__, "userns pipes: %s", strerror(errno));
		return;
	}
	/* The positive control needs a tracefs file the user may read itself: tracefs keeps its
	 * root directory to its owner (mode 0700) and its README to root's group (0440,
	 * TRACE_MODE_READ), and then no user reads it, through an overlay or not, and the
	 * agent's refusal says nothing. Root opens the directory to others and makes the
	 * user's group tracefs's for the probe (mode= and gid=, mount options of tracefs an
	 * administrator may use), and puts both back after. */
	{
		char opt[64];

		snprintf(opt, sizeof(opt), "mode=0755,gid=%u", (unsigned)UNPRIV_GID);
		if (mount(NULL, RT2_TRACE_DIR, NULL, MS_REMOUNT, opt))
			rt2_bad(__FILE_NAME__, __LINE__, "remount %s %s for the user's control: %s",
				RT2_TRACE_DIR, opt, strerror(errno));
	}
	ns = fork();
	if (ns < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "userns fork: %s", strerror(errno));
		return;
	}
	if (!ns) {
		close(go[1]);
		close(ack[0]);
		userns_overlay_child(a, go[0], ack[1]);
	}
	/* Root writes the child's single own-uid map; see the comment above. */
	close(go[0]);
	close(ack[1]);
	if (read(ack[0], &byte, 1) == 1) {
		char path[64], map[32];
		int fd;

		snprintf(path, sizeof(path), "/proc/%d/uid_map", ns);
		snprintf(map, sizeof(map), "0 %u 1", UNPRIV_UID);
		fd = open(path, O_WRONLY);
		/* The child is in its namespace and waits for these maps:
		 * root writing them is the fixture, whole or failed. */
		if (fd < 0 || write(fd, map, strlen(map)) != (ssize_t)strlen(map))
			rt2_bad(__FILE_NAME__, __LINE__, "root uid_map write: %s",
				strerror(errno));
		if (fd >= 0)
			close(fd);
		snprintf(path, sizeof(path), "/proc/%d/setgroups", ns);
		if (write_file(path, "deny"))
			rt2_bad(__FILE_NAME__, __LINE__, "root setgroups deny write: %s",
				strerror(errno));
		snprintf(path, sizeof(path), "/proc/%d/gid_map", ns);
		snprintf(map, sizeof(map), "0 %u 1", UNPRIV_GID);
		fd = open(path, O_WRONLY);
		if (fd < 0 || write(fd, map, strlen(map)) != (ssize_t)strlen(map))
			rt2_bad(__FILE_NAME__, __LINE__, "root gid_map write: %s",
				strerror(errno));
		if (fd >= 0)
			close(fd);
		if (write(go[1], "x", 1) != 1)
			rt2_bad(__FILE_NAME__, __LINE__, "userns go signal: %s", strerror(errno));
	}
	close(go[1]);
	close(ack[0]);
	if (waitpid(ns, &status, 0) != ns)
		rt2_bad(__FILE_NAME__, __LINE__, "wait for the user-namespace child: %s",
			strerror(errno));
	else if (!WIFEXITED(status) || WEXITSTATUS(status))
		rt2_bad(__FILE_NAME__, __LINE__,
			"the user-namespace child ended with status 0x%x (108 could not become the user, 104 lost its parent's signal)",
			status);
	if (mount(NULL, RT2_TRACE_DIR, NULL, MS_REMOUNT, "mode=0700,gid=0"))
		rt2_bad(__FILE_NAME__, __LINE__, "remount %s mode=0700,gid=0 after the probe: %s",
			RT2_TRACE_DIR, strerror(errno));
}

int rt2_routes_group(void)
{
	struct routes_arg a;

	memset(&a, 0, sizeof(a));
	if (getuid() != 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "routes group must run as root");
		return 1;
	}
	if (!tracefs_present()) {
		rt2_bad(__FILE_NAME__, __LINE__, "%s is absent; mount tracefs in test.sh",
			RT2_TRACE_DIR);
		return 1;
	}

	/* Fixtures only root can make: a file handle, a mount fd and a held
	 * open fd of the tracefs README. Root's setup works or is a failure;
	 * only "this kernel was not built with it", by the errno that says
	 * so, is a probe that does not run. */
	a.mount_fd = -1;
	a.held_fd = open(RT2_TRACE_README, O_RDONLY);
	if (a.held_fd < 0)
		rt2_bad(__FILE_NAME__, __LINE__,
			"plain root cannot open %s (%s): no descriptor to hold across the mint",
			RT2_TRACE_README, strerror(errno));
	rt2_case = "routes/handle";
	{
		int mount_id;

		a.handle_len = 128;
		a.handle = malloc(a.handle_len);
		if (!a.handle)
			rt2_die(__FILE_NAME__, __LINE__, "malloc handle");
		memset(a.handle, 0, a.handle_len);
		a.handle->handle_bytes = 100;
		if (syscall(__NR_name_to_handle_at, AT_FDCWD, RT2_TRACE_README,
			    a.handle, &mount_id, 0) < 0) {
			/* Some filesystems (tracefs among them) export no
			 * handles: then there is none to open by. */
			if (errno == EOPNOTSUPP || errno == ENOSYS)
				rt2_notrun("open by handle into tracefs: name_to_handle_at answers %s there, so there is no handle to open by",
					   strerror(errno));
			else
				rt2_bad(__FILE_NAME__, __LINE__,
					"name_to_handle_at on tracefs: %s", strerror(errno));
			free(a.handle);
			a.handle = NULL;
		} else {
			a.mount_fd = open(RT2_TRACE_DIR, O_PATH);
			if (a.mount_fd < 0)
				rt2_bad(__FILE_NAME__, __LINE__, "open %s as a mount fd: %s",
					RT2_TRACE_DIR, strerror(errno));
		}
	}
	rt2_case = "routes";
	/* An overlay mount with tracefs as the lower layer, and one over
	 * debugfs; the real file's bytes for the comparison. */
	{
		int fd = open(RT2_TRACE_README, O_RDONLY);
		ssize_t n = fd >= 0 ? read(fd, a.real_readme, 64) : -1;

		if (n <= 0)
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root cannot read %s (%s): nothing to compare a read through an overlay with",
				RT2_TRACE_README, strerror(errno));
		else
			a.real_readme[n] = 0;
		if (fd >= 0)
			close(fd);
	}
	rt2_case = "routes/overlay";
	if (!make_dir("/tmp/rt2-ovl") && !make_dir("/tmp/rt2-ovl-upper") &&
	    !make_dir("/tmp/rt2-ovl-work")) {
		char opt[256];
		int overlayfs = 1;

		snprintf(opt, sizeof(opt),
			 "lowerdir=%s,upperdir=/tmp/rt2-ovl-upper,workdir=/tmp/rt2-ovl-work",
			 RT2_TRACE_DIR);
		if (mount("overlay", "/tmp/rt2-ovl", "overlay", 0, opt) == 0) {
			a.ovl_trace = 1;
			rt2_ok("overlay over tracefs mounted for the probe");
		} else if (errno == ENODEV) {
			/* "No such device" is mount's answer for a filesystem
			 * type the kernel does not have. */
			overlayfs = 0;
			rt2_notrun("overlayfs is not built into this kernel (mount ENODEV): the overlay probes over tracefs, debugfs and bpffs do not run");
		} else {
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root's overlay mount over tracefs: %s", strerror(errno));
		}
		snprintf(opt, sizeof(opt),
			 "lowerdir=%s,upperdir=/tmp/rt2-ovl-dbg-upper,workdir=/tmp/rt2-ovl-dbg-work",
			 RT2_DEBUG_DIR);
		if (!overlayfs) {
			/* said above */
		} else if (!fs_built("debugfs")) {
			rt2_notrun("debugfs is not built into this kernel (not in /proc/filesystems): the overlay probe over it does not run");
		} else if (make_dir("/tmp/rt2-ovl-dbg") || make_dir("/tmp/rt2-ovl-dbg-upper") ||
			   make_dir("/tmp/rt2-ovl-dbg-work")) {
			/* said by make_dir */
		} else if (mount("overlay", "/tmp/rt2-ovl-dbg", "overlay", 0, opt) < 0) {
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root's overlay mount over debugfs: %s", strerror(errno));
		} else {
			a.ovl_debug = 1;
		}
		/* A bpf filesystem of root's own, with one overlay over it. */
		snprintf(opt, sizeof(opt),
			 "lowerdir=/tmp/rt2-bpffs,upperdir=/tmp/rt2-ovl-bpf-upper,workdir=/tmp/rt2-ovl-bpf-work");
		if (!overlayfs) {
			/* said above */
		} else if (!fs_built("bpf")) {
			rt2_notrun("the bpf filesystem is not built into this kernel (not in /proc/filesystems): the overlay probe over it does not run");
		} else if (make_dir("/tmp/rt2-bpffs") || make_dir("/tmp/rt2-ovl-bpf") ||
			   make_dir("/tmp/rt2-ovl-bpf-upper") ||
			   make_dir("/tmp/rt2-ovl-bpf-work")) {
			/* said by make_dir */
		} else if (mount("bpf", "/tmp/rt2-bpffs", "bpf", 0, "") < 0) {
			rt2_bad(__FILE_NAME__, __LINE__, "plain root's bpffs mount: %s",
				strerror(errno));
		/* A name of its own in the tree, so that a listing that gets
		 * through has something of the tree in it. */
		} else if (mkdir("/tmp/rt2-bpffs/rt2-pins", 0755) < 0) {
			rt2_bad(__FILE_NAME__, __LINE__,
				"mkdir in root's own bpffs: %s", strerror(errno));
		} else if (mount("overlay", "/tmp/rt2-ovl-bpf", "overlay", 0, opt) < 0) {
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root's overlay mount over bpffs: %s", strerror(errno));
		} else {
			a.ovl_bpf = 1;
		}
	}

	/* Plain root first: the fixtures must work for a non-agent, and the
	 * refusal of RT2-LS-11 must not reach one. (routes/overlay, then
	 * routes/handle.) */
	if (a.ovl_trace) {
		int fd = open("/tmp/rt2-ovl/README", O_RDONLY);

		if (fd >= 0) {
			close(fd);
			rt2_ok("plain root reads the overlay file");
		} else {
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root cannot open the tracefs overlay file: %s",
				strerror(errno));
		}
		overlay_listing_allowed("/tmp/rt2-ovl", "tracefs");
	}
	if (a.ovl_debug)
		overlay_listing_allowed("/tmp/rt2-ovl-dbg", "debugfs");
	if (a.ovl_bpf)
		overlay_listing_allowed("/tmp/rt2-ovl-bpf", "bpffs");
	rt2_case = "routes/handle";
	if (a.handle && a.mount_fd >= 0) {
		int fd = syscall(__NR_open_by_handle_at, a.mount_fd, a.handle,
				 O_RDONLY);

		if (fd >= 0) {
			close(fd);
			rt2_ok("plain root opens by handle");
		} else {
			/* No control, no probe: the agent's refusal would
			 * prove nothing. */
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root open_by_handle_at of tracefs: %s",
				strerror(errno));
			free(a.handle);
			a.handle = NULL;
		}
	}
	rt2_case = "routes";
	/* The ring itself, and both requests, for a caller that is no agent. */
	a.uring_ok = uring_controls();

	if (cap_agent(probe_body, &a)) {
		rt2_bad(__FILE_NAME__, __LINE__, "cap agent run");
	}

	/* The capability-free variant: an unprivileged user's own overlay. */
	rt2_case = "routes/userns-overlay";
	userns_overlay_probe(&a);
	rt2_case = "routes";

	if (a.held_fd >= 0)
		close(a.held_fd);
	if (a.mount_fd >= 0)
		close(a.mount_fd);
	umount2("/tmp/rt2-ovl", MNT_DETACH);
	umount2("/tmp/rt2-ovl-dbg", MNT_DETACH);
	umount2("/tmp/rt2-ovl-bpf", MNT_DETACH);
	umount2("/tmp/rt2-bpffs", MNT_DETACH);
	return rt2_failed ? 1 : 0;
}
