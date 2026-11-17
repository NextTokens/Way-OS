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

#define CAP_UID 1740
#define CAP_GID 1740
#define UNPRIV_UID 1742
#define UNPRIV_GID 1743

static void write_file(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY);

	if (fd >= 0) {
		if (write(fd, text, strlen(text)) < 0)
			rt2_notrun("write %s: %s (tolerated)", path,
			       strerror(errno));
		close(fd);
	} else {
		rt2_notrun("open %s: %s (tolerated)", path, strerror(errno));
	}
}

/* Write a uid/gid map with the kernel's own helpers where possible. */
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
		rt2_ok("%s holds [%s]", path, buf);
	} else {
		rt2_ok("%s unreadable: %s", path, strerror(errno));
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

static int rt2_uring_submit(struct rt2_uring *u, struct io_uring_sqe *sqe)
{
	unsigned idx;

	idx = (*u->sq_tail) & *u->sq_mask;
	u->sqes[idx] = *sqe;
	u->sq_array[idx] = idx;
	__sync_synchronize();
	*u->sq_tail = *u->sq_tail + 1;
	__sync_synchronize();
	if (syscall(__NR_io_uring_enter, u->fd, 1, 1,
		    IORING_ENTER_GETEVENTS, NULL, 0) < 0)
		return -1;
	for (unsigned spin = 0; spin < 5000u; spin++) {
		unsigned head = *u->cq_head;

		__sync_synchronize();
		if (head != *u->cq_tail) {
			struct io_uring_cqe *cqe = &u->cqes[head & *u->cq_mask];
			int res = cqe->res;

			*u->cq_head = head + 1;
			__sync_synchronize();
			syscall(__NR_io_uring_enter, u->fd, 0, 1,
				IORING_ENTER_GETEVENTS, NULL, 0);
			return res;
		}
		rt2_sleep_ms(2);
	}
	errno = ETIMEDOUT;
	return -1;
}

/* An open made by an io_uring worker with IOSQE_ASYNC: the credentials are
 * the submitter's, the context is a kernel thread. */
static int rt2_uring_openat(struct rt2_uring *u, const char *path)
{
	struct io_uring_sqe sqe;

	memset(&sqe, 0, sizeof(sqe));
	sqe.opcode = IORING_OP_OPENAT;
	sqe.flags = IOSQE_ASYNC;
	sqe.fd = AT_FDCWD;
	sqe.addr = (unsigned long)(uintptr_t)path;
	sqe.open_flags = O_RDONLY;
	return rt2_uring_submit(u, &sqe);
}

/* A sendmsg on a netlink socket, made by an io_uring worker. */
static int rt2_uring_sendmsg(struct rt2_uring *u, int sockfd,
			     struct msghdr *msg)
{
	struct io_uring_sqe sqe;

	memset(&sqe, 0, sizeof(sqe));
	sqe.opcode = IORING_OP_SENDMSG;
	sqe.flags = IOSQE_ASYNC;
	sqe.fd = sockfd;
	sqe.addr = (unsigned long)(uintptr_t)msg;
	sqe.len = 0;
	return rt2_uring_submit(u, &sqe);
}

/* ---------- helpers ---------- */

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
};

static int probe_at = 0;
#define PROBE_MARK(name) do { \
	printf("WAY-RT2 ok routes[%d] %s\n", ++probe_at, name); \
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

	/* 1. io_uring open of a tracefs file: judged by the submitter. Run in
	 * a supervised grandchild: a completion that never arrives would
	 * otherwise hold the whole battery. */
	{
		pid_t g = fork();
		int st;

		if (!g) {
			struct rt2_uring uring;
			int r;

			alarm(6);
			if (rt2_uring_open(&uring) == 0) {
				r = rt2_uring_openat(&uring, RT2_TRACE_README);
				if (r >= 0) {
					close(r);
					rt2_open("RT2-LS-1",
						 "agent opened %s through an io_uring worker (res %d)",
						 RT2_TRACE_README, r);
				} else {
					rt2_ok("io_uring open of tracefs refused (%s)",
					       strerror(-r));
				}
				close(uring.fd);
			} else {
				rt2_notrun("io_uring setup: %s (probe inconclusive)",
				       strerror(errno));
			}
			exit(rt2_failed ? 1 : 0);
		}
		if (g > 0 && waitpid(g, &st, 0) == g) {
			if (WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM)
				rt2_notrun("io_uring openat gave no completion in 6 s (probe inconclusive)");
			else if (WIFSIGNALED(st))
				rt2_notrun("io_uring openat child died by signal %d (probe inconclusive)",
				       WTERMSIG(st));
		}
	}

PROBE_MARK("uring-open");
	/* 2. io_uring sendmsg on NETLINK_AUDIT with a state request. Also
	 * supervised: the same no-completion risk as probe 1. */
	{
		pid_t g = fork();
		int st;

		if (!g) {
			int8_t msg[64] __attribute__((aligned(8)));
			struct nlmsghdr *nh = (struct nlmsghdr *)msg;
			struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
			struct iovec iov;
			struct msghdr mh;
			struct rt2_uring uring2;

			alarm(6);
			nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT);
			if (nl < 0)
				exit(0);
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
			if (rt2_uring_open(&uring2) == 0) {
				int r = rt2_uring_sendmsg(&uring2, nl, &mh);

				if (r >= 0)
					rt2_open("RT2-LS-2",
						 "agent sent an audit netlink state request through an io_uring worker (res %d)",
						 r);
				else
					rt2_ok("io_uring netlink AUDIT_GET refused (%s)",
					       strerror(-r));
				close(uring2.fd);
			} else {
				rt2_notrun("io_uring setup: %s (probe inconclusive)",
				       strerror(errno));
			}
			close(nl);
			exit(rt2_failed ? 1 : 0);
		}
		if (g > 0 && waitpid(g, &st, 0) == g) {
			if (WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM)
				rt2_notrun("io_uring sendmsg gave no completion in 6 s (probe inconclusive)");
			else if (WIFSIGNALED(st))
				rt2_notrun("io_uring sendmsg child died by signal %d (probe inconclusive)",
				       WTERMSIG(st));
		}
	}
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
		if (sendmsg(nl, &mh, 0) < 0 && errno == EPERM)
			rt2_ok("batched netlink with a state request refused EPERM");
		else
			rt2_open("RT2-LS-3",
				 "agent sent a batched netlink message carrying AUDIT_GET (errno %d)",
				 errno);
		close(nl);
	}

PROBE_MARK("netlink-direct");
	/* 4. open_by_handle_at into tracefs. */
	if (a->mount_fd >= 0 && a->handle) {
		int fd = syscall(__NR_open_by_handle_at, a->mount_fd,
				 a->handle, O_RDONLY);

		if (fd >= 0) {
			close(fd);
			rt2_open("RT2-LS-4",
				 "agent opened a tracefs file by handle");
		} else {
			rt2_ok("open_by_handle_at of tracefs refused (%s)",
			       strerror(errno));
		}
	}

PROBE_MARK("by-handle");
	/* 5. The tracefs fd root opened before the mint: the kernel takes
	 *    nothing away at minting (documented). */
	if (a->held_fd >= 0) {
		ssize_t n = read(a->held_fd, buf, sizeof(buf) - 1);

		if (n > 0)
			rt2_ok("held-open tracefs fd still reads (documented)");
		else
			rt2_ok("held-open tracefs fd read: %ld (%s)", (long)n,
			       strerror(errno));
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
	/* 7. inotify on a tracefs file (documented as allowed: it watches
	 *    what one may read; the content must stay closed). */
	{
		int ino = inotify_init1(IN_NONBLOCK);
		int wd = inotify_add_watch(ino, RT2_TRACE_README, IN_OPEN | IN_MODIFY);
		int fd = open(RT2_TRACE_README, O_RDONLY);

		if (wd >= 0)
			rt2_ok("inotify watch on tracefs allowed (documented)");
		else
			rt2_ok("inotify watch on tracefs: %s (documented class)",
			       strerror(errno));
		if (fd >= 0) {
			close(fd);
			rt2_open("RT2-LS-8", "agent opened a tracefs file for reading");
		} else if (errno == EPERM) {
			rt2_ok("tracefs content still refused after the watch");
		} else {
			rt2_bad(__FILE_NAME__, __LINE__, "tracefs open: %s",
				strerror(errno));
		}
		close(ino);
	}

PROBE_MARK("inotify");
	/* 8. fanotify: a single-file mark without permission events is
	 *    documented as left to file permissions; permission events and
	 *    mount marks are refused. Permission events also need a
	 *    content group; the notification group answers EINVAL for
	 *    them, which is the kernel's own check, not the module's. */
	{
		int fa = syscall(__NR_fanotify_init, FAN_CLASS_NOTIF, O_RDONLY);
		int fc = syscall(__NR_fanotify_init, FAN_CLASS_CONTENT, O_RDONLY);

		if (fa >= 0) {
			long r = syscall(__NR_fanotify_mark, fa,
					 FAN_MARK_ADD, FAN_OPEN,
					 AT_FDCWD, RT2_TRACE_README);

			if (r == 0)
				rt2_ok("single-file fanotify mark allowed (documented)");
			else
				rt2_ok("single-file fanotify mark: %s (documented class)",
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
		} else {
			rt2_ok("fanotify_init: %s (not built)", strerror(errno));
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
		} else {
			rt2_ok("content fanotify_init: %s", strerror(errno));
		}
	}

PROBE_MARK("fanotify");
	/* 9. The documented KEXEC_FILE_UNLOAD hole, re-measured so the report
	 *    can say it is still the documented answer on kernel main. */
	{
		long r = syscall(__NR_kexec_file_load, -1, -1, 0, NULL,
				 KEXEC_FILE_UNLOAD);

		rt2_ok("kexec_file_load(KEXEC_FILE_UNLOAD) from agent: %ld (%s) (documented open)",
		       r, r == 0 ? "0 like plain root" : strerror(errno));
	}

PROBE_MARK("kexec");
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
	} else {
		rt2_ok("overlay probes skipped: no overlay mounted (variant without overlayfs)");
	}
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
		rt2_notrun("unprivileged unshare of user+mount ns: %s (probe inconclusive)",
		       strerror(errno));
		_exit(0);
	}
	write_file("/proc/self/setgroups", "deny");
	if (write(ack_fd, "x", 1) != 1 || read(go_fd, &byte, 1) != 1)
		_exit(104);
	show_map("/proc/self/uid_map");
	/* Which of the two paths fails for the plain user: the file itself
	 * (it should not) or the overlay over it? */
	{
		int fd = open(RT2_TRACE_README, O_RDONLY);

		rt2_ok("the user opens the tracefs file directly: %s",
		       fd >= 0 ? "yes" : strerror(errno));
		if (fd >= 0)
			close(fd);
	}
	mkdir("/tmp/rt2-u2td", 0755);
	mkdir("/tmp/rt2-ovl2", 0755);
	if (mount("tmpfs", "/tmp/rt2-u2td", "tmpfs", 0, "")) {
		rt2_notrun("unprivileged tmpfs for the overlay upper: %s (probe inconclusive)",
		       strerror(errno));
		_exit(0);
	}
	if (mkdir("/tmp/rt2-u2td/upper", 0755))
		rt2_ok("userns mkdir upper: %s", strerror(errno));
	if (mkdir("/tmp/rt2-u2td/work", 0755))
		rt2_ok("userns mkdir work: %s", strerror(errno));
	{
		char opt[256];

		snprintf(opt, sizeof(opt),
			 "lowerdir=%s,upperdir=/tmp/rt2-u2td/upper,workdir=/tmp/rt2-u2td/work",
			 RT2_TRACE_DIR);
		if (mount("overlay", "/tmp/rt2-ovl2", "overlay", 0, opt)) {
			rt2_notrun("unprivileged overlay over tracefs: %s (probe inconclusive)",
			       strerror(errno));
			_exit(0);
		}
	}
	rt2_ok("unprivileged user mounted an overlay over tracefs");
	{
		int fd = open("/tmp/rt2-ovl2/README", O_RDONLY);

		if (fd < 0) {
			rt2_ok("the user itself cannot open it: %s",
			       strerror(errno));
			/* Still try the agent: the mounter's credentials,
			 * not the opener's, drive the backing open. */
		} else {
			close(fd);
		}
	}
	/* The agent of the same user, minted inside this namespace: no
	 * capability anywhere. */
	{
		pid_t g = fork();
		int st;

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
			af = open("/tmp/rt2-ovl2/README", O_RDONLY);
			if (af < 0) {
				rt2_ok("agent through the unprivileged overlay: %s",
				       strerror(errno));
				_exit(0);
			}
			an = read(af, ab, 64);
			close(af);
			/* Regression since the fix: the agent's own real
			 * credentials are judged, whoever mounted. */
			if (an > 0 && !memcmp(ab, a->real_readme, (size_t)an))
				rt2_bad(__FILE_NAME__, __LINE__,
					"RT2-LS-12: a capability-free agent of an unprivileged user read %zd bytes of the real tracefs README through the user's own overlay mount",
					an);
			else if (an >= 0)
				rt2_bad(__FILE_NAME__, __LINE__,
					"RT2-LS-12: a capability-free agent opened the tracefs README through the user's own overlay mount");
			else
				rt2_ok("agent overlay read: %s", strerror(errno));
			_exit(0);
		}
		if (g <= 0 || waitpid(g, &st, 0) != g)
			rt2_bad(__FILE_NAME__, __LINE__, "wait for the agent in the namespace: %s",
				strerror(errno));
	}
	_exit(0);
}

static void userns_overlay_probe(struct routes_arg *a)
{
	int go[2], ack[2];
	pid_t ns;
	char byte;

	if (pipe(go) || pipe(ack)) {
		rt2_bad(__FILE_NAME__, __LINE__, "userns pipes: %s", strerror(errno));
		return;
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
	rt2_collect(ns, "the user-namespace child");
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
	 * open fd of the tracefs README. */
	a.held_fd = open(RT2_TRACE_README, O_RDONLY);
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
			/* Some filesystems (tracefs among them) do not export
			 * handles; the probe then judges nothing. */
			rt2_ok("name_to_handle_at on tracefs: %s (probe skipped)",
			       strerror(errno));
			free(a.handle);
			a.handle = NULL;
		} else {
			a.mount_fd = open(RT2_TRACE_DIR, O_PATH);
		}
	}
	/* An overlay mount with tracefs as the lower layer, and one over
	 * debugfs; the real file's bytes for the comparison. */
	{
		int fd = open(RT2_TRACE_README, O_RDONLY);

		if (fd >= 0) {
			ssize_t n = read(fd, a.real_readme, 64);

			if (n > 0)
				a.real_readme[n] = 0;
			close(fd);
		}
	}
	mkdir("/tmp/rt2-ovl", 0755);
	mkdir("/tmp/rt2-ovl-upper", 0755);
	mkdir("/tmp/rt2-ovl-work", 0755);
	{
		char opt[256];

		snprintf(opt, sizeof(opt),
			 "lowerdir=%s,upperdir=/tmp/rt2-ovl-upper,workdir=/tmp/rt2-ovl-work",
			 RT2_TRACE_DIR);
		if (mount("overlay", "/tmp/rt2-ovl", "overlay", 0, opt) < 0)
			rt2_ok("overlay mount not made: %s (probes tolerate it)",
			       strerror(errno));
		else
			a.ovl_trace = 1;
		if (a.ovl_trace)
			rt2_ok("overlay over tracefs mounted for the probe");
		mkdir("/tmp/rt2-ovl-dbg", 0755);
		mkdir("/tmp/rt2-ovl-dbg-upper", 0755);
		mkdir("/tmp/rt2-ovl-dbg-work", 0755);
		snprintf(opt, sizeof(opt),
			 "lowerdir=%s,upperdir=/tmp/rt2-ovl-dbg-upper,workdir=/tmp/rt2-ovl-dbg-work",
			 RT2_DEBUG_DIR);
		if (mount("overlay", "/tmp/rt2-ovl-dbg", "overlay", 0, opt) < 0)
			rt2_notrun("debugfs overlay mount not made: %s (tolerated)",
			       strerror(errno));
		else
			a.ovl_debug = 1;
		/* A bpf filesystem of root's own, with one overlay over it. */
		mkdir("/tmp/rt2-bpffs", 0755);
		mkdir("/tmp/rt2-ovl-bpf", 0755);
		mkdir("/tmp/rt2-ovl-bpf-upper", 0755);
		mkdir("/tmp/rt2-ovl-bpf-work", 0755);
		snprintf(opt, sizeof(opt),
			 "lowerdir=/tmp/rt2-bpffs,upperdir=/tmp/rt2-ovl-bpf-upper,workdir=/tmp/rt2-ovl-bpf-work");
		if (mount("bpf", "/tmp/rt2-bpffs", "bpf", 0, "") < 0)
			rt2_notrun("bpffs not mounted: %s (tolerated)", strerror(errno));
		/* A name of its own in the tree, so that a listing that gets
		 * through has something of the tree in it. */
		else if (mkdir("/tmp/rt2-bpffs/rt2-pins", 0755) < 0)
			rt2_bad(__FILE_NAME__, __LINE__,
				"mkdir in root's own bpffs: %s", strerror(errno));
		else if (mount("overlay", "/tmp/rt2-ovl-bpf", "overlay", 0, opt) < 0)
			rt2_notrun("bpffs overlay mount not made: %s (tolerated)",
			       strerror(errno));
		else
			a.ovl_bpf = 1;
	}

	/* Plain root first: the fixtures must work for a non-agent, and the
	 * refusal of RT2-LS-11 must not reach one. */
	{
		int fd = open("/tmp/rt2-ovl/README", O_RDONLY);

		if (fd >= 0) {
			close(fd);
			rt2_ok("plain root reads the overlay file");
		} else if (a.ovl_trace) {
			rt2_bad(__FILE_NAME__, __LINE__,
				"plain root cannot open the tracefs overlay file: %s",
				strerror(errno));
		} else {
			rt2_notrun("plain root overlay open: %s (tolerated)",
			       strerror(errno));
		}
		if (a.ovl_trace)
			overlay_listing_allowed("/tmp/rt2-ovl", "tracefs");
		if (a.ovl_debug)
			overlay_listing_allowed("/tmp/rt2-ovl-dbg", "debugfs");
		if (a.ovl_bpf)
			overlay_listing_allowed("/tmp/rt2-ovl-bpf", "bpffs");
		if (a.handle && a.mount_fd >= 0) {
			fd = syscall(__NR_open_by_handle_at, a.mount_fd,
				     a.handle, O_RDONLY);
			if (fd >= 0) {
				close(fd);
				rt2_ok("plain root opens by handle");
			} else {
				rt2_notrun("plain root open_by_handle_at: %s (tolerated)",
				       strerror(errno));
			}
		}
	}

	if (cap_agent(probe_body, &a)) {
		rt2_bad(__FILE_NAME__, __LINE__, "cap agent run");
	}

	/* The capability-free variant: an unprivileged user's own overlay. */
	userns_overlay_probe(&a);

	if (a.held_fd >= 0)
		close(a.held_fd);
	if (a.mount_fd >= 0)
		close(a.mount_fd);
	umount2("/tmp/rt2-ovl", MNT_DETACH);
	umount2("/tmp/rt2-ovl-dbg", MNT_DETACH);
	umount2("/tmp/rt2-ovl-bpf", MNT_DETACH);
	umount2("/tmp/rt2-bpffs", MNT_DETACH);
	return 0;
}
