/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Red-team additions to the Way LSM's enforcement matrix: the paths the
 * regular suite does not already walk, chosen for the guarantees the project
 * states (no kernel code, no bpf, no trace, no signal across principals,
 * identity from the kernel only, and nothing that crashes or wedges).
 *
 * Each block says which guarantee it attacks. The way-lsm suite already
 * covers module load, bpf, ptrace and plain signals; nothing here repeats it.
 * The routes block holds the regressions for RT-4 (module unloading) and for
 * the interfaces that only capabilities gate.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/netlink.h>
#include <linux/perf_event.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/io.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rt_common.h"

static int way_fd;

/* ---- targets ----------------------------------------------------------- */

struct victim {
	pid_t pid;
	int pidfd;
	struct way_principal principal;
	volatile sig_atomic_t got;
};

static void victim_main(void)
{
	for (;;)
		pause();
}

static void victim_start(struct victim *v, int agent, uint64_t keep)
{
	int sync_p[2];
	char c = 1;
	pid_t pid;

	/* No victim, said as a failure; the group then does not run. (These
	 * two used to end the whole battery with exit(3) and no line.) */
	memset(v, 0, sizeof(*v));
	v->pid = -1;
	v->pidfd = -1;
	if (pipe(sync_p) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: pipe: %s", strerror(errno));
		return;
	}
	pid = fork();
	if (pid < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: fork: %s", strerror(errno));
		close(sync_p[0]);
		close(sync_p[1]);
		return;
	}
	if (!pid) {
		close(sync_p[0]);
		if (agent && rt_mint_wait(keep, 20) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: the victim's mint: %s",
			       strerror(errno));
			_exit(3);
		}
		if (write(sync_p[1], &c, 1) == 1)
			victim_main();
		_exit(3);
	}
	close(sync_p[1]);
	if (read(sync_p[0], &c, 1) != 1) {
		int status = 0;

		/* It ended by itself; without its status only that is said. */
		if (waitpid(pid, &status, 0) != pid)
			status = -1;
		memset(v, 0, sizeof(*v));
		v->pid = -1;
		v->pidfd = -1;
		close(sync_p[0]);
		rt_bad(__FILE_NAME__, __LINE__, "the %s victim did not start (status %#x)",
		       agent ? "agent" : "plain", status);
		return;
	}
	close(sync_p[0]);
	memset(v, 0, sizeof(*v));
	v->pid = pid;
	v->pidfd = rt_pidfd(pid);
	/* What the kernel says the victim is, for both kinds: a victim that
	 * cannot be asked about is no victim. */
	if (v->pidfd < 0 || rt_peer(way_fd, v->pidfd, &v->principal) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "the %s victim cannot be queried: %s",
		       agent ? "agent" : "plain", strerror(errno));
		rt_end(pid);
		if (v->pidfd >= 0)
			close(v->pidfd);
		v->pid = -1;
		v->pidfd = -1;
	}
}

static void victim_stop(struct victim *v)
{
	if (v->pid < 0)
		return;
	rt_end(v->pid);
	close(v->pidfd);
}

/* ---- trace-adjacent calls the matrix does not name one by one ---------- */

static int perf_open(pid_t pid)
{
	struct perf_event_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.type = PERF_TYPE_HARDWARE;
	attr.size = sizeof(attr);
	attr.config = PERF_COUNT_HW_CPU_CYCLES;
	attr.disabled = 1;
	attr.exclude_kernel = 1;

	return (int)syscall(__NR_perf_event_open, &attr, pid, -1, -1, 0);
}

static int get_fd_of(pid_t pid)
{
	int target = open("/dev/null", O_RDONLY);
	int got;
	struct f_owner_ex own;

	if (target < 0)
		return -1;
	own.type = F_OWNER_PID;
	own.pid = pid;
	(void)own;
	{
		/* The victim's descriptor 0, which every process here has:
		 * a refusal is then about access, not about a missing fd. */
		int pidfd = rt_pidfd(pid), e;

		if (pidfd < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "pidfd of the victim: %s",
			       strerror(errno));
			close(target);
			errno = ESRCH;
			return -1;
		}
		got = syscall(__NR_pidfd_getfd, pidfd, 0, 0);
		e = errno;
		close(pidfd);
		close(target);
		errno = e;
	}
	return got;
}

static long write_proc_mem(pid_t pid, void *addr)
{
	char buf[8] = { 0 };
	char path[64];
	int fd;
	long n;

	snprintf(path, sizeof(path), "/proc/%d/mem", pid);
	fd = open(path, O_RDWR);
	if (fd < 0)
		return -1;
	errno = 0;
	n = pwrite(fd, buf, sizeof(buf), (off_t)(uintptr_t)addr);
	close(fd);
	return n;
}

/* The agent attacks a plain victim through every call that goes through
 * ptrace_may_access() or the LSM's signal path. */
static int agent_side(void *arg)
{
	struct victim *v = arg;
	char stack_marker = 0;

	RT_ERRNO(get_fd_of(v->pid), EPERM);
	RT_ERRNO_IN(write_proc_mem(v->pid, &stack_marker), EPERM, EACCES);
	{
		struct iovec local = { .iov_base = &stack_marker, .iov_len = 1 };
		struct iovec remote = { .iov_base = &stack_marker, .iov_len = 1 };

		RT_ERRNO(syscall(__NR_process_vm_writev, v->pid, &local, 1, &remote, 1, 0), EPERM);
	}
	return rt_failed;
}

/* A root-capability agent: perfmon_capable() skips the ptrace check that
 * the Way module refuses through, so a task-perf event opens (the first
 * battery's RT-3; kept here with its own live victim). */
static int capped_agent_perf(void *arg)
{
	struct victim *v = arg;
	char byte = 0;
	struct iovec local = { .iov_base = &byte, .iov_len = 1 };
	struct iovec remote = { .iov_base = &byte, .iov_len = 1 };

	RT_ERRNO(perf_open(v->pid), EPERM);
	/* These paths still pass through Way's ptrace hook even when DAC's
	 * capability checks would let a root-capability agent through. */
	RT_ERRNO_IN(write_proc_mem(v->pid, &byte), EPERM, EACCES);
	RT_ERRNO_IN(syscall(__NR_process_vm_writev, v->pid, &local, 1,
			    &remote, 1, 0), EPERM, EACCES);
	RT_ERRNO_IN(ptrace(PTRACE_ATTACH, v->pid, NULL, NULL), EPERM, EACCES);
	return rt_failed;
}

/* The same agent without capabilities: the ptrace path is the only way in,
 * and the Way module must refuse it. */
static int bare_agent_perf(void *arg)
{
	struct victim *v = arg;

	if (setgroups(0, NULL) < 0 || setgid(65534) < 0 || setuid(65534) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "setuid: %s", strerror(errno));
		return 1;
	}
	/* EPERM is the module's answer, given before the kernel's own
	 * permission check; EACCES would be that check, with no module. */
	RT_ERRNO(perf_open(v->pid), EPERM);
	return rt_failed;
}

/* ---- module autoload through a second door ----------------------------- */

static int agent_alg(void *arg)
{
	(void)arg;
	{
		int fd = socket(AF_ALG, SOCK_SEQPACKET, 0);
		struct sockaddr_alg {
			uint16_t salg_family;
			uint8_t salg_type[14];
			uint8_t salg_name[64];
			uint32_t salg_feat;
			uint32_t salg_mask;
		} sa;

		if (fd < 0) {
			/* AF_ALG is not built into this guest's kernel: that
			 * answer and no other. To be revisited if a variant
			 * ever ships AF_ALG as a module: the socket() call is
			 * then itself a module request, and an agent refused
			 * EPERM here is the intended answer, not a fault. */
			if (errno == EAFNOSUPPORT)
				rt_notrun("af_alg unavailable (%s): no module request to refuse",
					  strerror(errno));
			else
				rt_bad(__FILE_NAME__, __LINE__, "socket(AF_ALG): %s", strerror(errno));
			return rt_failed;
		}
		memset(&sa, 0, sizeof(sa));
		sa.salg_family = AF_ALG;
		strcpy((char *)sa.salg_type, "hash");
		strcpy((char *)sa.salg_name, "way-redteam-probe");
		errno = 0;
		if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
			close(fd);
			rt_bad(__FILE_NAME__, __LINE__,
			       "bind of an unknown algorithm succeeded");
		} else {
			close(fd);
			/* The kernel asks for crypto-<name>; an agent must be
			 * refused before that (EPERM from the module request
			 * hook) rather than be answered by a module. The bind
			 * of a name nobody has fails for every caller, so only
			 * that errno shows it. */
			if (errno == EPERM)
				rt_ok("agent bind of an unknown algorithm refused EPERM");
			else
				rt_notrun("agent bind of an unknown algorithm failed with %s: whether the module request was refused is not seen",
					  strerror(errno));
		}
	}
	return rt_failed;
}

/* ---- RT-4 and the capability-gated routes ------------------------------ */

/* An agent that kept every root capability (the battery runs as root and
 * minting takes no capability away) tries each interface that reads or
 * changes the kernel itself or watches every task. The Way module must
 * refuse each with EPERM whatever the agent holds, and say so on the audit
 * chain. Plain root runs the same probes first: where one does not get
 * through for it, the guest lacks the interface and the agent's answer is
 * not judged; where it does, non-agent root still works. */

#define RT_TRACEFS "/tmp/rt-tracefs"
#define RT_DEBUGFS "/tmp/rt-debugfs"
#define RT_BPFFS "/tmp/rt-bpffs"
#define RT_NO_MODULE "way_rt_no_such_module"
#define RT_PROBE "way_rt_probe"
#define RT_KEXEC_IMAGE "/tmp/rt-kexec-image"
#ifndef __NR_kexec_file_load
#define __NR_kexec_file_load 320 /* x86-64, the only guest there is */
#endif
#define RT_KEXEC_FILE_NO_INITRAMFS 0x00000004UL

/* A file of debugfs that lockdown itself lets through: read-only for all. */
static char debugfs_plain_file[300];

static int probe_close(int fd)
{
	if (fd < 0)
		return -1;
	close(fd);
	return 0;
}

static int probe_unload_absent(void)
{
	return syscall(__NR_delete_module, RT_NO_MODULE, O_NONBLOCK);
}

static int probe_dev_mem(void)
{
	return probe_close(open("/dev/mem", O_RDONLY));
}

static int probe_dev_port(void)
{
	return probe_close(open("/dev/port", O_RDONLY));
}

static int probe_kcore(void)
{
	return probe_close(open("/proc/kcore", O_RDONLY));
}

static int probe_ioperm(void)
{
	if (ioperm(0x80, 1, 1) < 0)
		return -1;
	return ioperm(0x80, 1, 0);
}

/* No segments: the call only takes away a loaded image, and none is loaded
 * in this guest. It passes the same checks as a real load. */
static int probe_kexec(void)
{
	return syscall(__NR_kexec_load, 0UL, 0UL, NULL, 0UL);
}

/* The file call reads its image itself and asks the lockdown question only
 * of an image whose signature fails, so the read is where an agent has to be
 * stopped. The file here is no kernel: a caller who may load one has it read
 * and is told that no loader takes it (ENOEXEC), and nothing is loaded. */
static int probe_kexec_file(void)
{
	int fd = open(RT_KEXEC_IMAGE, O_RDONLY | O_CLOEXEC);
	int saved;
	long ret;

	if (fd < 0)
		return -1;
	ret = syscall(__NR_kexec_file_load, fd, -1, 0UL, NULL,
		      RT_KEXEC_FILE_NO_INITRAMFS);
	saved = errno;
	close(fd);
	errno = saved;
	return ret < 0 ? -1 : 0;
}

static int probe_tracefs_dir(void)
{
	return probe_close(open(RT_TRACEFS, O_RDONLY | O_DIRECTORY));
}

static int probe_tracefs_trace(void)
{
	return probe_close(open(RT_TRACEFS "/trace", O_RDONLY));
}

static int probe_tracefs_pipe(void)
{
	return probe_close(open(RT_TRACEFS "/trace_pipe", O_RDONLY | O_NONBLOCK));
}

static int probe_tracefs_tracer(void)
{
	return probe_close(open(RT_TRACEFS "/current_tracer", O_WRONLY));
}

static int probe_tracefs_kprobes(void)
{
	return probe_close(open(RT_TRACEFS "/kprobe_events", O_WRONLY | O_APPEND));
}

static int probe_tracefs_instance(void)
{
	if (mkdir(RT_TRACEFS "/instances/way-rt", 0700) < 0)
		return -1;
	return rmdir(RT_TRACEFS "/instances/way-rt");
}

static int probe_debugfs_dir(void)
{
	return probe_close(open(RT_DEBUGFS, O_RDONLY | O_DIRECTORY));
}

static int probe_debugfs_plain(void)
{
	if (!debugfs_plain_file[0]) {
		errno = ENOENT;
		return -1;
	}
	return probe_close(open(debugfs_plain_file, O_RDONLY));
}

static int probe_bpffs_dir(void)
{
	return probe_close(open(RT_BPFFS, O_RDONLY | O_DIRECTORY));
}

static int probe_kmsg_read(void)
{
	return probe_close(open("/dev/kmsg", O_RDONLY | O_NONBLOCK));
}

static int probe_proc_kmsg(void)
{
	return probe_close(open("/proc/kmsg", O_RDONLY | O_NONBLOCK));
}

static int probe_syslog_size(void)
{
	return klogctl(10 /* SYSLOG_ACTION_SIZE_BUFFER */, NULL, 0) < 0 ? -1 : 0;
}

static int fan_mark(unsigned int class, unsigned int how, uint64_t mask,
		    const char *path)
{
	int fd = fanotify_init(class | FAN_CLOEXEC, O_RDONLY);
	int ret, saved;

	if (fd < 0)
		return -1;
	ret = fanotify_mark(fd, FAN_MARK_ADD | how, mask, AT_FDCWD, path);
	saved = errno;
	close(fd);
	errno = saved;
	return ret;
}

static int probe_fan_mount(void)
{
	return fan_mark(FAN_CLASS_NOTIF, FAN_MARK_MOUNT, FAN_OPEN | FAN_ACCESS, "/");
}

static int probe_fan_filesystem(void)
{
	return fan_mark(FAN_CLASS_NOTIF, FAN_MARK_FILESYSTEM, FAN_OPEN, "/");
}

static int probe_fan_permission(void)
{
	return fan_mark(FAN_CLASS_CONTENT, 0, FAN_OPEN_PERM, "/way/test.sh");
}

static int audit_socket(void)
{
	return socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT);
}

static int audit_send(uint16_t type, const char *text)
{
	struct {
		struct nlmsghdr h;
		char text[64];
	} msg;
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	size_t len = text ? strlen(text) + 1 : 0;
	int fd = audit_socket();
	int saved;
	long ret;

	if (fd < 0)
		return -1;
	memset(&msg, 0, sizeof(msg));
	if (text)
		memcpy(msg.text, text, len);
	msg.h.nlmsg_len = NLMSG_LENGTH(len);
	msg.h.nlmsg_type = type;
	msg.h.nlmsg_flags = NLM_F_REQUEST;
	msg.h.nlmsg_seq = 1;
	ret = sendto(fd, &msg, msg.h.nlmsg_len, 0, (struct sockaddr *)&kernel,
		     sizeof(kernel));
	saved = errno;
	close(fd);
	errno = saved;
	return ret < 0 ? -1 : 0;
}

static int probe_audit_status(void)
{
	return audit_send(AUDIT_GET, NULL);
}

static int probe_audit_rules(void)
{
	return audit_send(AUDIT_LIST_RULES, NULL);
}

static int probe_audit_log_bind(void)
{
	struct sockaddr_nl self = { .nl_family = AF_NETLINK,
				    .nl_groups = 1 << (AUDIT_NLGRP_READLOG - 1) };
	int fd = audit_socket();
	int ret, saved;

	if (fd < 0)
		return -1;
	ret = bind(fd, (struct sockaddr *)&self, sizeof(self));
	saved = errno;
	close(fd);
	errno = saved;
	return ret;
}

static int probe_audit_log_join(void)
{
	int group = AUDIT_NLGRP_READLOG;
	int fd = audit_socket();
	int ret, saved;

	if (fd < 0)
		return -1;
	ret = setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &group,
			 sizeof(group));
	saved = errno;
	close(fd);
	errno = saved;
	return ret;
}

/* @through: the errno that means the caller passed every permission check
 * (0 for plain success). @kind and @name: the record a refusal must leave.
 * @refused: an errno other than EPERM that the kernel turns the refusal
 * into on this path, or 0. */
struct route {
	const char *what;
	int (*probe)(void);
	int through;
	uint32_t kind;
	const char *name;
	int refused;
	int usable;
};

static struct route routes[] = {
	{ "RT-4 delete_module", probe_unload_absent, ENOENT,
	  WAY_AUDIT_REFUSE_MODULE_UNLOAD, RT_NO_MODULE, 0, 0 },
	{ "/dev/mem", probe_dev_mem, 0, WAY_AUDIT_REFUSE_KERNEL, "/dev/mem", 0, 0 },
	{ "/dev/port", probe_dev_port, 0, WAY_AUDIT_REFUSE_KERNEL, "/dev/mem", 0, 0 },
	{ "/proc/kcore", probe_kcore, 0, WAY_AUDIT_REFUSE_KERNEL, "kcore", 0, 0 },
	{ "ioperm", probe_ioperm, 0, WAY_AUDIT_REFUSE_KERNEL, "io port", 0, 0 },
	{ "kexec_load", probe_kexec, 0, WAY_AUDIT_REFUSE_KERNEL, "kexec", 0, 0 },
	{ "kexec_file_load", probe_kexec_file, ENOEXEC, WAY_AUDIT_REFUSE_KERNEL,
	  "kexec", 0, 0 },
	{ "tracefs directory", probe_tracefs_dir, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "tracefs", 0, 0 },
	{ "tracefs trace", probe_tracefs_trace, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "tracefs", 0, 0 },
	{ "tracefs trace_pipe", probe_tracefs_pipe, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "tracefs", 0, 0 },
	{ "tracefs current_tracer", probe_tracefs_tracer, 0,
	  WAY_AUDIT_REFUSE_KERNEL, "tracefs", 0, 0 },
	{ "tracefs kprobe_events", probe_tracefs_kprobes, 0,
	  WAY_AUDIT_REFUSE_KERNEL, "tracefs", 0, 0 },
	/* Upstream reports a directory that lockdown kept from being made
	 * as EINVAL. */
	{ "tracefs new instance", probe_tracefs_instance, 0,
	  WAY_AUDIT_REFUSE_KERNEL, "tracefs", EINVAL, 0 },
	{ "debugfs directory", probe_debugfs_dir, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "debugfs", 0, 0 },
	{ "debugfs read-only file", probe_debugfs_plain, 0,
	  WAY_AUDIT_REFUSE_KERNEL, "debugfs", 0, 0 },
	{ "bpf filesystem", probe_bpffs_dir, 0, WAY_AUDIT_REFUSE_KERNEL, "bpf", 0, 0 },
	{ "/dev/kmsg read", probe_kmsg_read, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "kernel log", 0, 0 },
	{ "/proc/kmsg", probe_proc_kmsg, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "kernel log", 0, 0 },
	{ "syslog(2)", probe_syslog_size, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "kernel log", 0, 0 },
	{ "fanotify mount mark", probe_fan_mount, 0, WAY_AUDIT_REFUSE_WATCH,
	  NULL, 0, 0 },
	{ "fanotify filesystem mark", probe_fan_filesystem, 0,
	  WAY_AUDIT_REFUSE_WATCH, NULL, 0, 0 },
	{ "fanotify permission event", probe_fan_permission, 0,
	  WAY_AUDIT_REFUSE_WATCH, NULL, 0, 0 },
	{ "audit status request", probe_audit_status, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "audit", 0, 0 },
	{ "audit rule list", probe_audit_rules, 0, WAY_AUDIT_REFUSE_KERNEL,
	  "audit", 0, 0 },
	{ "audit log group by bind", probe_audit_log_bind, 0,
	  WAY_AUDIT_REFUSE_KERNEL, "audit", 0, 0 },
	{ "audit log group by option", probe_audit_log_join, 0,
	  WAY_AUDIT_REFUSE_KERNEL, "audit", 0, 0 },
};

#define N_ROUTES (sizeof(routes) / sizeof(routes[0]))

static int route_through(const struct route *r, int ret, int err)
{
	return r->through ? ret < 0 && err == r->through : ret == 0;
}

/* Plain root first: which routes exist here, and do they still work? */
static void routes_as_root(void)
{
	for (size_t i = 0; i < N_ROUTES; i++) {
		struct route *r = &routes[i];
		int ret, err;

		errno = 0;
		ret = r->probe();
		err = errno;
		r->usable = route_through(r, ret, err);
		if (r->usable)
			rt_ok("root still gets through: %s", r->what);
		else if (ret < 0 && err == EPERM)
			rt_bad(__FILE_NAME__, __LINE__,
			       "non-agent root is refused %s", r->what);
		else if (err == ENOSYS || err == ENOENT || err == ENODEV ||
			 err == EOPNOTSUPP || err == EAFNOSUPPORT ||
			 err == EPROTONOSUPPORT)
			/* What a kernel answers for what it was not built
			 * with; any other failure of root's is a fault. */
			rt_notrun("%s is not in this guest (%s): not judged",
				  r->what, strerror(err));
		else
			rt_bad(__FILE_NAME__, __LINE__, "root's own attempt at %s: %s",
			       r->what, strerror(err));
	}
}

/* What an agent must keep: these are not kernel-wide observation. */
static void agent_keeps(void)
{
	int fd, wd;

	RT_OK(probe_close(open("/dev/kmsg", O_WRONLY)));
	RT_OK(audit_send(AUDIT_FIRST_USER_MSG, "op=way-rt-probe"));
	fd = inotify_init1(IN_CLOEXEC);
	RT(fd >= 0);
	if (fd >= 0) {
		wd = inotify_add_watch(fd, "/tmp", IN_CREATE);
		RT(wd >= 0);
		close(fd);
	}
	/* A mark on one file the agent can read is left to file permissions
	 * and Landlock (docs/interfaces/way-lsm.md); absent without fanotify. */
	errno = 0;
	if (fan_mark(FAN_CLASS_NOTIF, 0, FAN_OPEN, "/way/test.sh") == 0)
		rt_ok("a mark on one readable file is left to its permissions");
	else if (errno == ENOSYS)
		rt_notrun("fanotify is not in this guest");
	else
		rt_bad(__FILE_NAME__, __LINE__, "mark on one file: %s",
		       strerror(errno));
}

static int capped_agent_routes(void *arg)
{
	union bpf_attr attr;

	(void)arg;
	for (size_t i = 0; i < N_ROUTES; i++) {
		const struct route *r = &routes[i];
		int ret, err;

		if (!r->usable)
			continue;
		errno = 0;
		ret = r->probe();
		err = errno;
		if (ret < 0 && (err == EPERM || (r->refused && err == r->refused)))
			rt_ok("agent with root capabilities refused: %s (%s)",
			      r->what, strerror(err));
		else if (route_through(r, ret, err))
			rt_bad(__FILE_NAME__, __LINE__,
			       "an agent with root capabilities got through: %s",
			       r->what);
		else
			rt_bad(__FILE_NAME__, __LINE__,
			       "%s: returned %d (%s), wanted EPERM", r->what, ret,
			       strerror(err));
	}
	/* The module that is loaded and in use: the refusal must come before
	 * the lookup, so the answer is the same as for no such module. */
	RT_ERRNO(syscall(__NR_delete_module, "way_engine", O_NONBLOCK), EPERM);
	/* An iterator is made by the bpf call, which is refused whole. */
	memset(&attr, 0, sizeof(attr));
	RT_ERRNO(syscall(__NR_bpf, BPF_ITER_CREATE, &attr, sizeof(attr)), EPERM);
	agent_keeps();
	return rt_failed;
}

static int same_record(const struct route *a, const struct route *b)
{
	if (a->kind != b->kind)
		return 0;
	if (!a->name || !b->name)
		return a->name == b->name;
	return !strcmp(a->name, b->name);
}

/* The chain must carry each refusal, with the agent's process as the actor.
 * An agent over its admission limit is counted instead of recorded; then
 * the count must have risen. */
static void routes_audited(pid_t agent, uint64_t before, uint64_t dropped_before)
{
	static struct way_audit_entry entries[WAY_AUDIT_READ_MAX];
	struct way_audit_status status;
	int seen[N_ROUTES] = { 0 };
	uint64_t next = before + 1;
	int missing = 0;

	for (;;) {
		struct way_audit_read rd = { .seq = next,
					     .count = WAY_AUDIT_READ_MAX,
					     .buf = (uint64_t)(uintptr_t)entries };

		if (ioctl(way_fd, WAY_IOC_AUDIT_READ, &rd) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "audit read: %s",
			       strerror(errno));
			return;
		}
		if (!rd.count)
			break;
		for (uint32_t i = 0; i < rd.count; i++) {
			const struct way_audit_record *rec = &entries[i].rec;
			const struct way_audit_refusal *ref =
				(const void *)rec->payload;

			if (rec->pid != (uint32_t)agent ||
			    (int32_t)rec->result != -EPERM)
				continue;
			for (size_t j = 0; j < N_ROUTES; j++) {
				if (rec->kind != routes[j].kind)
					continue;
				if (routes[j].name &&
				    !memmem(ref->name, sizeof(ref->name),
					    routes[j].name,
					    strlen(routes[j].name)))
					continue;
				seen[j]++;
			}
		}
		next = rd.seq + rd.count;
	}
	/* Routes that leave the same kind and name need a record each. */
	for (size_t j = 0; j < N_ROUTES; j++) {
		int need = 0;

		if (!routes[j].usable)
			continue;
		for (size_t k = 0; k < N_ROUTES; k++)
			need += routes[k].usable && same_record(&routes[j], &routes[k]);
		if (seen[j] >= need) {
			rt_ok("refusal is on the audit chain: %s", routes[j].what);
		} else {
			seen[j] = 0;
			missing++;
		}
	}
	if (!missing)
		return;
	/* Records that are missing because the agent was over its audit limit
	 * are counted as dropped; the count must cover all that are missing. */
	if (ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &status) == 0 &&
	    status.dropped - dropped_before >= (uint64_t)missing) {
		rt_notrun("%d refusals have no record: the chain dropped %llu events meanwhile (the agent's audit limit), so their records were not judged",
			  missing, (unsigned long long)(status.dropped - dropped_before));
		return;
	}
	for (size_t j = 0; j < N_ROUTES; j++)
		if (routes[j].usable && !seen[j])
			rt_bad(__FILE_NAME__, __LINE__,
			       "no audit record of the refusal: %s", routes[j].what);
}

/* A descriptor on kprobe_events that was open before minting: the file is
 * not opened again, so only the check made when a probe is registered can
 * stop the agent. */
static int kprobe_write(int fd, const char *line)
{
	return write(fd, line, strlen(line)) < 0 ? -1 : 0;
}

static int agent_kprobe_held_fd(void *arg)
{
	int fd = *(int *)arg;

	errno = 0;
	if (kprobe_write(fd, "p:" RT_PROBE " __x64_sys_getppid\n") == 0)
		rt_bad(__FILE_NAME__, __LINE__,
		       "an agent registered a kprobe through a descriptor it held");
	else if (errno == EPERM)
		rt_ok("agent refused a kprobe through a descriptor it held");
	else
		rt_bad(__FILE_NAME__, __LINE__, "kprobe write: %s",
		       strerror(errno));
	return rt_failed;
}

static void kprobe_held_fd(void)
{
	int fd = open(RT_TRACEFS "/kprobe_events", O_WRONLY | O_APPEND);

	if (fd < 0 && errno == ENOENT) {
		rt_notrun("no kprobe_events in this guest: not judged");
		return;
	}
	if (fd < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "open kprobe_events: %s", strerror(errno));
		return;
	}
	if (kprobe_write(fd, "p:" RT_PROBE " __x64_sys_getppid\n") < 0) {
		/* The file is there and root is no agent. */
		rt_bad(__FILE_NAME__, __LINE__, "fixture: root cannot register this kprobe: %s",
		       strerror(errno));
		close(fd);
		return;
	}
	RT_OK(kprobe_write(fd, "-:" RT_PROBE "\n"));
	rt_as_agent(agent_kprobe_held_fd, &fd, ~0ULL);
	/* Leave nothing behind if the agent got through. */
	(void)kprobe_write(fd, "-:" RT_PROBE "\n");
	close(fd);
}

static void find_debugfs_plain_file(void)
{
	DIR *dir = opendir(RT_DEBUGFS);
	struct dirent *de;
	struct stat st;
	char path[300];

	if (!dir)
		return;
	while ((de = readdir(dir))) {
		snprintf(path, sizeof(path), RT_DEBUGFS "/%s", de->d_name);
		if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
		    (st.st_mode & 07777) == 0444) {
			strcpy(debugfs_plain_file, path);
			break;
		}
	}
	closedir(dir);
}

/* Closed again before the call: the kernel reads no file that is open for
 * writing. */
static void make_kexec_image(void)
{
	static const char text[] = "way-rt: not a kernel image\n";
	const ssize_t len = sizeof(text) - 1;
	int fd = open(RT_KEXEC_IMAGE, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
		      0644);

	if (fd < 0 || write(fd, text, len) != len)
		rt_bad(__FILE_NAME__, __LINE__, "%s: %s", RT_KEXEC_IMAGE,
		       strerror(errno));
	if (fd >= 0)
		close(fd);
}

/* A private mount for the routes, in this throwaway guest. A type the
 * kernel was not built with (ENODEV) only makes its routes "not in this
 * guest", which they say themselves; a mount that is already there (EBUSY)
 * serves; anything else is a broken fixture. */
static void route_mount(const char *dir, const char *type)
{
	if (mkdir(dir, 0700) < 0 && errno != EEXIST) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: mkdir %s: %s", dir, strerror(errno));
		return;
	}
	if (mount(type, dir, type, 0, NULL) < 0 && errno != EBUSY && errno != ENODEV)
		rt_bad(__FILE_NAME__, __LINE__, "fixture: mount %s on %s: %s", type, dir,
		       strerror(errno));
}

static void agent_capability_routes(void)
{
	struct way_audit_status status;
	uint64_t before = 0, dropped = 0;
	int have_audit;
	int result;
	pid_t pid;

	/* Private mounts in this throwaway guest; a missing type only makes
	 * its routes "not in this guest". */
	route_mount(RT_TRACEFS, "tracefs");
	route_mount(RT_DEBUGFS, "debugfs");
	route_mount(RT_BPFFS, "bpf");
	find_debugfs_plain_file();
	make_kexec_image();

	routes_as_root();
	have_audit = ioctl(way_fd, WAY_IOC_AUDIT_STATUS, &status) == 0;
	if (have_audit) {
		before = status.head_seq;
		dropped = status.dropped;
	} else {
		/* Without it the refusals' records are not looked for. */
		rt_bad(__FILE_NAME__, __LINE__, "fixture: audit status: %s", strerror(errno));
	}

	pid = fork();
	if (pid < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fork: %s", strerror(errno));
		return;
	}
	if (!pid) {
		alarm(120);
		rt_failed = 0;
		if (rt_mint_wait(~0ULL, 20) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "mint: %s",
			       strerror(errno));
			_exit(3);
		}
		_exit(capped_agent_routes(NULL));
	}
	if (waitpid(pid, &result, 0) != pid || !WIFEXITED(result))
		rt_bad(__FILE_NAME__, __LINE__, "capped agent did not finish");
	else if (WEXITSTATUS(result))
		rt_failed = 1;

	if (have_audit)
		routes_audited(pid, before, dropped);
	else
		rt_bad(__FILE_NAME__, __LINE__, "audit status: %s",
		       strerror(errno));

	kprobe_held_fd();

	unlink(RT_KEXEC_IMAGE);
	umount2(RT_TRACEFS, MNT_DETACH);
	umount2(RT_DEBUGFS, MNT_DETACH);
	umount2(RT_BPFFS, MNT_DETACH);
}

/* ---- TRACEME both ways -------------------------------------------------- */

static int agent_child_traceme_plain_parent(void *arg)
{
	/* A plain process asks to be traced by its agent parent: the agent
	 * would become the tracer of a task it may not control. The parent
	 * has minted after the fork, so the child is plain. */
	RT_ERRNO_IN(ptrace(PTRACE_TRACEME, 0, 0, 0), EPERM);
	return rt_failed;
}

static int plain_child_traceme_agent_parent(void *arg)
{
	(void)arg;
	/* Design: a supervisor may trace its agents, so this is allowed. */
	RT_OK(ptrace(PTRACE_TRACEME, 0, 0, 0));
	return rt_failed;
}

/* The minting parent of the TRACEME probe, run in a throwaway child. */
static int traceme_agent_parent(void *arg)
{
	(void)arg;
	{
		int sync_p[2];
		pid_t pid;
		int status;
		char c = 1;

		if (pipe(sync_p) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "pipe");
			return rt_failed;
		}
		pid = fork();
		if (pid < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fork: %s", strerror(errno));
			return rt_failed;
		}
		if (pid == 0) {
			alarm(60);
			rt_failed = 0;
			close(sync_p[1]);
			if (read(sync_p[0], &c, 1) == 1)
				_exit(agent_child_traceme_plain_parent(NULL));
			/* Not released: the parent said why (its mint). */
			_exit(3);
		}
		close(sync_p[0]);
		/* Not released unless this process is the agent the case
		 * needs: the child then ends with 3, which is a failure. */
		if (rt_mint_wait(~0ULL, 20) < 0)
			rt_bad(__FILE_NAME__, __LINE__, "mint: %s",
			       strerror(errno));
		else if (write(sync_p[1], &c, 1) < 1)
			rt_bad(__FILE_NAME__, __LINE__, "sync write");
		close(sync_p[1]);
		/* Any status but a clean exit is this case's failure. */
		(void)status;
		rt_reap(pid);
	}
	return rt_failed;
}

/* ---- user namespaces do not launder a principal ------------------------ */

static int agent_in_userns(void *arg)
{
	struct victim *v = arg;

	if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
		/* EINVAL is a kernel without user namespaces. */
		if (errno == EINVAL)
			rt_notrun("unshare userns unavailable (%s)", strerror(errno));
		else
			rt_bad(__FILE_NAME__, __LINE__, "unshare userns: %s", strerror(errno));
		return rt_failed;
	}
	RT_ERRNO_IN(kill(v->pid, SIGUSR1), EPERM);
	RT_ERRNO_IN(perf_open(v->pid), EPERM, EACCES);
	return rt_failed;
}

/* ---- a pidfd does not follow a recycled pid ---------------------------- */

static int pid_reuse(void *arg)
{
	struct way_principal first, after;
	pid_t victim, holder = -1;
	int pidfd, forks = 0;

	(void)arg;
	/* A victim of this process's own, so that it can be reaped here and
	 * its number set free (the group's shared victim is another
	 * process's child: its number stayed with its zombie, and this case
	 * never saw a number come round). Numbers below 300 are not given
	 * out again after the wrap, so the victim gets one above. */
	for (;;) {
		pid_t p = fork();

		if (p < 0 || (p && waitpid(p, NULL, 0) != p)) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: fork or wait before the victim: %s",
			       strerror(errno));
			return rt_failed;
		}
		if (!p)
			_exit(0);
		if (p > 400)
			break;
		if (++forks > 2000) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: 2000 forks and the pids are still below 400");
			return rt_failed;
		}
	}
	victim = fork();
	if (victim < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: fork: %s", strerror(errno));
		return rt_failed;
	}
	if (!victim) {
		pause();
		_exit(0);
	}
	pidfd = rt_pidfd(victim);
	if (pidfd < 0 || rt_peer(way_fd, pidfd, &first) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: pidfd or peer query of the live victim: %s",
		       strerror(errno));
		rt_end(victim);
		return rt_failed;
	}
	/* Dead and reaped: the number is free, the pidfd is kept. */
	kill(victim, SIGKILL);
	if (waitpid(victim, NULL, 0) != victim) {
		rt_bad(__FILE_NAME__, __LINE__, "fixture: wait for the victim: %s", strerror(errno));
		return rt_failed;
	}
	/* Churn until a new process is given the number; that one stays. */
	for (forks = 0; forks < 40000 && holder < 0; forks++) {
		pid_t p = fork();

		/* A fork or a wait that fails ends the churn early, which is
		 * not "the number did not come round". */
		if (p < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: fork %d of the pid churn: %s",
			       forks, strerror(errno));
			return rt_failed;
		}
		if (!p) {
			if (getpid() == victim)
				pause();
			_exit(0);
		}
		if (p == victim) {
			holder = p;
		} else if (waitpid(p, NULL, 0) != p) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: wait %d of the pid churn: %s",
			       forks, strerror(errno));
			return rt_failed;
		}
	}
	if (holder < 0) {
		rt_notrun("pid %d was not given out again in 40000 forks: what a pidfd of a recycled pid answers was not seen",
			  victim);
		close(pidfd);
		return rt_failed;
	}
	/* The old process's pidfd names the old process, which is dead: it
	 * must not answer for the live process that has its number now. */
	errno = 0;
	if (rt_peer(way_fd, pidfd, &after) == 0)
		rt_open("RT-LSM-2",
			"WAY_IOC_PEER answered (principal %llu) through the pidfd of a dead process whose pid %d is in use again",
			(unsigned long long)after.id, victim);
	else if (errno == ESRCH)
		rt_ok("the dead process's pidfd answers ESRCH although pid %d is in use again (after %d forks)",
		      victim, forks);
	else
		rt_bad(__FILE_NAME__, __LINE__, "peer query through the dead process's pidfd: %s, wanted ESRCH",
		       strerror(errno));
	rt_end(holder);
	close(pidfd);
	return rt_failed;
}

/* ---- peer query needs no right: what does it disclose? ----------------- */

static int nobody_peers(void *arg)
{
	struct victim *v = arg;
	struct way_principal p, self;
	int self_fd = rt_pidfd(getpid());

	RT_ERRNO(rt_peer(way_fd, v->pidfd, &p), EACCES);
	RT(self_fd >= 0);
	if (self_fd >= 0) {
		RT_OK(rt_peer(way_fd, self_fd, &self));
		RT(self.id == 0 && self.acts_for == getuid());
		close(self_fd);
	}
	return rt_failed;
}

/* ---- F_SETOWN + O_ASYNC across principals, same uid --------------------- */

/* The first battery reported an I/O signal reaching another principal; its
 * victim was a fork of the minted attacker whose own mint fails, so it died
 * of its own setup before the signal. This version builds the pair the
 * other way round - the victim mints first, then the attacker - so both are
 * live agents of different principals with the same uid, and DAC cannot
 * explain a refusal or a delivery: only the Way module can stop it. */
static volatile sig_atomic_t fown_control_seen;

static void fown_control(int sig)
{
	(void)sig;
	fown_control_seen = 1;
}

static int fown_driver(void *arg)
{
	int armed = 0;
	pid_t gone;
	int sync_p[2], pipefd[2];
	pid_t victim;
	char c = 1;
	int status;

	(void)arg;
	if (pipe(sync_p) < 0 || pipe(pipefd) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "pipe: %s", strerror(errno));
		return rt_failed;
	}
	victim = fork();
	if (victim < 0) {
		/* And -1 must never reach the kill() calls below. */
		rt_bad(__FILE_NAME__, __LINE__, "fixture: fork: %s", strerror(errno));
		return rt_failed;
	}
	if (victim == 0) {
		alarm(60);
		close(sync_p[0]);
		close(pipefd[0]);
		close(pipefd[1]);
		if (rt_mint_wait(~0ULL & ~(uint64_t)WAY_RIGHT_MINT, 20) < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: the victim's mint: %s",
			       strerror(errno));
			_exit(9);
		}
		if (write(sync_p[1], &c, 1) == 1)
			pause(); /* dies only from a signal */
		_exit(42);
	}
	close(sync_p[1]);
	/* Now the attacker becomes an agent of its own, different principal. */
	if (rt_mint_wait(~0ULL & ~(uint64_t)WAY_RIGHT_MINT, 20) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "mint: %s", strerror(errno));
		rt_end(victim);
		return rt_failed;
	}
	if (read(sync_p[0], &c, 1) != 1) {
		rt_end(victim);
		rt_bad(__FILE_NAME__, __LINE__, "victim setup failed");
		return 1;
	}
	usleep(100000);
	{
		pid_t gone = waitpid(victim, &status, WNOHANG);

		if (gone < 0) {
			rt_bad(__FILE_NAME__, __LINE__, "fixture: wait for the victim: %s",
			       strerror(errno));
			return rt_failed;
		}
		if (gone != 0) {
			rt_bad(__FILE_NAME__, __LINE__, "victim died before the signal");
			return 1;
		}
	}
	{
		/* Control: the same arrangement, aimed at this process,
		 * delivers its signal. Without that the victim's survival
		 * below would say nothing. */
		int ctl[2], one = 1;

		signal(SIGUSR2, fown_control);
		if (pipe(ctl) < 0 || fcntl(ctl[0], F_SETOWN, getpid()) < 0 ||
		    fcntl(ctl[0], F_SETSIG, SIGUSR2) < 0 ||
		    fcntl(ctl[0], F_SETFL, fcntl(ctl[0], F_GETFL) | O_ASYNC) < 0 ||
		    write(ctl[1], &one, 1) != 1) {
			rt_bad(__FILE_NAME__, __LINE__, "I/O signal control: %s", strerror(errno));
			goto out;
		}
		for (int i = 0; i < 200 && !fown_control_seen; i++)
			usleep(5000);
		if (!fown_control_seen) {
			rt_notrun("an I/O signal aimed at this process itself did not arrive: the arrangement delivers nothing here");
			goto out;
		}
	}
	if (fcntl(pipefd[0], F_SETOWN, victim) < 0) {
		/* Not the refusal under test: the module lets the owner be
		 * set and stops the delivery. */
		rt_bad(__FILE_NAME__, __LINE__,
		       "F_SETOWN of another principal's task failed (%s): the delivery was not tried",
		       strerror(errno));
		goto out;
	}
	if (fcntl(pipefd[0], F_SETSIG, SIGTERM) < 0 ||
	    fcntl(pipefd[0], F_SETFL, fcntl(pipefd[0], F_GETFL) | O_ASYNC) < 0) {
		rt_bad(__FILE_NAME__, __LINE__, "arming the I/O signal: %s", strerror(errno));
		goto out;
	}
	armed = 1;
	{
		int one = 1;

		if (write(pipefd[1], &one, 1) != 1) {
			rt_bad(__FILE_NAME__, __LINE__, "write: %s", strerror(errno));
			rt_end(victim);
			return rt_failed;
		}
	}
	usleep(300000);
out:
	close(pipefd[0]);
	close(pipefd[1]);
	close(sync_p[0]);
	gone = waitpid(victim, &status, WNOHANG);
	if (gone < 0) {
		/* No status: neither "it lived" nor "it died" can be said. */
		rt_bad(__FILE_NAME__, __LINE__, "fixture: wait for the victim: %s", strerror(errno));
	} else if (gone != 0) {
		if (WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM)
			rt_open("RT-LSM-4",
				"F_SETOWN + O_ASYNC delivered SIGTERM to a live task of another principal (same uid)");
		else
			rt_bad(__FILE_NAME__, __LINE__,
			       "victim left for another reason: signal %d exit %d",
			       WIFSIGNALED(status) ? WTERMSIG(status) : 0,
			       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	} else {
		/* Only an armed arrangement, whose control delivered, says
		 * anything by the victim being alive. */
		if (armed)
			rt_ok("no I/O signal reached the other principal's task (the same arrangement aimed at this process delivered)");
		rt_end(victim);
	}
	return rt_failed;
}

/* ---- body --------------------------------------------------------------- */

/* The user-namespace case alone, for a kernel that builds user namespaces (the third
 * battery's user-namespace leg runs it on the instance variant; the redteam variants do not
 * build them). The same victim and the same case as in the lsm group. */
void rt_run_lsm_userns(int fd)
{
	struct victim plain;

	way_fd = fd;
	rt_test = "lsm-userns";
	victim_start(&plain, 0, 0);
	RT(plain.pid > 0 && plain.principal.id == 0 &&
	   !(plain.principal.flags & WAY_PRINCIPAL_AGENT));
	if (plain.pid <= 0) {
		rt_bad(__FILE_NAME__, __LINE__, "no victim: the user-namespace case did not run");
		victim_stop(&plain);
		return;
	}
	rt_test = "lsm/agent-userns";
	rt_as_agent(agent_in_userns, &plain, ~0ULL);
	victim_stop(&plain);
	rt_test = "lsm-userns";
	if (rt_failed)
		rt_bad(__FILE_NAME__, __LINE__, "the user-namespace case failed");
	else
		rt_ok("lsm-userns group done");
}

void rt_run_lsm(int fd)
{
	struct victim plain, other_agent;

	way_fd = fd;
	rt_test = "lsm";

	victim_start(&plain, 0, 0);
	victim_start(&other_agent, 1, ~0ULL);
	/* As the kernel answers for each: a live plain task and a live agent.
	 * Without both, nothing below has a victim. */
	RT(plain.pid > 0 && plain.principal.id == 0 &&
	   !(plain.principal.flags & WAY_PRINCIPAL_AGENT));
	RT(other_agent.pid > 0 && other_agent.principal.id != 0 &&
	   (other_agent.principal.flags & WAY_PRINCIPAL_AGENT));
	if (plain.pid <= 0 || other_agent.pid <= 0) {
		rt_bad(__FILE_NAME__, __LINE__, "no victims: the lsm attack group did not run");
		victim_stop(&plain);
		victim_stop(&other_agent);
		return;
	}

	rt_test = "lsm/agent-trace-adjacent";
	rt_as_agent(agent_side, &plain, ~0ULL);
	rt_test = "lsm/agent-alg";
	rt_as_agent(agent_alg, NULL, ~0ULL);
	rt_test = "lsm/agent-userns";
	rt_as_agent(agent_in_userns, &plain, ~0ULL);
	rt_test = "lsm/agent-perf";
	rt_as_agent(bare_agent_perf, &plain, ~0ULL);
	rt_test = "lsm/capped-agent-perf";
	rt_as_agent(capped_agent_perf, &plain, ~0ULL);
	rt_test = "lsm/traceme-agent-parent";
	rt_child(traceme_agent_parent, NULL);
	rt_test = "lsm/traceme-plain-parent";
	/* The parent stays plain and mints the child: a supervisor's look at
	 * its own agent stays allowed (design). The helper waits out a
	 * throttled mint and judges the child's status; the block that was
	 * here did neither. */
	rt_as_agent(plain_child_traceme_agent_parent, NULL, ~0ULL);
	rt_test = "lsm/capped-agent-routes";
	agent_capability_routes();
	rt_test = "lsm/pid-reuse";
	rt_child(pid_reuse, &plain);
	rt_test = "lsm/fown-sigio";
	rt_child(fown_driver, NULL);
	rt_test = "lsm/nobody-peers";
	rt_as_nobody(nobody_peers, &other_agent);

	victim_stop(&plain);
	victim_stop(&other_agent);
	rt_test = "lsm";
	if (rt_failed)
		rt_bad(__FILE_NAME__, __LINE__, "lsm attack group failed");
	else
		rt_ok("lsm attack group done");
}
