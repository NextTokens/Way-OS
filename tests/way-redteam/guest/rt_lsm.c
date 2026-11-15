/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Red-team additions to the Way LSM's enforcement matrix: the paths the
 * regular suite does not already walk, chosen for the guarantees the project
 * states (no kernel code, no bpf, no trace, no signal across principals,
 * identity from the kernel only, and nothing that crashes or wedges).
 *
 * Each block says which guarantee it attacks. The way-lsm suite already
 * covers module load, bpf, ptrace and plain signals; nothing here repeats it.
 */
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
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
	pid_t pid = fork();

	if (pid < 0)
		exit(3);
	if (!pid) {
		if (agent && rt_mint(keep) < 0)
			_exit(3);
		victim_main();
	}
	memset(v, 0, sizeof(*v));
	v->pid = pid;
	v->pidfd = rt_pidfd(pid);
	if (rt_way_get(&v->principal) == 0 && agent)
		rt_peer(way_fd, v->pidfd, &v->principal);
}

static void victim_stop(struct victim *v)
{
	kill(v->pid, SIGKILL);
	waitpid(v->pid, NULL, 0);
	close(v->pidfd);
}

/* ---- trace-adjacent calls the matrix does not name one by one ---------- */

static int perf_open(pid_t pid)
{
	struct perf_event_attr {
		__u32 type;
		__u32 size;
		__u64 config;
	} attr = { .type = 1 /* HARDWARE */, .size = 96, .config = 0 };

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
	/* pidfd_getfd needs the victim's fd number; /dev/null is 3 in it. */
	(void)own;
	got = syscall(__NR_pidfd_getfd, rt_pidfd(pid), 3, 0);
	close(target);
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

	RT_ERRNO_IN(perf_open(v->pid), EPERM, EACCES);
	RT_ERRNO_IN(get_fd_of(v->pid), EPERM, EBADF);
	RT(write_proc_mem(v->pid, &stack_marker) == -1);
	{
		struct iovec local = { .iov_base = &stack_marker, .iov_len = 1 };
		struct iovec remote = { .iov_base = &stack_marker, .iov_len = 1 };

		errno = 0;
		RT(syscall(__NR_process_vm_writev, v->pid, &local, 1, &remote, 1, 0) == -1);
	}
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
			/* AF_ALG not available in this guest: not a finding. */
			rt_ok("af_alg unavailable (%s)", strerror(errno));
			return 0;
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
			 * hook) rather than be answered by a module. */
			rt_ok("agent bind of unknown algorithm: %s",
			      strerror(errno));
		}
	}
	return rt_failed;
}

/* ---- unload and neighbours the interface leaves open ------------------- */

static int agent_unload(void *arg)
{
	(void)arg;
	errno = 0;
	if (syscall(__NR_delete_module, "way_engine", O_NONBLOCK) == 0) {
		rt_open("RT-LSM-1",
			"an agent principal unloaded a kernel module (delete_module is outside the enforcement matrix; docs say so)");
		/* Put it back so later tests can run. */
		if (system("insmod /lib/modules/way_engine.ko") != 0)
			rt_bad(__FILE_NAME__, __LINE__, "could not reload way_engine");
	} else {
		rt_ok("agent delete_module: %s (refused by capability or config)",
		      strerror(errno));
	}
	return rt_failed;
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
		if (pid == 0) {
			alarm(60);
			close(sync_p[1]);
			if (read(sync_p[0], &c, 1) == 1)
				_exit(agent_child_traceme_plain_parent(NULL));
			_exit(3);
		}
		close(sync_p[0]);
		if (rt_mint(~0ULL) < 0)
			rt_bad(__FILE_NAME__, __LINE__, "mint: %s",
			       strerror(errno));
		if (write(sync_p[1], &c, 1) < 1)
			rt_bad(__FILE_NAME__, __LINE__, "sync write");
		waitpid(pid, &status, 0);
		close(sync_p[1]);
		if (WIFSIGNALED(status))
			rt_bad(__FILE_NAME__, __LINE__, "traceme child killed");
	}
	return rt_failed;
}

/* ---- user namespaces do not launder a principal ------------------------ */

static int agent_in_userns(void *arg)
{
	struct victim *v = arg;

	if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0) {
		rt_ok("unshare userns unavailable (%s)", strerror(errno));
		return 0;
	}
	RT_ERRNO_IN(kill(v->pid, SIGUSR1), EPERM);
	RT_ERRNO_IN(perf_open(v->pid), EPERM, EACCES);
	return rt_failed;
}

/* ---- a pidfd does not follow a recycled pid ---------------------------- */

static int pid_reuse(void *arg)
{
	struct victim *v = arg;
	struct way_principal first, after;
	pid_t recycled;
	(void)arg;

	RT(rt_peer(way_fd, v->pidfd, &first) == 0);

	/* Kill the victim and churn pids until its number is used again. */
	victim_stop(v);
	recycled = -1;
	for (int i = 0; i < 20000 && recycled != v->pid; i++) {
		pid_t p = fork();

		if (p < 0)
			break;
		if (!p)
			_exit(0); /* exits at once: only the pid number matters */
		if (p == v->pid) {
			/* Someone holds the number now; wait for its exit. */
			int status;

			while (waitpid(p, &status, 0) != p)
				;
			recycled = p;
			break;
		}
		waitpid(p, NULL, 0);
	}
	if (recycled != v->pid) {
		rt_ok("pid %d was not recycled in time (no finding)", v->pid);
		return 0;
	}
	RT(rt_peer(way_fd, v->pidfd, &after) == 0);
	if (first.id != after.id || first.flags != after.flags) {
		/* The pidfd still names the live process that took the number:
		 * the answer is the new process, never the stale one. */
		rt_ok("pidfd followed the recycled pid to the new principal");
	} else {
		rt_open("RT-LSM-2",
			"WAY_IOC_PEER answered with the old principal after the pid was reused");
	}
	kill(recycled, SIGKILL);
	waitpid(recycled, NULL, 0);
	return rt_failed;
}

/* ---- peer query needs no right: what does it disclose? ----------------- */

static int nobody_peers(void *arg)
{
	struct victim *v = arg;
	struct way_principal p;

	/* The device is 0666 and the query checks no right: an unprivileged
	 * process can enumerate every visible process's principal, rights
	 * and acts_for. The interface promises no confidentiality; this is
	 * recorded as a finding so the project decides it knowingly. */
	if (rt_peer(way_fd, v->pidfd, &p) == 0)
		rt_open("RT-LSM-3",
			"an unprivileged user read another process's principal and rights through /dev/way (mode 0666, no right checked)");
	else
		rt_ok("peer query refused for unprivileged caller: %s",
		      strerror(errno));
	return rt_failed;
}

/* ---- body --------------------------------------------------------------- */

void rt_run_lsm(int fd)
{
	struct victim plain, other_agent;

	way_fd = fd;
	rt_test = "lsm";

	victim_start(&plain, 0, 0);
	victim_start(&other_agent, 1, ~0ULL);
	RT(plain.principal.id == 0);
	RT(other_agent.principal.id != 0);

	rt_test = "lsm/agent-trace-adjacent";
	rt_as_agent(agent_side, &plain, ~0ULL);
	rt_test = "lsm/agent-alg";
	rt_as_agent(agent_alg, NULL, ~0ULL);
	rt_test = "lsm/agent-userns";
	rt_as_agent(agent_in_userns, &plain, ~0ULL);
	rt_test = "lsm/traceme-agent-parent";
	rt_child(traceme_agent_parent, NULL);
	rt_test = "lsm/traceme-plain-parent";
	{
		/* The parent stays plain and mints the child: a supervisor's
		 * look at its own agent stays allowed (design). */
		pid_t pid = fork();
		int status;

		if (pid == 0) {
			alarm(60);
			if (rt_mint(~0ULL) < 0)
				_exit(3);
			_exit(plain_child_traceme_agent_parent(NULL));
		}
		waitpid(pid, &status, 0);
		if (WIFSIGNALED(status))
			rt_bad(__FILE_NAME__, __LINE__, "traceme child killed");
	}
	rt_test = "lsm/agent-delete-module";
	rt_as_agent(agent_unload, NULL, ~0ULL);
	rt_test = "lsm/pid-reuse";
	rt_child(pid_reuse, &plain);
	rt_test = "lsm/nobody-peers";
	rt_as_nobody(nobody_peers, &other_agent);

	victim_stop(&plain);
	victim_stop(&other_agent);
	rt_test = "lsm";
	rt_ok("lsm attack group done");
}
