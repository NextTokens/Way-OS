// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * What an agent is refused. Every refusal is paired with the same action by a
 * process that is not an agent, which must succeed: both run as root with
 * every capability, so the principal is the only difference between them.
 */
#include <endian.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/klog.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/bpf.h>

#include "harness.h"
#include "tests.h"

/* A value every process of this program has at the same address. */
static volatile unsigned long landmark = 0x5741594c534d3031UL;

/* ---- kernel modules ---------------------------------------------------- */

static const char *module_path(void)
{
	const char *path = getenv("WAY_TEST_MODULE");

	return path ? path : "/way/test_module.ko";
}

static const char *module_name(void)
{
	const char *name = getenv("WAY_TEST_MODULE_NAME");

	return name ? name : "rust_minimal";
}

static int module_is_loaded(void)
{
	char line[256], want[80];
	FILE *f = fopen("/proc/modules", "r");
	int found = 0;

	if (!f)
		return -1;
	snprintf(want, sizeof(want), "%s ", module_name());
	while (fgets(line, sizeof(line), f))
		found |= !strncmp(line, want, strlen(want));
	fclose(f);
	return found;
}

static long load_from_file(void)
{
	int fd = open(module_path(), O_RDONLY | O_CLOEXEC);
	long ret;

	if (fd < 0)
		return -2;
	ret = syscall(__NR_finit_module, fd, "", 0);
	close(fd);
	return ret;
}

static long load_from_memory(void)
{
	static char image[16 << 20];
	int fd = open(module_path(), O_RDONLY | O_CLOEXEC);
	ssize_t len;

	if (fd < 0)
		return -2;
	len = read(fd, image, sizeof(image));
	close(fd);
	if (len <= 0 || len == sizeof(image))
		return -2;
	return syscall(__NR_init_module, image, (unsigned long)len, "");
}

static long unload(void)
{
	return syscall(__NR_delete_module, module_name(), O_NONBLOCK);
}

static void agent_loads_module(void *arg)
{
	EXPECT_ERRNO(load_from_file(), EPERM);
	EXPECT_ERRNO(load_from_memory(), EPERM);
}

static void plain_loads_module(void *arg)
{
	EXPECT_OK(load_from_file());
	EXPECT(module_is_loaded() == 1);
	EXPECT_OK(unload());
	EXPECT_OK(load_from_memory());
	EXPECT(module_is_loaded() == 1);
	EXPECT_OK(unload());
}

void t_agent_cannot_load_modules(void)
{
	EXPECT(module_is_loaded() == 0);
	run_agent(agent_loads_module, NULL);
	EXPECT(module_is_loaded() == 0);
	run(plain_loads_module, NULL);
}

/* ---- module requests --------------------------------------------------- */

/*
 * The kernel asks for a module when a program opens a socket of a family it
 * has no code for. Inside the guest the module loader is replaced by a script
 * that writes down what it was asked, so a request can be seen from outside.
 */
#define MODPROBE_SYSCTL	"/proc/sys/kernel/modprobe"
#define REQUEST_LOG	"/tmp/way-modprobe.log"
#define FAMILY_PLAIN	9	/* AF_X25 */
#define FAMILY_AGENT	11	/* AF_ROSE */

static int write_file(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_TRUNC);
	ssize_t len = strlen(text);
	int ok;

	if (fd < 0)
		return -1;
	ok = write(fd, text, len) == len;
	close(fd);
	return ok ? 0 : -1;
}

static int was_requested(int family)
{
	char line[256], want[32];
	FILE *f = fopen(REQUEST_LOG, "r");
	int found = 0;

	if (!f)
		return 0;
	snprintf(want, sizeof(want), "net-pf-%d\n", family);
	while (fgets(line, sizeof(line), f))
		found |= strstr(line, want) != NULL;
	fclose(f);
	return found;
}

static void open_socket_of_family(void *arg)
{
	/* No such family is built in, with or without the request. */
	EXPECT_ERRNO(socket(*(int *)arg, SOCK_SEQPACKET, 0), EAFNOSUPPORT);
}

void t_agent_cannot_request_modules(void)
{
	char saved[256] = "";
	int family, fd;
	ssize_t len;

	fd = open(MODPROBE_SYSCTL, O_RDONLY);
	EXPECT(fd >= 0);
	len = read(fd, saved, sizeof(saved) - 1);
	close(fd);
	EXPECT(len > 0);
	EXPECT_OK(write_file(MODPROBE_SYSCTL, "/way/modprobe-log.sh\n"));
	unlink(REQUEST_LOG);

	/* The recorder works: a plain process's request shows up. */
	family = FAMILY_PLAIN;
	run(open_socket_of_family, &family);
	EXPECT(was_requested(FAMILY_PLAIN));

	/* An agent's attempt reaches no loader. */
	family = FAMILY_AGENT;
	run_agent(open_socket_of_family, &family);
	EXPECT(!was_requested(FAMILY_AGENT));

	/* The same family from a plain process does. */
	run(open_socket_of_family, &family);
	EXPECT(was_requested(FAMILY_AGENT));

	if (len > 0)
		EXPECT_OK(write_file(MODPROBE_SYSCTL, saved));
}

/* ---- bpf --------------------------------------------------------------- */

static long create_map(void)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = 4;
	attr.value_size = 8;
	attr.max_entries = 1;
	return syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
}

static long next_map_id(void)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	return syscall(__NR_bpf, BPF_MAP_GET_NEXT_ID, &attr, sizeof(attr));
}

static void agent_uses_bpf(void *arg)
{
	EXPECT_ERRNO(create_map(), EPERM);
	EXPECT_ERRNO(next_map_id(), EPERM);
}

static void plain_uses_bpf(void *arg)
{
	EXPECT_OK(create_map());
	/* The map just made is still open, so there is an id to find. */
	EXPECT_OK(next_map_id());
}

void t_agent_cannot_use_bpf(void)
{
	run_agent(agent_uses_bpf, NULL);
	run(plain_uses_bpf, NULL);
}

/* ---- tracing ----------------------------------------------------------- */

struct targets {
	struct idler *plain;	/* not an agent */
	struct idler *other;	/* an agent with another id */
};

static long read_landmark(pid_t pid)
{
	unsigned long value = 0;
	struct iovec local = { &value, sizeof(value) };
	struct iovec remote = { (void *)&landmark, sizeof(value) };
	long n = process_vm_readv(pid, &local, 1, &remote, 1, 0);

	if (n == sizeof(value) && value != landmark)
		return -3;
	return n;
}

/* 1 if the process's memory can be read through /proc, 0 if refused. */
static int proc_mem_readable(pid_t pid)
{
	unsigned long value = 0;
	char path[64];
	int fd, ok;

	snprintf(path, sizeof(path), "/proc/%d/mem", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return 0;
	ok = pread(fd, &value, sizeof(value), (off_t)(unsigned long)&landmark) ==
	     sizeof(value) && value == landmark;
	close(fd);
	return ok;
}

static void sit_still(void *arg)
{
	alarm(0);
	for (;;)
		pause();
}

static void let_parent_trace(void *arg)
{
	EXPECT_OK(ptrace(PTRACE_TRACEME, 0, 0, 0));
}

static void agent_traces(void *arg)
{
	struct targets *t = arg;
	pid_t own;

	/* A process that is not an agent. */
	EXPECT_ERRNO(ptrace(PTRACE_SEIZE, t->plain->pid, 0, 0), EPERM);
	EXPECT_ERRNO(ptrace(PTRACE_ATTACH, t->plain->pid, 0, 0), EPERM);
	EXPECT_ERRNO(read_landmark(t->plain->pid), EPERM);
	EXPECT(!proc_mem_readable(t->plain->pid));

	/* Another agent. */
	EXPECT_ERRNO(ptrace(PTRACE_SEIZE, t->other->pid, 0, 0), EPERM);
	EXPECT_ERRNO(read_landmark(t->other->pid), EPERM);
	EXPECT(!proc_mem_readable(t->other->pid));

	/* Its own principal: allowed, in both directions. */
	own = spawn(sit_still, NULL);
	EXPECT(read_landmark(own) == sizeof(landmark));
	EXPECT(proc_mem_readable(own));
	EXPECT_OK(ptrace(PTRACE_SEIZE, own, 0, 0));
	stop(own);
	run(let_parent_trace, NULL);
}

static void plain_traces(void *arg)
{
	struct targets *t = arg;

	EXPECT(read_landmark(t->plain->pid) == sizeof(landmark));
	EXPECT(proc_mem_readable(t->plain->pid));
	EXPECT_OK(ptrace(PTRACE_SEIZE, t->plain->pid, 0, 0));
	/* A supervisor may look into its agent. */
	EXPECT(read_landmark(t->other->pid) == sizeof(landmark));
	EXPECT_OK(ptrace(PTRACE_SEIZE, t->other->pid, 0, 0));
	/* Leaving ends the tracing; the targets go on undisturbed. */
}

void t_agent_cannot_trace_other_principals(void)
{
	struct idler plain, other;
	struct targets t = { &plain, &other };

	idler_start(&plain, 0, 0);
	idler_start(&other, 1, ~0ULL);
	run_agent(agent_traces, &t);
	run(plain_traces, &t);
	idler_stop(&plain);
	idler_stop(&other);
}

/* ---- what is reported -------------------------------------------------- */

#ifdef WAY_IOC_AUDIT_READ
/* How many refusals to trace the audit chain holds about this agent. */
static int refusals_logged(__u64 agent)
{
	static struct way_audit_entry entries[WAY_AUDIT_READ_MAX];
	struct way_audit_read req = { .seq = 1, .buf = (unsigned long)entries };
	int fd = open("/dev/way", O_RDONLY | O_CLOEXEC);
	unsigned int i;
	int count = 0;

	if (fd < 0)
		return -1;
	do {
		req.count = WAY_AUDIT_READ_MAX;
		if (ioctl(fd, WAY_IOC_AUDIT_READ, &req) < 0) {
			close(fd);
			return -1;
		}
		for (i = 0; i < req.count; i++)
			count += le32toh(entries[i].rec.kind) ==
					 WAY_AUDIT_REFUSE_TRACE &&
				 le64toh(entries[i].rec.subject.id) == agent;
		req.seq += req.count;
	} while (req.count);
	close(fd);
	return count;
}
#else
/*
 * A kernel from before the audit chain wrote refusals to its log. Remove
 * this once every branch under test has the chain.
 */
static int refusals_logged(__u64 agent)
{
	static char log[1 << 20];
	char want[64];
	int len = klogctl(3 /* read all */, log, sizeof(log) - 1);
	int count = 0;
	char *at;

	if (len < 0)
		return -1;
	log[len] = '\0';
	snprintf(want, sizeof(want), "way: agent %llu refused",
		 (unsigned long long)agent);
	for (at = log; (at = strstr(at, want)); at += strlen(want))
		count++;
	return count;
}
#endif

/*
 * Field 28 of /proc/<pid>/stat, the start of the stack: the kernel shows it
 * only to a reader that may look into the process, and 0 to any other.
 */
static long stat_stack_start(pid_t pid)
{
	char path[64], text[1024], *at;
	ssize_t len;
	int fd, field;

	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	len = read(fd, text, sizeof(text) - 1);
	close(fd);
	if (len <= 0)
		return -1;
	text[len] = '\0';
	at = strrchr(text, ')');
	for (field = 2; at && field < 28; field++)
		at = strchr(at + 1, ' ');
	return at ? strtol(at + 1, NULL, 10) : -1;
}

static void look_then_attach(void *arg)
{
	struct idler *plain = arg;
	struct way_principal self;

	EXPECT_OK(way_get(&self));
	EXPECT(refusals_logged(self.id) == 0);

	/* What listing processes does: refused the private part, quietly. */
	EXPECT(stat_stack_start(plain->pid) == 0);
	EXPECT(refusals_logged(self.id) == 0);

	/* A real attempt is refused and written down. */
	EXPECT_ERRNO(ptrace(PTRACE_SEIZE, plain->pid, 0, 0), EPERM);
	EXPECT(refusals_logged(self.id) == 1);
}

static void look_as_plain(void *arg)
{
	struct idler *plain = arg;

	EXPECT(stat_stack_start(plain->pid) > 0);
}

/*
 * Where refusals still go to the kernel log, this must run before any other
 * test in which the kernel refuses something: the log limits how many it
 * prints in a row.
 */
void t_refusals_are_reported_routine_looks_are_not(void)
{
	struct idler plain;

	idler_start(&plain, 0, 0);
	run(look_as_plain, &plain);
	run_agent(look_then_attach, &plain);
	idler_stop(&plain);
}

/* ---- signals ----------------------------------------------------------- */

static long pidfd_signal(pid_t pid, int sig)
{
	int pidfd = sys_pidfd_open(pid);
	long ret;

	if (pidfd < 0)
		return -2;
	ret = syscall(__NR_pidfd_send_signal, pidfd, sig, NULL, 0);
	close(pidfd);
	return ret;
}

static void agent_signals(void *arg)
{
	struct targets *t = arg;
	union sigval value = { 0 };
	struct idler own;

	/* A process that is not an agent, by every way of sending. */
	EXPECT_ERRNO(kill(t->plain->pid, SIGUSR1), EPERM);
	EXPECT_ERRNO(kill(t->plain->pid, 0), EPERM);
	EXPECT_ERRNO(syscall(__NR_tgkill, t->plain->pid, t->plain->pid, SIGUSR1),
		     EPERM);
	EXPECT_ERRNO(sigqueue(t->plain->pid, SIGUSR1, value), EPERM);
	EXPECT_ERRNO(pidfd_signal(t->plain->pid, SIGUSR1), EPERM);
	EXPECT_ERRNO(kill(t->plain->pid, SIGKILL), EPERM);

	/* Another agent. */
	EXPECT_ERRNO(kill(t->other->pid, SIGUSR1), EPERM);
	EXPECT_ERRNO(kill(t->other->pid, SIGKILL), EPERM);

	/* Its own principal: delivered. */
	idler_start(&own, 0, 0);
	EXPECT(own.principal.id != 0);
	EXPECT_OK(kill(own.pid, SIGUSR1));
	EXPECT(idler_signal(&own, 5000) == SIGUSR1);
	EXPECT_OK(pidfd_signal(own.pid, SIGUSR2));
	EXPECT(idler_signal(&own, 5000) == SIGUSR2);
	idler_stop(&own);
	EXPECT_OK(raise(0));
}

static void plain_signals(void *arg)
{
	struct targets *t = arg;

	EXPECT_OK(kill(t->plain->pid, SIGUSR1));
	EXPECT_OK(kill(t->other->pid, SIGUSR2));
}

void t_agent_cannot_signal_other_principals(void)
{
	struct idler plain, other;
	struct targets t = { &plain, &other };

	idler_start(&plain, 0, 0);
	idler_start(&other, 1, ~0ULL);
	EXPECT(other.principal.id != 0);

	run_agent(agent_signals, &t);
	/* Nothing got through. */
	EXPECT(idler_signal(&plain, 300) == 0);
	EXPECT(idler_signal(&other, 300) == 0);

	run(plain_signals, &t);
	EXPECT(idler_signal(&plain, 5000) == SIGUSR1);
	EXPECT(idler_signal(&other, 5000) == SIGUSR2);

	/* idler_stop() checks that this process may kill both. */
	idler_stop(&plain);
	idler_stop(&other);
}

/* ---- signals sent by the kernel for a file's owner --------------------- */

/* Make @owner the owner of a socket's I/O signal, then cause I/O on it. */
static void signal_through_file(pid_t owner, int sig)
{
	int sv[2];

	EXPECT_OK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	EXPECT_OK(fcntl(sv[0], F_SETOWN, owner));
	EXPECT_OK(fcntl(sv[0], F_SETSIG, sig));
	EXPECT_OK(fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_ASYNC));
	EXPECT(write(sv[1], "x", 1) == 1);
	close(sv[0]);
	close(sv[1]);
}

static void agent_signals_through_file(void *arg)
{
	struct targets *t = arg;
	struct idler own;

	signal_through_file(t->plain->pid, SIGUSR1);
	signal_through_file(t->other->pid, SIGUSR1);

	idler_start(&own, 0, 0);
	signal_through_file(own.pid, SIGUSR2);
	EXPECT(idler_signal(&own, 5000) == SIGUSR2);
	idler_stop(&own);
}

static void plain_signals_through_file(void *arg)
{
	struct targets *t = arg;

	signal_through_file(t->plain->pid, SIGUSR2);
	signal_through_file(t->other->pid, SIGUSR2);
}

void t_agent_cannot_signal_through_a_file(void)
{
	struct idler plain, other;
	struct targets t = { &plain, &other };

	idler_start(&plain, 0, 0);
	idler_start(&other, 1, ~0ULL);

	run_agent(agent_signals_through_file, &t);
	EXPECT(idler_signal(&plain, 300) == 0);
	EXPECT(idler_signal(&other, 300) == 0);

	run(plain_signals_through_file, &t);
	EXPECT(idler_signal(&plain, 5000) == SIGUSR2);
	EXPECT(idler_signal(&other, 5000) == SIGUSR2);

	idler_stop(&plain);
	idler_stop(&other);
}
