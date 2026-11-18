// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Routes by which a task that keeps root's capabilities watches every other
 * task or changes the kernel, and which an agent is refused although nothing
 * but a capability gates them: the process events connector, taking a loaded
 * kexec image away, and what a fanotify group made with CAP_SYS_ADMIN
 * reports. Each is paired with a process that is not an agent and gets
 * through, and each refusal must leave its record on the audit chain.
 *
 * kexec_file_load and fanotify are built only in the red-team kernel. The
 * normal run says so and judges them there: `run.sh routes` boots that
 * kernel and runs these tests alone, and there a missing call is a failure.
 */
#include <endian.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <sys/fanotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <linux/connector.h>
#include <linux/kexec.h>
#include <linux/netlink.h>

#include "harness.h"
#include "routes.h"
#include "tests.h"

int routes_strict;

/* A route the kernel here does not have: fine in the normal run only. */
void not_built(const char *what)
{
	if (routes_strict)
		test_fail(__FILE_NAME__, __LINE__,
			  "%s is not in this kernel; the routes run needs it",
			  what);
	else
		dprintf(1, "WAY-LSMTEST note %s: %s is not built here; "
			"judged by run.sh routes\n", test_name, what);
}

/* ---- the audit chain, as far as these tests read it ------------------- */

static int way_dev(void)
{
	return open("/dev/way", O_RDONLY | O_CLOEXEC);
}

uint64_t chain_head(void)
{
	struct way_audit_status st;
	int fd = way_dev();

	memset(&st, 0, sizeof(st));
	if (fd < 0 || ioctl(fd, WAY_IOC_AUDIT_STATUS, &st) < 0)
		test_fail(__FILE_NAME__, __LINE__, "audit status: %s",
			  strerror(errno));
	if (fd >= 0)
		close(fd);
	return st.head_seq;
}

/*
 * Refusal records after @after of @kind whose subject is agent @id and
 * whose name is @name, with any arg or only @arg. The first is copied to
 * @first.
 */
static unsigned int chain_refusals(uint64_t after, uint32_t kind, __u64 id,
				   const char *name, int64_t arg,
				   struct way_audit_record *first)
{
	static struct way_audit_entry entries[WAY_AUDIT_READ_MAX];
	uint64_t next = after + 1;
	unsigned int found = 0;
	int fd = way_dev();

	if (fd < 0) {
		test_fail(__FILE_NAME__, __LINE__, "/dev/way: %s",
			  strerror(errno));
		return 0;
	}
	for (;;) {
		struct way_audit_read rd = {
			.seq = next,
			.count = WAY_AUDIT_READ_MAX,
			.buf = (__u64)(uintptr_t)entries,
		};

		if (ioctl(fd, WAY_IOC_AUDIT_READ, &rd) < 0) {
			test_fail(__FILE_NAME__, __LINE__, "audit read: %s",
				  strerror(errno));
			break;
		}
		if (!rd.count)
			break;
		for (__u32 i = 0; i < rd.count; i++) {
			const struct way_audit_record *rec = &entries[i].rec;
			const struct way_audit_refusal *ref =
				(const void *)rec->payload;

			if (le32toh(rec->kind) != kind ||
			    le64toh(rec->subject.id) != id ||
			    strncmp(ref->name, name, sizeof(ref->name)))
				continue;
			if (arg != ANY_ARG && le32toh(ref->arg) != arg)
				continue;
			if (!found++ && first)
				*first = *rec;
		}
		next = rd.seq + rd.count;
	}
	close(fd);
	return found;
}

/*
 * @count refusal records of @agent named @name, the first from process @pid;
 * with @only, those whose arg is @arg, else all of them, the first with @arg.
 */
static void expect_records(uint64_t after, uint32_t kind, __u64 agent,
			   pid_t pid, const char *name, unsigned int count,
			   uint32_t arg, int only)
{
	struct way_audit_record rec;
	const struct way_audit_refusal *ref = (const void *)rec.payload;
	unsigned int found;

	memset(&rec, 0, sizeof(rec));
	found = chain_refusals(after, kind, agent, name, only ? arg : ANY_ARG,
			       &rec);

	if (found != count) {
		test_fail(__FILE_NAME__, __LINE__,
			  "%u records of kind 0x%x named '%s' (arg %s%u) for the agent, expected %u",
			  found, kind, name, only ? "" : "any, first ", arg,
			  count);
		return;
	}
	if (!count)
		return;
	EXPECT(le32toh(rec.subject.flags) == WAY_PRINCIPAL_AGENT);
	EXPECT((int32_t)le32toh(rec.result) == -EPERM);
	EXPECT(le16toh(rec.flags) == 0);
	EXPECT(le32toh(rec.pid) == (uint32_t)pid);
	EXPECT(le32toh(ref->arg) == arg);
}

static void expect_refusals(uint64_t after, uint32_t kind, __u64 agent,
			    pid_t pid, const char *name, unsigned int count,
			    uint32_t arg)
{
	expect_records(after, kind, agent, pid, name, count, arg, 0);
}

void expect_watch_records(uint64_t after, __u64 agent, pid_t pid,
			  uint32_t arg, unsigned int count)
{
	expect_records(after, WAY_AUDIT_REFUSE_WATCH, agent, pid, "fanotify",
		       count, arg, 1);
}

void expect_refusal_records(uint64_t after, uint32_t kind, __u64 agent,
			    pid_t pid, const char *name, uint32_t arg,
			    unsigned int count)
{
	expect_records(after, kind, agent, pid, name, count, arg, 1);
}

void report_open(struct report *r)
{
	EXPECT_OK(pipe2(r->ready, O_CLOEXEC));
	EXPECT_OK(pipe2(r->go, O_CLOEXEC));
}

void report_close(struct report *r)
{
	close(r->ready[0]);
	close(r->ready[1]);
	close(r->go[0]);
	close(r->go[1]);
}

void report_id(struct report *r, __u64 id)
{
	EXPECT(write(r->ready[1], &id, sizeof(id)) == sizeof(id));
}

__u64 self_id(void)
{
	struct way_principal self;

	EXPECT_OK(way_get(&self));
	return self.id;
}

int wait_for(int fd, void *buf, size_t len)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };

	if (poll(&p, 1, 20000) != 1)
		return -1;
	return read(fd, buf, len) == (ssize_t)len ? 0 : -1;
}

/* ---- the process events connector -------------------------------------- */

static int connector_join_by_bind(void)
{
	struct sockaddr_nl self = {
		.nl_family = AF_NETLINK,
		.nl_groups = 1U << (CN_IDX_PROC - 1),
	};
	int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
	int ret, saved;

	if (fd < 0)
		return -1;
	ret = bind(fd, (struct sockaddr *)&self, sizeof(self));
	saved = errno;
	close(fd);
	errno = saved;
	return ret;
}

static int connector_join_by_option(void)
{
	int group = CN_IDX_PROC;
	int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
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

static void plain_joins(void *arg)
{
	EXPECT_OK(connector_join_by_bind());
	EXPECT_OK(connector_join_by_option());
}

static void agent_joins(void *arg)
{
	report_id(arg, self_id());
	EXPECT_ERRNO(connector_join_by_bind(), EPERM);
	EXPECT_ERRNO(connector_join_by_option(), EPERM);
}

void t_agent_cannot_join_the_process_connector(void)
{
	uint64_t before = chain_head();
	struct report r;
	__u64 agent = 0;
	pid_t pid;

	errno = 0;
	if (connector_join_by_bind() < 0 && errno == EPROTONOSUPPORT) {
		not_built("the connector");
		return;
	}
	run(plain_joins, NULL);

	report_open(&r);
	pid = spawn_agent(agent_joins, &r, ~0ULL);
	EXPECT(wait_for(r.ready[0], &agent, sizeof(agent)) == 0);
	reap(pid);
	report_close(&r);
	if (agent)
		expect_refusals(before, WAY_AUDIT_REFUSE_KERNEL, agent, pid,
				"connector", 2, 0);
}

/* ---- taking a kexec image away ----------------------------------------- */

static long kexec_unload(void)
{
	return syscall(__NR_kexec_file_load, -1, -1, 0UL, NULL,
		       (unsigned long)KEXEC_FILE_UNLOAD);
}

static void agent_unloads(void *arg)
{
	report_id(arg, self_id());
	EXPECT_ERRNO(kexec_unload(), EPERM);
}

void t_agent_cannot_unload_a_kexec_image(void)
{
	uint64_t before = chain_head();
	struct report r;
	__u64 agent = 0;
	long ret;
	pid_t pid;

	/* Plain root first: with nothing loaded, the unload answers 0. */
	errno = 0;
	ret = kexec_unload();
	if (ret < 0 && errno == ENOSYS) {
		not_built("kexec_file_load");
		return;
	}
	EXPECT(ret == 0);

	report_open(&r);
	pid = spawn_agent(agent_unloads, &r, ~0ULL);
	EXPECT(wait_for(r.ready[0], &agent, sizeof(agent)) == 0);
	reap(pid);
	report_close(&r);
	if (agent)
		expect_refusals(before, WAY_AUDIT_REFUSE_KERNEL, agent, pid,
				"kexec", 1, KEXEC_FILE_UNLOAD);
}

/* ---- what a fanotify group reports --------------------------------------- */

/* FAN_FILE, there to be opened, in a directory of its own. */
void watched_file(void)
{
	int fd;

	mkdir(FAN_DIR, 0755);
	fd = open(FAN_FILE, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
	EXPECT(fd >= 0);
	if (fd >= 0)
		close(fd);
}

/* What the watcher was told of the parent's open of a child of FAN_DIR. */
struct told {
	unsigned int events;
	unsigned int with_file;		/* events that carried an open file */
	unsigned int with_opener;	/* events that named the opener */
	unsigned int with_other;	/* events that named another process */
};

/*
 * Watch FAN_DIR's children with a group made with every capability, let the
 * parent open one, and count what the events say.
 */
static int watch_parents_open(struct report *r, struct told *told)
{
	char buf[4096] __attribute__((aligned(8)));
	const struct fanotify_event_metadata *m;
	pid_t opener = getppid();
	ssize_t len;
	char done;
	int fd;

	memset(told, 0, sizeof(*told));
	fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK,
			   O_RDONLY);
	if (fd < 0 && errno == ENOSYS) {
		report_id(r, NOT_BUILT);
		return -1;
	}
	EXPECT(fd >= 0);
	if (fd < 0) {
		report_id(r, NOT_BUILT);
		return -1;
	}
	/* One file the watcher may read: the mark is allowed to anyone. */
	EXPECT_OK(fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN | FAN_EVENT_ON_CHILD,
				AT_FDCWD, FAN_DIR));
	report_id(r, self_id());
	EXPECT(wait_for(r->go[0], &done, 1) == 0);

	len = read(fd, buf, sizeof(buf));
	EXPECT(len > 0);
	for (m = (const void *)buf; len > 0 && FAN_EVENT_OK(m, len);
	     m = FAN_EVENT_NEXT(m, len)) {
		told->events++;
		if (m->fd >= 0) {
			told->with_file++;
			close(m->fd);
		}
		if (m->pid == opener)
			told->with_opener++;
		else if (m->pid)
			told->with_other++;
	}
	close(fd);
	return 0;
}

static void plain_watches(void *arg)
{
	struct told told;

	if (watch_parents_open(arg, &told))
		return;
	/* The administrator's group: the opener and an open file. */
	EXPECT(told.events >= 1);
	EXPECT(told.with_file == told.events);
	EXPECT(told.with_opener == told.events);
}

static void agent_watches(void *arg)
{
	struct told told;

	if (watch_parents_open(arg, &told))
		return;
	/* The events come, as to an unprivileged user, naming nobody. */
	EXPECT(told.events >= 1);
	EXPECT(told.with_file == 0);
	EXPECT(told.with_opener == 0);
	EXPECT(told.with_other == 0);
}

/* Run @fn as a watcher and open the watched file once it is watching. */
static __u64 open_under_watch(child_fn fn, int agent, pid_t *pid)
{
	struct report r;
	__u64 id = NOT_BUILT;
	int fd;

	report_open(&r);
	*pid = agent ? spawn_agent(fn, &r, ~0ULL) : spawn(fn, &r);
	if (wait_for(r.ready[0], &id, sizeof(id)) < 0) {
		test_fail(__FILE_NAME__, __LINE__, "the watcher did not start");
		id = NOT_BUILT;
	} else if (id != NOT_BUILT) {
		fd = open(FAN_FILE, O_RDONLY | O_CLOEXEC);
		EXPECT(fd >= 0);
		if (fd >= 0)
			close(fd);
		EXPECT(write(r.go[1], "x", 1) == 1);
	}
	reap(*pid);
	report_close(&r);
	return id;
}

void t_agent_fanotify_group_names_nobody(void)
{
	uint64_t before;
	__u64 agent;
	pid_t pid;

	watched_file();
	if (open_under_watch(plain_watches, 0, &pid) == NOT_BUILT) {
		not_built("fanotify");
		return;
	}
	before = chain_head();
	agent = open_under_watch(agent_watches, 1, &pid);
	if (agent != NOT_BUILT)
		expect_refusals(before, WAY_AUDIT_REFUSE_WATCH, agent, pid,
				"fanotify", 1, WAY_AUDIT_WATCH_GROUP);
}
