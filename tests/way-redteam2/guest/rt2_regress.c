/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Short re-checks of the wave-9/10 fixes on kernel main, so a fresh pass does
 * not have to take them on faith: the shared agent pool (RT-5), the device
 * boundary (RT-2/RT-LS-3, RT-AU-4), the uniform ENOENT (RT-6, also covered
 * by the oracle group), module unloading and kexec by either call for an
 * agent that kept every capability (RT-4, RT-7).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/kexec.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "rt2_common.h"

#define POOL_UID 1750
#define POOL_GID 1750
#define PLAIN_UID 1751
#define PLAIN_GID 1751

/* What way-audit.md gives the agents of one user together: a hundred records
 * at once and ten more each second. */
#define POOL_AGENTS 12
#define POOL_CALLS 100
#define POOL_BURST 100
#define POOL_PER_SEC 10

/* One agent's own account of its calls. Only that agent writes its slot. */
struct pool_slot {
	atomic_int state; /* 1 minted and waiting, 2 made every call */
	atomic_int admitted, refused, other;
	int other_errno;
	uint64_t begin_ms, end_ms;
};

struct pool_shared {
	atomic_int go;
	struct pool_slot slot[POOL_AGENTS];
};

/* One agent of the pool uid: mint, wait for the others, then POOL_CALLS USER
 * records back to back, each call's answer counted. Exit 0 only when every
 * call was made and each was admitted or refused EAGAIN. */
static void pool_agent(struct pool_shared *sh, int index)
{
	struct pool_slot *slot = &sh->slot[index];
	struct way_principal who;
	struct way_audit_emit e;
	uint64_t limit;
	int fd;

	alarm(120);
	if (rt2_mint_wait(WAY_RIGHT_AUDIT_WRITE, 60000)) {
		rt2_bad(__FILE_NAME__, __LINE__, "pool agent %d: mint: %s", index,
			strerror(errno));
		_exit(109);
	}
	if (rt2_way_get(&who) || !(who.flags & WAY_PRINCIPAL_AGENT) ||
	    who.acts_for != POOL_UID) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"pool agent %d is not an agent of uid %d after its mint", index,
			POOL_UID);
		_exit(110);
	}
	fd = rt2_way_fd();
	if (fd < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "pool agent %d: open way: %s", index,
			strerror(errno));
		_exit(111);
	}
	memset(&e, 0, sizeof(e));
	e.len = 8;
	memcpy(e.payload, "pooltest", 8);
	atomic_store(&slot->state, 1);
	limit = rt2_ms() + 60000;
	while (!atomic_load(&sh->go)) {
		if (rt2_ms() > limit) {
			rt2_bad(__FILE_NAME__, __LINE__,
				"pool agent %d was never told to start", index);
			_exit(112);
		}
		rt2_sleep_ms(1);
	}
	slot->begin_ms = rt2_ms();
	for (int i = 0; i < POOL_CALLS; i++) {
		errno = 0;
		if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &e) == 0) {
			atomic_fetch_add(&slot->admitted, 1);
		} else if (errno == EAGAIN) {
			atomic_fetch_add(&slot->refused, 1);
		} else {
			if (!atomic_fetch_add(&slot->other, 1)) {
				slot->other_errno = errno;
				rt2_bad(__FILE_NAME__, __LINE__, "pool agent %d: emit: %s",
					index, strerror(errno));
			}
		}
	}
	slot->end_ms = rt2_ms();
	close(fd);
	atomic_store(&slot->state, 2);
	_exit(atomic_load(&slot->other) ? 113 : 0);
}

/* The controller, as the pool's user: twelve agents, started together, each
 * collected by its pid and its status. */
static int pool_mint_and_run(struct pool_shared *sh)
{
	pid_t pids[POOL_AGENTS];
	uint64_t limit;
	int ready;

	for (int i = 0; i < POOL_AGENTS; i++) {
		pids[i] = fork();
		if (pids[i] < 0)
			rt2_bad(__FILE_NAME__, __LINE__, "fork of pool agent %d: %s", i,
				strerror(errno));
		else if (!pids[i])
			pool_agent(sh, i);
	}
	/* All of them minted and at the line, or the ones that are not have
	 * said why and ended. */
	limit = rt2_ms() + 90000;
	do {
		ready = 0;
		for (int i = 0; i < POOL_AGENTS; i++)
			ready += atomic_load(&sh->slot[i].state) >= 1;
		if (ready < POOL_AGENTS)
			rt2_sleep_ms(5);
	} while (ready < POOL_AGENTS && rt2_ms() < limit);
	if (ready < POOL_AGENTS)
		rt2_bad(__FILE_NAME__, __LINE__,
			"only %d of %d pool agents minted and reached the start", ready,
			POOL_AGENTS);
	atomic_store(&sh->go, 1);
	for (int i = 0; i < POOL_AGENTS; i++) {
		int status = 0;

		if (pids[i] < 0)
			continue;
		if (waitpid(pids[i], &status, 0) != pids[i])
			rt2_bad(__FILE_NAME__, __LINE__, "wait for pool agent %d: %s", i,
				strerror(errno));
		else if (!WIFEXITED(status) || WEXITSTATUS(status))
			rt2_bad(__FILE_NAME__, __LINE__,
				"pool agent %d ended with status 0x%x", i, status);
	}
	return rt2_failed ? 1 : 0;
}

static int rt2_run_as_pool(uid_t uid, gid_t gid, struct pool_shared *shared);

/* RT-5: twelve agents of one user, one pool. Every call is accounted for,
 * and what was admitted lies between what a pool takes at once and what it
 * may take in the time the calls took. */
static void pool_regression(void)
{
	struct pool_shared *sh;
	int agents = 0, admitted = 0, refused = 0, other = 0, rc, allowed;
	uint64_t begin = UINT64_MAX, end = 0;

	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
		  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (sh == MAP_FAILED)
		rt2_die(__FILE_NAME__, __LINE__, "mmap");
	memset(sh, 0, sizeof(*sh));
	rc = rt2_run_as_pool(POOL_UID, POOL_GID, sh);
	if (rc)
		rt2_bad(__FILE_NAME__, __LINE__, "the pool's controller ended with %d", rc);
	for (int i = 0; i < POOL_AGENTS; i++) {
		struct pool_slot *slot = &sh->slot[i];

		admitted += atomic_load(&slot->admitted);
		refused += atomic_load(&slot->refused);
		other += atomic_load(&slot->other);
		if (atomic_load(&slot->state) != 2)
			continue;
		agents++;
		if (slot->begin_ms < begin)
			begin = slot->begin_ms;
		if (slot->end_ms > end)
			end = slot->end_ms;
	}
	if (agents != POOL_AGENTS || other ||
	    admitted + refused != POOL_AGENTS * POOL_CALLS) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"the pool case did not run whole: %d of %d agents made their calls; %d admitted + %d refused EAGAIN + %d answered otherwise of %d calls",
			agents, POOL_AGENTS, admitted, refused, other,
			POOL_AGENTS * POOL_CALLS);
		munmap(sh, sizeof(*sh));
		return;
	}
	allowed = POOL_BURST + POOL_PER_SEC * (int)((end - begin) / 1000 + 1);
	if (admitted > allowed)
		rt2_open("RT2-AU-8",
			 "twelve agents of one uid had %d USER records admitted in %llu ms; one pool allows %d (pool broken)",
			 admitted, (unsigned long long)(end - begin), allowed);
	else if (admitted < POOL_BURST)
		rt2_bad(__FILE_NAME__, __LINE__,
			"twelve agents of one uid had %d USER records admitted of %d calls: fewer than the %d a pool takes at once",
			admitted, POOL_AGENTS * POOL_CALLS, POOL_BURST);
	else
		rt2_ok("pool held: %d agents made %d calls together in %llu ms: %d admitted (at most %d allowed, at least %d), %d refused EAGAIN",
		       agents, POOL_AGENTS * POOL_CALLS,
		       (unsigned long long)(end - begin), admitted, allowed,
		       POOL_BURST, refused);
	munmap(sh, sizeof(*sh));
}

/* The device boundary from an ordinary user without any capability. */
static int plain_user_probes(void *arg)
{
	struct way_audit_status st;
	struct way_audit_read rd;
	struct way_audit_emit e;
	int way = rt2_way_fd();
	int consent = open(RT2_CONSENT_DEV, O_RDWR);
	int consent_errno = errno;
	struct way_consent_list list;
	long r;

	(void)arg;
	if (way < 0)
		rt2_die(__FILE_NAME__, __LINE__, "plain open way");
	errno = 0;
	r = ioctl(way, WAY_IOC_AUDIT_STATUS, &st);
	if (r == 0)
		rt2_open("RT2-AU-3", "plain user read the audit status");
	else if (errno == EPERM)
		rt2_ok("plain user audit status EPERM");
	else
		rt2_bad(__FILE_NAME__, __LINE__, "status: %s", strerror(errno));
	memset(&rd, 0, sizeof(rd));
	rd.count = 1;
	errno = 0;
	r = ioctl(way, WAY_IOC_AUDIT_READ, &rd);
	if (r == 0)
		rt2_open("RT2-AU-4", "plain user read the audit chain");
	else if (errno == EPERM)
		rt2_ok("plain user audit read EPERM");
	else
		rt2_bad(__FILE_NAME__, __LINE__, "read: %s", strerror(errno));
	memset(&e, 0, sizeof(e));
	e.len = 4;
	errno = 0;
	r = ioctl(way, WAY_IOC_AUDIT_EMIT, &e);
	if (r == 0)
		rt2_open("RT2-AU-5", "plain user emitted an audit record");
	else if (errno == EPERM)
		rt2_ok("plain user audit emit EPERM");
	else
		rt2_bad(__FILE_NAME__, __LINE__, "emit: %s", strerror(errno));

	/* The peer query: self yes, a foreign process (the root parent,
	 * a different uid) no. */
	{
		struct way_principal p;
		int self = rt2_pidfd(getpid());
		int foreign = rt2_pidfd(getppid());

		if (rt2_peer(way, self, &p) == 0)
			rt2_ok("plain user queried its own principal");
		else if (errno == EACCES)
			rt2_open("RT2-AU-6", "plain user cannot query its own principal");
		else
			rt2_bad(__FILE_NAME__, __LINE__, "peer self: %s",
				strerror(errno));
		errno = 0;
		if (rt2_peer(way, foreign, &p) == 0)
			rt2_open("RT2-AU-7",
				 "plain user queried a foreign principal (id %llu acts_for %u)",
				 (unsigned long long)p.id, p.acts_for);
		else if (errno == EACCES)
			rt2_ok("plain user foreign peer EACCES");
		else
			rt2_bad(__FILE_NAME__, __LINE__, "peer foreign: %s",
				strerror(errno));
	}
	/* An ordinary session can open the device but has no presenter right. */
	if (consent < 0) {
		rt2_bad(__FILE_NAME__, __LINE__,
			"plain user cannot open %s (%s): LIST was not asked",
			RT2_CONSENT_DEV, strerror(consent_errno));
	} else {
		memset(&list, 0, sizeof(list));
		errno = 0;
		if (ioctl(consent, WAY_CONSENT_IOC_LIST, &list) < 0 && errno == EPERM)
			rt2_ok("plain user LIST refused EPERM without PRESENT");
		else
			rt2_open("RT2-CO-3",
				 "plain user LIST result=%u errno=%d, wanted EPERM",
				 list.count, errno);
		close(consent);
	}
	close(way);
	return 0;
}

#define RT2_NOT_A_KERNEL "/tmp/rt2-notakernel"

/* kexec_file_load of a file that is no kernel, by plain root: the control.
 * The image is read and then turned down as no kernel (ENOEXEC), so for a
 * caller that is no agent the call gets as far as the image. Returns 1 when
 * the call is built and behaves so, 0 when it is not built. */
static int kexec_control_probe(void);

static int kexec_control(void)
{
	const char *was = rt2_case;
	int r;

	rt2_case = "regress/kexec";
	r = kexec_control_probe();
	rt2_case = was;
	return r;
}

static int kexec_control_probe(void)
{
	int fd = open(RT2_NOT_A_KERNEL, O_RDONLY);
	long r;

	if (fd < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "open %s: %s", RT2_NOT_A_KERNEL,
			strerror(errno));
		return 0;
	}
	errno = 0;
	r = syscall(__NR_kexec_file_load, fd, -1, 0, NULL, 0);
	close(fd);
	if (r < 0 && errno == ENOEXEC) {
		rt2_ok("plain root kexec_file_load of a file that is no kernel: ENOEXEC (the image was read)");
		return 1;
	}
	if (r < 0 && errno == ENOSYS) {
		rt2_notrun("kexec_file_load is not built into this kernel (ENOSYS): the agent's two kexec probes judge nothing");
		return 0;
	}
	if (r == 0) {
		/* Take it away again; nothing here starts it. */
		syscall(__NR_kexec_file_load, -1, -1, 0, NULL, KEXEC_FILE_UNLOAD);
		rt2_bad(__FILE_NAME__, __LINE__,
			"plain root loaded a twelve-byte file as a kexec image");
	} else {
		rt2_bad(__FILE_NAME__, __LINE__,
			"plain root kexec_file_load of a file that is no kernel: %s, wanted ENOEXEC",
			strerror(errno));
	}
	return 0;
}

/* An agent with every capability: the wave-10 refusals still hold. @arg is
 * non-NULL when the kexec control ran. */
static int capped_agent_probes(void *arg)
{
	int fd;
	long r;

	if (rt2_mint_wait(WAY_RIGHTS_ALL & ~WAY_RIGHT_MINT, 60000)) {
		rt2_bad(__FILE_NAME__, __LINE__, "mint: %s", strerror(errno));
		return 1;
	}
	errno = 0;
	if (syscall(__NR_delete_module, "way_engine", 0) == 0)
		rt2_open("RT2-LS-12", "agent unloaded a module");
	else if (errno == EPERM)
		rt2_ok("agent module unload EPERM");
	else
		rt2_bad(__FILE_NAME__, __LINE__, "delete_module: %s",
			strerror(errno));
	if (!arg)
		return 0;
	/* The agent's kexec probe is the case regress/kexec, with the control above (this
	 * child's lines name it; the group's case is the parent's). */
	rt2_case = "regress/kexec";
	/* The refusal is made where the image is read, before the kernel
	 * looks at it: EPERM and nothing else. ENOEXEC, which plain root
	 * got above, would mean the agent's image was read. */
	fd = open(RT2_NOT_A_KERNEL, O_RDONLY);
	if (fd < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "agent open %s: %s", RT2_NOT_A_KERNEL,
			strerror(errno));
		return 1;
	}
	errno = 0;
	r = syscall(__NR_kexec_file_load, fd, -1, 0, NULL, 0);
	close(fd);
	if (r == 0)
		rt2_open("RT2-LS-13", "agent loaded a kexec image");
	else if (errno == EPERM)
		rt2_ok("agent kexec_file_load of a file EPERM");
	else
		rt2_bad(__FILE_NAME__, __LINE__,
			"agent kexec_file_load of a file: %s, wanted EPERM (the Way refusal comes before the kernel's own answer)",
			strerror(errno));
	return 0;
}

int rt2_regress_group(void)
{
	int wayfd = rt2_way_fd();
	struct way_audit_status st;
	int kexec_built;

	if (wayfd < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "open way: %s", strerror(errno));
		return 1;
	}
	pool_regression();

	struct way_audit_status plain_before, plain_after;
	int plain_audit_ready = !rt2_audit_status(wayfd, &plain_before);
	if (!plain_audit_ready)
		rt2_bad(__FILE_NAME__, __LINE__, "plain audit before: %s", strerror(errno));
	if (rt2_run_as(PLAIN_UID, PLAIN_GID, plain_user_probes, NULL))
		rt2_bad(__FILE_NAME__, __LINE__, "plain user run");
	if (plain_audit_ready && !rt2_audit_status(wayfd, &plain_after)) {
		struct way_audit_entry records[64];
		int n = rt2_audit_read(wayfd, plain_before.head_seq + 1,
					plain_after.head_seq, records, 64), seen = 0;
		for (int i = 0; i < n; i++) {
			struct way_audit_record *r = &records[i].rec;
			uint32_t cmd;
			if (le32toh(r->kind) != WAY_AUDIT_REFUSE_DEVICE ||
			    (int32_t)le32toh(r->result) != -EPERM ||
			    le32toh(r->subject.acts_for) != PLAIN_UID ||
			    le16toh(r->payload_len) != 8)
				continue;
			memcpy(&cmd, r->payload + 4, sizeof(cmd));
			seen += le32toh(cmd) == WAY_CONSENT_IOC_LIST;
		}
		if (seen == 1) rt2_ok("plain user LIST EPERM audited once");
		else rt2_bad(__FILE_NAME__, __LINE__, "plain LIST audit records=%d, wanted one", seen);
	} else if (plain_audit_ready)
		rt2_bad(__FILE_NAME__, __LINE__, "plain audit after: %s", strerror(errno));

	/* Plain root passes where agents are refused. */
	errno = 0;
	if (syscall(__NR_delete_module, "rt2_no_such_module", 0) == 0)
		rt2_bad(__FILE_NAME__, __LINE__, "root unloaded a missing module");
	else if (errno == ENOENT)
		rt2_ok("plain root delete_module of a missing module ENOENT");
	else
		rt2_bad(__FILE_NAME__, __LINE__, "root delete_module: %s",
			strerror(errno));

	{
		int fd = open(RT2_NOT_A_KERNEL, O_WRONLY | O_CREAT | O_TRUNC, 0644);

		if (fd < 0 || write(fd, "not a kernel", 12) != 12)
			rt2_bad(__FILE_NAME__, __LINE__, "fixture file %s: %s",
				RT2_NOT_A_KERNEL, strerror(errno));
		if (fd >= 0)
			close(fd);
	}
	kexec_built = kexec_control();
	if (rt2_run_as(0, 0, capped_agent_probes, kexec_built ? &kexec_built : NULL))
		rt2_bad(__FILE_NAME__, __LINE__, "capped agent run");

	if (rt2_audit_status(wayfd, &st) == 0)
		rt2_note("chain head %llu dropped %llu unstated %llu",
			 (unsigned long long)st.head_seq,
			 (unsigned long long)st.dropped,
			 (unsigned long long)st.dropped_unstated);
	else
		rt2_bad(__FILE_NAME__, __LINE__, "audit status at the group's end: %s",
			strerror(errno));
	close(wayfd);
	return rt2_failed ? 1 : 0;
}

/* The pool controller: one uid that forks twelve minted agents. */
static int rt2_run_as_pool(uid_t uid, gid_t gid, struct pool_shared *shared)
{
	pid_t pid = fork();
	int status;

	if (pid < 0)
		return -1;
	if (!pid) {
		alarm(120);
		if (setgroups(0, NULL) || setresgid(gid, gid, gid) ||
		    setresuid(uid, uid, uid))
			_exit(108);
		_exit(pool_mint_and_run(shared));
	}
	if (waitpid(pid, &status, 0) != pid)
		return -1;
	if (WIFSIGNALED(status))
		return 128 + WTERMSIG(status);
	return WEXITSTATUS(status);
}
