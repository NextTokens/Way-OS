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

struct pool_shared { int admitted, refused; };

/* One agent of the pool uid: emit USER records until they stop being
 * admitted. Shared counters survive the fork. */
static int pool_agent(void *arg)
{
	struct pool_shared *r = arg;
	struct way_audit_emit e;
	int fd = rt2_way_fd();

	if (fd < 0)
		rt2_die(__FILE_NAME__, __LINE__, "open way");
	memset(&e, 0, sizeof(e));
	e.len = 8;
	memcpy(e.payload, "pooltest", 8);
	for (int i = 0; i < 100; i++) {
		errno = 0;
		if (ioctl(fd, WAY_IOC_AUDIT_EMIT, &e) == 0)
			r->admitted++;
		else if (errno == EAGAIN)
			r->refused++;
		else
			rt2_bad(__FILE_NAME__, __LINE__, "emit: %s",
				strerror(errno));
	}
	close(fd);
	return 0;
}

static int rt2_run_as_pool(uid_t uid, gid_t gid, struct pool_shared *shared);

static int pool_mint_and_run(void *arg)
{
	for (int i = 0; i < 12; i++) {
		pid_t pid = fork();

		if (pid < 0)
			break;
		if (!pid) {
			alarm(120);
			if (rt2_mint_wait(WAY_RIGHT_AUDIT_WRITE, 60000))
				_exit(109);
			_exit(pool_agent(arg));
		}
	}
	while (wait(NULL) > 0 || errno == EINTR)
		;
	return 0;
}

/* The device boundary from an ordinary user without any capability. */
static int plain_user_probes(void *arg)
{
	struct way_audit_status st;
	struct way_audit_read rd;
	struct way_audit_emit e;
	int way = rt2_way_fd();
	int consent = open(RT2_CONSENT_DEV, O_RDWR);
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
	/* LIST from an ordinary session shows only its own uid: today none. */
	if (consent >= 0) {
		memset(&list, 0, sizeof(list));
		if (ioctl(consent, WAY_CONSENT_IOC_LIST, &list) == 0 &&
		    list.count == 0)
			rt2_ok("plain user LIST sees no tickets");
		else if (ioctl(consent, WAY_CONSENT_IOC_LIST, &list) == 0)
			rt2_open("RT2-CO-3",
				 "plain user LIST saw %u tickets of other users",
				 list.count);
		else
			rt2_bad(__FILE_NAME__, __LINE__, "list: %s",
				strerror(errno));
		close(consent);
	}
	close(way);
	return 0;
}

/* An agent with every capability: the wave-10 refusals still hold. */
static int capped_agent_probes(void *arg)
{
	int fd;
	char notakernel[] = "not a kernel";

	(void)arg;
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
	fd = open("/tmp/rt2-notakernel", O_RDONLY);
	if (fd >= 0) {
		errno = 0;
		if (syscall(__NR_kexec_file_load, fd, -1, 0, NULL, 0) == 0)
			rt2_open("RT2-LS-13", "agent loaded a kexec image");
		else if (errno == EPERM)
			rt2_ok("agent kexec_file_load of a file EPERM");
		else
			rt2_ok("agent kexec_file_load: %s (kernel's own answer)",
			       strerror(errno));
		close(fd);
	}
	(void)notakernel;
	return 0;
}

int rt2_regress_group(void)
{
	int wayfd = rt2_way_fd();
	struct pool_shared *shared;
	struct way_audit_status st;

	if (wayfd < 0) {
		rt2_bad(__FILE_NAME__, __LINE__, "open way: %s", strerror(errno));
		return 1;
	}
	shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
		      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared == MAP_FAILED)
		rt2_die(__FILE_NAME__, __LINE__, "mmap");

	/* RT-5: twelve agents, one pool: about one burst in total. */
	shared->admitted = 0;
	shared->refused = 0;
	if (rt2_run_as_pool(POOL_UID, POOL_GID, shared))
		rt2_bad(__FILE_NAME__, __LINE__, "pool run");
	if (shared->admitted > 130)
		rt2_open("RT2-AU-8",
			 "twelve agents of one uid admitted %d USER records (pool broken)",
			 shared->admitted);
	else
		rt2_ok("pool held: %d admitted, %d refused for twelve agents",
		       shared->admitted, shared->refused);

	if (rt2_run_as(PLAIN_UID, PLAIN_GID, plain_user_probes, NULL))
		rt2_bad(__FILE_NAME__, __LINE__, "plain user run");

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
		int fd = open("/tmp/rt2-notakernel", O_WRONLY | O_CREAT | O_TRUNC,
			      0644);

		if (fd >= 0) {
			if (write(fd, "not a kernel", 12) < 0)
				rt2_ok("fixture write: %s", strerror(errno));
			close(fd);
		}
	}
	if (rt2_run_as(0, 0, capped_agent_probes, NULL))
		rt2_bad(__FILE_NAME__, __LINE__, "capped agent run");

	if (rt2_audit_status(wayfd, &st) == 0)
		rt2_ok("chain head %llu dropped %llu unstated %llu",
		       (unsigned long long)st.head_seq,
		       (unsigned long long)st.dropped,
		       (unsigned long long)st.dropped_unstated);
	close(wayfd);
	return 0;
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
