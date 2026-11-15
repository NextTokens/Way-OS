// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * /dev/way: a service asks the kernel who is behind a process descriptor and
 * gets that process's principal, whatever the process says about itself.
 */
#include <fcntl.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "harness.h"
#include "tests.h"

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif
#ifndef PIDFD_SELF_THREAD
#define PIDFD_SELF_THREAD (-10000)
#define PIDFD_SELF_THREAD_GROUP (-10001)
#endif

static int open_way(void)
{
	int fd = open("/dev/way", O_RDONLY | O_CLOEXEC);

	EXPECT(fd >= 0);
	return fd;
}

static void ask_as_unprivileged_agent(void *arg)
{
	struct way_principal p = { 0 }, self;
	int way_fd, pidfd, self_fd;

	/* A copied descriptor grants no authority over a foreign uid. */
	EXPECT_OK(way_drop(0));
	EXPECT_OK(setresuid(1000, 1000, 1000));
	way_fd = open_way();
	pidfd = sys_pidfd_open(*(pid_t *)arg);
	EXPECT(pidfd >= 0);
	EXPECT_ERRNO(way_peer(way_fd, pidfd, &p), EACCES);
	self_fd = sys_pidfd_open(getpid());
	EXPECT(self_fd >= 0);
	EXPECT_OK(way_get(&self));
	EXPECT_OK(way_peer(way_fd, self_fd, &p));
	EXPECT(same_principal(&p, &self) && p.rights == 0);
	close(self_fd);
	close(pidfd);
	close(way_fd);
}

void t_peer_query_returns_the_peers_principal(void)
{
	const __u64 kept = WAY_RIGHT_MODEL_USE | WAY_RIGHT_DECIDE;
	struct idler plain, agent;
	struct way_principal p;
	struct stat st;
	int way_fd, pidfd;
	pid_t self = getpid();

	EXPECT_OK(stat("/dev/way", &st));
	EXPECT(S_ISCHR(st.st_mode));
	EXPECT((st.st_mode & 0777) == 0666);

	way_fd = open_way();
	idler_start(&plain, 0, 0);
	idler_start(&agent, 1, kept);

	/* An agent: what the kernel says equals what the agent sees itself. */
	pidfd = sys_pidfd_open(agent.pid);
	EXPECT(pidfd >= 0);
	memset(&p, 0xff, sizeof(p));
	EXPECT_OK(way_peer(way_fd, pidfd, &p));
	EXPECT(same_principal(&p, &agent.principal));
	EXPECT(p.id != 0);
	EXPECT(p.flags == WAY_PRINCIPAL_AGENT);
	EXPECT(p.rights == kept);
	EXPECT(p.acts_for == getuid());
	close(pidfd);

	/* A process that is not an agent. */
	pidfd = sys_pidfd_open(plain.pid);
	EXPECT(pidfd >= 0);
	EXPECT_OK(way_peer(way_fd, pidfd, &p));
	EXPECT(same_principal(&p, &plain.principal));
	EXPECT(p.id == 0 && p.flags == 0 && p.rights == WAY_RIGHTS_ALL);
	close(pidfd);

	run_agent(ask_as_unprivileged_agent, &self);

	idler_stop(&plain);
	idler_stop(&agent);
	close(way_fd);
}

/* Connects, claims to be nobody special, and waits to be let go. */
static void lying_client(void *arg)
{
	struct sockaddr_un *addr = arg;
	struct way_principal claim = { .rights = WAY_RIGHTS_ALL };
	char byte;
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	EXPECT(fd >= 0);
	EXPECT_OK(connect(fd, (struct sockaddr *)addr,
			  offsetof(struct sockaddr_un, sun_path) + 9));
	EXPECT(write(fd, &claim, sizeof(claim)) == sizeof(claim));
	EXPECT(read(fd, &byte, 1) == 0);
}

void t_peer_query_works_for_a_socket_peer(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX,
				    .sun_path = "\0way-test" };
	socklen_t addr_len = offsetof(struct sockaddr_un, sun_path) + 9;
	struct way_principal claim = { 0 }, p = { 0 };
	socklen_t len = sizeof(int);
	int way_fd, listener, conn, pidfd = -1;
	pid_t client;

	way_fd = open_way();
	listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	EXPECT(listener >= 0);
	EXPECT_OK(bind(listener, (struct sockaddr *)&addr, addr_len));
	EXPECT_OK(listen(listener, 1));

	client = spawn_agent(lying_client, &addr, WAY_RIGHT_MODEL_USE);
	conn = accept(listener, NULL, NULL);
	EXPECT(conn >= 0);
	EXPECT(read(conn, &claim, sizeof(claim)) == sizeof(claim));

	/* The service takes the peer's descriptor from the socket itself. */
	EXPECT_OK(getsockopt(conn, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &len));
	EXPECT_OK(way_peer(way_fd, pidfd, &p));
	EXPECT(!same_principal(&p, &claim));
	EXPECT(p.id != 0);
	EXPECT(p.flags == WAY_PRINCIPAL_AGENT);
	EXPECT(p.rights == WAY_RIGHT_MODEL_USE);

	close(pidfd);
	close(conn);
	close(listener);
	reap(client);
	close(way_fd);
}

static void exit_at_once(void *arg)
{
}

void t_peer_query_fails_cleanly(void)
{
	struct way_peer peer;
	struct way_principal untouched;
	int way_fd, null_fd, pidfd;
	pid_t gone;

	way_fd = open_way();
	null_fd = open("/dev/null", O_RDONLY);
	EXPECT(null_fd >= 0);
	memset(&untouched, 0xff, sizeof(untouched));

	/* Not a descriptor at all. */
	memset(&peer, 0xff, sizeof(peer));
	peer.reserved = 0;
	peer.pidfd = -1;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, &peer), EBADF);
	peer.pidfd = 1000;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, &peer), EBADF);
	/* A descriptor, but not of a process. */
	peer.pidfd = null_fd;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, &peer), EBADF);
	peer.pidfd = way_fd;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, &peer), EBADF);
	peer.pidfd = PIDFD_SELF_THREAD;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, &peer), EINVAL);
	peer.pidfd = PIDFD_SELF_THREAD_GROUP;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, &peer), EINVAL);

	/* A process that is gone. */
	gone = spawn(exit_at_once, NULL);
	pidfd = sys_pidfd_open(gone);
	EXPECT(pidfd >= 0);
	reap(gone);
	peer.pidfd = pidfd;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, &peer), ESRCH);

	/* A request the kernel does not understand. */
	pidfd = sys_pidfd_open(getpid());
	peer.pidfd = pidfd;
	peer.reserved = 1;
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, &peer), EINVAL);
	EXPECT_ERRNO(ioctl(way_fd, WAY_IOC_PEER, NULL), EFAULT);
	EXPECT_ERRNO(ioctl(way_fd, _IOWR(WAY_IOC_MAGIC, 0x7f, struct way_peer),
			   &peer), ENOTTY);

	/* No failure wrote an answer. */
	EXPECT(!memcmp(&peer.principal, &untouched, sizeof(untouched)));

	/* And the same descriptor works once the request is right. */
	peer.reserved = 0;
	EXPECT_OK(ioctl(way_fd, WAY_IOC_PEER, &peer));
	EXPECT(peer.principal.rights == WAY_RIGHTS_ALL);

	close(pidfd);
	close(null_fd);
	close(way_fd);
}
