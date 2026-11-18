// SPDX-License-Identifier: GPL-3.0-or-later
/* Credentials and perf authority retained across minting or descriptor transfer. */
#include <endian.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/io_uring.h>
#include <linux/perf_event.h>

#include "harness.h"
#include "routes.h"
#include "tests.h"

struct sqpoll_case {
	int fd;
	void *mapping;
	size_t mapping_len;
	int mapped_only;
};

static void sqpoll_child(void *arg)
{
	struct sqpoll_case *c = arg;

	/* The child has one thread, unlike the ring's creator. */
	if (c->mapped_only)
		EXPECT_OK(close(c->fd));
	EXPECT_ERRNO(way_mint_agent(~0ULL), EBUSY);
	if (c->mapped_only)
		EXPECT_OK(munmap(c->mapping, c->mapping_len));
	else
		EXPECT_OK(close(c->fd));
	/* A fully released ring no longer holds up minting. */
	EXPECT_OK(way_mint_agent(~0ULL));
}

void t_mint_refuses_an_inherited_sqpoll_ring(void)
{
	struct io_uring_params p = { .flags = IORING_SETUP_SQPOLL };
	struct sqpoll_case c = { .mapping = MAP_FAILED };

	c.fd = syscall(__NR_io_uring_setup, 4, &p);
	if (c.fd < 0) {
		test_fail(__FILE_NAME__, __LINE__, "SQPOLL setup: %s", strerror(errno));
		return;
	}
	run(sqpoll_child, &c);
	c.mapping_len = p.sq_off.array + p.sq_entries * sizeof(__u32);
	c.mapping = mmap(NULL, c.mapping_len, PROT_READ | PROT_WRITE,
			 MAP_SHARED, c.fd, IORING_OFF_SQ_RING);
	if (c.mapping == MAP_FAILED)
		test_fail(__FILE_NAME__, __LINE__, "SQPOLL mmap: %s", strerror(errno));
	else {
		c.mapped_only = 1;
		run(sqpoll_child, &c);
		munmap(c.mapping, c.mapping_len);
	}
	close(c.fd);
}

static int open_perf(void)
{
	struct perf_event_attr attr = {
		.type = PERF_TYPE_SOFTWARE,
		.size = sizeof(attr),
		.config = PERF_COUNT_SW_CPU_CLOCK,
		.exclude_kernel = 1,
	};

	return syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
}

static void perf_root_uses(int fd)
{
	uint64_t count;

	EXPECT(read(fd, &count, sizeof(count)) == sizeof(count));
	EXPECT_OK(ioctl(fd, PERF_EVENT_IOC_RESET, 0));
}

static void send_perf_fd(int sock, int fd)
{
	char byte = 'p', control[CMSG_SPACE(sizeof(fd))] = { 0 };
	struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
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

static int recv_perf_fd(int sock)
{
	char byte, control[CMSG_SPACE(sizeof(int))] = { 0 };
	struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = {
		.msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control),
	};
	struct cmsghdr *h;
	int fd = -1;

	if (recvmsg(sock, &msg, MSG_CMSG_CLOEXEC) != 1)
		return -1;
	h = CMSG_FIRSTHDR(&msg);
	if (h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS)
		memcpy(&fd, CMSG_DATA(h), sizeof(fd));
	return fd;
}

struct perf_case {
	struct report r;
	int sock[2];
	int fd;
	int handed;
};

static void perf_agent_uses(void *arg)
{
	struct perf_case *c = arg;
	uint64_t count;
	int fd = c->fd;

	if (c->handed)
		close(fd);
	report_id(&c->r, self_id());
	if (c->handed)
		fd = recv_perf_fd(c->sock[1]);
	EXPECT(fd >= 0);
	if (fd < 0)
		return;
	EXPECT_ERRNO(open_perf(), EPERM);
	EXPECT_ERRNO(read(fd, &count, sizeof(count)), EPERM);
	EXPECT_ERRNO(ioctl(fd, PERF_EVENT_IOC_RESET, 0), EPERM);
	close(fd);
}

void t_agent_cannot_use_a_kept_or_handed_perf_event(void)
{
	for (int handed = 0; handed <= 1; handed++) {
		struct perf_case c = { .handed = handed };
		uint64_t before = chain_head();
		__u64 agent = 0;
		pid_t pid;

		c.fd = open_perf();
		if (c.fd < 0) {
			test_fail(__FILE_NAME__, __LINE__, "root perf_event_open: %s",
				  strerror(errno));
			return;
		}
		perf_root_uses(c.fd);
		report_open(&c.r);
		if (handed)
			EXPECT_OK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC,
					     0, c.sock));
		pid = spawn_agent(perf_agent_uses, &c, ~0ULL);
		EXPECT(wait_for(c.r.ready[0], &agent, sizeof(agent)) == 0);
		if (handed)
			send_perf_fd(c.sock[0], c.fd);
		reap(pid);
		perf_root_uses(c.fd);
		if (handed) {
			close(c.sock[0]);
			close(c.sock[1]);
		}
		close(c.fd);
		report_close(&c.r);
		if (!agent)
			continue;
		expect_refusal_records(before, WAY_AUDIT_REFUSE_TRACE, agent, pid,
				       "", 0, 1); /* PERF_SECURITY_OPEN */
		expect_refusal_records(before, WAY_AUDIT_REFUSE_TRACE, agent, pid,
				       "perf read", 0, 1);
		expect_refusal_records(before, WAY_AUDIT_REFUSE_TRACE, agent, pid,
				       "perf write", 0, 1);
	}
}
