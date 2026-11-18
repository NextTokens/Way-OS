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

static int mint_after_ring_release(const char *shape);
static int kernel_log_fd(void);

/* A drained request can retain credentials even on a plain, single-thread ring. */
static void drain_before_mint(void *unused)
{
	struct io_uring_params p = { 0 };
	struct io_uring_sqe *sqes;
	struct io_uring_cqe *cqes;
	char *sq, *cq, buf[256];
	unsigned int *tail, *mask, *array, *cqtail, *cqmask;
	static const char path[] = "/dev/kmsg";
	int ring, pipefd[2] = { -1, -1 }, submitted = -1;
	int mint = -1, mint_error = 0, opened = -1;
	size_t sq_len, cq_len, sqes_len;

	ring = syscall(__NR_io_uring_setup, 4, &p);
	EXPECT(ring >= 0);
	if (ring < 0)
		return;
	sq_len = p.sq_off.array + p.sq_entries * sizeof(__u32);
	cq_len = p.cq_off.cqes + p.cq_entries * sizeof(*cqes);
	sqes_len = p.sq_entries * sizeof(*sqes);
	sq = mmap(NULL, sq_len, PROT_READ | PROT_WRITE, MAP_SHARED, ring,
		  IORING_OFF_SQ_RING);
	cq = mmap(NULL, cq_len, PROT_READ | PROT_WRITE, MAP_SHARED, ring,
		  IORING_OFF_CQ_RING);
	sqes = mmap(NULL, sqes_len, PROT_READ | PROT_WRITE, MAP_SHARED, ring,
		    IORING_OFF_SQES);
	EXPECT(sq != MAP_FAILED && cq != MAP_FAILED && sqes != MAP_FAILED);
	if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED)
		goto out;
	if (pipe2(pipefd, O_NONBLOCK | O_CLOEXEC)) {
		test_fail(__FILE_NAME__, __LINE__, "pipe2: %s", strerror(errno));
		goto out;
	}
	tail = (void *)(sq + p.sq_off.tail);
	mask = (void *)(sq + p.sq_off.ring_mask);
	array = (void *)(sq + p.sq_off.array);
	cqtail = (void *)(cq + p.cq_off.tail);
	cqmask = (void *)(cq + p.cq_off.ring_mask);
	cqes = (void *)(cq + p.cq_off.cqes);
	memset(sqes, 0, sqes_len);
	sqes[0].opcode = IORING_OP_POLL_ADD;
	sqes[0].fd = pipefd[0];
	sqes[0].poll_events = POLLIN;
	sqes[0].user_data = 1;
	sqes[1].opcode = IORING_OP_OPENAT;
	sqes[1].fd = AT_FDCWD;
	sqes[1].addr = (uintptr_t)path;
	sqes[1].open_flags = O_RDONLY | O_NONBLOCK;
	sqes[1].flags = IOSQE_IO_DRAIN;
	sqes[1].user_data = 2;
	array[0 & *mask] = 0;
	array[1 & *mask] = 1;
	__atomic_store_n(tail, 2, __ATOMIC_RELEASE);
	submitted = syscall(__NR_io_uring_enter, ring, 2, 0, 0, NULL, 0);
	EXPECT(submitted == 2);
	EXPECT(*cqtail == 0);
	if (submitted != 2)
		goto out_pipe;
	errno = 0;
	mint = way_mint_agent(~0ULL);
	mint_error = errno;
	dprintf(1, "WAY-DRAIN mint=%d errno=%d queued=%u\n", mint,
		mint < 0 ? mint_error : 0, *cqtail);
	if (!mint)
		EXPECT_ERRNO(open(path, O_RDONLY | O_NONBLOCK), EPERM);
	if (!mint) {
		ssize_t n;

		EXPECT(write(pipefd[1], "x", 1) == 1);
		EXPECT_OK(syscall(__NR_io_uring_enter, ring, 0, 2,
				IORING_ENTER_GETEVENTS, NULL, 0));
		EXPECT(*cqtail == 2);
		for (unsigned int i = 0; i < *cqtail; i++)
			if (cqes[i & *cqmask].user_data == 2)
				opened = cqes[i & *cqmask].res;
		n = opened >= 0 ? read(opened, buf, sizeof(buf)) : -1;

		dprintf(1, "WAY-DRAIN agent_open=%d agent_read=%zd visible=%d\n",
			opened, n, n > 0);
		EXPECT(mint == -1); /* The old kernel exposes this measured leak. */
		EXPECT(opened < 0);
	} else {
		EXPECT(mint_error == EBUSY);
		/* Destroy the only holder while the poll and drained open wait. */
		munmap(sq, sq_len);
		munmap(cq, cq_len);
		munmap(sqes, sqes_len);
		close(ring);
		sq = cq = (void *)MAP_FAILED;
		sqes = (void *)MAP_FAILED;
		ring = -1;
		mint_after_ring_release("deferred-cancel");
		EXPECT(kernel_log_fd() == -1);
		EXPECT(write(pipefd[1], "x", 1) == 1);
		for (int i = 0; i < 200; i++) {
			EXPECT(kernel_log_fd() == -1);
			usleep(1000);
		}
		dprintf(1, "WAY-DRAIN cancelled after-mint-fd=%d\n",
			kernel_log_fd());
	}
	if (opened >= 0)
		close(opened);
out_pipe:
	if (pipefd[0] >= 0)
		close(pipefd[0]);
	if (pipefd[1] >= 0)
		close(pipefd[1]);
out:
	if (sq != MAP_FAILED)
		munmap(sq, sq_len);
	if (cq != MAP_FAILED)
		munmap(cq, cq_len);
	if (sqes != MAP_FAILED)
		munmap(sqes, sqes_len);
	if (ring >= 0)
		close(ring);
}

void t_mint_refuses_a_deferred_ring_request(void)
{
	run(drain_before_mint, NULL);
}

static int kernel_log_fd(void)
{
	char path[64], target[256];
	ssize_t n;

	for (int fd = 0; fd < 256; fd++) {
		snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
		n = readlink(path, target, sizeof(target) - 1);
		if (n < 0)
			continue;
		target[n] = 0;
		if (!strcmp(target, "/dev/kmsg"))
			return fd;
	}
	return -1;
}

static int wait_for_kernel_log_fd(void)
{
	int fd;

	for (int i = 0; i < 200; i++) {
		fd = kernel_log_fd();
		if (fd >= 0)
			return fd;
		usleep(1000);
	}
	return -1;
}

struct context_holder {
	int ring, poll_write, command, answer;
	void *sq, *cq, *sqes;
	size_t sq_len, cq_len, sqes_len;
};

static void context_holder_main(struct context_holder *h)
{
	char command, answer;
	int fired = 0, closed = 0;

	for (int i = 0; i < 2; i++) {
		if (read(h->command, &command, 1) != 1)
			_exit(2);
		if (command == 'F') {
			if (write(h->poll_write, "x", 1) != 1)
				_exit(3);
			fired = 1;
		} else if (command == 'C') {
			munmap(h->sq, h->sq_len);
			munmap(h->cq, h->cq_len);
			munmap(h->sqes, h->sqes_len);
			close(h->ring);
			closed = 1;
		} else {
			_exit(4);
		}
		answer = command;
		if (write(h->answer, &answer, 1) != 1)
			_exit(5);
	}
	_exit(fired && closed ? 0 : 6);
}

static void context_holder_command(int to_child, int from_child, char command)
{
	char answer = 0;

	EXPECT(write(to_child, &command, 1) == 1);
	EXPECT(read(from_child, &answer, 1) == 1 && answer == command);
}

/* Only the creator's task-context node can see this ring at mint time. */
static void task_context_only_before_mint(void *unused)
{
	struct io_uring_params p = { 0 };
	struct io_uring_sqe *sqes;
	struct context_holder h = { 0 };
	unsigned int *tail, *mask, *array, *cqtail;
	static const char path[] = "/dev/kmsg";
	char buf[256];
	int pollfd[2] = { -1, -1 }, command[2] = { -1, -1 };
	int answer[2] = { -1, -1 }, fd, mint, mint_error;
	pid_t holder;
	ssize_t n = -1;

	fd = open(path, O_RDONLY | O_NONBLOCK);
	EXPECT(fd >= 0);
	if (fd >= 0) {
		EXPECT(read(fd, buf, sizeof(buf)) > 0);
		close(fd);
	}
	EXPECT_OK(pipe2(pollfd, O_NONBLOCK | O_CLOEXEC));
	EXPECT_OK(pipe2(command, O_CLOEXEC));
	EXPECT_OK(pipe2(answer, O_CLOEXEC));
	h.ring = syscall(__NR_io_uring_setup, 4, &p);
	EXPECT(h.ring >= 0);
	if (h.ring < 0)
		return;
	h.sq_len = p.sq_off.array + p.sq_entries * sizeof(__u32);
	h.cq_len = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	h.sqes_len = p.sq_entries * sizeof(struct io_uring_sqe);
	h.sq = mmap(NULL, h.sq_len, PROT_READ | PROT_WRITE, MAP_SHARED,
		    h.ring, IORING_OFF_SQ_RING);
	h.cq = mmap(NULL, h.cq_len, PROT_READ | PROT_WRITE, MAP_SHARED,
		    h.ring, IORING_OFF_CQ_RING);
	h.sqes = mmap(NULL, h.sqes_len, PROT_READ | PROT_WRITE, MAP_SHARED,
		      h.ring, IORING_OFF_SQES);
	EXPECT(h.sq != MAP_FAILED && h.cq != MAP_FAILED && h.sqes != MAP_FAILED);
	if (h.sq == MAP_FAILED || h.cq == MAP_FAILED || h.sqes == MAP_FAILED)
		return;
	sqes = h.sqes;
	tail = (void *)((char *)h.sq + p.sq_off.tail);
	mask = (void *)((char *)h.sq + p.sq_off.ring_mask);
	array = (void *)((char *)h.sq + p.sq_off.array);
	cqtail = (void *)((char *)h.cq + p.cq_off.tail);
	memset(sqes, 0, h.sqes_len);
	sqes[0].opcode = IORING_OP_POLL_ADD;
	sqes[0].fd = pollfd[0];
	sqes[0].poll_events = POLLIN;
	sqes[0].user_data = 1;
	sqes[1].opcode = IORING_OP_OPENAT;
	sqes[1].fd = AT_FDCWD;
	sqes[1].addr = (uintptr_t)path;
	sqes[1].open_flags = O_RDONLY | O_NONBLOCK;
	sqes[1].flags = IOSQE_IO_DRAIN;
	sqes[1].user_data = 2;
	array[0 & *mask] = 0;
	array[1 & *mask] = 1;
	__atomic_store_n(tail, 2, __ATOMIC_RELEASE);
	EXPECT(syscall(__NR_io_uring_enter, h.ring, 2, 0, 0, NULL, 0) == 2);
	EXPECT(*cqtail == 0);
	holder = fork();
	EXPECT(holder >= 0);
	if (holder < 0)
		return;
	if (!holder) {
		close(command[1]);
		close(answer[0]);
		h.command = command[0];
		h.answer = answer[1];
		h.poll_write = pollfd[1];
		context_holder_main(&h);
	}
	close(command[0]);
	close(answer[1]);
	munmap(h.sq, h.sq_len);
	munmap(h.cq, h.cq_len);
	munmap(h.sqes, h.sqes_len);
	close(h.ring);
	errno = 0;
	mint = way_mint_agent(~0ULL);
	mint_error = errno;
	dprintf(1, "WAY-TCTX only-node mint=%d errno=%d\n", mint,
		mint < 0 ? mint_error : 0);
	if (!mint) {
		EXPECT(mint == -1); /* Missing context check fails even if leak is slow. */
		EXPECT_ERRNO(open(path, O_RDONLY | O_NONBLOCK), EPERM);
		context_holder_command(command[1], answer[0], 'F');
		fd = wait_for_kernel_log_fd();
		if (fd >= 0)
			n = read(fd, buf, sizeof(buf));
		dprintf(1, "WAY-TCTX agent_fd=%d agent_read=%zd visible=%d\n",
			fd, n, n > 0);
		EXPECT(fd < 0); /* Baseline must fail on the actual descriptor. */
		context_holder_command(command[1], answer[0], 'C');
		if (fd >= 0)
			close(fd);
	} else {
		EXPECT(mint_error == EBUSY);
		context_holder_command(command[1], answer[0], 'C');
		mint_after_ring_release("context-holder");
		EXPECT(kernel_log_fd() == -1);
		context_holder_command(command[1], answer[0], 'F');
		for (int i = 0; i < 200; i++) {
			EXPECT(kernel_log_fd() == -1);
			usleep(1000);
		}
		dprintf(1, "WAY-TCTX after-mint-fd=%d\n", kernel_log_fd());
	}
	close(command[1]);
	close(answer[0]);
	close(pollfd[0]);
	close(pollfd[1]);
	reap(holder);
}

void t_mint_refuses_a_task_context_only_ring(void)
{
	run(task_context_only_before_mint, NULL);
}

enum ring_holder { RING_FD, RING_MAPPING, RING_INDEX, RING_INHERITED };

struct held_ring_case {
	enum ring_holder holder;
	int inherited_fd;
	void *mapping;
	size_t mapping_len;
};

/* A just-closed ring may still have an owning-task node until task work runs. */
static int mint_after_ring_release(const char *shape)
{
	int retries;

	for (retries = 0; retries < 100; retries++) {
		if (!way_mint_agent(~0ULL)) {
			dprintf(1, "WAY-RING-RULE %s released retries=%d\n",
				shape, retries);
			return retries;
		}
		EXPECT(errno == EBUSY);
		usleep(1000);
	}
	test_fail(__FILE_NAME__, __LINE__, "%s: ring did not release", shape);
	return -1;
}

static void held_ring_child(void *arg)
{
	struct held_ring_case *c = arg;
	struct io_uring_params p = { 0 };
	struct io_uring_rsrc_update reg = { .offset = -1U };
	const char *name[] = { "fd-only", "mapping-only", "index+context", "inherited" };
	void *mapping = MAP_FAILED;
	size_t len = 0;
	int fd = c->inherited_fd;

	if (fd < 0)
		fd = syscall(__NR_io_uring_setup, 4, &p);
	EXPECT(fd >= 0);
	if (fd < 0)
		return;
	if (c->holder == RING_MAPPING) {
		mapping = c->mapping;
		len = c->mapping_len;
		close(fd);
	} else if (c->holder == RING_INDEX) {
		reg.data = fd;
		EXPECT(syscall(__NR_io_uring_register, fd,
				      IORING_REGISTER_RING_FDS, &reg, 1) == 1);
		if (reg.offset == -1U)
			goto out_fd;
		close(fd);
	}
	EXPECT_ERRNO(way_mint_agent(~0ULL), EBUSY);
	if (c->holder == RING_MAPPING) {
		EXPECT_OK(munmap(mapping, len));
	} else if (c->holder == RING_INDEX) {
		struct io_uring_rsrc_update unreg = { .offset = reg.offset };

		EXPECT(syscall(__NR_io_uring_register, reg.offset,
				      IORING_UNREGISTER_RING_FDS |
				      IORING_REGISTER_USE_REGISTERED_RING,
				      &unreg, 1) == 1);
	} else {
		EXPECT_OK(close(fd));
	}
	if (c->holder == RING_FD || c->holder == RING_MAPPING)
		EXPECT(mint_after_ring_release(name[c->holder]) == 0);
	else
		mint_after_ring_release(name[c->holder]);
	return;
out_fd:
	close(fd);
}

static void exec_held_ring_child(void *arg)
{
	struct held_ring_case *c = arg;
	char fd[24];

	EXPECT_OK(fcntl(c->inherited_fd, F_SETFD, 0));
	snprintf(fd, sizeof(fd), "%d", c->inherited_fd);
	execl("/way/way_guest", "way_guest", "--ring-exec", fd, NULL);
	test_fail(__FILE_NAME__, __LINE__, "exec ring holder: %s", strerror(errno));
}

int ring_exec_holder(int fd)
{
	test_name = "mint_requires_releasing_all_ring_holders";
	EXPECT_ERRNO(way_mint_agent(~0ULL), EBUSY);
	EXPECT_OK(close(fd));
	mint_after_ring_release("inherited-exec");
	return test_failed ? 1 : 0;
}

void t_mint_requires_releasing_all_ring_holders(void)
{
	struct held_ring_case c = { .inherited_fd = -1,
		.mapping = MAP_FAILED };
	struct io_uring_params p = { 0 };

	c.inherited_fd = syscall(__NR_io_uring_setup, 4, &p);
	EXPECT(c.inherited_fd >= 0);
	if (c.inherited_fd < 0)
		return;
	c.holder = RING_FD;
	run(held_ring_child, &c);
	c.mapping_len = p.sq_off.array + p.sq_entries * sizeof(__u32);
	c.mapping = mmap(NULL, c.mapping_len, PROT_READ | PROT_WRITE,
			 MAP_SHARED, c.inherited_fd, IORING_OFF_SQ_RING);
	EXPECT(c.mapping != MAP_FAILED);
	if (c.mapping != MAP_FAILED) {
		c.holder = RING_MAPPING;
		run(held_ring_child, &c);
		munmap(c.mapping, c.mapping_len);
	}
	close(c.inherited_fd);
	c.inherited_fd = -1;
	c.holder = RING_INDEX;
	run(held_ring_child, &c);
	c.inherited_fd = syscall(__NR_io_uring_setup, 4, &p);
	EXPECT(c.inherited_fd >= 0);
	if (c.inherited_fd < 0)
		return;
	c.holder = RING_INHERITED;
	run(held_ring_child, &c);
	run(exec_held_ring_child, &c);
	close(c.inherited_fd);
}

struct sqpoll_case {
	int fd;
	void *mapping;
	size_t mapping_len;
	int mapped_only;
};

static void sqpoll_child(void *arg)
{
	struct sqpoll_case *c = arg;
	int mint, mint_error;

	/* The child has one thread, unlike the ring's creator. */
	if (c->mapped_only)
		EXPECT_OK(close(c->fd));
	errno = 0;
	mint = way_mint_agent(~0ULL);
	mint_error = errno;
	dprintf(1, "WAY-SQPOLL inherited-%s mint=%d errno=%d\n",
		c->mapped_only ? "mapping" : "descriptor", mint,
		mint < 0 ? mint_error : 0);
	EXPECT(mint == -1 && mint_error == EBUSY);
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
	long page = sysconf(_SC_PAGESIZE);
	void *mapping;

	EXPECT(read(fd, &count, sizeof(count)) == sizeof(count));
	EXPECT_OK(ioctl(fd, PERF_EVENT_IOC_RESET, 0));
	EXPECT(page > 0);
	mapping = mmap(NULL, 2 * page, PROT_READ, MAP_SHARED, fd, 0);
	EXPECT(mapping != MAP_FAILED);
	if (mapping != MAP_FAILED)
		munmap(mapping, 2 * page);
}

#define PERF_IOCTL_CASES 12

static void perf_agent_ioctls(int fd)
{
	uint64_t period = 1000000, id = 0;
	struct perf_event_attr attr = {
		.type = PERF_TYPE_SOFTWARE, .size = sizeof(attr),
		.config = PERF_COUNT_SW_CPU_CLOCK, .exclude_kernel = 1,
	};
	struct perf_event_query_bpf query = { 0 };
	/* SET_BPF(-1) and SET_FILTER on software events fail for root too;
	 * these rows prove refusal occurs before their arguments are processed. */
	const struct {
		unsigned long cmd, arg;
	} calls[PERF_IOCTL_CASES] = {
		{ PERF_EVENT_IOC_ENABLE, 0 },
		{ PERF_EVENT_IOC_DISABLE, 0 },
		{ PERF_EVENT_IOC_REFRESH, 1 },
		{ PERF_EVENT_IOC_RESET, 0 },
		{ PERF_EVENT_IOC_PERIOD, (uintptr_t)&period },
		{ PERF_EVENT_IOC_SET_OUTPUT, -1UL },
		{ PERF_EVENT_IOC_SET_FILTER, (uintptr_t)"pid==0" },
		{ PERF_EVENT_IOC_ID, (uintptr_t)&id },
		{ PERF_EVENT_IOC_SET_BPF, -1UL },
		{ PERF_EVENT_IOC_PAUSE_OUTPUT, 1 },
		{ PERF_EVENT_IOC_QUERY_BPF, (uintptr_t)&query },
		{ PERF_EVENT_IOC_MODIFY_ATTRIBUTES, (uintptr_t)&attr },
	};

	for (unsigned int i = 0; i < PERF_IOCTL_CASES; i++) {
		errno = 0;
		if (ioctl(fd, calls[i].cmd, calls[i].arg) != -1 || errno != EPERM)
			test_fail(__FILE_NAME__, __LINE__,
				  "perf ioctl %u: wanted EPERM, got %s", i,
				  strerror(errno));
	}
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
	long page = sysconf(_SC_PAGESIZE);
	void *mapping;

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
	mapping = mmap(NULL, 2 * page, PROT_READ, MAP_SHARED, fd, 0);
	EXPECT(mapping == MAP_FAILED && errno == EPERM);
	if (mapping != MAP_FAILED)
		munmap(mapping, 2 * page);
	perf_agent_ioctls(fd);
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
				       "perf read", 0, 2);
		expect_refusal_records(before, WAY_AUDIT_REFUSE_TRACE, agent, pid,
				       "perf write", 0, PERF_IOCTL_CASES);
	}
}
