/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Process descriptors from clone3, SCM_RIGHTS, a zombie and a dead leader. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <linux/way.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "WAY-RT3-FAILED peer edges line=%d errno=%d\n", __LINE__, errno); \
	exit(1); } } while (0)

static int way;
static int thread_ready[2], thread_release[2];

__attribute__((noreturn)) static void thread_entry(void)
{
	char c = 'x';
	(void)syscall(SYS_write, thread_ready[1], &c, 1);
	(void)syscall(SYS_read, thread_release[0], &c, 1);
	(void)syscall(SYS_exit, 0);
	__builtin_unreachable();
}

static long start_clone3_thread(struct clone_args *args)
{
	long result;
	/* The child has a new stack. Call its entry directly from the syscall
	 * return, without using this function's frame on the parent's stack. */
	__asm__ volatile("syscall\n\t"
		"test %%rax, %%rax\n\t"
		"jnz 1f\n\t"
		"call *%%rbx\n\t"
		"ud2\n"
		"1:"
		: "=a"(result)
		: "0"((long)SYS_clone3), "D"(args), "S"(sizeof(*args)), "b"(thread_entry)
		: "rcx", "r11", "memory", "cc");
	return result;
}

static void query(int pidfd, int error)
{
	struct way_peer p = { .pidfd = pidfd };
	errno = 0;
	int rc = ioctl(way, WAY_IOC_PEER, &p);
	if (error) CHECK(rc == -1 && errno == error);
	else CHECK(rc == 0 && p.principal.id == 0 && p.principal.flags == 0);
}

static void clone3_process(void)
{
	int pidfd = -1;
	struct clone_args args = { .flags = CLONE_PIDFD, .pidfd = (unsigned long)&pidfd,
		.exit_signal = SIGCHLD };
	long pid = syscall(SYS_clone3, &args, sizeof(args));
	if (!pid) { for (;;) pause(); }
	CHECK(pid > 0 && pidfd >= 0);
	query(pidfd, 0);
	CHECK(kill(pid, SIGKILL) == 0);
	CHECK(waitpid(pid, NULL, 0) == pid);
	query(pidfd, ESRCH);
	close(pidfd);
	puts("WAY-RT3-HELD unminted clone3 process descriptor accepted live then ESRCH after reap");
}

static void *leader_worker(void *arg)
{
	int fd = *(int *)arg;
	char c;
	ssize_t got = read(fd, &c, 1);
	(void)got;
	return NULL;
}

static void dead_leader(void)
{
	int ready[2], release[2], pidfd, status;
	CHECK(pipe(ready) == 0 && pipe(release) == 0);
	pid_t pid = fork(); CHECK(pid >= 0);
	if (!pid) {
		pthread_t worker;
		close(ready[0]); close(release[1]);
		if (pthread_create(&worker, NULL, leader_worker, &release[0])) _exit(81);
		if (write(ready[1], "x", 1) != 1) _exit(82);
		pthread_exit(NULL);
	}
	close(ready[1]); close(release[0]);
	pidfd = syscall(SYS_pidfd_open, pid, 0); CHECK(pidfd >= 0);
	char c; CHECK(read(ready[0], &c, 1) == 1);
	close(ready[0]);
	usleep(200000);
	CHECK(kill(pid, 0) == 0);
	query(pidfd, 0);
	CHECK(write(release[1], "x", 1) == 1);
	close(release[1]);
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
	query(pidfd, ESRCH);
	close(pidfd);
	puts("WAY-RT3-HELD unminted process descriptor accepted while worker lived");
}

static void zombie(void)
{
	pid_t pid = fork(); CHECK(pid >= 0);
	if (!pid) _exit(0);
	int pidfd = syscall(SYS_pidfd_open, pid, 0); CHECK(pidfd >= 0);
	usleep(200000);
	query(pidfd, 0);
	CHECK(waitpid(pid, NULL, 0) == pid);
	query(pidfd, ESRCH);
	close(pidfd);
	puts("WAY-RT3-HELD unminted zombie descriptor accepted until reap");
}

static void passed(void)
{
	int sock[2], release[2];
	CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sock) == 0 && pipe(release) == 0);
	pid_t pid = fork(); CHECK(pid >= 0);
	if (!pid) {
		char data = 'p', c;
		char control[CMSG_SPACE(sizeof(int))] = {0};
		struct iovec vec = { .iov_base = &data, .iov_len = 1 };
		struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1,
			.msg_control = control, .msg_controllen = sizeof(control) };
		struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
		close(sock[0]); close(release[1]);
		int self = syscall(SYS_pidfd_open, getpid(), 0);
		if (self < 0) _exit(83);
		header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
		header->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(header), &self, sizeof(self));
		if (sendmsg(sock[1], &msg, 0) != 1) _exit(84);
		if (read(release[0], &c, 1) != 1) _exit(85);
		_exit(0);
	}
	close(sock[1]); close(release[0]);
	char data, control[CMSG_SPACE(sizeof(int))] = {0};
	struct iovec vec = { .iov_base = &data, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control) };
	CHECK(recvmsg(sock[0], &msg, 0) == 1);
	struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
	CHECK(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS);
	int peer; memcpy(&peer, CMSG_DATA(header), sizeof(peer));
	query(peer, 0);
	CHECK(write(release[1], "x", 1) == 1);
	CHECK(waitpid(pid, NULL, 0) == pid);
	query(peer, ESRCH);
	close(peer); close(sock[0]); close(release[1]);
	puts("WAY-RT3-HELD passed unminted process descriptor remains live until exit");
}

static void clone3_thread(void)
{
	void *stack = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
	CHECK(stack != MAP_FAILED && pipe(thread_ready) == 0 && pipe(thread_release) == 0);
	int pidfd = -1;
	struct clone_args args = {
		.flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
			 CLONE_THREAD | CLONE_SYSVSEM | CLONE_PIDFD,
		.pidfd = (unsigned long)&pidfd, .stack = (unsigned long)stack,
		.stack_size = 1 << 20,
	};
	long tid = start_clone3_thread(&args);
	CHECK(tid > 0 && pidfd >= 0);
	char c; CHECK(read(thread_ready[0], &c, 1) == 1);
	query(pidfd, EINVAL);
	CHECK(write(thread_release[1], "x", 1) == 1);
	struct pollfd pollfd = { .fd = pidfd, .events = POLLIN };
	CHECK(poll(&pollfd, 1, 1000) == 1 && (pollfd.revents & POLLIN));
	query(pidfd, EINVAL);
	close(pidfd);
	close(thread_ready[0]); close(thread_ready[1]);
	close(thread_release[0]); close(thread_release[1]);
	CHECK(munmap(stack, 1 << 20) == 0);
	puts("WAY-RT3-HELD clone3 thread descriptor refused EINVAL before and after exit");
}

int main(void)
{
	way = open("/dev/way", O_RDONLY); CHECK(way >= 0);
	clone3_process();
	passed();
	zombie();
	dead_leader();
	clone3_thread();
	close(way);
	return 0;
}
