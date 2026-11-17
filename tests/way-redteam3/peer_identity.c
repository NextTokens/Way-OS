/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Compare peer ioctls with a distinct agent's self-reported kernel principal. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/lsm.h>
#include <linux/sched.h>
#include <linux/way.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PIDFD_THREAD O_EXCL
#define PIDFD_SELF_THREAD (-10000)
#define PIDFD_SELF_THREAD_GROUP (-10001)

#define CHECK(x) do { if (!(x)) { \
	fprintf(stderr, "WAY-RT3-FAILED peer identity line=%d errno=%d\n", __LINE__, errno); \
	exit(1); } } while (0)

static int way;
static int ready[2], release_pipe[2], sock[2];

static struct way_principal self(void)
{
	unsigned char buf[256] = {0};
	struct lsm_ctx *ctx = (void *)buf;
	uint32_t size = sizeof(buf);
	struct way_principal p;
	CHECK(syscall(SYS_lsm_get_self_attr, LSM_ATTR_CURRENT, buf, &size, 0) >= 0);
	CHECK(ctx->id == LSM_ID_WAY && ctx->ctx_len >= sizeof(p));
	memcpy(&p, ctx->ctx, sizeof(p));
	return p;
}

static void mint_agent(unsigned uid)
{
	struct { struct lsm_ctx ctx; struct way_op op; } a = {
		.ctx = { .id = LSM_ID_WAY, .len = sizeof(a),
			.ctx_len = sizeof(struct way_op) },
		.op = { .op = WAY_OP_MINT_AGENT,
			.rights = WAY_RIGHT_DECIDE | WAY_RIGHT_CONSENT_ISSUE },
	};
	CHECK(setresgid(uid, uid, uid) == 0);
	CHECK(setresuid(uid, uid, uid) == 0);
	CHECK(syscall(SYS_lsm_set_self_attr, LSM_ATTR_CURRENT, &a, sizeof(a), 0) == 0);
}

static void query(int pidfd, const struct way_principal *expected)
{
	struct way_peer p = { .pidfd = pidfd };
	CHECK(ioctl(way, WAY_IOC_PEER, &p) == 0);
	CHECK(p.principal.id == expected->id &&
	      p.principal.acts_for == expected->acts_for &&
	      p.principal.rights == expected->rights &&
	      p.principal.flags == expected->flags);
}

static void refusal(int pidfd, int error)
{
	struct way_peer p = { .pidfd = pidfd };
	errno = 0;
	CHECK(ioctl(way, WAY_IOC_PEER, &p) == -1 && errno == error);
}

static void send_fd(int fd)
{
	char byte = 'f', control[CMSG_SPACE(sizeof(int))] = {0};
	struct iovec vec = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control) };
	struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
	header->cmsg_level = SOL_SOCKET;
	header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(fd));
	memcpy(CMSG_DATA(header), &fd, sizeof(fd));
	CHECK(sendmsg(sock[1], &msg, 0) == 1);
}

static int receive_fd(void)
{
	char byte, control[CMSG_SPACE(sizeof(int))] = {0};
	struct iovec vec = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &vec, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control) };
	CHECK(recvmsg(sock[0], &msg, 0) == 1 && byte == 'f');
	struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
	CHECK(header && header->cmsg_level == SOL_SOCKET &&
	      header->cmsg_type == SCM_RIGHTS && header->cmsg_len == CMSG_LEN(sizeof(int)));
	int fd;
	memcpy(&fd, CMSG_DATA(header), sizeof(fd));
	return fd;
}

static void agent_child(void)
{
	close(ready[0]); close(release_pipe[1]); close(sock[0]);
	mint_agent(42001);
	struct way_principal p = self();
	CHECK(p.id != 0 && p.acts_for == 42001 &&
	      p.flags == WAY_PRINCIPAL_AGENT &&
	      p.rights == (WAY_RIGHT_DECIDE | WAY_RIGHT_CONSENT_ISSUE));
	CHECK(write(ready[1], &p, sizeof(p)) == sizeof(p));
	int pidfd = syscall(SYS_pidfd_open, getpid(), 0);
	CHECK(pidfd >= 0);
	send_fd(pidfd);
	char c;
	CHECK(read(release_pipe[0], &c, 1) == 1);
	_exit(0);
}

static int dead_ready[2], dead_release[2];
static void *leader_worker(void *unused)
{
	(void)unused;
	char c;
	CHECK(read(dead_release[0], &c, 1) == 1);
	return NULL;
}

static int leader_exited(pid_t pid)
{
	char path[80], statline[256];
	snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", pid, pid);
	FILE *stream = fopen(path, "r");
	if (!stream) return errno == ENOENT;
	if (!fgets(statline, sizeof(statline), stream)) {
		fclose(stream);
		return 0;
	}
	CHECK(fclose(stream) == 0);
	char *end = strrchr(statline, ')');
	return end && end[1] == ' ' && (end[2] == 'Z' || end[2] == 'X');
}

static void dead_leader_identity(void)
{
	CHECK(pipe(dead_ready) == 0 && pipe(dead_release) == 0);
	pid_t pid = fork(); CHECK(pid >= 0);
	if (!pid) {
		close(dead_ready[0]); close(dead_release[1]);
		mint_agent(42002);
		struct way_principal p = self();
		pthread_t worker;
		CHECK(!pthread_create(&worker, NULL, leader_worker, NULL));
		CHECK(write(dead_ready[1], &p, sizeof(p)) == sizeof(p));
		pthread_exit(NULL);
	}
	close(dead_ready[1]); close(dead_release[0]);
	int pidfd = syscall(SYS_pidfd_open, pid, 0); CHECK(pidfd >= 0);
	struct way_principal p;
	CHECK(read(dead_ready[0], &p, sizeof(p)) == sizeof(p));
	CHECK(p.id && p.acts_for == 42002 && p.flags == WAY_PRINCIPAL_AGENT);
	int exited = 0;
	for (unsigned tries = 0; tries < 100 && !exited; tries++) {
		exited = leader_exited(pid);
		if (!exited) usleep(10000);
	}
	CHECK(exited);
	CHECK(kill(pid, 0) == 0);
	query(pidfd, &p);
	CHECK(write(dead_release[1], "x", 1) == 1);
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
	refusal(pidfd, ESRCH);
	printf("WAY-RT3-HELD B2 distinct dead leader id=%llu kept identity while worker lived\n",
	       (unsigned long long)p.id);
	close(pidfd); close(dead_ready[0]); close(dead_release[1]);
}

static void process_descriptor(void)
{
	CHECK(pipe(ready) == 0 && pipe(release_pipe) == 0);
	CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sock) == 0);
	int clonefd = -1;
	struct clone_args args = { .flags = CLONE_PIDFD,
		.pidfd = (uintptr_t)&clonefd, .exit_signal = SIGCHLD };
	long pid = syscall(SYS_clone3, &args, sizeof(args));
	CHECK(pid >= 0);
	if (!pid) agent_child();
	CHECK(clonefd >= 0);
	close(ready[1]); close(release_pipe[0]); close(sock[1]);
	struct way_principal p;
	CHECK(read(ready[0], &p, sizeof(p)) == sizeof(p));
	struct way_principal me = self();
	CHECK(me.id != p.id && me.acts_for != p.acts_for && me.rights != p.rights);
	query(clonefd, &p);
	int passed = receive_fd();
	query(passed, &p);
	int own = syscall(SYS_pidfd_open, getpid(), 0);
	CHECK(own >= 0);
	struct { struct file_handle h; char bytes[128]; } handle = {0};
	handle.h.handle_bytes = sizeof(handle.bytes);
	int mount_id;
	CHECK(name_to_handle_at(clonefd, "", &handle.h, &mount_id, AT_EMPTY_PATH) == 0);
	int decoded = open_by_handle_at(own, &handle.h, 0);
	CHECK(decoded >= 0);
	query(decoded, &p);
	printf("WAY-RT3-HELD B2 distinct peer id=%llu acts_for=%u rights=%llu flags=%u via clone3, SCM_RIGHTS and pidfs handle\n",
	       (unsigned long long)p.id, p.acts_for,
	       (unsigned long long)p.rights, p.flags);
	fflush(stdout);
	CHECK(write(release_pipe[1], "x", 1) == 1);
	struct pollfd pollfd = { .fd = clonefd, .events = POLLIN };
	CHECK(poll(&pollfd, 1, 3000) == 1 && (pollfd.revents & POLLIN));
	query(clonefd, &p); /* zombie still belongs to this process */
	CHECK(waitpid(pid, NULL, 0) == pid);
	refusal(clonefd, ESRCH);
	refusal(passed, ESRCH);
	refusal(decoded, ESRCH);
	puts("WAY-RT3-HELD B2 distinct zombie identity held until reap, then ESRCH");
	close(decoded); close(own); close(passed); close(clonefd);
	close(ready[0]); close(release_pipe[1]); close(sock[0]);
}

static int thread_pipe[2], thread_release[2];
static void *thread_worker(void *unused)
{
	(void)unused;
	pid_t tid = syscall(SYS_gettid);
	CHECK(write(thread_pipe[1], &tid, sizeof(tid)) == sizeof(tid));
	char c;
	CHECK(read(thread_release[0], &c, 1) == 1);
	return NULL;
}

static void thread_descriptors(void)
{
	CHECK(pipe(thread_pipe) == 0 && pipe(thread_release) == 0);
	pthread_t th; CHECK(!pthread_create(&th, NULL, thread_worker, NULL));
	pid_t tid; CHECK(read(thread_pipe[0], &tid, sizeof(tid)) == sizeof(tid));
	int tfd = syscall(SYS_pidfd_open, tid, PIDFD_THREAD);
	CHECK(tfd >= 0);
	refusal(tfd, EINVAL);
	refusal(PIDFD_SELF_THREAD, EINVAL);
	refusal(PIDFD_SELF_THREAD_GROUP, EINVAL);
	CHECK(write(thread_release[1], "x", 1) == 1);
	CHECK(!pthread_join(th, NULL));
	refusal(tfd, EINVAL);
	puts("WAY-RT3-HELD B2 pidfd_open(TID, PIDFD_THREAD) and both PIDFD_SELF values refused EINVAL");
	close(tfd);
	close(thread_pipe[0]); close(thread_pipe[1]);
	close(thread_release[0]); close(thread_release[1]);
}

int main(void)
{
	way = open("/dev/way", O_RDONLY); CHECK(way >= 0);
	process_descriptor();
	dead_leader_identity();
	thread_descriptors();
	close(way);
	return 0;
}
