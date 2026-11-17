/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Agent-created fanotify group, passed through a root broker to another agent. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fanotify.h>
#include <linux/lsm.h>
#include <linux/way.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char target[] = "/tmp/way-rt3-fanotify-target";

static int mint(void)
{
	struct { struct lsm_ctx ctx; struct way_op op; } a = {
		.ctx = { .id = LSM_ID_WAY, .len = sizeof(a), .ctx_len = sizeof(struct way_op) },
		.op = { .op = WAY_OP_MINT_AGENT, .rights = ~0ULL & ~(uint64_t)WAY_RIGHT_MINT },
	};
	return syscall(SYS_lsm_set_self_attr, LSM_ATTR_CURRENT, &a, sizeof(a), 0);
}

static int send_fd(int socket, int fd)
{
	char control[CMSG_SPACE(sizeof(int))] = {0}, byte = 1;
	struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control) };
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
	return sendmsg(socket, &msg, 0) == 1 ? 0 : -1;
}

static int recv_fd(int socket)
{
	char control[CMSG_SPACE(sizeof(int))] = {0}, byte;
	struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control) };
	struct cmsghdr *cmsg;
	int fd;
	if (recvmsg(socket, &msg, 0) != 1) return -1;
	cmsg = CMSG_FIRSTHDR(&msg);
	if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
	    cmsg->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
	memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
	return fd;
}

static int joined(pid_t pid)
{
	int status;
	return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(void)
{
	int left[2], right[2], group, file;
	pid_t maker, reader;
	char ready;
	if (access("/way/test.sh", R_OK)) return 2;
	file = open(target, O_CREAT | O_WRONLY | O_TRUNC, 0600);
	if (file < 0 || write(file, "x", 1) != 1 || close(file)) goto fail;
	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, left) ||
	    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, right)) goto fail;
	maker = fork();
	if (maker < 0) goto fail;
	if (!maker) {
		close(left[0]); close(right[0]); close(right[1]);
		if (mint()) _exit(10);
		group = syscall(SYS_fanotify_init, FAN_CLASS_NOTIF, O_RDONLY | O_CLOEXEC);
		if (group < 0) _exit(11);
		if (syscall(SYS_fanotify_mark, group, FAN_MARK_ADD, FAN_OPEN,
			    AT_FDCWD, target)) _exit(12);
		if (send_fd(left[1], group)) _exit(13);
		_exit(0);
	}
	close(left[1]);
	group = recv_fd(left[0]);
	if (group < 0 || !joined(maker)) goto fail;
	reader = fork();
	if (reader < 0) goto fail;
	if (!reader) {
		struct pollfd pfd;
		struct fanotify_event_metadata event;
		int received;
		close(right[0]); close(left[0]); close(group);
		if (mint()) _exit(20);
		received = recv_fd(right[1]);
		if (received < 0 || write(right[1], "r", 1) != 1) _exit(21);
		pfd.fd = received; pfd.events = POLLIN; pfd.revents = 0;
		if (poll(&pfd, 1, 5000) != 1 || !(pfd.revents & POLLIN)) _exit(22);
		if (read(received, &event, sizeof(event)) != sizeof(event)) _exit(23);
		if (event.vers != FANOTIFY_METADATA_VERSION ||
		    !(event.mask & FAN_OPEN) || event.pid != 0 || event.fd != FAN_NOFD)
			_exit(24);
		_exit(0);
	}
	close(right[1]); close(left[0]);
	if (send_fd(right[0], group) || read(right[0], &ready, 1) != 1 || ready != 'r') goto fail;
	file = open(target, O_RDONLY);
	if (file < 0 || close(file) || !joined(reader)) goto fail;
	puts("WAY-RT3-HELD passed agent fanotify group hid the other process pid and file");
	return 0;
fail:
	fprintf(stderr, "WAY-RT3-FAILED passed fanotify fixture errno=%d\n", errno);
	return 1;
}
