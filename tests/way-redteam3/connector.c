/* SPDX-License-Identifier: GPL-3.0-or-later */
/* An agent inherits a process-event connector subscription made before mint. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/lsm.h>
#include <linux/netlink.h>
#include <linux/way.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct subscription {
	struct nlmsghdr nl;
	struct cn_msg cn;
	enum proc_cn_mcast_op op;
};

static int mint(void)
{
	struct {
		struct lsm_ctx ctx;
		struct way_op op;
	} a = {
		.ctx = { .id = LSM_ID_WAY, .len = sizeof(a),
			 .ctx_len = sizeof(struct way_op) },
		.op = { .op = WAY_OP_MINT_AGENT,
			.rights = ~0ULL & ~(uint64_t)WAY_RIGHT_MINT },
	};
	return syscall(__NR_lsm_set_self_attr, LSM_ATTR_CURRENT, &a,
		       sizeof(a), 0);
}

static int subscribe(void)
{
	struct sockaddr_nl addr = { .nl_family = AF_NETLINK,
		.nl_pid = (uint32_t)getpid(), .nl_groups = CN_IDX_PROC };
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct subscription msg = {
		.nl = { .nlmsg_len = sizeof(msg), .nlmsg_type = NLMSG_DONE },
		.cn = { .id = { CN_IDX_PROC, CN_VAL_PROC },
			.len = sizeof(enum proc_cn_mcast_op) },
		.op = PROC_CN_MCAST_LISTEN,
	};
	char reply[512];
	struct pollfd pollfd;
	int fd = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
	if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    sendto(fd, &msg, sizeof(msg), 0, (struct sockaddr *)&kernel,
		   sizeof(kernel)) != sizeof(msg))
		return -1;
	pollfd = (struct pollfd){ .fd = fd, .events = POLLIN };
	int polled = poll(&pollfd, 1, 3000);
	if (polled != 1) {
		if (polled == 0) errno = ETIMEDOUT;
		return -1;
	}
	if (recv(fd, reply, sizeof(reply), 0) < 0) return -1;
	return fd;
}

static int read_target(int fd, pid_t target)
{
	char buffer[4096];
	struct pollfd p = { .fd = fd, .events = POLLIN };
	for (int tries = 0; tries < 20; tries++) {
		ssize_t n;
		struct nlmsghdr *nl;
		int left;
		if (poll(&p, 1, 250) != 1)
			continue;
		n = recv(fd, buffer, sizeof(buffer), 0);
		if (n < 0)
			return -1;
		left = n;
		for (nl = (struct nlmsghdr *)buffer; NLMSG_OK(nl, left);
		     nl = NLMSG_NEXT(nl, left)) {
			struct cn_msg *cn = NLMSG_DATA(nl);
			struct proc_event *ev;
			if (nl->nlmsg_len < NLMSG_LENGTH(sizeof(*cn)) ||
			    cn->id.idx != CN_IDX_PROC || cn->id.val != CN_VAL_PROC ||
			    cn->len < sizeof(struct proc_event))
				continue;
			ev = (struct proc_event *)cn->data;
			if (ev->what == PROC_EVENT_FORK &&
			    ev->event_data.fork.child_tgid == target)
				return 1;
		}
	}
	return 0;
}

int main(void)
{
	int ready[2], target_pipe[2], status;
	pid_t subscriber, victim, target;
	char marker;
	if (pipe(ready) || pipe(target_pipe))
		goto fail;
	subscriber = fork();
	if (subscriber < 0)
		goto fail;
	if (!subscriber) {
		int fd, direct, result;
		close(ready[0]);
		close(target_pipe[1]);
		if (setgid(12001) || setuid(12001))
			_exit(10);
		fd = subscribe();
		if (fd < 0)
			_exit(11);
		if (mint())
			_exit(12);
		/* A new subscription is denied, proving the new hook is active. */
		direct = subscribe();
		if (direct >= 0) {
			close(direct);
			_exit(13);
		}
		if (errno != EPERM)
			_exit(14);
		marker = 'R';
		if (write(ready[1], &marker, 1) != 1 ||
		    read(target_pipe[0], &target, sizeof(target)) != sizeof(target))
			_exit(15);
		result = read_target(fd, target);
		if (result == 1) {
			printf("WAY-RT3-KNOWN inherited connector saw foreign fork pid=%d\n", target);
			fflush(stdout);
			_exit(0);
		}
		_exit(result < 0 ? 16 : 17);
	}
	close(ready[1]);
	close(target_pipe[0]);
	if (read(ready[0], &marker, 1) != 1 || marker != 'R')
		goto collect_failure;
	victim = fork();
	if (victim < 0)
		goto collect_failure;
	if (!victim) {
		if (setgid(12002) || setuid(12002))
			_exit(20);
		pause();
		_exit(0);
	}
	target = victim;
	if (write(target_pipe[1], &target, sizeof(target)) != sizeof(target))
		goto collect_failure;
	if (waitpid(subscriber, &status, 0) != subscriber)
		goto fail;
	int subscriber_status = status;
	kill(victim, SIGKILL);
	if (waitpid(victim, &status, 0) != victim)
		goto fail;
	/* The subscriber printed the finding only after matching this PID. */
	if (!WIFEXITED(subscriber_status) || WEXITSTATUS(subscriber_status) != 0) {
		fprintf(stderr, "WAY-RT3-FAILED connector subscriber status=%d\n", subscriber_status);
		goto fail;
	}
	return 0;
collect_failure:
	if (waitpid(subscriber, &status, 0) == subscriber)
		fprintf(stderr, "WAY-RT3-FAILED connector fixture subscriber status=%d\n", status);
fail:
	fprintf(stderr, "WAY-RT3-FAILED connector fixture errno=%d\n", errno);
	return 1;
}
