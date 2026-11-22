// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Makes Linux-audit records of its own, one at a time, for the kernel log's
 * rate limiter to let through or suppress:
 *
 *   auditrec <prefix> <count>|<ms>ms [<file> <value>]
 *       sends <count> AUDIT_USER_AVC messages whose text is "<prefix>-<i>"
 *       (i from 1), each acknowledged by the kernel before the next; with
 *       <ms>ms, sends them for that many milliseconds, a millisecond apart.
 *       With <file> and <value>, writes <value> to <file> (a sysctl) before
 *       each message. Prints "auditrec sent <n>" and exits 0; any refusal is
 *       a line on stderr and exit 1.
 *
 * The small guest runs no audit daemon and auditing is off (audit_enabled=0),
 * so the kernel takes AUDIT_USER_AVC alone of the user messages and kauditd
 * copies each record to the kernel log under printk_ratelimit()
 * (kernel/audit.c, kauditd_printk_skb): one copy per record the limiter lets
 * through, none for one it suppresses. The copies come in kauditd's own time;
 * test.sh counts them in the log afterwards.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* 0, or -1 with a line on stderr that says why. */
static int write_value(const char *file, const char *value)
{
	size_t len = strlen(value);
	int fd = open(file, O_WRONLY | O_CLOEXEC);
	ssize_t n;
	int saved;

	if (fd < 0) {
		fprintf(stderr, "auditrec: opening %s: %s\n", file, strerror(errno));
		return -1;
	}
	n = write(fd, value, len);
	saved = errno;
	close(fd);
	if (n < 0) {
		fprintf(stderr, "auditrec: writing %s to %s: %s\n", value, file, strerror(saved));
		return -1;
	}
	if ((size_t)n != len) {
		fprintf(stderr, "auditrec: writing %s to %s: a short write, %zd of %zu bytes\n",
			value, file, n, len);
		return -1;
	}
	return 0;
}

static long long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

int main(int argc, char **argv)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct { struct nlmsghdr head; char data[128]; } message;
	struct { struct nlmsghdr head; struct nlmsgerr error; char rest[64]; } answer;
	long long until = 0;
	char *end;
	long count, i;
	int sock;

	if ((argc != 3 && argc != 5) || strlen(argv[1]) > 64) {
		fprintf(stderr, "usage: auditrec <prefix> <count>|<ms>ms [<file> <value>]\n");
		return 2;
	}
	count = strtol(argv[2], &end, 10);
	if (strcmp(end, "ms") == 0 && end != argv[2] && count >= 1 && count <= 600000) {
		until = now_ms() + count;
		count = 0;
	} else if (*end || count < 1 || count > 10000) {
		fprintf(stderr, "auditrec: bad count %s\n", argv[2]);
		return 2;
	}
	sock = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT);
	if (sock < 0) {
		fprintf(stderr, "auditrec: no audit netlink: %s\n", strerror(errno));
		return 1;
	}
	for (i = 1; until ? now_ms() < until : i <= count; i++) {
		ssize_t n;

		if (argc == 5 && write_value(argv[3], argv[4]) < 0)
			return 1;
		memset(&message, 0, sizeof(message));
		snprintf(message.data, sizeof(message.data), "%s-%ld", argv[1], i);
		message.head.nlmsg_len = NLMSG_LENGTH(strlen(message.data) + 1);
		message.head.nlmsg_type = AUDIT_USER_AVC;
		message.head.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
		message.head.nlmsg_seq = (unsigned int)i;
		if (sendto(sock, &message, message.head.nlmsg_len, 0,
			   (struct sockaddr *)&kernel, sizeof(kernel)) < 0) {
			fprintf(stderr, "auditrec: sending record %ld: %s\n", i, strerror(errno));
			return 1;
		}
		n = recv(sock, &answer, sizeof(answer), 0);
		if (n < 0) {
			fprintf(stderr, "auditrec: no answer to record %ld: %s\n", i, strerror(errno));
			return 1;
		}
		if (n < (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
		    answer.head.nlmsg_type != NLMSG_ERROR || answer.error.error != 0) {
			fprintf(stderr, "auditrec: the kernel did not take record %ld (%zd bytes, type %u, error %d)\n",
				i, n, (unsigned int)answer.head.nlmsg_type,
				n >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) ? answer.error.error : 0);
			return 1;
		}
		if (until) {
			struct timespec pause = { 0, 1000000 };

			nanosleep(&pause, NULL);
		}
	}
	count = i - 1;
	close(sock);
	printf("auditrec sent %ld\n", count);
	return 0;
}
