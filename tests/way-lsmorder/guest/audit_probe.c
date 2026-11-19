// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * The two audit paths that ask for the subject context of the calling task,
 * driven from user space the way a daemon drives them:
 *
 *   audit_probe avc <text>   sends <text> as an AUDIT_USER_AVC message, which
 *                            the kernel logs even with auditing off (the type
 *                            a D-Bus daemon uses for AppArmor mediation)
 *   audit_probe siginfo      registers itself as the audit daemon, signals
 *                            itself with SIGUSR1, asks for AUDIT_SIGNAL_INFO,
 *                            prints the sender's context, and unregisters
 *   audit_probe objpid       switches auditing on with one rule (kill(2) on
 *                            exit), kills a child, removes the rule and
 *                            switches auditing off again: the kernel logs an
 *                            OBJ_PID record with the child's object context
 *   audit_probe config       switches auditing on and off again, nothing else
 *
 * Prints one "audit_probe ..." line; exits 0 when the kernel accepted every
 * request, 1 otherwise. What the kernel logged is judged by test.sh.
 */
#include <errno.h>
#include <linux/audit.h>
#include <linux/netlink.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define BUF 8192

/* The reply to AUDIT_SIGNAL_INFO (struct audit_sig_info, not in the uapi). */
struct sig_reply {
	uid_t uid;
	pid_t pid;
	char ctx[];
};

static unsigned int seq;

static int nl_open(void)
{
	struct sockaddr_nl a = { .nl_family = AF_NETLINK };
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT);

	if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) < 0) {
		printf("audit_probe socket: %s\n", strerror(errno));
		exit(1);
	}
	return fd;
}

static void nl_send(int fd, int type, const void *data, size_t len)
{
	static char buf[BUF];
	struct nlmsghdr *h = (struct nlmsghdr *)buf;
	struct sockaddr_nl k = { .nl_family = AF_NETLINK };

	if (NLMSG_SPACE(len) > sizeof(buf)) {
		printf("audit_probe message too long\n");
		exit(1);
	}
	memset(buf, 0, sizeof(buf));
	h->nlmsg_len = NLMSG_LENGTH(len);
	h->nlmsg_type = type;
	h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	h->nlmsg_seq = ++seq;
	memcpy(NLMSG_DATA(h), data, len);
	if (sendto(fd, buf, h->nlmsg_len, 0, (struct sockaddr *)&k,
		   sizeof(k)) < 0) {
		printf("audit_probe send %d: %s\n", type, strerror(errno));
		exit(1);
	}
}

/*
 * Reads until the request numbered @want_seq is answered: its acknowledgement
 * (when @want_type is 0) or a message of @want_type, whose payload is copied
 * to @out. Returns the payload length, 0 for an acknowledgement, or the
 * negative errno the kernel answered with. Other messages (records sent to a
 * registered daemon, acknowledgements that come first) are passed over.
 */
static int nl_wait(int fd, unsigned int want_seq, int want_type,
		   void *out, size_t outlen)
{
	static char buf[BUF];

	for (;;) {
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		struct nlmsghdr *h;

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, n);
		     h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = NLMSG_DATA(h);

				if (e->msg.nlmsg_seq != want_seq)
					continue;
				if (e->error)
					return e->error;
				if (!want_type)
					return 0;
				continue;
			}
			if (want_type && h->nlmsg_type == want_type) {
				size_t len = h->nlmsg_len - NLMSG_LENGTH(0);

				if (len > outlen)
					len = outlen;
				memcpy(out, NLMSG_DATA(h), len);
				return (int)len;
			}
		}
	}
}

static int set_daemon(int fd, pid_t pid)
{
	struct audit_status s;

	memset(&s, 0, sizeof(s));
	s.mask = AUDIT_STATUS_PID;
	s.pid = pid;
	nl_send(fd, AUDIT_SET, &s, sizeof(s));
	return nl_wait(fd, seq, 0, NULL, 0);
}

static int avc(const char *text)
{
	int fd = nl_open(), rc;

	nl_send(fd, AUDIT_USER_AVC, text, strlen(text) + 1);
	rc = nl_wait(fd, seq, 0, NULL, 0);
	if (rc) {
		printf("audit_probe avc refused: %s\n", strerror(-rc));
		return 1;
	}
	printf("audit_probe avc sent\n");
	return 0;
}

static int siginfo(void)
{
	char reply[BUF];
	struct sig_reply *info = (struct sig_reply *)reply;
	int fd = nl_open(), rc, ret = 1;

	signal(SIGUSR1, SIG_IGN);
	rc = set_daemon(fd, getpid());
	if (rc) {
		printf("audit_probe siginfo register: %s\n", strerror(-rc));
		return 1;
	}
	if (kill(getpid(), SIGUSR1)) {
		printf("audit_probe siginfo kill: %s\n", strerror(errno));
		goto out;
	}
	nl_send(fd, AUDIT_SIGNAL_INFO, NULL, 0);
	rc = nl_wait(fd, seq, AUDIT_SIGNAL_INFO, reply, sizeof(reply) - 1);
	if (rc < 0) {
		printf("audit_probe siginfo error=%s\n", strerror(-rc));
		goto out;
	}
	if ((size_t)rc < sizeof(*info)) {
		printf("audit_probe siginfo short reply %d\n", rc);
		goto out;
	}
	reply[rc] = '\0';
	printf("audit_probe siginfo pid=%d self=%d reply=%d ctx=%s\n",
	       info->pid, getpid(), rc, info->ctx);
	ret = info->pid == getpid() ? 0 : 1;
out:
	rc = set_daemon(fd, 0);
	if (rc) {
		printf("audit_probe siginfo unregister: %s\n", strerror(-rc));
		ret = 1;
	}
	return ret;
}

static int set_enabled(int fd, int on)
{
	struct audit_status s;

	memset(&s, 0, sizeof(s));
	s.mask = AUDIT_STATUS_ENABLED;
	s.enabled = on;
	nl_send(fd, AUDIT_SET, &s, sizeof(s));
	return nl_wait(fd, seq, 0, NULL, 0);
}

static int kill_rule(int fd, int type)
{
	struct audit_rule_data r;

	memset(&r, 0, sizeof(r));
	r.flags = AUDIT_FILTER_EXIT;
	r.action = AUDIT_ALWAYS;
	r.field_count = 1;
	r.fields[0] = AUDIT_ARCH;
	r.values[0] = AUDIT_ARCH_X86_64;
	r.fieldflags[0] = AUDIT_EQUAL;
	r.mask[__NR_kill / 32] |= 1U << (__NR_kill % 32);
	nl_send(fd, type, &r, sizeof(r));
	return nl_wait(fd, seq, 0, NULL, 0);
}

static int objpid(void)
{
	int fd = nl_open(), rc, ret = 1;
	pid_t child;

	rc = set_enabled(fd, 1);
	if (rc) {
		printf("audit_probe objpid enable: %s\n", strerror(-rc));
		return 1;
	}
	rc = kill_rule(fd, AUDIT_ADD_RULE);
	if (rc) {
		printf("audit_probe objpid rule: %s\n", strerror(-rc));
		goto off;
	}
	/*
	 * A task gets its audit context at fork, and only once auditing has
	 * been on: this process has none, so a child forked now does the kill.
	 */
	child = fork();
	if (child == 0) {
		pid_t victim = fork();
		int st;

		if (victim == 0) {
			pause();
			_exit(0);
		}
		if (victim < 0 || kill(victim, SIGTERM)) {
			printf("audit_probe objpid kill: %s\n", strerror(errno));
			_exit(1);
		}
		waitpid(victim, &st, 0);
		printf("audit_probe objpid killed %d\n", victim);
		_exit(0);
	}
	if (child > 0) {
		int st;

		waitpid(child, &st, 0);
		ret = WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : 1;
	} else {
		printf("audit_probe objpid fork: %s\n", strerror(errno));
	}
	rc = kill_rule(fd, AUDIT_DEL_RULE);
	if (rc) {
		printf("audit_probe objpid rule removal: %s\n", strerror(-rc));
		ret = 1;
	}
off:
	rc = set_enabled(fd, 0);
	if (rc) {
		printf("audit_probe objpid disable: %s\n", strerror(-rc));
		ret = 1;
	}
	return ret;
}

static int config(void)
{
	int fd = nl_open(), rc;

	rc = set_enabled(fd, 1);
	if (rc) {
		printf("audit_probe config enable: %s\n", strerror(-rc));
		return 1;
	}
	rc = set_enabled(fd, 0);
	if (rc) {
		printf("audit_probe config disable: %s\n", strerror(-rc));
		return 1;
	}
	printf("audit_probe config switched on and off\n");
	return 0;
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc == 3 && !strcmp(argv[1], "avc"))
		return avc(argv[2]);
	if (argc == 2 && !strcmp(argv[1], "siginfo"))
		return siginfo();
	if (argc == 2 && !strcmp(argv[1], "objpid"))
		return objpid();
	if (argc == 2 && !strcmp(argv[1], "config"))
		return config();
	fprintf(stderr, "usage: audit_probe avc <text> | siginfo | objpid | config\n");
	return 2;
}
