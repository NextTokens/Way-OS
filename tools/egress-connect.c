// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * egress-connect: join one forwarded guest connection to the egress relay's socket.
 *
 * The emulator starts this program for every TCP connection the guest opens to its one
 * forwarded address (-netdev user,restrict=on,guestfwd=tcp:<address>:<port>-cmd:<this> <socket>),
 * with that connection on its standard input and output. It connects to the relay's UNIX
 * socket (tools/egress-relay.py), the one argument, given by the build machine's runner and
 * never by the guest, and passes bytes both ways unchanged until both directions have ended.
 * It does nothing else: it reads no environment, interprets no byte, and prints nothing, as
 * its standard error may be the guest's connection too; how it ended is its exit status alone.
 *
 * Bounds: a core limit of exactly 1 byte (set before anything else), one 64 KiB buffer, a
 * connection closed after IDLE_SECONDS without a byte either way, and a lifetime of
 * LIFE_SECONDS. The relay has bounds of its own, tighter than these.
 *
 * Exit status: 0 when both directions ended, 1 when the socket could not be reached or a
 * transfer failed, 2 when called wrongly, 3 on an idle or lifetime bound.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define IDLE_SECONDS 600
#define LIFE_SECONDS (6 * 3600)
#define BUFFER 65536

static char buffer[BUFFER];

static int write_all(int fd, const char *p, size_t n)
{
	while (n) {
		ssize_t w = write(fd, p, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return -1;
		p += w;
		n -= (size_t)w;
	}
	return 0;
}

/* The end of one direction: the reader saw its end, so the writer's side is shut. */
static void shut(int fd)
{
	if (shutdown(fd, SHUT_WR) != 0)
		close(fd);
}

int main(int argc, char **argv)
{
	struct rlimit core = { 1, 1 };
	struct sockaddr_un addr;
	int s, in_open = 1, sock_open = 1, devnull;
	size_t len;

	if (setrlimit(RLIMIT_CORE, &core) != 0)
		return 1;
	/* Standard error may be the guest's connection: nothing is ever written there. */
	devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if (devnull < 0 || dup2(devnull, 2) != 2)
		return 1;
	if (argc != 2 || argv[1][0] != '/')
		return 2;
	len = strlen(argv[1]);
	if (len >= sizeof(addr.sun_path))
		return 2;
	signal(SIGPIPE, SIG_IGN);
	alarm(LIFE_SECONDS);

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, argv[1], len);
	s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0 || connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0)
		return 1;

	while (in_open || sock_open) {
		struct pollfd fds[2] = {
			{ .fd = in_open ? 0 : -1, .events = POLLIN },
			{ .fd = sock_open ? s : -1, .events = POLLIN },
		};
		int ready = poll(fds, 2, IDLE_SECONDS * 1000);

		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0)
			return 1;
		if (ready == 0)
			return 3;
		for (int i = 0; i < 2; i++) {
			int from = i ? s : 0, to = i ? 1 : s;
			ssize_t n;

			if (!fds[i].revents)
				continue;
			n = read(from, buffer, sizeof(buffer));
			if (n < 0 && errno == EINTR)
				continue;
			if (n < 0 && errno != ECONNRESET)
				return 1;
			if (n <= 0) {
				if (i)
					sock_open = 0;
				else
					in_open = 0;
				shut(to);
				continue;
			}
			if (write_all(to, buffer, (size_t)n) != 0)
				return 1;
		}
	}
	return 0;
}
